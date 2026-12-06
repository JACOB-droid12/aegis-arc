#![forbid(unsafe_code)]

use std::{fs, ops::Range, path::Path};

use aegis_arc::{
    error::AegisError::{self, *},
    format::{HEADER_SIZE, TAG_SIZE},
    stream::{
        decrypt_file, decrypt_stream, encrypt_file, verify_file, EncryptOptions, FRAME_LEN_SIZE,
    },
};
use tempfile::TempDir;

const PASSPHRASE: &[u8] = b"adversarial archive test passphrase";
const CHUNK_SIZE: usize = 4_096;
const FINAL_CHUNK_SIZE: usize = 1_234;
const OPTIONS: EncryptOptions = EncryptOptions {
    m_cost_kib: 8_192,
    t_cost: 1,
    p_cost: 1,
    chunk_size: CHUNK_SIZE as u32,
};

fn plaintext() -> Vec<u8> {
    (0..2 * CHUNK_SIZE + FINAL_CHUNK_SIZE)
        .map(|index| (index % 251) as u8)
        .collect()
}

struct ArchiveFixture {
    inputs: TempDir,
    bytes: Vec<u8>,
    frames: [Range<usize>; 3],
}

impl ArchiveFixture {
    fn new() -> Self {
        let inputs = tempfile::tempdir().unwrap();
        let input = inputs.path().join("input.bin");
        let archive = inputs.path().join("original.aarc");
        fs::write(&input, plaintext()).unwrap();
        encrypt_file(&input, &archive, PASSPHRASE, &OPTIONS, false).unwrap();

        let bytes = fs::read(&archive).unwrap();
        let mut next_frame = HEADER_SIZE;
        let frames = [CHUNK_SIZE, CHUNK_SIZE, FINAL_CHUNK_SIZE].map(|plain_len| {
            let start = next_frame;
            let payload_start = start + FRAME_LEN_SIZE;
            let ciphertext_len =
                u32::from_le_bytes(bytes[start..payload_start].try_into().unwrap()) as usize;
            assert_eq!(ciphertext_len, plain_len + TAG_SIZE);
            next_frame = payload_start + ciphertext_len;
            start..next_frame
        });
        assert_eq!(next_frame, bytes.len());

        Self {
            inputs,
            bytes,
            frames,
        }
    }

    fn frame_bytes(&self) -> [&[u8]; 3] {
        self.frames
            .each_ref()
            .map(|frame| &self.bytes[frame.clone()])
    }

    fn assert_tamper_rejected(&self, case: &str, bytes: &[u8], expected: AegisError) {
        let archive = self.inputs.path().join("tampered.aarc");
        fs::write(&archive, bytes).unwrap();
        assert_rejected(case, &archive, PASSPHRASE, expected);
    }
}

#[track_caller]
fn assert_rejected(case: &str, archive: &Path, passphrase: &[u8], expected: AegisError) {
    let out_dir = tempfile::tempdir().unwrap();
    let output = out_dir.path().join("output.bin");
    let decryption = decrypt_file(archive, &output, passphrase, false);
    assert!(!output.exists(), "{case}: decryption published an output");
    assert_eq!(
        fs::read_dir(out_dir.path()).unwrap().count(),
        0,
        "{case}: decryption left temporary files"
    );

    let verification = verify_file(archive, passphrase);
    for (operation, result) in [("decrypt_file", decryption), ("verify_file", verification)] {
        let actual = result.unwrap_err();
        let exact_match = match (&actual, &expected) {
            (InvalidMagic, InvalidMagic)
            | (AuthenticationFailed, AuthenticationFailed)
            | (TruncatedStream, TruncatedStream) => true,
            (UnsupportedVersion(actual), UnsupportedVersion(expected))
            | (UnsupportedKdf(actual), UnsupportedKdf(expected)) => actual == expected,
            (
                KdfParamOutOfBounds {
                    param,
                    value,
                    min,
                    max,
                },
                KdfParamOutOfBounds {
                    param: expected_param,
                    value: expected_value,
                    min: expected_min,
                    max: expected_max,
                },
            ) => {
                (param, value, min, max)
                    == (expected_param, expected_value, expected_min, expected_max)
            }
            (
                InvalidFrameLength { value, min, max },
                InvalidFrameLength {
                    value: expected_value,
                    min: expected_min,
                    max: expected_max,
                },
            ) => (value, min, max) == (expected_value, expected_min, expected_max),
            _ => false,
        };
        assert!(
            exact_match,
            "{case}: {operation} returned {actual:?}, expected {expected:?}"
        );
    }
}

#[test]
fn rejects_a_single_bit_flip_in_each_header_field() {
    let archive = ArchiveFixture::new();
    let cases = [
        ("magic", 0, 0b01, InvalidMagic),
        ("version", 4, 0b01, UnsupportedVersion(0)),
        ("kdf_id", 5, 0b01, UnsupportedKdf(0)),
        ("m_cost_kib 8192 to 8193", 6, 0b01, AuthenticationFailed),
        ("t_cost 1 to 3", 10, 0b10, AuthenticationFailed),
        ("p_cost 1 to 3", 14, 0b10, AuthenticationFailed),
        ("salt", 18, 0b01, AuthenticationFailed),
        ("nonce_prefix", 34, 0b01, AuthenticationFailed),
        ("chunk_size 4096 to 4097", 50, 0b01, AuthenticationFailed),
        (
            "t_cost 1 to 0",
            10,
            0b01,
            KdfParamOutOfBounds {
                param: "t_cost",
                value: 0,
                min: 1,
                max: 10,
            },
        ),
        (
            "p_cost 1 to 0",
            14,
            0b01,
            KdfParamOutOfBounds {
                param: "p_cost",
                value: 0,
                min: 1,
                max: 16,
            },
        ),
    ];
    for (case, offset, bit, expected) in cases {
        let mut bytes = archive.bytes.clone();
        bytes[offset] ^= bit;
        archive.assert_tamper_rejected(case, &bytes, expected);
    }
}

#[test]
fn rejects_a_single_bit_flip_in_chunk_zero_ciphertext() {
    let archive = ArchiveFixture::new();
    let mut bytes = archive.bytes.clone();
    bytes[archive.frames[0].start + FRAME_LEN_SIZE] ^= 1;
    archive.assert_tamper_rejected("chunk 0 ciphertext", &bytes, AuthenticationFailed);
}

#[test]
fn rolls_back_after_a_single_bit_flip_in_chunk_one_tag() {
    let archive = ArchiveFixture::new();
    let mut bytes = archive.bytes.clone();
    bytes[archive.frames[1].end - TAG_SIZE] ^= 1;

    // Confirm the streaming decoder writes chunk 0 before rejecting chunk 1.
    let mut decoded = Vec::new();
    assert!(matches!(
        decrypt_stream(&mut bytes.as_slice(), &mut decoded, PASSPHRASE),
        Err(AuthenticationFailed)
    ));
    assert_eq!(decoded, plaintext()[..CHUNK_SIZE]);
    archive.assert_tamper_rejected("chunk 1 tag", &bytes, AuthenticationFailed);
}

#[test]
fn rejects_swapping_the_first_two_frames() {
    let archive = ArchiveFixture::new();
    let [frame0, frame1, frame2] = archive.frame_bytes();
    let bytes = [&archive.bytes[..HEADER_SIZE], frame1, frame0, frame2].concat();
    archive.assert_tamper_rejected("swapped frames 0 and 1", &bytes, AuthenticationFailed);
}

#[test]
fn rejects_duplicating_the_first_frame() {
    let archive = ArchiveFixture::new();
    let [frame0, frame1, frame2] = archive.frame_bytes();
    let bytes = [
        &archive.bytes[..HEADER_SIZE],
        frame0,
        frame0,
        frame1,
        frame2,
    ]
    .concat();
    archive.assert_tamper_rejected("duplicated frame 0", &bytes, AuthenticationFailed);
}

#[test]
fn rejects_truncation_at_frame_boundaries_and_inside_frames() {
    let archive = ArchiveFixture::new();
    let frame1 = &archive.frames[1];
    let payload_start = frame1.start + FRAME_LEN_SIZE;
    let cases = [
        (
            "dropped final frame",
            archive.frames[2].start,
            AuthenticationFailed,
        ),
        (
            "partial frame 1 payload",
            payload_start + (frame1.end - payload_start) / 2,
            TruncatedStream,
        ),
        (
            "partial frame 1 length prefix",
            frame1.start + FRAME_LEN_SIZE / 2,
            TruncatedStream,
        ),
    ];
    for (case, end, expected) in cases {
        archive.assert_tamper_rejected(case, &archive.bytes[..end], expected);
    }
}

#[test]
fn rejects_trailing_bytes_after_the_final_frame() {
    let archive = ArchiveFixture::new();
    for extra_len in [1, 64] {
        let mut bytes = archive.bytes.clone();
        bytes.resize(bytes.len() + extra_len, 0);
        archive.assert_tamper_rejected(
            &format!("{extra_len} trailing bytes"),
            &bytes,
            AuthenticationFailed,
        );
    }
}

#[test]
fn rejects_a_wrong_passphrase() {
    let archive = ArchiveFixture::new();
    assert_rejected(
        "wrong passphrase",
        &archive.inputs.path().join("original.aarc"),
        b"a different passphrase",
        AuthenticationFailed,
    );
}

#[test]
fn rejects_a_header_requesting_excessive_kdf_memory() {
    let archive = ArchiveFixture::new();
    let mut bytes = archive.bytes.clone();
    bytes[6..10].copy_from_slice(&4_000_000u32.to_le_bytes());
    archive.assert_tamper_rejected(
        "excessive m_cost_kib",
        &bytes,
        KdfParamOutOfBounds {
            param: "m_cost_kib",
            value: 4_000_000,
            min: 8_192,
            max: 524_288,
        },
    );
}

#[test]
fn rejects_invalid_frame_lengths_even_after_a_valid_frame() {
    let archive = ArchiveFixture::new();
    for (index, value) in [(0, 0u32), (0, 15), (0, 4_113), (1, 4_113)] {
        let mut bytes = archive.bytes.clone();
        let start = archive.frames[index].start;
        bytes[start..start + FRAME_LEN_SIZE].copy_from_slice(&value.to_le_bytes());
        archive.assert_tamper_rejected(
            &format!("frame {index} ciphertext_len = {value}"),
            &bytes,
            InvalidFrameLength {
                value,
                min: 16,
                max: 4_112,
            },
        );
    }
}

#[test]
fn refuses_to_overwrite_an_existing_output_without_force() {
    let archive = ArchiveFixture::new();
    let archive_path = archive.inputs.path().join("original.aarc");
    verify_file(&archive_path, PASSPHRASE).unwrap();

    let out_dir = tempfile::tempdir().unwrap();
    let output = out_dir.path().join("output.bin");
    let sentinel = b"existing output\0must remain intact\xff";
    fs::write(&output, sentinel).unwrap();

    assert!(matches!(
        decrypt_file(&archive_path, &output, PASSPHRASE, false),
        Err(OutputExists(path)) if path == output
    ));
    assert_eq!(fs::read(&output).unwrap(), sentinel);
    let entries: Vec<_> = fs::read_dir(out_dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries, [output]);
}
