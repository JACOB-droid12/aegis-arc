use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};

use chacha20poly1305::{aead::AeadInPlace, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use tempfile::NamedTempFile;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    error::AegisError,
    format::{
        Header, DEFAULT_CHUNK_SIZE, DEFAULT_M_COST_KIB, DEFAULT_P_COST, DEFAULT_T_COST,
        HEADER_SIZE, NONCE_PREFIX_SIZE, TAG_SIZE,
    },
    kdf::derive_key,
};

pub const NONCE_SIZE: usize = 24;
pub const AAD_SIZE: usize = HEADER_SIZE + 8 + 1;
pub const FRAME_LEN_SIZE: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptOptions {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub chunk_size: u32,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            m_cost_kib: DEFAULT_M_COST_KIB,
            t_cost: DEFAULT_T_COST,
            p_cost: DEFAULT_P_COST,
            chunk_size: DEFAULT_CHUNK_SIZE,
        }
    }
}

pub fn encrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    passphrase: &[u8],
    options: &EncryptOptions,
) -> Result<Header, AegisError> {
    let header = Header::new_random(
        options.m_cost_kib,
        options.t_cost,
        options.p_cost,
        options.chunk_size,
    )?;
    let raw_header = header.to_bytes();
    let cipher = XChaCha20Poly1305::new((&*derive_key(passphrase, &header)?).into());
    writer.write_all(&raw_header)?;

    let chunk_size = header.chunk_size as usize;
    let mut plaintext = Zeroizing::new(vec![0; chunk_size]);
    let mut lookahead = Zeroizing::new([0u8; 1]);
    let mut pending_len = 0;
    let mut chunk_index = 0;
    loop {
        let plaintext_len = pending_len + read_up_to(reader, &mut plaintext[pending_len..])?;
        let is_final = plaintext_len < chunk_size || read_up_to(reader, &mut *lookahead)? == 0;
        let (nonce, aad) = chunk_auth_data(&header, &raw_header, chunk_index, is_final);

        let ciphertext = &mut plaintext[..plaintext_len];
        let tag = cipher
            .encrypt_in_place_detached(&nonce, &aad, ciphertext)
            .map_err(|_| AegisError::AuthenticationFailed)?;
        let ciphertext_len = plaintext_len as u32 + TAG_SIZE as u32;
        writer.write_all(&ciphertext_len.to_le_bytes())?;
        writer.write_all(ciphertext)?;
        writer.write_all(&tag)?;
        plaintext.as_mut_slice().zeroize();

        if is_final {
            writer.flush()?;
            return Ok(header);
        }
        chunk_index = next_chunk_index(chunk_index)?;
        plaintext[0] = lookahead[0];
        lookahead.zeroize();
        pending_len = 1;
    }
}

/// Writes each authenticated chunk as it is decoded. An error in a later frame
/// can leave earlier chunks in the writer. Use [`decrypt_file`] for atomic output.
pub fn decrypt_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    passphrase: &[u8],
) -> Result<Header, AegisError> {
    let header = authenticate_stream(reader, passphrase, |plaintext| writer.write_all(plaintext))?;
    writer.flush()?;
    Ok(header)
}

pub fn verify_stream<R: Read>(reader: &mut R, passphrase: &[u8]) -> Result<Header, AegisError> {
    authenticate_stream(reader, passphrase, |_| Ok(()))
}

pub fn encrypt_file(
    input: &Path,
    output: &Path,
    passphrase: &[u8],
    options: &EncryptOptions,
    force: bool,
) -> Result<Header, AegisError> {
    write_atomic(input, output, force, |reader, writer| {
        encrypt_stream(reader, writer, passphrase, options)
    })
}

pub fn decrypt_file(
    input: &Path,
    output: &Path,
    passphrase: &[u8],
    force: bool,
) -> Result<Header, AegisError> {
    write_atomic(input, output, force, |reader, writer| {
        decrypt_stream(reader, writer, passphrase)
    })
}

pub fn verify_file(input: &Path, passphrase: &[u8]) -> Result<Header, AegisError> {
    verify_stream(&mut File::open(input)?, passphrase)
}

/// Parses and validates the header fields without authenticating the archive.
pub fn inspect_file(input: &Path) -> Result<Header, AegisError> {
    read_header(&mut File::open(input)?).map(|(header, _)| header)
}

fn authenticate_stream<R: Read>(
    reader: &mut R,
    passphrase: &[u8],
    mut on_chunk: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<Header, AegisError> {
    let (header, raw_header) = read_header(reader)?;
    let cipher = XChaCha20Poly1305::new((&*derive_key(passphrase, &header)?).into());
    let min = TAG_SIZE as u32;
    let max = header.max_ciphertext_len();
    let mut frame = Zeroizing::new(Vec::new());
    let mut length_prefix = [0; FRAME_LEN_SIZE];
    let mut pending_len = 0;
    let mut chunk_index = 0;

    loop {
        read_frame_bytes(reader, &mut length_prefix[pending_len..])?;
        let value = u32::from_le_bytes(length_prefix);
        if !(min..=max).contains(&value) {
            return Err(AegisError::InvalidFrameLength { value, min, max });
        }

        frame.resize(value as usize, 0);
        read_frame_bytes(reader, &mut frame)?;
        // The lookahead byte is also the first byte of the next length prefix.
        let is_final = read_up_to(reader, &mut length_prefix[..1])? == 0;
        let (nonce, aad) = chunk_auth_data(&header, &raw_header, chunk_index, is_final);
        let (plaintext, tag) = frame.split_at_mut(value as usize - TAG_SIZE);
        cipher
            .decrypt_in_place_detached(&nonce, &aad, plaintext, Tag::from_slice(tag))
            .map_err(|_| AegisError::AuthenticationFailed)?;
        on_chunk(plaintext)?;
        frame.as_mut_slice().zeroize();

        if is_final {
            return Ok(header);
        }
        chunk_index = next_chunk_index(chunk_index)?;
        pending_len = 1;
    }
}

fn read_up_to(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn read_frame_bytes(reader: &mut impl Read, buffer: &mut [u8]) -> Result<(), AegisError> {
    if read_up_to(reader, buffer)? != buffer.len() {
        return Err(AegisError::TruncatedStream);
    }
    Ok(())
}

fn read_header(reader: &mut impl Read) -> Result<(Header, [u8; HEADER_SIZE]), AegisError> {
    let mut raw_header = [0; HEADER_SIZE];
    let len = read_up_to(reader, &mut raw_header)?;
    let header = Header::from_bytes(&raw_header[..len])?;
    Ok((header, raw_header))
}

fn chunk_auth_data(
    header: &Header,
    raw_header: &[u8; HEADER_SIZE],
    chunk_index: u64,
    is_final: bool,
) -> (XNonce, [u8; AAD_SIZE]) {
    let index_bytes = chunk_index.to_le_bytes();
    let mut nonce = [0; NONCE_SIZE];
    nonce[..NONCE_PREFIX_SIZE].copy_from_slice(&header.nonce_prefix);
    nonce[NONCE_PREFIX_SIZE..].copy_from_slice(&index_bytes);

    let mut aad = [0; AAD_SIZE];
    aad[..HEADER_SIZE].copy_from_slice(raw_header);
    aad[HEADER_SIZE..AAD_SIZE - 1].copy_from_slice(&index_bytes);
    aad[AAD_SIZE - 1] = u8::from(is_final);
    (XNonce::from(nonce), aad)
}

fn next_chunk_index(chunk_index: u64) -> Result<u64, AegisError> {
    chunk_index.checked_add(1).ok_or(AegisError::NonceOverflow)
}

fn write_atomic(
    input: &Path,
    output: &Path,
    force: bool,
    stream: impl FnOnce(&mut File, &mut File) -> Result<Header, AegisError>,
) -> Result<Header, AegisError> {
    if !force && output.exists() {
        return Err(AegisError::OutputExists(output.to_path_buf()));
    }

    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut reader = File::open(input)?;
    let mut temporary = NamedTempFile::new_in(parent)?;
    let header = stream(&mut reader, temporary.as_file_mut())?;
    drop(reader);
    temporary.as_file_mut().flush()?;

    let persisted = if force {
        temporary.persist(output)
    } else {
        temporary.persist_noclobber(output)
    };
    persisted.map_err(|failure| {
        if !force && failure.error.kind() == io::ErrorKind::AlreadyExists {
            AegisError::OutputExists(output.to_path_buf())
        } else {
            AegisError::Io(failure.error)
        }
    })?;
    Ok(header)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const PASSPHRASE: &[u8] = b"stream test passphrase";
    const CHUNK_SIZE: usize = 4_096;
    const OPTIONS: EncryptOptions = EncryptOptions {
        m_cost_kib: 8_192,
        t_cost: 1,
        p_cost: 1,
        chunk_size: CHUNK_SIZE as u32,
    };

    fn plaintext(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    fn encrypt(mut input: &[u8]) -> (Header, Vec<u8>) {
        let mut archive = Vec::new();
        let header = encrypt_stream(&mut input, &mut archive, PASSPHRASE, &OPTIONS).unwrap();
        (header, archive)
    }

    fn assert_round_trip(len: usize, expected_archive_len: usize) {
        let input = plaintext(len);
        let (header, archive) = encrypt(&input);
        assert_eq!(archive.len(), expected_archive_len);
        assert_eq!(&archive[..HEADER_SIZE], &header.to_bytes());

        let mut output = Vec::new();
        let decrypted = decrypt_stream(&mut archive.as_slice(), &mut output, PASSPHRASE).unwrap();
        assert_eq!(decrypted, header);
        assert_eq!(output, input);
        assert_eq!(
            verify_stream(&mut archive.as_slice(), PASSPHRASE).unwrap(),
            header
        );
    }

    #[test]
    fn round_trips_empty_input() {
        assert_round_trip(0, 74);
    }

    #[test]
    fn round_trips_one_byte() {
        assert_round_trip(1, 75);
    }

    #[test]
    fn round_trips_an_exact_chunk() {
        assert_round_trip(CHUNK_SIZE, 4_170);
    }

    #[test]
    fn round_trips_one_byte_over_a_chunk() {
        assert_round_trip(CHUNK_SIZE + 1, 54 + CHUNK_SIZE + 1 + 2 * (4 + 16));
    }

    #[test]
    fn round_trips_multiple_chunks() {
        let len = 3 * CHUNK_SIZE + 7;
        assert_round_trip(len, 54 + len + 4 * (4 + 16));
    }

    #[derive(Default)]
    struct ShortReads<'a> {
        remaining: &'a [u8],
        attempts: usize,
    }

    impl<'a> ShortReads<'a> {
        fn new(remaining: &'a [u8]) -> Self {
            Self {
                remaining,
                ..Self::default()
            }
        }
    }

    impl Read for ShortReads<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let limit = self.attempts % 8;
            self.attempts += 1;
            if limit == 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let limit = buffer.len().min(limit);
            self.remaining.read(&mut buffer[..limit])
        }
    }

    #[test]
    fn streams_across_short_reads_and_interruptions() {
        let input = plaintext(2 * CHUNK_SIZE);
        let mut archive = Vec::new();
        let header = encrypt_stream(
            &mut ShortReads::new(&input),
            &mut archive,
            PASSPHRASE,
            &OPTIONS,
        )
        .unwrap();
        assert_eq!(archive.len(), 54 + input.len() + 2 * (4 + 16));

        let mut output = Vec::new();
        assert_eq!(
            decrypt_stream(&mut ShortReads::new(&archive), &mut output, PASSPHRASE).unwrap(),
            header
        );
        assert_eq!(output, input);
        assert_eq!(
            verify_stream(&mut ShortReads::new(&archive), PASSPHRASE).unwrap(),
            header
        );
    }

    #[test]
    fn rejects_missing_and_partial_frames() {
        let (_, archive) = encrypt(b"test data");
        assert!(matches!(
            verify_stream(&mut &archive[..53], PASSPHRASE),
            Err(AegisError::InvalidHeaderLength {
                expected: 54,
                actual: 53
            })
        ));
        for len in [54, 55, 57, 58, archive.len() - 1] {
            assert!(matches!(
                verify_stream(&mut &archive[..len], PASSPHRASE),
                Err(AegisError::TruncatedStream)
            ));
        }
    }

    #[test]
    fn rejects_unbounded_frame_lengths_before_payload_reads() {
        let (header, _) = encrypt(b"");
        for invalid in [15u32, header.max_ciphertext_len() + 1, u32::MAX] {
            let mut prefix = header.to_bytes().to_vec();
            prefix.extend_from_slice(&invalid.to_le_bytes());
            prefix.extend_from_slice(b"unread payload");
            let mut reader = prefix.as_slice();
            assert!(matches!(
                verify_stream(&mut reader, PASSPHRASE),
                Err(AegisError::InvalidFrameLength { value, min: 16, max: 4_112 }) if value == invalid
            ));
            assert_eq!(reader, b"unread payload");
        }
    }

    #[test]
    fn authenticates_the_header_and_final_frame_boundary() {
        let (_, archive) = encrypt(&plaintext(CHUNK_SIZE + 1));
        let mut extended = archive.clone();
        extended.push(0);
        let mut modified_header = archive.clone();
        modified_header[50..54].copy_from_slice(&4_097u32.to_le_bytes());
        let dropped_final = &archive[..54 + 4 + CHUNK_SIZE + 16];
        for mut invalid in [
            extended.as_slice(),
            modified_header.as_slice(),
            dropped_final,
        ] {
            assert!(matches!(
                verify_stream(&mut invalid, PASSPHRASE),
                Err(AegisError::AuthenticationFailed)
            ));
        }
        assert!(matches!(
            verify_stream(&mut archive.as_slice(), b"wrong passphrase"),
            Err(AegisError::AuthenticationFailed)
        ));
    }

    #[test]
    fn lays_out_nonce_and_aad_in_wire_order() {
        let header = Header {
            version: 1,
            kdf_id: 1,
            m_cost_kib: OPTIONS.m_cost_kib,
            t_cost: OPTIONS.t_cost,
            p_cost: OPTIONS.p_cost,
            salt: [42; 16],
            nonce_prefix: *b"nonce-prefix-123",
            chunk_size: OPTIONS.chunk_size,
        };
        let raw_header = header.to_bytes();
        let index = 0x0102_0304_0506_0708;
        for (is_final, final_flag) in [(false, 0), (true, 1)] {
            let (nonce, aad) = chunk_auth_data(&header, &raw_header, index, is_final);
            assert_eq!(
                &nonce[..],
                b"nonce-prefix-123\x08\x07\x06\x05\x04\x03\x02\x01"
            );
            assert_eq!(&aad[..54], &raw_header);
            assert_eq!(&aad[54..], &[8, 7, 6, 5, 4, 3, 2, 1, final_flag]);
        }
    }

    #[test]
    fn file_wrappers_encrypt_decrypt_verify_and_inspect() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input");
        let archive = directory.path().join("archive.aarc");
        let output = directory.path().join("output");
        let contents = plaintext(CHUNK_SIZE + 1);
        fs::write(&input, &contents).unwrap();

        let header = encrypt_file(&input, &archive, PASSPHRASE, &OPTIONS, false).unwrap();
        assert_eq!(verify_file(&archive, PASSPHRASE).unwrap(), header);
        assert_eq!(inspect_file(&archive).unwrap(), header);
        assert_eq!(
            decrypt_file(&archive, &output, PASSPHRASE, false).unwrap(),
            header
        );
        assert_eq!(fs::read(&output).unwrap(), contents);
    }

    #[test]
    fn file_wrappers_require_force_to_overwrite() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input");
        let archive = directory.path().join("archive.aarc");
        let output = directory.path().join("output");
        fs::write(&archive, b"existing archive").unwrap();
        fs::write(&output, b"existing output").unwrap();

        assert!(matches!(
            encrypt_file(&input, &archive, PASSPHRASE, &OPTIONS, false),
            Err(AegisError::OutputExists(path)) if path == archive
        ));
        assert_eq!(fs::read(&archive).unwrap(), b"existing archive");
        assert!(matches!(
            decrypt_file(&archive, &output, PASSPHRASE, false),
            Err(AegisError::OutputExists(path)) if path == output
        ));
        assert_eq!(fs::read(&output).unwrap(), b"existing output");

        fs::write(&input, b"new contents").unwrap();
        let header = encrypt_file(&input, &archive, PASSPHRASE, &OPTIONS, true).unwrap();
        assert_eq!(
            decrypt_file(&archive, &output, PASSPHRASE, true).unwrap(),
            header
        );
        assert_eq!(fs::read(&output).unwrap(), b"new contents");
    }

    #[test]
    fn failed_decryption_cleans_up_after_a_valid_prefix() {
        let inputs = tempfile::tempdir().unwrap();
        let outputs = tempfile::tempdir().unwrap();
        let archive_path = inputs.path().join("corrupt.aarc");
        let output = outputs.path().join("output");
        let (_, mut archive) = encrypt(&plaintext(CHUNK_SIZE + 1));
        *archive.last_mut().unwrap() ^= 1;
        fs::write(&archive_path, &archive).unwrap();

        assert!(matches!(
            decrypt_file(&archive_path, &output, PASSPHRASE, false),
            Err(AegisError::AuthenticationFailed)
        ));
        assert!(!output.exists());
        assert_eq!(fs::read_dir(outputs.path()).unwrap().count(), 0);

        fs::write(&output, b"existing output").unwrap();
        assert!(matches!(
            decrypt_file(&archive_path, &output, PASSPHRASE, true),
            Err(AegisError::AuthenticationFailed)
        ));
        assert_eq!(fs::read(&output).unwrap(), b"existing output");
        assert_eq!(fs::read_dir(outputs.path()).unwrap().count(), 1);
    }

    #[test]
    fn no_clobber_preserves_destination_created_during_streaming() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input");
        let output = directory.path().join("output");
        fs::write(&input, b"input").unwrap();

        let result = write_atomic(&input, &output, false, |reader, writer| {
            let header = encrypt_stream(reader, writer, PASSPHRASE, &OPTIONS)?;
            fs::write(&output, b"competing output")?;
            Ok(header)
        });

        assert!(matches!(result, Err(AegisError::OutputExists(path)) if path == output));
        assert_eq!(fs::read(&output).unwrap(), b"competing output");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn detects_chunk_index_overflow() {
        assert_eq!(next_chunk_index(u64::MAX - 1).unwrap(), u64::MAX);
        assert!(matches!(
            next_chunk_index(u64::MAX),
            Err(AegisError::NonceOverflow)
        ));
    }
}
