#![forbid(unsafe_code)]

use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs,
    io::{self, Read, Seek, Write},
    ops::Range,
    path::Path,
    process::{Command, Output},
    thread,
    time::Instant,
};

use aegis_arc::{
    error::AegisError,
    format::{Header, HEADER_SIZE, TAG_SIZE},
    stream::{
        decrypt_file, decrypt_stream, encrypt_file, encrypt_stream, verify_file, verify_stream,
        EncryptOptions, FRAME_LEN_SIZE,
    },
};
use tempfile::{tempdir, NamedTempFile};

const CHUNK_SIZE: usize = 4_096;
const OPTIONS: EncryptOptions = EncryptOptions {
    m_cost_kib: 8_192,
    t_cost: 1,
    p_cost: 1,
    chunk_size: CHUNK_SIZE as u32,
};
const PASSPHRASE: &[u8] = b"extreme stress fixture passphrase";

fn plaintext(len: usize) -> Vec<u8> {
    (0..=250).cycle().take(len).collect()
}

fn archive(mut input: &[u8]) -> (Header, Vec<u8>) {
    let mut bytes = Vec::new();
    let header = encrypt_stream(&mut input, &mut bytes, PASSPHRASE, &OPTIONS).unwrap();
    (header, bytes)
}

fn frames(archive: &[u8]) -> Vec<Range<usize>> {
    let header = Header::from_bytes(&archive[..HEADER_SIZE]).unwrap();
    let mut frames = Vec::new();
    let mut start = HEADER_SIZE;
    while start < archive.len() {
        let payload_start = start + FRAME_LEN_SIZE;
        let len = u32::from_le_bytes(archive[start..payload_start].try_into().unwrap());
        assert!((TAG_SIZE as u32..=header.max_ciphertext_len()).contains(&len));
        let end = payload_start + len as usize;
        assert!(end <= archive.len(), "frame at {start} extends past EOF");
        frames.push(start..end);
        start = end;
    }
    frames
}

struct ShortReader<'a> {
    remaining: &'a [u8],
    reads_until_interrupt: usize,
}

impl<'a> ShortReader<'a> {
    fn new(remaining: &'a [u8]) -> Self {
        Self {
            remaining,
            reads_until_interrupt: 17,
        }
    }
}

impl Read for ShortReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.reads_until_interrupt -= 1;
        if self.reads_until_interrupt == 0 {
            self.reads_until_interrupt = 17;
            return Err(io::ErrorKind::Interrupted.into());
        }
        let len = buffer.len().min(1);
        self.remaining.read(&mut buffer[..len])
    }
}

#[test]
fn all_stream_operations_handle_one_byte_reads_and_eintr() {
    for (len, frame_count) in [(0, 1), (1, 1), (CHUNK_SIZE, 1), (3 * CHUNK_SIZE + 13, 4)] {
        let input = plaintext(len);
        let mut archive = Vec::new();
        let header = encrypt_stream(
            &mut ShortReader::new(&input),
            &mut archive,
            PASSPHRASE,
            &OPTIONS,
        )
        .unwrap_or_else(|err| panic!("encrypting {len} bytes: {err:?}"));
        assert_eq!(frames(&archive).len(), frame_count, "payload length {len}");
        assert_eq!(
            verify_stream(&mut ShortReader::new(&archive), PASSPHRASE)
                .unwrap_or_else(|err| panic!("verifying {len} bytes: {err:?}")),
            header
        );
        let mut decoded = Vec::new();
        assert_eq!(
            decrypt_stream(&mut ShortReader::new(&archive), &mut decoded, PASSPHRASE)
                .unwrap_or_else(|err| panic!("decrypting {len} bytes: {err:?}")),
            header
        );
        assert_eq!(decoded, input, "payload length {len}");
    }
}

struct FailingWriter {
    remaining: usize,
    kind: io::ErrorKind,
}

impl Write for FailingWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(self.kind.into());
        }
        let written = self.remaining.min(buffer.len());
        self.remaining -= written;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn both_stream_writers_propagate_exact_errors_midway_into_second_chunk() {
    let input = plaintext(2 * CHUNK_SIZE + 13);
    let (_, bytes) = archive(&input);
    let second_frame = &frames(&bytes)[1];
    let encrypted_limit = second_frame.start + FRAME_LEN_SIZE + CHUNK_SIZE / 2;
    let decrypted_limit = CHUNK_SIZE + CHUNK_SIZE / 2;

    for kind in [io::ErrorKind::WriteZero, io::ErrorKind::PermissionDenied] {
        let mut encrypted = FailingWriter {
            remaining: encrypted_limit,
            kind,
        };
        let encryption =
            encrypt_stream(&mut input.as_slice(), &mut encrypted, PASSPHRASE, &OPTIONS);
        let mut decrypted = FailingWriter {
            remaining: decrypted_limit,
            kind,
        };
        let decryption = decrypt_stream(&mut bytes.as_slice(), &mut decrypted, PASSPHRASE);
        for (operation, result, writer) in [
            ("encrypt_stream", encryption, encrypted),
            ("decrypt_stream", decryption, decrypted),
        ] {
            assert_eq!(writer.remaining, 0, "{operation} {kind:?} failure point");
            assert!(
                matches!(&result, Err(AegisError::Io(err)) if err.kind() == kind),
                "{operation} returned {result:?}, expected Io({kind:?})"
            );
        }
    }
}

fn parallel_sweep(cases: usize, label: &str, check: impl Fn(usize, &mut Vec<String>) + Sync) {
    let workers = thread::available_parallelism().unwrap().get();
    let start = Instant::now();
    let unexpected_successes = thread::scope(|scope| {
        let check = &check;
        let handles: Vec<_> = (0..workers)
            .map(|worker| {
                scope.spawn(move || {
                    let mut unexpected = Vec::new();
                    for case in (worker..cases).step_by(workers) {
                        check(case, &mut unexpected);
                    }
                    unexpected
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap())
            .collect::<Vec<_>>()
    });
    eprintln!(
        "{label}: {cases} cases across {workers} workers in {:?}",
        start.elapsed()
    );
    assert!(
        unexpected_successes.is_empty(),
        "{label} unexpectedly accepted malformed archives:\n{}",
        unexpected_successes.join("\n")
    );
}

fn record_unexpected_successes(
    bytes: &[u8],
    describe: impl Fn() -> String,
    unexpected: &mut Vec<String>,
) {
    let mut verification_input = bytes;
    let mut decryption_input = bytes;
    if verify_stream(&mut verification_input, PASSPHRASE).is_ok() {
        unexpected.push(format!("verify_stream accepted {}", describe()));
    }
    if decrypt_stream(&mut decryption_input, &mut io::sink(), PASSPHRASE).is_ok() {
        unexpected.push(format!("decrypt_stream accepted {}", describe()));
    }
}

#[test]
fn exhaustive_bit_flip_sweep() {
    let (_, archive) = archive(&plaintext(9_000));
    assert_eq!(frames(&archive).len(), 3);
    let masks = [0x01, 0x80];
    parallel_sweep(
        archive.len() * masks.len(),
        "bit flips",
        |case, unexpected| {
            let offset = case / masks.len();
            let mask = masks[case % masks.len()];
            let mut mutated = archive.clone();
            mutated[offset] ^= mask;
            record_unexpected_successes(
                &mutated,
                || format!("byte {offset}, mask {mask:#04x}"),
                unexpected,
            );
        },
    );
}

#[test]
fn exhaustive_truncation_sweep() {
    let (_, archive) = archive(&plaintext(5_000));
    let frames = frames(&archive);
    assert_eq!(frames.len(), 2);
    let boundary = frames[1].start;
    let offsets: Vec<_> = (0..80)
        .chain(boundary - 32..=boundary + 32)
        .chain(archive.len() - 64..archive.len())
        .collect();
    parallel_sweep(offsets.len(), "truncations", |case, unexpected| {
        let offset = offsets[case];
        record_unexpected_successes(
            &archive[..offset],
            || format!("truncation at byte {offset}"),
            unexpected,
        );
    });
}

#[track_caller]
fn assert_authentication_failed(result: Result<Header, AegisError>) {
    assert!(
        matches!(result, Err(AegisError::AuthenticationFailed)),
        "expected AuthenticationFailed, got {result:?}"
    );
}

#[test]
fn identical_inputs_produce_distinct_salts_nonces_and_first_ciphertexts() {
    let input = plaintext(9_000);
    let (header_a, archive_a) = archive(&input);
    let (header_b, archive_b) = archive(&input);
    assert_ne!(header_a.salt, header_b.salt);
    assert_ne!(header_a.nonce_prefix, header_b.nonce_prefix);
    let frames_a = frames(&archive_a);
    let frames_b = frames(&archive_b);
    assert_eq!((frames_a.len(), frames_b.len()), (3, 3));
    let first_a = &frames_a[0];
    let first_b = &frames_b[0];
    assert_ne!(
        &archive_a[first_a.start + FRAME_LEN_SIZE..first_a.end - TAG_SIZE],
        &archive_b[first_b.start + FRAME_LEN_SIZE..first_b.end - TAG_SIZE]
    );
}

#[test]
fn transplanted_second_frame_fails_authentication() {
    let input_a = plaintext(9_000);
    let input_b: Vec<_> = input_a.iter().map(|byte| !byte).collect();
    let (_, mut archive_a) = archive(&input_a);
    let (_, archive_b) = archive(&input_b);
    let frames_a = frames(&archive_a);
    let frames_b = frames(&archive_b);
    assert_eq!((frames_a.len(), frames_b.len()), (3, 3));
    archive_a[frames_a[1].clone()].copy_from_slice(&archive_b[frames_b[1].clone()]);

    let verification = verify_stream(&mut archive_a.as_slice(), PASSPHRASE);
    let decryption = decrypt_stream(&mut archive_a.as_slice(), &mut io::sink(), PASSPHRASE);
    assert_authentication_failed(verification);
    assert_authentication_failed(decryption);
}

const PASSPHRASE_ENV: &str = "AEGIS_ARC_EXTREME_TEST_PASSPHRASE";
const CLI_INPUT: &[u8] = b"binary\x00plaintext\xfffor CLI passphrase tests";

#[derive(Clone, Copy)]
enum PassphraseSource<'a> {
    Env(&'a str),
    File(&'a str),
}

fn cli(
    dir: &Path,
    subcommand: &str,
    input: &str,
    output: Option<&str>,
    passphrase: PassphraseSource<'_>,
) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aegis-arc"));
    command.current_dir(dir).args([subcommand, "-i", input]);
    if let Some(output) = output {
        command.args(["-o", output]);
    }
    if subcommand == "encrypt" {
        command.args([
            "--m-cost-kib",
            "8192",
            "--t-cost",
            "1",
            "--p-cost",
            "1",
            "--chunk-size",
            "4096",
        ]);
    }
    match passphrase {
        PassphraseSource::Env(value) => {
            command
                .args(["--passphrase-env", PASSPHRASE_ENV])
                .env(PASSPHRASE_ENV, value);
        }
        PassphraseSource::File(path) => {
            command.args(["--passphrase-file", path]);
        }
    }
    command.output().unwrap()
}

fn cli_failure(output: &Output, context: &str) -> Option<String> {
    (!output.status.success()).then(|| {
        format!(
            "{context}: {} (stderr: {:?})",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn assert_cli_passphrase_round_trip(passphrase: &str) {
    let directory = tempdir().unwrap();
    let dir = directory.path();
    fs::write(dir.join("input"), CLI_INPUT).unwrap();
    fs::write(dir.join("passphrase"), passphrase.as_bytes()).unwrap();
    let sources = [
        ("file", PassphraseSource::File("passphrase")),
        ("env", PassphraseSource::Env(passphrase)),
    ];
    let mut failures = Vec::new();
    for (encrypt_from, encryption_source) in sources {
        let archive = format!("{encrypt_from}.aarc");
        let output = cli(dir, "encrypt", "input", Some(&archive), encryption_source);
        if let Some(failure) = cli_failure(&output, &format!("encrypt using {encrypt_from}")) {
            failures.push(failure);
            continue;
        }
        for (decrypt_from, decryption_source) in sources {
            let path = format!("{encrypt_from}-to-{decrypt_from}.out");
            let context = format!("decrypt {encrypt_from} archive using {decrypt_from}");
            let output = cli(dir, "decrypt", &archive, Some(&path), decryption_source);
            if let Some(failure) = cli_failure(&output, &context) {
                failures.push(failure);
            } else if fs::read(dir.join(path)).unwrap() != CLI_INPUT {
                failures.push(format!("{context}: decrypted bytes differ from source"));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn cli_unicode_passphrase_round_trips_through_env_and_file() {
    assert_cli_passphrase_round_trip("pässwörd-🔐-日本語");
}

#[test]
fn cli_empty_passphrase_round_trips_through_env_and_file() {
    assert_cli_passphrase_round_trip("");
}

#[test]
fn cli_four_kib_passphrase_round_trips_through_env_and_file() {
    assert_cli_passphrase_round_trip(&"0123456789abcdef".repeat(256));
}

#[test]
fn cli_raw_lf_and_crlf_passphrase_files_are_interchangeable() {
    let directory = tempdir().unwrap();
    let dir = directory.path();
    fs::write(dir.join("input"), CLI_INPUT).unwrap();
    let endings = [("raw", ""), ("lf", "\n"), ("crlf", "\r\n")];
    for (name, ending) in endings {
        fs::write(dir.join(name), format!(" file passphrase {ending}")).unwrap();
    }
    for (encrypt_from, _) in endings {
        let archive = format!("{encrypt_from}.aarc");
        let output = cli(
            dir,
            "encrypt",
            "input",
            Some(&archive),
            PassphraseSource::File(encrypt_from),
        );
        assert_eq!(
            cli_failure(&output, &format!("encrypt using {encrypt_from}")),
            None
        );
        for (decrypt_from, _) in endings {
            let path = format!("{encrypt_from}-to-{decrypt_from}.out");
            let output = cli(
                dir,
                "decrypt",
                &archive,
                Some(&path),
                PassphraseSource::File(decrypt_from),
            );
            assert_eq!(
                cli_failure(
                    &output,
                    &format!("decrypt {encrypt_from} archive using {decrypt_from}")
                ),
                None
            );
            assert_eq!(fs::read(dir.join(&path)).unwrap(), CLI_INPUT, "{path}");
        }
    }
}

#[test]
fn cli_authentication_failures_do_not_echo_env_passphrase() {
    const SENTINEL: &str = "SENTINEL_SECRET_99481";
    let directory = tempdir().unwrap();
    let dir = directory.path();
    let (_, bytes) = archive(CLI_INPUT);
    fs::write(dir.join("input.aarc"), bytes).unwrap();

    for (operation, output_path) in [("verify", None), ("decrypt", Some("output"))] {
        let output = cli(
            dir,
            operation,
            "input.aarc",
            output_path,
            PassphraseSource::Env(SENTINEL),
        );
        for (channel, bytes) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
            assert!(
                !bytes
                    .windows(SENTINEL.len())
                    .any(|part| part == SENTINEL.as_bytes()),
                "{operation} leaked the sentinel passphrase in {channel}"
            );
        }
        assert!(
            !output.status.success(),
            "{operation} succeeded with the wrong passphrase"
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stderr).trim(),
            "error: Archive authentication failed",
            "{operation}"
        );
    }
}

fn directory_entries(dir: &Path) -> BTreeSet<OsString> {
    fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect()
}

#[test]
fn late_corruption_emits_valid_stream_prefix_but_publishes_no_file() {
    let input = plaintext(9_000);
    let (_, mut bytes) = archive(&input);
    let frames = frames(&bytes);
    assert_eq!(frames.len(), 3);
    bytes[frames[2].end - 1] ^= 1;

    let mut decoded = Vec::new();
    assert_authentication_failed(decrypt_stream(
        &mut bytes.as_slice(),
        &mut decoded,
        PASSPHRASE,
    ));
    assert_eq!(decoded, &input[..2 * CHUNK_SIZE]);

    let inputs = tempdir().unwrap();
    let outputs = tempdir().unwrap();
    let archive_path = inputs.path().join("tampered.aarc");
    let output = outputs.path().join("output");
    fs::write(&archive_path, &bytes).unwrap();
    fs::write(outputs.path().join("existing"), b"existing entry").unwrap();
    let before = directory_entries(outputs.path());
    assert_authentication_failed(decrypt_file(&archive_path, &output, PASSPHRASE, false));
    assert!(!output.exists());
    assert_eq!(directory_entries(outputs.path()), before);
}

#[test]
fn forced_in_place_encryption_and_decryption_restore_original_bytes() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("in-place");
    let input = plaintext(9_000);
    fs::write(&path, &input).unwrap();
    let before = directory_entries(directory.path());
    let header = encrypt_file(&path, &path, PASSPHRASE, &OPTIONS, true).unwrap();
    assert_eq!(verify_file(&path, PASSPHRASE).unwrap(), header);
    assert_eq!(directory_entries(directory.path()), before);
    assert_eq!(
        decrypt_file(&path, &path, PASSPHRASE, true).unwrap(),
        header
    );
    assert_eq!(fs::read(&path).unwrap(), input);
    assert_eq!(directory_entries(directory.path()), before);
}

#[test]
fn failed_in_place_decryption_preserves_the_archive_and_directory() {
    let directory = tempdir().unwrap();
    let path = directory.path().join("in-place.aarc");
    let (header, bytes) = archive(&plaintext(9_000));
    fs::write(&path, &bytes).unwrap();
    let before = directory_entries(directory.path());

    assert_authentication_failed(decrypt_file(&path, &path, b"wrong passphrase", true));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(verify_file(&path, PASSPHRASE).unwrap(), header);
    assert_eq!(directory_entries(directory.path()), before);
}

const LARGE_LEN: usize = 64 * 1024 * 1024;
const PRNG_SEED: u64 = 0x7A6F_E217_D492_AC91;

struct Xorshift64(u64);

impl Xorshift64 {
    fn next_byte(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as u8
    }
}

struct GeneratedReader {
    random: Xorshift64,
    remaining: usize,
}

impl Read for GeneratedReader {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let len = buffer.len().min(self.remaining);
        for byte in &mut buffer[..len] {
            *byte = self.random.next_byte();
        }
        self.remaining -= len;
        Ok(len)
    }
}

struct VerifyingWriter {
    random: Xorshift64,
    written: usize,
}

impl Write for VerifyingWriter {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if buffer.len() > LARGE_LEN - self.written {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "payload exceeds 64 MiB",
            ));
        }
        for (index, &actual) in buffer.iter().enumerate() {
            let expected = self.random.next_byte();
            if actual != expected {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "byte {}: expected {expected:#04x}, got {actual:#04x}",
                        self.written + index
                    ),
                ));
            }
        }
        self.written += buffer.len();
        Ok(buffer.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn streams_sixty_four_mib_and_checks_every_decrypted_byte() {
    let options = EncryptOptions {
        chunk_size: 65_536,
        ..OPTIONS
    };
    let mut file = NamedTempFile::new().unwrap();
    let mut source = GeneratedReader {
        random: Xorshift64(PRNG_SEED),
        remaining: LARGE_LEN,
    };
    let header = encrypt_stream(&mut source, file.as_file_mut(), PASSPHRASE, &options).unwrap();
    assert_eq!(source.remaining, 0);
    file.as_file_mut().rewind().unwrap();
    assert_eq!(
        verify_stream(file.as_file_mut(), PASSPHRASE).unwrap(),
        header
    );

    let mut sink = VerifyingWriter {
        random: Xorshift64(PRNG_SEED),
        written: 0,
    };
    file.as_file_mut().rewind().unwrap();
    assert_eq!(
        decrypt_stream(file.as_file_mut(), &mut sink, PASSPHRASE).unwrap(),
        header
    );
    assert_eq!(sink.written, LARGE_LEN);
}
