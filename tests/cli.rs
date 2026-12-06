#![forbid(unsafe_code)]

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

const PASSPHRASE_VAR: &str = "AEGIS_ARC_TEST_PASSPHRASE";
const PASSPHRASE: &str = "phase-three test passphrase";
const INPUT: &str = "input.bin";
const ARCHIVE: &str = "archive.aarc";
const OUTPUT: &str = "output.bin";

fn command(directory: &Path, subcommand: &str, input: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aegis-arc"));
    command
        .current_dir(directory)
        .args([subcommand, "-i", input]);
    command.env_remove(PASSPHRASE_VAR);
    command
}

fn encrypt(directory: &Path) -> Command {
    let mut command = command(directory, "encrypt", INPUT);
    command.args([
        "-o",
        ARCHIVE,
        "--m-cost-kib",
        "8192",
        "--t-cost",
        "1",
        "--p-cost",
        "1",
        "--chunk-size",
        "4096",
    ]);
    command
}

fn decrypt(directory: &Path) -> Command {
    let mut command = command(directory, "decrypt", ARCHIVE);
    command.args(["-o", OUTPUT]);
    command
}

fn with_env<'a>(command: &'a mut Command, passphrase: &str) -> &'a mut Command {
    command
        .args(["--passphrase-env", PASSPHRASE_VAR])
        .env(PASSPHRASE_VAR, passphrase)
}

fn success(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn failure(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(!output.status.success());
    String::from_utf8(output.stderr).unwrap()
}

fn archive_input(directory: &Path, contents: &[u8]) {
    fs::write(directory.join(INPUT), contents).unwrap();
    success(with_env(&mut encrypt(directory), PASSPHRASE));
}

#[test]
fn environment_passphrase_round_trip_and_inspection() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    let plaintext: Vec<u8> = (0..8193).map(|index| (index % 251) as u8).collect();
    archive_input(directory, &plaintext);

    let output = success(&mut command(directory, "inspect", ARCHIVE));
    let stdout = String::from_utf8(output.stdout).unwrap();
    let archive = fs::read(directory.join(ARCHIVE)).unwrap();
    let salt: String = archive[18..34]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let nonce_prefix: String = archive[34..50]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(
        stdout.lines().collect::<Vec<_>>(),
        [
            "version: 1",
            "kdf: Argon2id (id: 1)",
            "m_cost_kib: 8192",
            "t_cost: 1",
            "p_cost: 1",
            "chunk_size: 4096",
            &format!("salt: {salt}"),
            &format!("nonce_prefix: {nonce_prefix}"),
        ]
    );

    success(with_env(
        &mut command(directory, "verify", ARCHIVE),
        PASSPHRASE,
    ));
    success(with_env(&mut decrypt(directory), PASSPHRASE));
    assert_eq!(fs::read(directory.join(OUTPUT)).unwrap(), plaintext);
}

#[test]
fn passphrase_files_strip_exactly_one_line_ending() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    let plaintext = b"data encrypted with a multiline passphrase";
    let passphrase = " leading space\r\ninterior trailing space \n";
    let passphrase_file = "passphrase.txt";
    fs::write(directory.join(INPUT), plaintext).unwrap();

    fs::write(directory.join(passphrase_file), format!("{passphrase}\r\n")).unwrap();
    success(encrypt(directory).args(["--passphrase-file", passphrase_file]));
    success(with_env(&mut decrypt(directory), passphrase));
    assert_eq!(fs::read(directory.join(OUTPUT)).unwrap(), plaintext);

    fs::write(directory.join(passphrase_file), format!("{passphrase}\n")).unwrap();
    success(with_env(&mut encrypt(directory), passphrase).arg("--force"));
    fs::remove_file(directory.join(OUTPUT)).unwrap();
    success(decrypt(directory).args(["--passphrase-file", passphrase_file]));
    assert_eq!(fs::read(directory.join(OUTPUT)).unwrap(), plaintext);
}

#[test]
fn oversized_passphrase_file_is_rejected_with_sanitized_error() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    let passphrase_file = "private-passphrase.txt";
    fs::write(directory.join(INPUT), b"input").unwrap();
    let mut passphrase = vec![b'x'; 1_048_576];
    passphrase.push(b'\n');
    fs::write(directory.join(passphrase_file), passphrase).unwrap();

    let stderr = failure(encrypt(directory).args(["--passphrase-file", passphrase_file]));

    assert_eq!(stderr.trim(), "error: Could not read the passphrase");
    assert!(!directory.join(ARCHIVE).exists());
}

#[test]
fn passphrase_sources_conflict() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    let passphrase_file = "passphrase.txt";
    fs::write(directory.join(INPUT), b"input").unwrap();
    fs::write(directory.join(passphrase_file), PASSPHRASE).unwrap();
    let stderr = failure(
        with_env(&mut encrypt(directory), PASSPHRASE).args(["--passphrase-file", passphrase_file]),
    );
    assert!(stderr.starts_with("error:"));
    assert!(!stderr.contains(PASSPHRASE));
    assert!(!directory.join(ARCHIVE).exists());
}

#[test]
fn raw_passphrase_flag_is_rejected_without_echoing_its_value() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    for args in [
        &["--passphrase", "secret-value"][..],
        &["--passphrase=secret-value"][..],
    ] {
        let stderr = failure(encrypt(directory).args(args));
        assert!(stderr.starts_with("error:"));
        assert!(!stderr.contains("secret-value"));
    }
    assert!(!directory.join(ARCHIVE).exists());
}

#[test]
fn wrong_passphrase_fails_without_leaving_output() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    archive_input(directory, b"authenticated plaintext");
    let wrong_passphrase = "this passphrase is incorrect";
    for mut command in [command(directory, "verify", ARCHIVE), decrypt(directory)] {
        let stderr = failure(with_env(&mut command, wrong_passphrase));
        assert_eq!(stderr.trim(), "error: Archive authentication failed");
        assert!(!stderr.contains(wrong_passphrase));
        assert!(!stderr.contains(PASSPHRASE));
        assert!(!directory.join(OUTPUT).exists());
    }
    assert_eq!(fs::read_dir(directory).unwrap().count(), 2);
}

#[test]
fn encrypt_and_decrypt_require_force_to_replace_output() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    let plaintext = b"new output";
    let sentinel = b"existing contents";
    fs::write(directory.join(INPUT), plaintext).unwrap();
    fs::write(directory.join(ARCHIVE), sentinel).unwrap();
    fs::write(directory.join(OUTPUT), sentinel).unwrap();

    let mut encrypt = encrypt(directory);
    with_env(&mut encrypt, PASSPHRASE);
    assert_eq!(
        failure(&mut encrypt).trim(),
        "error: Output file already exists"
    );
    assert_eq!(fs::read(directory.join(ARCHIVE)).unwrap(), sentinel);
    success(encrypt.arg("--force"));

    let mut decrypt = decrypt(directory);
    with_env(&mut decrypt, PASSPHRASE);
    assert_eq!(
        failure(&mut decrypt).trim(),
        "error: Output file already exists"
    );
    assert_eq!(fs::read(directory.join(OUTPUT)).unwrap(), sentinel);
    success(decrypt.arg("--force"));
    assert_eq!(fs::read(directory.join(OUTPUT)).unwrap(), plaintext);
}

#[test]
fn missing_passphrase_sources_fail_with_sanitized_errors() {
    let directory = tempfile::tempdir().unwrap();
    let directory = directory.path();
    fs::write(directory.join(INPUT), b"input").unwrap();
    let missing_file = "private-missing-passphrase-file.txt";
    for args in [
        ["--passphrase-env", PASSPHRASE_VAR],
        ["--passphrase-file", missing_file],
    ] {
        let stderr = failure(encrypt(directory).args(args));
        assert_eq!(stderr.trim(), "error: Could not read the passphrase");
        assert!(!stderr.contains(args[1]));
        assert!(!directory.join(ARCHIVE).exists());
    }
}
