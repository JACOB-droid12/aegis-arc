use std::{
    env,
    ffi::OsString,
    fs::File,
    io::{self, Read, Write},
    path::PathBuf,
};

use clap::{error::ErrorKind, Args, CommandFactory, Parser, Subcommand};
use zeroize::Zeroizing;

use crate::{
    error::AegisError,
    format::{DEFAULT_CHUNK_SIZE, DEFAULT_M_COST_KIB, DEFAULT_P_COST, DEFAULT_T_COST},
    stream::{decrypt_file, encrypt_file, inspect_file, verify_file, EncryptOptions},
};

const MAX_PASSPHRASE_FILE_BYTES: u64 = 1_048_576;

#[derive(Parser)]
#[command(name = "aegis-arc", disable_help_subcommand = true)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypt a file into an archive.
    Encrypt {
        #[command(flatten)]
        files: OutputArgs,
        #[command(flatten)]
        passphrase: PassphraseArgs,
        #[arg(long, value_name = "B", default_value_t = DEFAULT_CHUNK_SIZE)]
        chunk_size: u32,
        #[arg(long, value_name = "KIB", default_value_t = DEFAULT_M_COST_KIB)]
        m_cost_kib: u32,
        #[arg(long, value_name = "N", default_value_t = DEFAULT_T_COST)]
        t_cost: u32,
        #[arg(long, value_name = "N", default_value_t = DEFAULT_P_COST)]
        p_cost: u32,
    },
    /// Decrypt an archive to a file.
    Decrypt {
        #[command(flatten)]
        files: OutputArgs,
        #[command(flatten)]
        passphrase: PassphraseArgs,
    },
    /// Authenticate all contents of an archive.
    Verify {
        #[arg(short, long)]
        input: PathBuf,
        #[command(flatten)]
        passphrase: PassphraseArgs,
    },
    /// Print archive header metadata without authenticating it.
    Inspect {
        #[arg(short, long)]
        input: PathBuf,
    },
}

#[derive(Args)]
struct OutputArgs {
    #[arg(short, long)]
    input: PathBuf,
    #[arg(short, long)]
    output: PathBuf,
    /// Replace an existing output file.
    #[arg(long)]
    force: bool,
}

#[derive(Args)]
struct PassphraseArgs {
    /// Read the passphrase from an environment variable.
    #[arg(long, value_name = "VAR", conflicts_with = "passphrase_file")]
    passphrase_env: Option<OsString>,
    /// Read the passphrase from a file, stripping one trailing line ending.
    #[arg(long, value_name = "PATH", conflicts_with = "passphrase_env")]
    passphrase_file: Option<PathBuf>,
}

pub fn run() -> Result<(), AegisError> {
    let cli = Cli::try_parse().unwrap_or_else(|error| match error.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            error.exit()
        }
        // Clap's detailed diagnostics may reproduce raw command-line values.
        kind => clap::Error::new(kind).with_cmd(&Cli::command()).exit(),
    });

    match cli.command {
        Command::Encrypt {
            files,
            passphrase,
            chunk_size,
            m_cost_kib,
            t_cost,
            p_cost,
        } => {
            let passphrase = passphrase.load(true)?;
            let options = EncryptOptions {
                m_cost_kib,
                t_cost,
                p_cost,
                chunk_size,
            };
            encrypt_file(
                &files.input,
                &files.output,
                &passphrase,
                &options,
                files.force,
            )?;
        }
        Command::Decrypt { files, passphrase } => {
            let passphrase = passphrase.load(false)?;
            decrypt_file(&files.input, &files.output, &passphrase, files.force)?;
        }
        Command::Verify { input, passphrase } => {
            let passphrase = passphrase.load(false)?;
            verify_file(&input, &passphrase)?;
        }
        Command::Inspect { input } => {
            let header = inspect_file(&input)?;
            writeln!(
                io::stdout().lock(),
                "version: {}\nkdf: Argon2id (id: {})\nm_cost_kib: {}\nt_cost: {}\np_cost: {}\n\
                 chunk_size: {}\nsalt: {}\nnonce_prefix: {}",
                header.version,
                header.kdf_id,
                header.m_cost_kib,
                header.t_cost,
                header.p_cost,
                header.chunk_size,
                hex(&header.salt),
                hex(&header.nonce_prefix),
            )?;
        }
    }
    Ok(())
}

impl PassphraseArgs {
    fn load(self, confirm_prompt: bool) -> Result<Zeroizing<Vec<u8>>, AegisError> {
        if let Some(name) = self.passphrase_env {
            return env::var_os(name)
                .map(|value| Zeroizing::new(value.into_encoded_bytes()))
                .ok_or_else(|| {
                    AegisError::PassphraseError("environment variable is unset".into())
                });
        }
        if let Some(path) = self.passphrase_file {
            let mut passphrase = Zeroizing::new(Vec::new());
            File::open(path)
                .and_then(|file| {
                    file.take(MAX_PASSPHRASE_FILE_BYTES + 1)
                        .read_to_end(&mut passphrase)
                })
                .map_err(|_| {
                    AegisError::PassphraseError("passphrase file could not be read".into())
                })?;
            if passphrase.len() > MAX_PASSPHRASE_FILE_BYTES as usize {
                return Err(AegisError::PassphraseError(
                    "passphrase file is too large".into(),
                ));
            }

            let line_ending_len = if passphrase.ends_with(b"\r\n") {
                2
            } else if passphrase.ends_with(b"\n") {
                1
            } else {
                0
            };
            let len = passphrase.len() - line_ending_len;
            passphrase.truncate(len);
            return Ok(passphrase);
        }

        let passphrase = prompt("Enter passphrase: ")?;
        if confirm_prompt && passphrase.as_slice() != prompt("Confirm passphrase: ")?.as_slice() {
            return Err(AegisError::PassphraseError(
                "passphrases did not match".into(),
            ));
        }
        Ok(passphrase)
    }
}

fn prompt(label: &str) -> Result<Zeroizing<Vec<u8>>, AegisError> {
    rpassword::prompt_password(label)
        .map(|value| Zeroizing::new(value.into_bytes()))
        .map_err(|_| AegisError::PassphraseError("passphrase prompt failed".into()))
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    text
}
