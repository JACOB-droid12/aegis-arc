use std::{io, path::PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum AegisError {
    #[error("Invalid archive magic")]
    InvalidMagic,
    #[error("Unsupported archive version {0}")]
    UnsupportedVersion(u8),
    #[error("Unsupported KDF identifier {0}")]
    UnsupportedKdf(u8),
    #[error("KDF parameter {param} is out of bounds ({value}, expected {min}..={max})")]
    KdfParamOutOfBounds {
        param: &'static str,
        value: u32,
        min: u32,
        max: u32,
    },
    #[error("Invalid chunk size {value} (expected {min}..={max} bytes)")]
    InvalidChunkSize { value: u32, min: u32, max: u32 },
    #[error("Invalid header length {actual} (expected {expected} bytes)")]
    InvalidHeaderLength { expected: usize, actual: usize },
    #[error("Invalid frame length {value} (expected {min}..={max} bytes)")]
    InvalidFrameLength { value: u32, min: u32, max: u32 },
    #[error("Truncated archive stream")]
    TruncatedStream,
    #[error("Chunk nonce counter overflow")]
    NonceOverflow,
    #[error("Archive authentication failed")]
    AuthenticationFailed,
    #[error("Key derivation failed")]
    KdfFailed(String),
    #[error("Output file already exists")]
    OutputExists(PathBuf),
    #[error("Could not read the passphrase")]
    PassphraseError(String),
    #[error("An I/O operation failed")]
    Io(#[from] io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_omits_sensitive_details() {
        let sensitive = "private-value";
        let errors = [
            AegisError::KdfFailed(sensitive.into()),
            AegisError::PassphraseError(sensitive.into()),
            AegisError::OutputExists(sensitive.into()),
            io::Error::other(sensitive).into(),
        ];

        for error in errors {
            assert!(!error.to_string().contains(sensitive));
        }
    }
}
