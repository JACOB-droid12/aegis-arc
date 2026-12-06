use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::{error::AegisError, format::Header};

pub const KEY_SIZE: usize = 32;

pub fn derive_key(
    passphrase: &[u8],
    header: &Header,
) -> Result<Zeroizing<[u8; KEY_SIZE]>, AegisError> {
    header.validate()?;
    let params = Params::new(
        header.m_cost_kib,
        header.t_cost,
        header.p_cost,
        Some(KEY_SIZE),
    )
    .map_err(|_| AegisError::KdfFailed("invalid Argon2id parameters".into()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    argon2
        .hash_password_into(passphrase, &header.salt, &mut *key)
        .map_err(|_| AegisError::KdfFailed("Argon2id hashing failed".into()))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format::{FORMAT_VERSION, KDF_ID_ARGON2ID};

    fn test_header() -> Header {
        Header {
            version: FORMAT_VERSION,
            kdf_id: KDF_ID_ARGON2ID,
            m_cost_kib: 8_192,
            t_cost: 1,
            p_cost: 1,
            salt: [1; 16],
            nonce_prefix: [2; 16],
            chunk_size: 4_096,
        }
    }

    #[test]
    fn key_derivation_is_deterministic() {
        let header = test_header();
        let first = derive_key(b"passphrase", &header).unwrap();
        let second = derive_key(b"passphrase", &header).unwrap();
        assert!(*first == *second);
    }

    #[test]
    fn key_derivation_depends_on_salt() {
        let mut header = test_header();
        let first = derive_key(b"passphrase", &header).unwrap();
        header.salt[0] ^= 1;
        let second = derive_key(b"passphrase", &header).unwrap();
        assert!(*first != *second);
    }

    #[test]
    fn key_derivation_depends_on_passphrase() {
        let header = test_header();
        let first = derive_key(b"passphrase", &header).unwrap();
        let second = derive_key(b"passphrasf", &header).unwrap();
        assert!(*first != *second);
    }

    #[test]
    fn rejects_out_of_bounds_memory_cost_before_deriving_key() {
        let header = Header {
            m_cost_kib: 4_000_000,
            ..test_header()
        };
        assert!(matches!(
            derive_key(b"passphrase", &header),
            Err(AegisError::KdfParamOutOfBounds {
                param: "m_cost_kib",
                value: 4_000_000,
                min: 8_192,
                max: 524_288,
            })
        ));
    }
}
