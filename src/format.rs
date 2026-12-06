use std::io;

use rand_core::{OsRng, RngCore};

use crate::error::AegisError;

pub const MAGIC: [u8; 4] = *b"AARC";
pub const FORMAT_VERSION: u8 = 1;
pub const KDF_ID_ARGON2ID: u8 = 1;
pub const HEADER_SIZE: usize = 54;
pub const TAG_SIZE: usize = 16;
pub const SALT_SIZE: usize = 16;
pub const NONCE_PREFIX_SIZE: usize = 16;

pub const MIN_M_COST_KIB: u32 = 8_192;
pub const MAX_M_COST_KIB: u32 = 524_288;
pub const DEFAULT_M_COST_KIB: u32 = 65_536;

pub const MIN_T_COST: u32 = 1;
pub const MAX_T_COST: u32 = 10;
pub const DEFAULT_T_COST: u32 = 3;

pub const MIN_P_COST: u32 = 1;
pub const MAX_P_COST: u32 = 16;
pub const DEFAULT_P_COST: u32 = 1;

pub const MIN_CHUNK_SIZE: u32 = 4_096;
pub const MAX_CHUNK_SIZE: u32 = 4_194_304;
pub const DEFAULT_CHUNK_SIZE: u32 = 65_536;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub version: u8,
    pub kdf_id: u8,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; SALT_SIZE],
    pub nonce_prefix: [u8; NONCE_PREFIX_SIZE],
    pub chunk_size: u32,
}

impl Header {
    pub fn validate(&self) -> Result<(), AegisError> {
        if self.version != FORMAT_VERSION {
            return Err(AegisError::UnsupportedVersion(self.version));
        }
        if self.kdf_id != KDF_ID_ARGON2ID {
            return Err(AegisError::UnsupportedKdf(self.kdf_id));
        }

        let kdf_params = [
            (
                "m_cost_kib",
                self.m_cost_kib,
                MIN_M_COST_KIB,
                MAX_M_COST_KIB,
            ),
            ("t_cost", self.t_cost, MIN_T_COST, MAX_T_COST),
            ("p_cost", self.p_cost, MIN_P_COST, MAX_P_COST),
        ];
        for (param, value, min, max) in kdf_params {
            if !(min..=max).contains(&value) {
                return Err(AegisError::KdfParamOutOfBounds {
                    param,
                    value,
                    min,
                    max,
                });
            }
        }

        if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&self.chunk_size) {
            return Err(AegisError::InvalidChunkSize {
                value: self.chunk_size,
                min: MIN_CHUNK_SIZE,
                max: MAX_CHUNK_SIZE,
            });
        }

        Ok(())
    }

    pub fn new_random(
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
        chunk_size: u32,
    ) -> Result<Self, AegisError> {
        let mut header = Self {
            version: FORMAT_VERSION,
            kdf_id: KDF_ID_ARGON2ID,
            m_cost_kib,
            t_cost,
            p_cost,
            salt: [0; SALT_SIZE],
            nonce_prefix: [0; NONCE_PREFIX_SIZE],
            chunk_size,
        };
        header.validate()?;

        let mut rng = OsRng;
        rng.try_fill_bytes(&mut header.salt)
            .and_then(|()| rng.try_fill_bytes(&mut header.nonce_prefix))
            .map_err(|_| io::Error::other("OS randomness unavailable"))?;

        Ok(header)
    }

    pub fn to_bytes(&self) -> [u8; HEADER_SIZE] {
        let mut bytes = [0; HEADER_SIZE];
        bytes[0..4].copy_from_slice(&MAGIC);
        bytes[4] = self.version;
        bytes[5] = self.kdf_id;
        bytes[6..10].copy_from_slice(&self.m_cost_kib.to_le_bytes());
        bytes[10..14].copy_from_slice(&self.t_cost.to_le_bytes());
        bytes[14..18].copy_from_slice(&self.p_cost.to_le_bytes());
        bytes[18..34].copy_from_slice(&self.salt);
        bytes[34..50].copy_from_slice(&self.nonce_prefix);
        bytes[50..54].copy_from_slice(&self.chunk_size.to_le_bytes());
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AegisError> {
        let bytes =
            <&[u8; HEADER_SIZE]>::try_from(bytes).map_err(|_| AegisError::InvalidHeaderLength {
                expected: HEADER_SIZE,
                actual: bytes.len(),
            })?;
        if bytes[0..4] != MAGIC {
            return Err(AegisError::InvalidMagic);
        }

        // The exact header length makes each fixed-width field available.
        let read_u32 = |offset| {
            u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("4-byte field"))
        };
        let header = Self {
            version: bytes[4],
            kdf_id: bytes[5],
            m_cost_kib: read_u32(6),
            t_cost: read_u32(10),
            p_cost: read_u32(14),
            salt: bytes[18..34].try_into().expect("16-byte salt"),
            nonce_prefix: bytes[34..50].try_into().expect("16-byte nonce prefix"),
            chunk_size: read_u32(50),
        };
        header.validate()?;
        Ok(header)
    }

    /// Returns the maximum frame ciphertext length for a validated header.
    pub fn max_ciphertext_len(&self) -> u32 {
        self.chunk_size.saturating_add(TAG_SIZE as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_header() -> Header {
        Header {
            version: 1,
            kdf_id: 1,
            m_cost_kib: 0x0001_2345,
            t_cost: 3,
            p_cost: 7,
            salt: *b"0123456789abcdef",
            nonce_prefix: *b"fedcba9876543210",
            chunk_size: 0x0002_3456,
        }
    }

    #[test]
    fn wire_layout_and_round_trip() {
        let header = sample_header();
        let bytes = header.to_bytes();

        assert_eq!(bytes.len(), 54);
        assert_eq!(&bytes[0..4], b"AARC");
        assert_eq!(bytes[4], 1);
        assert_eq!(bytes[5], 1);
        assert_eq!(bytes[6..10], [0x45, 0x23, 0x01, 0x00]);
        assert_eq!(bytes[10..14], [0x03, 0x00, 0x00, 0x00]);
        assert_eq!(bytes[14..18], [0x07, 0x00, 0x00, 0x00]);
        assert_eq!(&bytes[18..34], b"0123456789abcdef");
        assert_eq!(&bytes[34..50], b"fedcba9876543210");
        assert_eq!(bytes[50..54], [0x56, 0x34, 0x02, 0x00]);
        assert_eq!(Header::from_bytes(&bytes).unwrap(), header);
        assert_eq!(header.max_ciphertext_len(), 0x0002_3466);
    }

    #[test]
    fn max_ciphertext_len_saturates_for_oversized_chunk() {
        let header = Header {
            chunk_size: u32::MAX,
            ..sample_header()
        };

        assert_eq!(header.max_ciphertext_len(), u32::MAX);
    }

    #[test]
    fn random_headers_have_fresh_salts_and_nonce_prefixes() {
        let first = Header::new_random(
            DEFAULT_M_COST_KIB,
            DEFAULT_T_COST,
            DEFAULT_P_COST,
            DEFAULT_CHUNK_SIZE,
        )
        .unwrap();
        let second = Header::new_random(
            DEFAULT_M_COST_KIB,
            DEFAULT_T_COST,
            DEFAULT_P_COST,
            DEFAULT_CHUNK_SIZE,
        )
        .unwrap();

        assert_ne!(first.salt, second.salt);
        assert_ne!(first.nonce_prefix, second.nonce_prefix);
        assert_eq!(first.version, 1);
        assert_eq!(first.kdf_id, 1);
        assert_eq!(first.m_cost_kib, 65_536);
        assert_eq!(first.t_cost, 3);
        assert_eq!(first.p_cost, 1);
        assert_eq!(first.chunk_size, 65_536);
    }

    #[test]
    fn rejects_incorrect_lengths_and_magic() {
        let bytes = sample_header().to_bytes();
        let mut long = bytes.to_vec();
        long.push(0);
        for invalid in [&bytes[..53], &long[..]] {
            assert!(matches!(
                Header::from_bytes(invalid),
                Err(AegisError::InvalidHeaderLength { expected: 54, actual })
                    if actual == invalid.len()
            ));
        }

        let mut invalid = bytes;
        invalid[0] = b'X';
        assert!(matches!(
            Header::from_bytes(&invalid),
            Err(AegisError::InvalidMagic)
        ));
    }

    #[test]
    fn rejects_unsupported_version_and_kdf() {
        let bytes = sample_header().to_bytes();
        for value in [0, 2] {
            let mut invalid = bytes;
            invalid[4] = value;
            assert!(matches!(
                Header::from_bytes(&invalid),
                Err(AegisError::UnsupportedVersion(actual)) if actual == value
            ));

            let mut invalid = bytes;
            invalid[5] = value;
            assert!(matches!(
                Header::from_bytes(&invalid),
                Err(AegisError::UnsupportedKdf(actual)) if actual == value
            ));
        }
    }

    #[test]
    fn accepts_inclusive_parameter_bounds() {
        let cases = [[8_192, 1, 1, 4_096], [524_288, 10, 16, 4_194_304]];
        for [m_cost_kib, t_cost, p_cost, chunk_size] in cases {
            let header = Header::new_random(m_cost_kib, t_cost, p_cost, chunk_size).unwrap();
            assert_eq!(header.m_cost_kib, m_cost_kib);
            assert_eq!(header.t_cost, t_cost);
            assert_eq!(header.p_cost, p_cost);
            assert_eq!(header.chunk_size, chunk_size);
            assert_eq!(Header::from_bytes(&header.to_bytes()).unwrap(), header);
        }
    }

    #[test]
    fn rejects_kdf_costs_outside_bounds() {
        let cases = [
            (0, "m_cost_kib", 8_191u32, 8_192, 524_288),
            (0, "m_cost_kib", 524_289, 8_192, 524_288),
            (0, "m_cost_kib", 4_000_000, 8_192, 524_288),
            (1, "t_cost", 0, 1, 10),
            (1, "t_cost", 11, 1, 10),
            (2, "p_cost", 0, 1, 16),
            (2, "p_cost", 17, 1, 16),
        ];

        for (index, name, invalid, lower, upper) in cases {
            let mut params = [65_536, 3, 1];
            params[index] = invalid;
            let [m_cost_kib, t_cost, p_cost] = params;
            let mut bytes = sample_header().to_bytes();
            let offset = 6 + 4 * index;
            bytes[offset..offset + 4].copy_from_slice(&invalid.to_le_bytes());

            let outcomes = [
                Header::from_bytes(&bytes),
                Header::new_random(m_cost_kib, t_cost, p_cost, 65_536),
            ];
            for result in outcomes {
                assert!(
                    matches!(
                        result,
                        Err(AegisError::KdfParamOutOfBounds { param, value, min, max })
                            if (param, value, min, max) == (name, invalid, lower, upper)
                    ),
                    "unexpected result for {name} = {invalid}: {result:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_chunk_sizes_outside_bounds() {
        for invalid in [4_095u32, 4_194_305] {
            let mut bytes = sample_header().to_bytes();
            bytes[50..54].copy_from_slice(&invalid.to_le_bytes());
            let outcomes = [
                Header::from_bytes(&bytes),
                Header::new_random(65_536, 3, 1, invalid),
            ];
            for result in outcomes {
                assert!(
                    matches!(
                        result,
                        Err(AegisError::InvalidChunkSize { value, min: 4_096, max: 4_194_304 })
                            if value == invalid
                    ),
                    "unexpected result for chunk_size = {invalid}: {result:?}"
                );
            }
        }
    }
}
