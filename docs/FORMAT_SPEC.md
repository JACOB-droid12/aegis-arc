# `aegis-arc` Binary Format Specification (v1)

**Status:** Authoritative Specification (v1)  
**File Extension:** `.aarc`  
**Byte Order:** All multi-byte integers are unsigned and encoded in **little-endian (LE)**.

---

## 1. Overview

`aegis-arc` defines a single-stream, authenticated encrypted binary container format designed for constant-memory (`O(chunk_size)`) streaming encryption, decryption, and integrity verification.

### Cryptographic Primitives

All cryptographic operations use audited, pure-Rust implementations with `#![forbid(unsafe_code)]`:

| Role | Primitive | Parameters |
| :--- | :--- | :--- |
| Key Derivation (KDF) | Argon2id v19 (`Version::V0x13`) | 32-byte (256-bit) key; bounded `m_cost_kib`, `t_cost`, `p_cost`; 16-byte random salt |
| Authenticated Encryption (AEAD) | XChaCha20-Poly1305 | 256-bit key, 192-bit (24-byte) nonce, 128-bit (16-byte) Poly1305 tag |
| Randomness (CSPRNG) | OS CSPRNG (`rand_core::OsRng`) | Used for per-archive 16-byte `salt` and 16-byte `nonce_prefix` |

---

## 2. Overall Stream Layout

An `.aarc` stream consists of a fixed 54-byte header followed immediately by $N \ge 1$ consecutive authenticated chunk frames:

```text
+----------------------------------+
|  Header (54 bytes, fixed)        |
+----------------------------------+
|  Chunk Frame 0                   |
+----------------------------------+
|  Chunk Frame 1                   |
+----------------------------------+
|  ...                             |
+----------------------------------+
|  Chunk Frame N-1 (is_final = 1)  |
+----------------------------------+
|  EOF                             |
+----------------------------------+
```

No trailing bytes are permitted after the final chunk frame. A valid archive MUST contain at least one chunk frame (see Section 5.1 for 0-byte plaintexts).

---

## 3. Fixed 54-Byte Binary Header

| Offset | Size | Field | Type | Value & Mandatory Validation Bounds |
| :--- | :--- | :--- | :--- | :--- |
| `0..4` | 4 B | `magic` | `[u8; 4]` | Fixed ASCII `b"AARC"` (`0x41 0x41 0x52 0x43`) |
| `4` | 1 B | `version` | `u8` | Fixed `1` (`0x01`) |
| `5` | 1 B | `kdf_id` | `u8` | Fixed `1` (`0x01` = Argon2id v19 / `Version::V0x13`) |
| `6..10` | 4 B | `m_cost_kib` | `u32` LE | Default `65_536` (64 MiB); valid range `8_192..=524_288` (8 MiB..=512 MiB) |
| `10..14` | 4 B | `t_cost` | `u32` LE | Default `3`; valid range `1..=10` |
| `14..18` | 4 B | `p_cost` | `u32` LE | Default `1`; valid range `1..=16` |
| `18..34` | 16 B | `salt` | `[u8; 16]` | OS-random via `OsRng` |
| `34..50` | 16 B | `nonce_prefix` | `[u8; 16]` | OS-random via `OsRng` |
| `50..54` | 4 B | `chunk_size` | `u32` LE | Default `65_536` (64 KiB); valid range `4_096..=4_194_304` (4 KiB..=4 MiB) |

**Total Header Size:** `4 + 1 + 1 + 4 + 4 + 4 + 16 + 16 + 4 = 54` bytes.

### 3.1 Mandatory Pre-Allocation Validation Rules

`Header::from_bytes` MUST validate every field strictly **before** invoking Argon2id or allocating any chunk buffers:

1. Input must contain exactly 54 bytes (short read fails immediately).
2. `magic == *b"AARC"` (otherwise reject with `InvalidMagic`).
3. `version == 1` (otherwise reject with `UnsupportedVersion`).
4. `kdf_id == 1` (otherwise reject with `UnsupportedKdf`).
5. `8_192 <= m_cost_kib <= 524_288` (otherwise reject with `KdfParamOutOfBounds`).
6. `1 <= t_cost <= 10` (otherwise reject with `KdfParamOutOfBounds`).
7. `1 <= p_cost <= 16` (otherwise reject with `KdfParamOutOfBounds`).
8. `4_096 <= chunk_size <= 4_194_304` (otherwise reject with `InvalidChunkSize`).

These checks enforce strict memory and CPU upper bounds against maliciously crafted headers (DoS prevention).

### 3.2 Header Authentication

The raw 54-byte serialized header is NOT encrypted (it is required to derive the key and inspect archive parameters without a passphrase), but it is cryptographically authenticated by inclusion in the 63-byte Associated Data (AAD) of **every** chunk (Section 5.3). Any single-bit mutation of any header field causes either immediate structural validation failure or Poly1305 authentication failure on chunk 0.

---

## 4. Key Derivation & Secret Handling

### 4.1 Key Derivation

Given a passphrase byte slice `passphrase: &[u8]` and a validated `Header`:

```text
params = argon2::Params::new(header.m_cost_kib, header.t_cost, header.p_cost, Some(32))
argon2 = argon2::Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
key    = Zeroizing([0u8; 32])
argon2.hash_password_into(passphrase, &header.salt, &mut *key)
```

- Output key length is fixed at 32 bytes (256 bits).
- The derived key MUST be held in `zeroize::Zeroizing<[u8; 32]>` so key material is wiped on drop.
- Passphrase buffers and reusable plaintext chunk buffers MUST also be wrapped in `zeroize::Zeroizing`.

### 4.2 Passphrase Input Policy

Passphrases MUST ONLY be supplied via:

1. Interactive TTY no-echo prompt (`rpassword::prompt_password`)
2. Environment variable name via `--passphrase-env <ENV_VAR>`
3. File path via `--passphrase-file <PATH>` (trailing `\n` or `\r\n` line ending stripped if present; internal bytes preserved)

A raw `--passphrase <SECRET>` CLI value flag is **strictly forbidden** to prevent credential leakage into shell history and OS process tables.

---

## 5. Chunk Framing, Nonces, and Associated Data

### 5.1 Chunk Frame Layout

Each chunk frame is encoded as:

```text
+-------------------------------+----------------------------------------+
| ciphertext_len (u32 LE, 4 B)  | ciphertext (N B) || poly1305_tag (16 B)|
+-------------------------------+----------------------------------------+
```

- `ciphertext_len` is the byte length of `ciphertext || poly1305_tag`, i.e. `plaintext_len + 16`.
- **Mandatory Bounds:**
  $$\text{16} \le \text{ciphertext\_len} \le \text{header.chunk\_size} + 16$$
- Readers MUST validate `ciphertext_len` immediately after reading the 4-byte length prefix and **before** allocating or resizing chunk buffers. Any value `< 16` or `> header.chunk_size + 16` MUST be rejected immediately.
- **Empty File Rule:** A 0-byte input file MUST emit exactly 1 authenticated final chunk:
  - `chunk_index = 0`
  - `is_final = 0x01`
  - `plaintext_len = 0`
  - `ciphertext_len = 16` (16-byte authentication tag only)
  - Total archive size for a 0-byte file = `54 + 4 + 16 = 74` bytes.

### 5.2 Per-Chunk Nonce Construction (24 Bytes)

For chunk index `chunk_index: u64` (starting at `0`, incremented by `1` per chunk):

```text
nonce[0..16]  = header.nonce_prefix (16 bytes)
nonce[16..24] = chunk_index.to_le_bytes() (8 bytes)
```

- Total nonce length: `16 + 8 = 24` bytes (192 bits, XChaCha20-Poly1305).
- **Overflow Protection:** Before advancing past `chunk_index`, implementations MUST check `chunk_index.checked_add(1)`. If `chunk_index == u64::MAX` and additional data remains, the operation MUST abort with a nonce-overflow error. This guarantees strict nonce uniqueness across the entire stream.

### 5.3 Per-Chunk Associated Data (AAD — 63 Bytes)

For each chunk `chunk_index`:

```text
aad[0..54]  = raw_header_bytes (54 bytes, exact serialized header)
aad[54..62] = chunk_index.to_le_bytes() (8 bytes)
aad[62]     = is_final_flag (1 byte: 0x00 for non-final, 0x01 for final)
```

- Total AAD length: `54 + 8 + 1 = 63` bytes.
- Security bindings provided by AAD:
  - `raw_header_bytes`: binds every chunk to the exact unencrypted header (prevents header tampering/downgrades).
  - `chunk_index`: binds every chunk to its exact sequential index (prevents reordering, omission, and duplication).
  - `is_final_flag`: binds stream termination to the final chunk (prevents truncation and trailing-data injection).

---

## 6. Streaming State Machine & EOF Lookahead

All stream readers MUST handle partial `Read::read` returns by looping until the target buffer is filled or true EOF (`Ok(0)`) is observed. Implementations MUST NOT assume a single `read()` call fills a chunk or frame header.

### 6.1 Encryption Algorithm

1. Generate a fresh `Header` with `OsRng`-generated `salt` and `nonce_prefix`, and serialize to `raw_header: [u8; 54]`.
2. Derive the 32-byte key via Argon2id.
3. Write `raw_header` to the output stream.
4. Maintain a reusable `Zeroizing<Vec<u8>>` plaintext buffer of capacity `header.chunk_size` and a 1-byte lookahead state:
   - Read up to `chunk_size` bytes into the plaintext buffer (looping past short reads until full or true EOF).
   - If the buffer is full (`len == chunk_size`), perform a 1-byte lookahead read:
     - If true EOF (`0` bytes read): `is_final = 0x01`.
     - If `1` byte read: `is_final = 0x00`, and save that byte as the first byte of the next chunk.
   - If the buffer is not full (`len < chunk_size`, including `len == 0` for a 0-byte file): true EOF was already reached, so `is_final = 0x01`.
5. Construct the 24-byte nonce and 63-byte AAD, encrypt with XChaCha20-Poly1305, write `ciphertext_len` (`u32` LE) followed by `ciphertext || tag`.
6. If `is_final == 0x01`, flush and finish. Otherwise increment `chunk_index` via `checked_add(1)` (erroring on overflow) and repeat from step 4.

This ensures:
- A 0-byte input emits 1 final chunk (`plaintext_len = 0`, `is_final = 0x01`).
- An input whose length is an exact non-zero multiple of `chunk_size` emits `len / chunk_size` chunks, with the last chunk carrying `is_final = 0x01` (no redundant trailing empty chunk).

### 6.2 Decryption & Verification Algorithm

1. Read exactly 54 bytes into `raw_header` and parse/validate with `Header::from_bytes(&raw_header)`.
2. Derive the 32-byte key via Argon2id.
3. Initialize `chunk_index = 0u64` and a 1-byte lookahead slot (`pending_byte: Option<u8> = None`).
4. Loop:
   - Read the 4-byte `ciphertext_len` prefix (consuming `pending_byte` first if present). If EOF occurs before 4 bytes are read (including immediately after the 54-byte header), fail with a truncation/EOF error.
   - Validate `16 <= ciphertext_len <= header.chunk_size + 16`.
   - Read exactly `ciphertext_len` bytes into a reusable buffer. If EOF occurs before `ciphertext_len` bytes are read, fail with a truncation/EOF error.
   - Peek 1 byte from the input stream:
     - If true EOF (`0` bytes read): `is_final = 0x01`, `pending_byte = None`.
     - If `1` byte `b` read: `is_final = 0x00`, `pending_byte = Some(b)`.
   - Construct the 24-byte nonce and 63-byte AAD and decrypt/authenticate via XChaCha20-Poly1305.
   - On authentication failure, immediately abort (returning an authentication error).
   - For `decrypt_stream`: write decrypted plaintext bytes to the output writer (for `verify_stream`: discard decrypted plaintext after zeroizing).
   - If `is_final == 0x01`, break and return success.
   - Advance `chunk_index = chunk_index.checked_add(1)` (erroring on overflow) and continue.

### 6.3 Truncation and Trailing-Bytes Proof

- **Truncation (final chunk dropped):** The penultimate chunk was encrypted with `is_final = 0x00`, but after truncation the 1-byte lookahead reaches EOF and computes `is_final = 0x01`. The 63-byte AAD mismatches, so Poly1305 verification fails.
- **Mid-frame truncation:** Exact-read of either the 4-byte length prefix or `ciphertext_len` bytes hits premature EOF and fails immediately.
- **Trailing bytes appended after final chunk:** The final chunk was encrypted with `is_final = 0x01`, but the 1-byte lookahead reads the first appended byte and computes `is_final = 0x00`. The 63-byte AAD mismatches, so Poly1305 verification fails immediately on the final chunk without even attempting to parse the trailing garbage.

---

## 7. Fail-Closed Atomic File Output

File-level decryption (`decrypt_file`) and encryption (`encrypt_file`) MUST enforce fail-closed atomicity:

1. Determine the parent directory of the target output path (falling back to `.` if empty).
2. Unless `--force` is specified, refuse to overwrite an existing file at the target path (enforced atomically at persist time via `persist_noclobber`, and optionally checked early to avoid wasted KDF/crypto work).
3. Stream all output into `tempfile::NamedTempFile::new_in(output_parent_dir)` so the temporary file resides on the same filesystem as the target path for atomic rename.
4. Only after the final chunk authenticates and clean EOF is confirmed, flush the writer and atomically persist the temporary file:
   - Default: `NamedTempFile::persist_noclobber(output_path)`
   - With `--force`: `NamedTempFile::persist(output_path)`
5. On **any** error (invalid header, wrong passphrase, tampered ciphertext/tag, truncated stream, trailing bytes, I/O error), drop the `NamedTempFile` without persisting so it is unlinked automatically and **zero plaintext bytes** exist at the target path or remain in the output directory.

---

## 8. Error Hygiene

Error messages displayed to users or callers MUST be sanitized:
- Never include passphrase bytes, derived key bytes, or decrypted plaintext fragments in error strings or debug logs.
- Distinguish structural/format/bounds errors (`InvalidMagic`, `UnsupportedVersion`, `UnsupportedKdf`, `KdfParamOutOfBounds`, `InvalidChunkSize`, `InvalidFrameLength`, `TruncatedStream`, `NonceOverflow`, `OutputExists`) from cryptographic authentication failure (`AuthenticationFailed`).
