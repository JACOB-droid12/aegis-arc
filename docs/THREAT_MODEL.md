# `aegis-arc` Threat Model

**Scope:** `aegis-arc` v1 CLI and Rust library (`src/format.rs`, `src/kdf.rs`, `src/stream.rs`, `src/cli.rs`, `src/main.rs`), plus the optional native GUI binary (`src/bin/aegis-arc-gui.rs`, built with `--features gui`).

---

## 1. Protected Assets

| Asset | Security Property | Description |
| :--- | :--- | :--- |
| Plaintext data | Confidentiality, Integrity, Completeness | Contents of the file encrypted into an `.aarc` archive. |
| User passphrase & derived 256-bit key | Confidentiality | Secret material used to derive the XChaCha20-Poly1305 key; must not leak via CLI arguments, logs, errors, or lingering heap buffers. |
| Archive header metadata | Integrity | Format version, KDF parameters, salt, nonce prefix, and chunk size; must not be silently altered or downgraded. |
| Host filesystem & resources | Availability, Integrity | Existing target files (must not be clobbered without `--force`), zero partial plaintext left on disk after failed decryption, bounded RAM/CPU consumption when parsing untrusted archives. |

---

## 2. Trust Boundaries

1. **Trusted Computing Base (TCB):**
   - Local OS kernel, process isolation, and OS CSPRNG (`OsRng`).
   - Compiled `aegis-arc` binary (`#![forbid(unsafe_code)]`) and audited RustCrypto dependencies (`argon2`, `chacha20poly1305`, `zeroize`, `rand_core`).
   - The optional `aegis-arc-gui` target enforces `#![forbid(unsafe_code)]` and delegates cryptography to the core `aegis_arc` library on a background worker thread. The GUI adds `eframe`/`egui` and `rfd` to the dependency surface. OS windowing, input methods (IME), and clipboard handling fall under the Compromised Host OS non-goal.
2. **Untrusted Inputs & Media:**
   - Any `.aarc` file supplied to `decrypt`, `verify`, or `inspect` (may be arbitrarily corrupted, truncated, extended, reordered, or crafted for resource exhaustion).
   - Storage and transport layers (cloud object stores, removable drives, network links).
3. **Partially Untrusted Local Environment:**
   - Shell command history (`~/.bash_history`, `~/.zsh_history`, PowerShell PSReadLine) and OS process tables (`ps`, `/proc/<pid>/cmdline`, Windows Task Manager), which may be logged or readable by monitoring tools or other users.

---

## 3. Attacker Capabilities (In-Scope Threats)

An adversary is assumed to be capable of:

1. **Passive Observation:** Reading any number of `.aarc` ciphertexts at rest or in transit.
2. **Offline Password Cracking:** Running high-throughput dictionary or brute-force attacks against captured `.aarc` headers and chunks using CPUs, GPUs, or custom hardware.
3. **Active Ciphertext & Header Tampering:**
   - Flipping arbitrary bits in any header field (`magic`, `version`, `kdf_id`, `m_cost_kib`, `t_cost`, `p_cost`, `salt`, `nonce_prefix`, `chunk_size`), ciphertext body, or Poly1305 tag.
   - Reordering, duplicating, inserting, or deleting chunk frames in multi-chunk archives.
   - Truncating the archive (dropping the final chunk or cutting mid-frame).
   - Appending trailing bytes after the final chunk.
4. **Malicious-Header Denial of Service (DoS):** Crafting an archive header with extreme Argon2id memory/time parameters (e.g. `m_cost_kib = 4_000_000` / 4 GiB) or huge `chunk_size` / `ciphertext_len` values to trigger OOM kills or CPU exhaustion.
5. **Unauthenticated Plaintext Release Exploitation:** Exploiting streaming decryptors that write unverified plaintext chunks directly to the destination path before detecting tampering on a later chunk.
6. **Local Credential Harvesting:** Scraping shell history or process command lines for plaintext secrets passed as CLI arguments.
7. **Memory Corruption Exploitation:** Feeding malformed binary frames to trigger out-of-bounds reads/writes or integer overflows.

---

## 4. Mitigations

| Threat | Mitigation in `aegis-arc` |
| :--- | :--- |
| Passive eavesdropping | XChaCha20-Poly1305 authenticated encryption with 256-bit derived key and fresh 16-byte OS-random `salt` + 16-byte OS-random `nonce_prefix` per archive. |
| Offline brute-force / GPU cracking | Argon2id v19 (`Version::V0x13`) memory-hard KDF (default 64 MiB, 3 iterations, 1 lane) with unique 16-byte random salt per archive. |
| Header tampering / parameter downgrade | Every chunk's 63-byte AAD commits to the exact 54-byte raw header (`raw_header || chunk_index_le || is_final`). Any header modification invalidates Poly1305 authentication or fails pre-KDF structural checks. |
| Ciphertext or tag bit-flipping | 128-bit Poly1305 authentication tag per chunk; decryption fails closed on first mismatch. |
| Chunk reordering, omission, or duplication | Monotonic `u64` `chunk_index` is bound into both the 24-byte nonce (`nonce_prefix || chunk_index_le`) and the 63-byte AAD. Nonce counter overflow (`u64::MAX`) is explicitly rejected. |
| Stream truncation or trailing garbage | 1-byte EOF lookahead sets `is_final = 0x01` iff EOF follows the current frame. Dropping the final chunk or appending even 1 trailing byte flips `is_final` relative to the authenticated AAD and fails Poly1305 immediately. |
| Malicious-header memory/CPU DoS | `Header::from_bytes` strictly enforces `m_cost_kib in 8_192..=524_288`, `t_cost in 1..=10`, `p_cost in 1..=16`, `chunk_size in 4_096..=4_194_304` **before** any Argon2id or chunk allocation. Frame parser enforces `16 <= ciphertext_len <= chunk_size + 16` before reading chunk payloads. |
| Partial unauthenticated plaintext on disk | `decrypt_file` writes exclusively into `tempfile::NamedTempFile::new_in(output_parent_dir)` and atomically persists (`persist_noclobber` by default, `persist` only with `--force`) **only** after the final chunk authenticates and clean EOF is confirmed. Any failure drops and unlinks the temporary file, leaving zero plaintext bytes at the target path or directory. |
| Accidental file clobbering | `persist_noclobber` refuses to overwrite existing output files unless `--force` is explicitly provided. |
| CLI credential leakage | Passphrases are accepted only via no-echo TTY prompt (`rpassword`), `--passphrase-env`, or `--passphrase-file`. A raw `--passphrase <VALUE>` CLI flag is forbidden. Error messages never echo secrets. |
| GUI passphrase exposure | Passphrase fields are masked by default. The GUI clears input and confirmation buffers with `zeroize::Zeroize` and holds the worker's passphrase in a `zeroize::Zeroizing` buffer. |
| Lingering secrets in process RAM | Derived keys (`Zeroizing<[u8; 32]>`), passphrase buffers, and reusable plaintext chunk buffers are wrapped in `zeroize::Zeroizing` so memory is zeroed on drop. |
| Memory safety bugs | `#![forbid(unsafe_code)]` enforced at crate root (`src/lib.rs` and `src/main.rs`) and checked integer arithmetic on all length/index boundaries. |

---

## 5. Explicit Non-Goals & Out-of-Scope Threats

`aegis-arc` explicitly does **not** defend against the following threats:

1. **Compromised Host OS & Memory Forensics:** An attacker with root/administrator privileges, kernel access, debugger attachment (`ptrace`/WinDbg), DMA access, or access to OS swap/hibernation files can extract passphrases, keys, or plaintext directly from live memory or OS paging storage. (`zeroize` is defense-in-depth, not a guarantee against a compromised OS or compiler/allocator copies outside `Zeroizing` buffers.)
2. **Shared-Hardware Microarchitectural Side Channels:** Cache-timing, speculative execution (Spectre/Meltdown), power analysis, or electromagnetic side channels on compromised or multi-tenant physical hardware are out of scope beyond the constant-time implementations provided by the upstream `argon2` and `chacha20poly1305` crates.
3. **Exact File-Size / Traffic-Analysis Hiding:** Ciphertext size is deterministic (`54 + sum(4 + plaintext_chunk_len + 16)`). The format does not apply random padding to obscure the approximate plaintext length.
4. **Filesystem Metadata Hiding:** `aegis-arc` encrypts a single byte stream; it does not bundle or conceal filenames, directory structures, permissions, or timestamps (users archiving directories should wrap them with `tar` prior to encrypting).
5. **Deniable Encryption:** Archives begin with the cleartext 4-byte magic `b"AARC"` and cleartext header parameters to support unambiguous parsing and passphraseless `inspect`.
6. **Weak User Passphrases:** Argon2id raises the cost of offline guessing, but cannot protect low-entropy passphrases (e.g., short dictionary words) against determined attackers.
7. **Multi-Recipient / Public-Key Encryption & Key Recovery:** `aegis-arc` v1 is strictly symmetric passphrase-based. Lost passphrases cannot be recovered.
8. **Post-Encryption SSD Wear-Leveling / Media Forensics:** If `decrypt_file` fails mid-stream after writing earlier chunks to the temporary file on an unencrypted disk, unlinking the temporary file removes the directory entry and prevents plaintext from appearing at the target path, but does not cryptographically shred freed flash blocks on SSDs.

---

## 6. Operational Security Recommendations

- Use high-entropy passphrases (at least 6 random words from a large wordlist, or >= 128 bits of entropy).
- Prefer interactive TTY entry or a strictly permissioned `--passphrase-file` (`chmod 600` / restricted NTFS ACL) over `--passphrase-env` in shared environments, as environment variables can be inspected by privileged processes or inherited by child processes.
- Run `aegis-arc verify -i <ARCHIVE>` before decrypting untrusted archives if you want to validate full-stream authenticity without writing any temporary plaintext bytes to disk at all.
- Store sensitive decrypted outputs on full-disk-encrypted volumes (BitLocker, FileVault, LUKS) or RAM-backed filesystems (`tmpfs`).
