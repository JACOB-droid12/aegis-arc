# aegis-arc

`aegis-arc` is a Rust CLI and library for encrypting, decrypting, and verifying a single byte stream in the `.aarc` v1 format. It authenticates the archive header, chunk order, and end of stream, and publishes a decrypted file only after the entire archive has authenticated.

## Security and architecture

- **Key derivation and encryption.** Argon2id v19 derives a 256-bit key from the passphrase and a fresh 16-byte OS-random salt. XChaCha20-Poly1305 seals each chunk with a 16-byte tag. The 24-byte nonce combines a fresh 16-byte OS-random prefix with the little-endian `u64` chunk index. The index increment is checked for overflow.
- **Bounded streaming.** The streaming stage uses `O(chunk_size)` memory, constant with respect to archive length for a fixed chunk size. Argon2id uses a separate memory budget during key derivation. Header bounds are checked before key derivation, and frame lengths are checked before resizing the frame buffer.
- **Authenticated framing.** The 63-byte associated data (AAD) is the raw 54-byte header, the 8-byte little-endian chunk index, and a one-byte final flag. A 1-byte EOF lookahead determines finality. Dropping a complete final frame from a multi-frame archive or appending bytes changes the inferred flag and causes authentication to fail. Empty input produces one tag-only final frame. An exact multiple of the chunk size ends with a full final frame.
- **Fail-closed file output.** `encrypt_file` and `decrypt_file` stage output in a `NamedTempFile` in the destination directory and publish only after successful stream processing and flush. They use `persist_noclobber` by default and `persist` with `--force`. Ordinary processing errors drop the temporary file. The lower-level `decrypt_stream` writes each authenticated chunk as it goes, so a later error can leave a valid prefix in the caller’s writer. Temporary-file cleanup concerns directory entries and final output, with storage forensics outside its scope.
- **Secret handling.** The binary and library roots enforce `#![forbid(unsafe_code)]`. `Zeroizing` wraps CLI passphrase buffers, the derived key, and reusable buffers that carry plaintext. The CLI forbids a raw passphrase argument.

```text
archive := header[54] frame[0] ... frame[N-1] EOF   (N >= 1)
frame   := ciphertext_len[u32 LE] ciphertext tag[16]
```

The cleartext header stores the magic, format version, KDF identifier and costs, salt, nonce prefix, and chunk size. `ciphertext_len` counts ciphertext plus the tag and ranges from 16 to `chunk_size + 16` bytes. The final flag is inferred from the stream and authenticated in AAD.

| Module | Responsibility |
| --- | --- |
| [`format`](src/format.rs) | Header encoding, parsing, bounds, and per-archive randomness |
| [`kdf`](src/kdf.rs) | Argon2id parameters and zeroizing key derivation |
| [`stream`](src/stream.rs) | Frame processing, authentication, verification, and file persistence |
| [`cli`](src/cli.rs) | Commands, passphrase input, and header inspection |
| [`error`](src/error.rs) | Typed format, authentication, and I/O errors |

[Format specification](docs/FORMAT_SPEC.md) · [Threat model](docs/THREAT_MODEL.md) · [Security policy](SECURITY.md)

## Primitive and security comparison

The ZIP columns describe traditional PKWARE encryption and WinZip AES AE-1/AE-2. The 7-Zip column describes its native `.7z` format with 7zAES. Output handling and memory safety depend on the extractor implementation.

| Property | `aegis-arc` v1 | ZIP with ZipCrypto | ZIP with WinZip AES | 7-Zip `.7z` with 7zAES |
| --- | --- | --- | --- | --- |
| KDF | Salted Argon2id v19, configurable memory, iterations, and lanes | Password updates three internal key words using CRC-32-based state updates | PBKDF2-HMAC-SHA-1, 1,000 iterations, per-entry salt | Iterated SHA-256-based password derivation |
| Cipher / AEAD | XChaCha20-Poly1305 per chunk | Legacy ZipCrypto stream cipher | AES-CTR (128, 192, or 256 bits) with a separate ciphertext MAC | AES-256-CBC |
| Integrity / authenticity | 128-bit Poly1305 tag per chunk | CRC-32 error detection, no keyed authentication | 80-bit truncated HMAC-SHA-1 per encrypted entry. AE-1 also stores CRC-32 | CRC-32 checks where present, no keyed authentication of ciphertext |
| Header authentication | Exact 54-byte header bound into every chunk’s AAD | No cryptographic authentication of ZIP headers | Per-entry MAC covers encrypted data only | Optional header encryption provides confidentiality. Header CRCs are unkeyed |
| Truncation / reordering protection | Authenticated position and finality, bounded exact frame reads | ZIP framing and CRC checks provide structural and error detection | Entry MAC detects changes to that entry’s ciphertext, including truncation. Archive-wide entry order and completeness lack keyed binding | Framing, decoding, and CRC checks can detect corruption. Archive order and termination lack keyed binding |
| Atomic fail-closed output | File APIs publish only after success and default to no clobber | Extractor-specific | Extractor-specific | Extractor-specific |
| Memory safety | Rust binary and library crates forbid `unsafe` in their own code | Implementation-specific | Implementation-specific | Implementation-specific |

[PKWARE ZIP APPNOTE](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) · [WinZip AES AE-1 and AE-2 specification](https://www.winzip.com/en/support/aes-encryption/) · [7z format](https://github.com/ip7z/7zip/blob/main/DOC/7zFormat.txt) · [7zAES implementation](https://github.com/ip7z/7zip/blob/main/CPP/7zip/Crypto/7zAes.cpp)

## CLI examples

Install from the repository root with `cargo install --path . --locked`. Use the same passphrase for all commands that authenticate the example archive.

```sh
# Encrypt with a no-echo prompt and confirmation.
aegis-arc encrypt -i report.pdf -o report.aarc

# Verify with a passphrase supplied in the AEGIS_ARC_SECRET environment variable.
aegis-arc verify -i report.aarc --passphrase-env AEGIS_ARC_SECRET

# Decrypt with a passphrase file and allow replacement of restored.pdf.
aegis-arc decrypt -i report.aarc -o restored.pdf --passphrase-file /secure/aegis.pass --force

# Inspect the structurally validated, unauthenticated header without a passphrase.
aegis-arc inspect -i report.aarc

# Encrypt with explicit KDF costs and a 256 KiB chunk size.
aegis-arc encrypt -i report.pdf -o report-tuned.aarc --passphrase-file /secure/aegis.pass \
  --m-cost-kib 131072 --t-cost 4 --p-cost 2 --chunk-size 262144
```

`--passphrase-env` takes a variable name. `--passphrase-file` takes a path, reads the file as bytes, and strips one trailing LF or CRLF. The two flags are mutually exclusive. Omitting both prompts without echo, with a confirmation prompt for `encrypt`. A raw `--passphrase <VALUE>` flag is forbidden because command lines can expose secrets through shell history and OS process listings. Environment variables and passphrase files have their own access controls and exposure risks. [Threat model](docs/THREAT_MODEL.md)

`verify` authenticates the complete archive without creating a plaintext file. `inspect` reads the header only. `--force` applies to `encrypt` and `decrypt` and allows replacement on successful completion. Tuning flags apply to `encrypt`. `decrypt` and `verify` use the parameters encoded in the archive.

| Encrypt option | Default | Inclusive range |
| --- | ---: | ---: |
| `--m-cost-kib` | 65,536 KiB | 8,192–524,288 KiB |
| `--t-cost` | 3 | 1–10 |
| `--p-cost` | 1 | 1–16 |
| `--chunk-size` | 65,536 bytes | 4,096–4,194,304 bytes |

## Adversarial test matrix

The fixture in [`tests/adversarial.rs`](tests/adversarial.rs) has three zero-indexed frames with plaintext lengths of 4,096, 4,096, and 1,234 bytes. Both `decrypt_file` and `verify_file` must return the listed `AegisError`, including its field values. In each of the ten rejection tests, `decrypt_file` runs with `force = false` and must leave the destination absent and the initially empty output directory with zero entries, including temporary files. The table calls that assertion **zero output / zero tempfiles**.

| Scenario | Mutated artifact or input | Expected `AegisError` | File output after error |
| --- | --- | --- | --- |
| Header bit flips | **Structural:** XOR `0x01` at offset 0 (magic), 4 (version), or 5 (KDF ID).<br>**In range:** XOR `0x01` at offset 6 (memory 8,192 → 8,193), 18 (salt), 34 (nonce prefix), or 50 (chunk size 4,096 → 4,097). XOR `0x02` at offset 10 (time cost 1 → 3) or 14 (lanes 1 → 3).<br>**Out of range:** XOR `0x01` at offset 10 or 14, lowering the time cost or lane count from 1 to 0. Each flip is tested separately. | **Structural:** `InvalidMagic`, `UnsupportedVersion(0)`, or `UnsupportedKdf(0)`, respectively.<br>**In range:** `AuthenticationFailed`.<br>**Out of range:** `KdfParamOutOfBounds { param: "t_cost", value: 0, min: 1, max: 10 }` or `KdfParamOutOfBounds { param: "p_cost", value: 0, min: 1, max: 16 }`. | Zero output / zero tempfiles |
| Ciphertext bit flip | XOR `0x01` in the first ciphertext byte of frame 0, immediately after its length prefix. | `AuthenticationFailed` | Zero output / zero tempfiles |
| Tag bit flip after a valid frame | XOR `0x01` in the first tag byte of frame 1. The direct stream test also asserts it wrote exactly chunk 0 before failing. | `AuthenticationFailed` | Zero output / zero tempfiles |
| Reordered frames | Preserve the header and write frames in order `1, 0, 2`. | `AuthenticationFailed` | Zero output / zero tempfiles |
| Duplicated first frame | Preserve the header and write frames in order `0, 0, 1, 2`. | `AuthenticationFailed` | Zero output / zero tempfiles |
| Truncation | Cut before frame 2, halfway into the payload of frame 1, or after 2 bytes of frame 1’s length prefix. | `AuthenticationFailed` when frame 2 is dropped. `TruncatedStream` for either mid-frame cut | Zero output / zero tempfiles |
| Trailing bytes | Append 1 or 64 zero bytes after the final frame. | `AuthenticationFailed` | Zero output / zero tempfiles |
| Wrong passphrase | Use the unchanged archive with a different passphrase. | `AuthenticationFailed` | Zero output / zero tempfiles |
| Excessive KDF memory | Write little-endian `4_000_000` to header bytes `6..10`. | `KdfParamOutOfBounds { param: "m_cost_kib", value: 4_000_000, min: 8_192, max: 524_288 }` | Zero output / zero tempfiles |
| Invalid frame lengths | Replace the little-endian length prefix in frame 0 with `0`, `15`, or `4_113`, or in frame 1 with `4_113`. | `InvalidFrameLength { value, min: 16, max: 4_112 }` with the mutated `value` | Zero output / zero tempfiles |

The suite also verifies the original archive, then tries to decrypt it over an existing destination without `--force`. It asserts `OutputExists(path)`, byte-for-byte preservation of the existing file, and exactly one directory entry, the original destination.

## Desktop GUI

An optional native dark-mode desktop interface (`aegis-arc-gui`) is gated behind the `gui` feature so the default CLI build remains lean with zero GUI dependencies. It calls the core `aegis_arc` library directly on a background thread and supports drag-and-drop, file pickers, masked/zeroized passphrases, live header previews, and four tabs (**Encrypt**, **Decrypt**, **Verify**, and **Inspect**).

```sh
# Build and launch the native desktop GUI
cargo run --release --features gui --bin aegis-arc-gui

# Check-build and test the GUI target
cargo clippy --all-targets --features gui -- -D warnings
cargo test --features gui --bin aegis-arc-gui
```

CI keeps default CLI checks fast without pulling GUI dependencies; you can optionally verify the GUI build with `cargo check --features gui --bin aegis-arc-gui` (on Linux, install `eframe`/`rfd` system libraries such as GTK3 and OpenGL/X11/Wayland headers first).

## Build and test

```sh
cargo build --locked
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

Released under the [MIT License](LICENSE).
