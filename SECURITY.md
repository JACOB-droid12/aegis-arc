# Security policy

## Supported versions

| Release series | Archive format | Support |
| --- | --- | --- |
| `0.1.x` | v1 | Supported |

## Private vulnerability reporting

Use **Security → Advisories → Report a vulnerability** on the GitHub repository when private reporting is enabled. If that option is unavailable, ask a maintainer for a private contact channel and keep vulnerability details out of public issues, pull requests, and discussions. [GitHub private reporting guide](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)

Include the affected release or commit, `.aarc` format version, OS, and the affected command or API. Describe the expected and actual behavior, the security impact, and the prerequisites. Include a minimal reproduction with synthetic inputs and sanitized logs where possible. Keep real passphrases, keys, plaintext, and sensitive archives out of the report.

Expect an acknowledgment and triage in the private thread. Maintainers may ask for more information and will coordinate fix and disclosure timing for confirmed vulnerabilities there. Timing depends on impact and reproduction complexity. Please coordinate public disclosure with the maintainers.

## Security design and scope

Argon2id v19 derives a per-archive key. XChaCha20-Poly1305 authenticates each chunk and binds the raw header, chunk index, and final-frame status. The reader validates header bounds before key derivation and frame lengths before resizing its buffer. The file APIs publish output only after successful processing through the final frame and drop the temporary output on ordinary errors. `verify` authenticates the stream without writing a plaintext file. [Format specification](docs/FORMAT_SPEC.md)

The threat model explicitly excludes:

- **Compromised-OS memory forensics.** Privileged access, debuggers, and swap or hibernation images can expose secrets outside the buffers the program zeroizes.
- **Shared-hardware side channels.** Cache timing, speculative execution, power analysis, and electromagnetic observation are outside the security scope.
- **Traffic-analysis length hiding.** The archive is unpadded and its framing exposes length information.
- **Deniable encryption.** The cleartext `AARC` magic and format header identify the container.

The threat model also covers weak passphrases, filesystem metadata, key recovery, and storage forensics. [Threat model](docs/THREAT_MODEL.md)
