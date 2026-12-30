# Security Policy — `@syzygy-pqc/sanctuary-verify`

## Supported Versions

`@syzygy-pqc/sanctuary-verify` is maintained under the Apache-2.0 open-source license by **Syzygy Holdings B.V. (Netherlands · Standalone EU Entity)** and **Syzygy Defense, Inc. (Standalone US Entity)**.

| Version | Supported | Notes |
| :--- | :--- | :--- |
| `1.1.x` | Yes | Current release: 12 courtroom evidentiary rules (`SANC-01`..`SANC-12`), RFC 9881/9909 SPKI OID enforcement, `--trusted-pubkey` pinning, RFC 3161 DER parser, survivor PII & GPS-EXIF leak scanner, SARIF 2.1.0 & CycloneDX 1.6 CBOM |
| `< 1.1.0` | No | Upgrade immediately to `1.1.0` (fixes v1.0.0 RFC 9909 `.29` OID bug, unpinned self-signed bypass, silent SLH-DSA downgrade, and copy-pasted policy) |

## Supply-Chain, Survivor Safety & Evidentiary Boundaries

1. **Minimal Audited Runtime Dependency (`1` dependency: `@noble/post-quantum@^0.8.0`)**: Uses Node.js (`>= 20.0.0`) built-ins (`node:crypto`, `node:fs`, `node:path`) plus `@noble/post-quantum` for genuine offline FIPS 204 `ML-DSA-87` and FIPS 205 `SLH-DSA-256s` cryptographic signature verification across Node 20/22/24.
2. **100% Offline & Zero Telemetry**: All cryptographic verification, RFC 3161 DER imprint parsing, and media hashing execute purely locally with zero outbound network calls and zero raw media uploads.
3. **Issuer Trust Pinning Required for Court Authentication**: Self-signed bundles prove internal consistency only; courts, prosecutors, and legal-aid clinics MUST pass `--trusted-pubkey <issuer-ml-dsa.pub.pem>` and `--require-trusted-key` to bind verification to an authoritative issuer key.
4. **Honest eIDAS 2.0 Classification**: Offline verification of a non-QTSP keypair constitutes an *Advanced* Electronic Seal under Regulation (EU) 2024/1183, NOT a *Qualified* Electronic Seal (QES) or *Qualified* Electronic Time Stamp (QTS) unless countersigned by an EU Trust-List accredited QTSP.
5. **Survivor Safe-House OPSEC (`SANC-02`)**: `--verify-files` scans local JPEG/PNG/MP4 files for unstripped GPS EXIF / location atoms and scans incident text for emails, phone numbers, street addresses, and raw GPS coordinates so survivors do not accidentally disclose safe-house locations in discovery.
6. **Timing-Safe Comparisons**: All digest, fingerprint, and SPKI header checks use `crypto.timingSafeEqual`.

## Reporting a Vulnerability

If you discover a security vulnerability, cryptographic verification bypass, GPS-EXIF detection gap, or false positive/negative on `SANC-01`..`SANC-12`:

1. **Do NOT open a public GitHub issue** for unpatched vulnerabilities.
2. Submit a private report via **GitHub Security Advisories** at:
   `https://github.com/arrowv14342492abdoul-ship-it/syz-sanctuary-verify/security/advisories/new`
   or email `security@syzygy-pqc.eu`.
3. Never include real survivor evidence, personal media, or case PII in bug reports — supply minimal sanitized test fixtures only.
4. Critical reports are acknowledged within **24 hours** and patched with regression tests within **7 days**.
