# `@syzygy-pqc/sanctuary-verify`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fsanctuary-verify?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/sanctuary-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=sanctuary-verify&cliff=cnsa2-cra-nis2-jan1&sku=syzygy-sanctuary-shelter-annual)
<!-- SYZYGY_W87_BADGES_END -->

**Free Forever · Apache-2.0 Open-Core Offline Courtroom Evidence Verifier** for `SYZ-SANCTUARY-OS` (`.sanctuary-proof.json`) anti-stalking evidence bundles.

Built by **Syzygy Holdings B.V.** (Standalone EU Entity · Netherlands) & **Syzygy Defense, Inc.** (Standalone US Entity) so judges, prosecutors, victim advocates, and defense counsel can independently verify stalking evidence bundles **100% offline with zero network calls and zero vendor lock-in**.

---

## Why This Exists

Survivors of stalking and coercive control frequently see screenshots and incident logs dismissed in court as easily forged — while cloud "evidence locker" apps force survivors to upload sensitive personal media to third-party servers.

`SYZ-SANCTUARY-OS` (`/?sanctuary=help`) hashes raw photos, audio, and videos **locally on the survivor's own device** (`SHA-512`, `rawMediaUploadedBytes = 0`) and seals the chronological incident timeline + file hashes inside a Dual-Post-Quantum (FIPS 204 `ML-DSA-87` + FIPS 205 `SLH-DSA-256s`) Merkle bundle.

This CLI verifies all **12 deterministic courtroom integrity checks** completely offline on any Node.js 20+ workstation.

---

## Quick Start

```bash
# Run offline cryptographic selftest (mints & verifies real ML-DSA-87 + SLH-DSA-256s bundle)
yarn sanctuary-verify selftest

# Verify a courtroom evidence bundle offline (zero internet required)
yarn sanctuary-verify verify case-evidence.sanctuary-proof.json

# Also cross-check local raw media files against the sealed SHA-512 custody hashes
yarn sanctuary-verify verify case-evidence.sanctuary-proof.json --verify-files ./raw-media/

# Emit machine-readable JSON audit report for judicial case systems
yarn sanctuary-verify verify case-evidence.sanctuary-proof.json --json
```

---

## 12 Deterministic Evidentiary Verification Rules

| Rule | Check | Standard |
|---|---|---|
| `SANC-01` | Canonical manifest byte-for-byte serialization binding | FRE 902(14) / eIDAS 2.0 Art. 41 |
| `SANC-02` | Zero-PII & `rawMediaUploadedBytes === 0` local custody check | GDPR Art. 25 / EU Dir. 2024/1385 |
| `SANC-03` | Dual-Family `SHA-512 \|\| SHA3-512` 1024-bit digest integrity | NIST FIPS 180-4 & FIPS 202 |
| `SANC-04` | Dual-Hash Merkle root recomputation over incidents & file hashes | ISO/IEC 27037 / RFC 6962 |
| `SANC-05` | Offline **FIPS 204 `ML-DSA-87`** lattice signature verification | NIST FIPS 204 (CNSA 2.0 Cat-5) |
| `SANC-06` | Offline **FIPS 205 `SLH-DSA-256s`** stateless hash signature verification | NIST FIPS 205 |
| `SANC-07` | Embedded SPKI PEM public key `SHA-512` fingerprint consistency | X.509 / RFC 5280 |
| `SANC-08` | RFC 3161 `SHA-512` (`2.16.840.1.101.3.4.2.3`) timestamp imprint match | RFC 3161 / eIDAS QTS |
| `SANC-09` | Statutory jurisdiction & admissibility metadata completeness | EU Directive 2024/1385 / VAWA |
| `SANC-10` | ISO-8601 chronological timestamp validity | ISO/IEC 21043-3 |
| `SANC-11` | Non-empty evidentiary record check | FRE 901 / 902(14) |
| `SANC-12` | Optional local raw media `SHA-512` custody match (`--verify-files`) | FRE 902(14) Chain of Custody |

---

## Programmatic Usage

```js
import fs from 'node:fs';
import { verifySanctuaryBundle } from '@syzygy-pqc/sanctuary-verify';

const bundle = JSON.parse(fs.readFileSync('evidence.sanctuary-proof.json', 'utf8'));
const report = verifySanctuaryBundle(bundle, { verifyFilesDir: './local-media' });
console.log(report.valid, report.summary);
```

---

## License

Apache License 2.0 — Free forever for survivors, domestic-violence shelters, courts, prosecutors, defense counsel, and legal-aid clinics worldwide.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for local and CI/CD verification. Need continuous multi-cluster automation, offline FIPS 204 ML-DSA-87 compliance certificates (`.syzygy-lic.json`), or pay-per-call AI agent verification?

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF / CycloneDX CBOM | **€0 Forever** | `yarn add @syzygy-pqc/sanctuary-verify` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €0 Survivors / €4,800 Shelter** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=sanctuary-verify&cliff=cnsa2-cra-nis2-jan1&sku=syzygy-sanctuary-shelter-annual) |
| **Enterprise Suite (`SYZ-SANCTUARY-OS Duty-of-Care`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=sanctuary-verify&cliff=cnsa2-cra-nis2-jan1&sku=syzygy-sanctuary-shelter-annual) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
