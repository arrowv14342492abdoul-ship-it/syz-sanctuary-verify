# `@syzygy-pqc/sanctuary-verify`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fsanctuary-verify?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/sanctuary-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=20](https://img.shields.io/badge/node-%3E%3D20-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=sanctuary-verify&cliff=sanctuary-court-admissibility&sku=syzygy-sanctuary-shelter-annual)
<!-- SYZYGY_W87_BADGES_END -->

**Free Forever · Apache-2.0 Open-Core Offline Courtroom Evidence Verifier** (`1` audited cryptographic runtime dependency: `@noble/post-quantum@^0.8.0`) for `SYZ-SANCTUARY-OS` (`.sanctuary-proof.json`) anti-stalking evidence bundles.

Built by **Syzygy Holdings B.V.** (Standalone EU Entity · Netherlands) & **Syzygy Defense, Inc.** (Standalone US Entity) so judges, prosecutors, victim advocates, and defense counsel can independently verify stalking evidence bundles **100% offline with zero network calls and zero vendor lock-in**.

---

## Why This Exists

Survivors of stalking and coercive control frequently see screenshots and incident logs dismissed in court as easily forged — while cloud "evidence locker" apps force survivors to upload sensitive personal media to third-party servers.

`SYZ-SANCTUARY-OS` (`/?sanctuary=help`) hashes raw photos, audio, and videos **locally on the survivor's own device** (`SHA-512` + `SHA3-512`, `rawMediaUploadedBytes = 0`) and seals the chronological incident timeline + file hashes inside a Dual-Post-Quantum (FIPS 204 `ML-DSA-87` + FIPS 205 `SLH-DSA-256s`) RFC 6962 Merkle bundle.

> **Courtroom Trust & eIDAS 2.0 Notice:** Always pass `--trusted-pubkey <issuer.pub.pem> --require-trusted-key` in judicial workflows so verification is pinned to a trusted issuer key rather than a self-signed key embedded in the bundle. Without an EU Trust-List accredited QTSP certificate chain, signatures represent an **eIDAS 2.0 Art. 35/41 Advanced Electronic Seal** (not a Qualified Electronic Seal / QTS).

---

## Quick Start

```bash
# Run offline cryptographic selftest (mints & verifies real ML-DSA-87 + SLH-DSA-256s bundle)
yarn sanctuary-verify selftest

# Verify a courtroom evidence bundle offline pinned to a trusted issuer public key
yarn sanctuary-verify verify case-evidence.sanctuary-proof.json --trusted-pubkey ./issuer-mldsa87.pub.pem --require-trusted-key

# Cross-check local raw media files (SHA-512, SHA3-512, byteSize) AND scan for GPS EXIF safe-house leaks
yarn sanctuary-verify verify case-evidence.sanctuary-proof.json --verify-files ./raw-media/

# Emit OASIS SARIF 2.1.0, CycloneDX 1.6 CBOM, or structured JSON audit report
yarn sanctuary-verify verify case-evidence.sanctuary-proof.json --sarif
yarn sanctuary-verify verify case-evidence.sanctuary-proof.json --cbom
yarn sanctuary-verify verify case-evidence.sanctuary-proof.json --json
```

---

## 12 Deterministic Evidentiary Verification Rules

| Rule | Check | Standard |
|---|---|---|
| `SANC-01` | RFC 8785 JCS canonical manifest byte-for-byte binding | FRE 902(14) / RFC 8785 / eIDAS 2.0 Art. 41 |
| `SANC-02` | Zero-PII text scan, `rawMediaUploadedBytes === 0` & binary GPS-EXIF safe-house leak check | GDPR Art. 25 / EU Dir. 2024/1385 |
| `SANC-03` | Dual-Family `SHA-512 \|\| SHA3-512` 1024-bit digest integrity | NIST FIPS 180-4 & FIPS 202 |
| `SANC-04` | True RFC 6962 §2.1 Dual-Hash Merkle root recomputation (no odd-leaf duplication) | ISO/IEC 27037 / RFC 6962 |
| `SANC-05` | Offline **FIPS 204 `ML-DSA-87`** (`4,627 B`, RFC 9881 OID `.19`) signature verification | NIST FIPS 204 (CNSA 2.0 Cat-5) |
| `SANC-06` | Mandatory **FIPS 205 `SLH-DSA-256s`** (`29,792 B`, RFC 9909 OID `.30`/`.24`, no silent downgrade) | NIST FIPS 205 / RFC 9909 |
| `SANC-07` | SPKI public key `SHA-512` fingerprint & `--trusted-pubkey` issuer pin verification | X.509 / RFC 5280 / RFC 9881 |
| `SANC-08` | Real RFC 3161 ASN.1 DER `TimeStampToken` parser & `SHA-512` (`2.16.840.1.101.3.4.2.3`) imprint match | RFC 3161 / eIDAS 2.0 Art. 42 |
| `SANC-09` | Statutory jurisdiction & honest admissibility metadata completeness | EU Dir. 2024/1385 / VAWA / eIDAS 2.0 |
| `SANC-10` | Strict chronological incident order + `incident <= sealedAtIso <= now` (anti-future-date) | ISO/IEC 21043-3 |
| `SANC-11` | Non-empty evidentiary record check | FRE 901 / 902(14) |
| `SANC-12` | Local raw media `SHA-512`, `SHA3-512` & `byteSize` custody match (`--verify-files`) | FRE 902(14) Chain of Custody |

---

## Programmatic Usage

```js
import fs from 'node:fs';
import { verifySanctuaryBundle, toSarif210, toCycloneDx16Cbom } from '@syzygy-pqc/sanctuary-verify';

const bundle = JSON.parse(fs.readFileSync('evidence.sanctuary-proof.json', 'utf8'));
const trustedMlDsaPubKeyPem = fs.readFileSync('issuer-mldsa87.pub.pem', 'utf8');
const report = verifySanctuaryBundle(bundle, {
  trustedMlDsaPubKeyPem,
  requireTrustedKey: true,
  verifyFilesDir: './local-media',
});
console.log(report.valid, report.cryptography.trustStatus, report.summary);
```

---

## License

Apache License 2.0 (`1` runtime dependency: `@noble/post-quantum@^0.8.0`) — Free forever for survivors, domestic-violence shelters, courts, prosecutors, defense counsel, and legal-aid clinics worldwide.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

| Tier | Deployment & Capabilities | Pricing | Action |
| :--- | :--- | :--- | :--- |
| **Apache-2.0 Open-Core** | Local CLI, GitHub Actions, SARIF 2.1.0, CycloneDX 1.6 CBOM | **€0 Forever** | `yarn add @syzygy-pqc/sanctuary-verify` |
| **Pro Starter (Self-Serve Card / SEPA)** | 14-day business-email trial or instant `.syzygy-lic.json` ML-DSA-87 license (`--license`) | **From €0 Survivors / €4,800 Shelter** | [Start Pro / 14d Trial](https://syzygy-pqc.eu/?dealroom=commercial&pkg=sanctuary-verify&cliff=sanctuary-court-admissibility&sku=syzygy-sanctuary-shelter-annual) |
| **Enterprise Suite (`SYZ-SANCTUARY-OS Duty-of-Care`)** | Multi-cluster SLA, DORA Art. 28 exit escrow, PEPPOL BIS 3.0 PO / SEPA Instant (-1% rebate) | **Fixed-Firm Commercial** | [Commercial Deal-Room](https://syzygy-pqc.eu/?dealroom=commercial&pkg=sanctuary-verify&cliff=sanctuary-court-admissibility&sku=syzygy-sanctuary-shelter-annual) |
| **Autonomous `x402` v2 API** | Pay-per-call Base Mainnet EURC/USDC or prepaid credits (`POST /api/x402/invoke/dual-pqc-sign`) | **Micro-metered** | [`dual-pqc-sign`](https://syzygy-pqc.eu/api/x402/invoke/dual-pqc-sign) |

- **Offline License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 attestation badges in CI logs.
- **Sovereign Portal & Security Contact:** [https://syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial) · `security@syzygy-pqc.eu` · Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity).
<!-- SYZYGY_W87_PLG_END -->
