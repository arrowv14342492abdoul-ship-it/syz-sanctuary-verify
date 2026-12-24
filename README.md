# `@syzygy-pqc/sanctuary-verify`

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
npx @syzygy-pqc/sanctuary-verify selftest

# Verify a courtroom evidence bundle offline (zero internet required)
npx @syzygy-pqc/sanctuary-verify verify case-evidence.sanctuary-proof.json

# Also cross-check local raw media files against the sealed SHA-512 custody hashes
npx @syzygy-pqc/sanctuary-verify verify case-evidence.sanctuary-proof.json --verify-files ./raw-media/

# Emit machine-readable JSON audit report for judicial case systems
npx @syzygy-pqc/sanctuary-verify verify case-evidence.sanctuary-proof.json --json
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
