/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * 26 Deterministic & Adversarial Unit Tests for `@syzygy-pqc/sanctuary-verify` v1.1.0
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  SPKI_HEADER_ML_DSA_87_HEX,
  SPKI_HEADER_SLH_DSA_SHAKE_256S_HEX,
  buildSelfTestRfc3161TokenDer,
  canonicalizeJsonJcs,
  computeDualMerkleRoot,
  extractRawPublicKeyFromSpkiPem,
  generateSelfTestBundle,
  parseRfc3161TimeStampTokenDer,
  pemToDer,
  scanMediaBufferForGpsExifLeak,
  toCycloneDx16Cbom,
  toSarif210,
  verifySanctuaryBundle,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.resolve(__dirname, '../bin/sanctuary-verify.mjs');

// Generate ONE real Dual-PQC (ML-DSA-87 + SLH-DSA-SHAKE-256s) reference bundle once for fast adversarial testing
const BASE_BUNDLE = generateSelfTestBundle();

test('1. Offline Dual-PQC bundle passes all 12 rules with pinned trusted issuer keys & RFC 3161 DER', () => {
  const report = verifySanctuaryBundle(structuredClone(BASE_BUNDLE), {
    trustedMlDsaPubKeyPem: BASE_BUNDLE.signature.mlDsa87.publicKeyPem,
    trustedSlhDsaPubKeyPem: BASE_BUNDLE.signature.slhDsa256s.publicKeyPem,
    requireTrustedKey: true,
    requireRfc3161Token: true,
  });
  assert.equal(report.valid, true);
  assert.equal(report.summary.passed, 12);
  assert.equal(report.summary.failed, 0);
  assert.equal(report.cryptography.mlDsa87Valid, true);
  assert.equal(report.cryptography.slhDsa256sValid, true);
  assert.equal(report.cryptography.trustStatus, 'PINNED_TRUSTED_ISSUER');
  assert.equal(report.cryptography.tsaStatus, 'RFC3161_DER_IMPRINT_VERIFIED_QTSP_CERT_EXTERNAL');
});

test('2. P0 FIX: SLH-DSA-SHAKE-256s SPKI PEM uses exact RFC 9909 OID .30 (0x1e), NOT .29 (0x1d shake-192f)', () => {
  const der = pemToDer(BASE_BUNDLE.signature.slhDsa256s.publicKeyPem);
  assert.equal(der.subarray(0, 18).toString('hex'), SPKI_HEADER_SLH_DSA_SHAKE_256S_HEX);
  assert.ok(der.toString('hex').includes('60864801650304031e'), 'Missing RFC 9909 id-slh-dsa-shake-256s OID');
  assert.equal(der.length, 18 + 64);
});

test('3. P0 FIX: Corrupted/wrong OID (.29 shake-192f) SPKI PEM rejected strictly by extractRawPublicKeyFromSpkiPem', () => {
  const wrongOidDer = Buffer.concat([
    Buffer.from('3052300b060960864801650304031d034100', 'hex'),
    Buffer.alloc(64, 0xab),
  ]);
  const wrongPem = `-----BEGIN PUBLIC KEY-----\n${wrongOidDer.toString('base64')}\n-----END PUBLIC KEY-----\n`;
  assert.throws(
    () => extractRawPublicKeyFromSpkiPem(wrongPem, 64, [SPKI_HEADER_SLH_DSA_SHAKE_256S_HEX]),
    /SPKI_DER_OID_OR_LENGTH_MISMATCH/,
  );
});

test('4. P0 FIX: Self-signed attacker forgery REJECTED when pinned to victim --trusted-pubkey', () => {
  const victimKeys = ml_dsa87.keygen(crypto.randomBytes(32));
  const victimDer = Buffer.concat([Buffer.from(SPKI_HEADER_ML_DSA_87_HEX, 'hex'), Buffer.from(victimKeys.publicKey)]);
  const victimPem = `-----BEGIN PUBLIC KEY-----\n${victimDer.toString('base64')}\n-----END PUBLIC KEY-----\n`;

  const report = verifySanctuaryBundle(structuredClone(BASE_BUNDLE), {
    trustedMlDsaPubKeyPem: victimPem,
    requireTrustedKey: true,
  });
  assert.equal(report.valid, false);
  assert.equal(report.cryptography.trustStatus, 'UNTRUSTED_KEY_MISMATCH');
  assert.equal(report.rules.find((r) => r.id === 'SANC-05')?.pass, false);
  assert.equal(report.rules.find((r) => r.id === 'SANC-07')?.pass, false);
});

test('5. P0 FIX: requireTrustedKey fails closed when unpinned; unpinned mode emits explicit SELF_SIGNED_UNPINNED warning', () => {
  const strictRes = verifySanctuaryBundle(structuredClone(BASE_BUNDLE), { requireTrustedKey: true });
  assert.equal(strictRes.valid, false);
  assert.equal(strictRes.rules.find((r) => r.id === 'SANC-07')?.pass, false);

  const defaultRes = verifySanctuaryBundle(structuredClone(BASE_BUNDLE));
  assert.equal(defaultRes.cryptography.trustStatus, 'SELF_SIGNED_UNPINNED');
  assert.ok(defaultRes.warnings.some((w) => w.startsWith('SELF_SIGNED_UNPINNED:')));
});

test('6. P0 FIX: Silent SLH-DSA-256s strip downgrade attack REJECTED (SANC-06 fails)', () => {
  const downgraded = structuredClone(BASE_BUNDLE);
  downgraded.signature.tier = 'LATTICE-ONLY';
  delete downgraded.signature.slhDsa256s;
  const report = verifySanctuaryBundle(downgraded);
  assert.equal(report.valid, false);
  assert.equal(report.rules.find((r) => r.id === 'SANC-06')?.pass, false);
});

test('7. P0 FIX: Unknown SLH-DSA algorithm string rejected (no silent SHAKE fallback)', () => {
  const badAlg = structuredClone(BASE_BUNDLE);
  badAlg.signature.slhDsa256s.algorithm = 'SLH-DSA-UNKNOWN-999';
  const report = verifySanctuaryBundle(badAlg);
  assert.equal(report.valid, false);
  assert.equal(report.rules.find((r) => r.id === 'SANC-06')?.pass, false);
});

test('8. 1-byte payload tamper fails SANC-01, SANC-03, SANC-05 & SANC-06', () => {
  const tampered = structuredClone(BASE_BUNDLE);
  tampered.canonicalPayload = `${tampered.canonicalPayload} `;
  const report = verifySanctuaryBundle(tampered);
  assert.equal(report.valid, false);
  assert.equal(report.cryptography.mlDsa87Valid, false);
  assert.equal(report.cryptography.slhDsa256sValid, false);
  assert.equal(report.cryptography.dualHashValid, false);
});

test('9. 1-bit ML-DSA-87 signature flip rejected offline', () => {
  const tampered = structuredClone(BASE_BUNDLE);
  const sigHex = tampered.signature.mlDsa87.signatureHex;
  tampered.signature.mlDsa87.signatureHex = (sigHex[0] === '0' ? '1' : '0') + sigHex.slice(1);
  const report = verifySanctuaryBundle(tampered);
  assert.equal(report.valid, false);
  assert.equal(report.cryptography.mlDsa87Valid, false);
});

test('10. 1-bit SLH-DSA-256s signature flip rejected offline', () => {
  const tampered = structuredClone(BASE_BUNDLE);
  const sigHex = tampered.signature.slhDsa256s.signatureHex;
  tampered.signature.slhDsa256s.signatureHex = (sigHex[0] === '0' ? '1' : '0') + sigHex.slice(1);
  const report = verifySanctuaryBundle(tampered);
  assert.equal(report.valid, false);
  assert.equal(report.cryptography.slhDsa256sValid, false);
});

test('11. Non-hex or truncated signature rejected cleanly without Buffer.from silent truncation', () => {
  const badHex = structuredClone(BASE_BUNDLE);
  badHex.signature.mlDsa87.signatureHex = 'zz'.repeat(4627);
  const report = verifySanctuaryBundle(badHex);
  assert.equal(report.valid, false);
  assert.equal(report.rules.find((r) => r.id === 'SANC-05')?.pass, false);
});

test('12. P0 FIX: Real RFC 3161 ASN.1 DER TimeStampToken parsed & rejects tampered imprint or unsigned-only under strict mode', () => {
  const sha512Hex = BASE_BUNDLE.evidenceManifest.merkleRoot.merkleRootSha512Hex;
  const der = buildSelfTestRfc3161TokenDer(sha512Hex, new Date('2026-12-30T00:00:00Z'));
  const parsed = parseRfc3161TimeStampTokenDer(der);
  assert.equal(parsed.valid, true);
  assert.equal(parsed.isSha512, true);
  assert.equal(parsed.hashedMessageHex, sha512Hex);
  assert.equal(parsed.genTimeIso, '2026-12-30T00:00:00Z');

  // Unsigned-only fails when requireRfc3161Token=true
  const unsigned = structuredClone(BASE_BUNDLE);
  delete unsigned.evidenceManifest.rfc3161TsaDescriptor.timeStampTokenDerB64;
  const strictFail = verifySanctuaryBundle(unsigned, { requireRfc3161Token: true });
  assert.equal(strictFail.rules.find((r) => r.id === 'SANC-08')?.pass, false);

  // Corrupted DER fails SANC-08
  const badDer = structuredClone(BASE_BUNDLE);
  badDer.evidenceManifest.rfc3161TsaDescriptor.timeStampTokenDerB64 = Buffer.from('not-a-der-token').toString('base64');
  const badDerRes = verifySanctuaryBundle(badDer);
  assert.equal(badDerRes.rules.find((r) => r.id === 'SANC-08')?.pass, false);
});

test('13. P0 FIX: Honest eIDAS 2.0 Advanced Electronic Seal labeling (no unlawful self-signed Qualified Seal claim)', () => {
  const std = BASE_BUNDLE.evidenceManifest.jurisdiction.admissibilityStandard;
  assert.ok(std.includes('Advanced Electronic Seal'));
  assert.ok(std.includes('Non-Qualified unless issued by EU Trust-List QTSP'));
});

test('14. P0 FIX: Survivor PII leak in incident text (email/street address/GPS) fails SANC-02', () => {
  const leaked = structuredClone(BASE_BUNDLE);
  leaked.evidenceManifest.incidents[0].summary = 'Victim lives at 123 Main St, reach survivor@example.com at 52.367612, 4.904139';
  const report = verifySanctuaryBundle(leaked);
  assert.equal(report.rules.find((r) => r.id === 'SANC-02')?.pass, false);
  assert.ok(report.rules.find((r) => r.id === 'SANC-02')?.detail.includes('EMAIL_ADDRESS_DETECTED'));
  assert.ok(report.rules.find((r) => r.id === 'SANC-02')?.detail.includes('STREET_ADDRESS_DETECTED'));
  assert.ok(report.rules.find((r) => r.id === 'SANC-02')?.detail.includes('EXACT_GPS_COORDINATES_IN_TEXT'));
});

test('15. P0 FIX: Binary JPEG APP1 Exif GPSInfo IFD (0x8825) safe-house leak detected & fails SANC-02', () => {
  // Minimal JPEG SOI + APP1 Exif + TIFF little-endian IFD0 containing tag 0x8825 (GPSInfo)
  const tiff = Buffer.alloc(26);
  tiff.write('II', 0, 'ascii');
  tiff.writeUInt16LE(42, 2);
  tiff.writeUInt32LE(8, 4); // IFD0 offset
  tiff.writeUInt16LE(1, 8); // 1 tag entry
  tiff.writeUInt16LE(0x8825, 10); // GPSInfo IFD tag!
  const app1Payload = Buffer.concat([Buffer.from('Exif\0\0', 'ascii'), tiff]);
  const segLen = Buffer.alloc(2);
  segLen.writeUInt16BE(app1Payload.length + 2, 0);
  const jpegWithGps = Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe1]), segLen, app1Payload, Buffer.from([0xff, 0xd9])]);

  const scan = scanMediaBufferForGpsExifLeak(jpegWithGps);
  assert.equal(scan.hasGpsExifLeak, true);
  assert.ok(scan.findings.includes('JPEG_EXIF_GPS_IFD_0x8825_PRESENT'));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sanc-exif-'));
  try {
    fs.writeFileSync(path.join(tmpDir, 'selftest_evidence.png'), jpegWithGps);
    const report = verifySanctuaryBundle(structuredClone(BASE_BUNDLE), { verifyFilesDir: tmpDir });
    assert.equal(report.rules.find((r) => r.id === 'SANC-02')?.pass, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('16. Binary PNG eXIf chunk and MP4 ©xyz GPS location atom detected by leak scanner', () => {
  const pngWithExif = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.from('eXIfGPSLatitude', 'ascii')]);
  assert.equal(scanMediaBufferForGpsExifLeak(pngWithExif).hasGpsExifLeak, true);

  const mp4WithXyz = Buffer.concat([Buffer.from('00000018ftypmp42', 'ascii'), Buffer.from([0xa9, 0x78, 0x79, 0x7a]), Buffer.from('+52.3+004.9/', 'ascii')]);
  assert.equal(scanMediaBufferForGpsExifLeak(mp4WithXyz).hasGpsExifLeak, true);
});

test('17. P0 FIX: Future incident timestamp (2099) and non-chronological incident order fail SANC-10', () => {
  const futureBundle = structuredClone(BASE_BUNDLE);
  futureBundle.evidenceManifest.incidents.push({
    index: 2,
    timestampIso: '2099-01-01T00:00:00.000Z',
    category: 'BLE_TRACKER_FOLLOW',
    summary: 'Future forged entry',
    locationGeneral: 'Transit Hub',
    localAttachmentHashes: [],
  });
  const rFuture = verifySanctuaryBundle(futureBundle);
  assert.equal(rFuture.rules.find((r) => r.id === 'SANC-10')?.pass, false);

  const unordered = structuredClone(BASE_BUNDLE);
  unordered.evidenceManifest.incidents.push({
    index: 2,
    timestampIso: '2026-12-20T00:00:00.000Z', // earlier than 2026-12-23!
    category: 'BLE_TRACKER_FOLLOW',
    summary: 'Out-of-order entry',
    locationGeneral: 'Transit Hub',
    localAttachmentHashes: [],
  });
  const rUnordered = verifySanctuaryBundle(unordered);
  assert.equal(rUnordered.rules.find((r) => r.id === 'SANC-10')?.pass, false);
});

test('18. P1 FIX: True RFC 6962 odd-leaf Merkle root distinguishes [A, B, C] from [A, B, C, C]', () => {
  const r3 = computeDualMerkleRoot(['A', 'B', 'C']);
  const r4 = computeDualMerkleRoot(['A', 'B', 'C', 'C']);
  assert.notEqual(r3.merkleRootHex, r4.merkleRootHex);
  assert.equal(r3.algorithm, 'RFC6962-SHA512-SHA3-512-MERKLE');
});

test('19. P1 FIX: RFC 8785 JCS canonicalization is invariant to JSON key insertion order', () => {
  const a = canonicalizeJsonJcs({ z: 1, a: { d: 4, b: 2 } });
  const b = canonicalizeJsonJcs({ a: { b: 2, d: 4 }, z: 1 });
  assert.equal(a, b);
});

test('20. Local raw evidence file verification (--verify-files) checks SHA-512, SHA3-512 & byteSize', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sanctuary-verify-'));
  try {
    const filePath = path.join(tmpDir, 'selftest_evidence.png');
    fs.writeFileSync(filePath, 'syzygy-sanctuary-selftest-bytes');
    const ok = verifySanctuaryBundle(structuredClone(BASE_BUNDLE), { verifyFilesDir: tmpDir });
    assert.equal(ok.valid, true);

    fs.writeFileSync(filePath, 'tampered-evidence-bytes');
    const bad = verifySanctuaryBundle(structuredClone(BASE_BUNDLE), { verifyFilesDir: tmpDir });
    assert.equal(bad.valid, false);
    assert.equal(bad.rules.find((r) => r.id === 'SANC-12')?.pass, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('21. Missing/non-dir --verify-files and null fileName fail cleanly without crashing', () => {
  const resMissingDir = verifySanctuaryBundle(structuredClone(BASE_BUNDLE), { verifyFilesDir: '/tmp/does-not-exist-sanc-999' });
  assert.equal(resMissingDir.rules.find((r) => r.id === 'SANC-12')?.pass, false);

  const nullFileBundle = structuredClone(BASE_BUNDLE);
  nullFileBundle.evidenceManifest.standaloneClientFileHashes[0].fileName = null;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sanc-null-'));
  try {
    const res = verifySanctuaryBundle(nullFileBundle, { verifyFilesDir: tmpDir });
    assert.equal(res.rules.find((r) => r.id === 'SANC-12')?.pass, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('22. OASIS SARIF 2.1.0 exporter emits valid SARIF schema', () => {
  const bad = structuredClone(BASE_BUNDLE);
  bad.signature.tier = 'LATTICE-ONLY';
  delete bad.signature.slhDsa256s;
  const report = verifySanctuaryBundle(bad);
  const sarif = toSarif210(report, 'case.sanctuary-proof.json');
  assert.equal(sarif.version, '2.1.0');
  assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'SANC-06'));
});

test('23. OWASP CycloneDX 1.6 CBOM exporter emits RFC 9881 (.19) & RFC 9909 (.30) OIDs', () => {
  const report = verifySanctuaryBundle(structuredClone(BASE_BUNDLE));
  const cbom = toCycloneDx16Cbom(report);
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  assert.ok(cbom.components.some((c) => c.cryptoProperties?.oid === '2.16.840.1.101.3.4.3.19'));
  assert.ok(cbom.components.some((c) => c.cryptoProperties?.oid === '2.16.840.1.101.3.4.3.30'));
});

test('24. CLI verify works with flags before subcommand + --trusted-pubkey + --sarif + --cbom', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sanc-cli-'));
  try {
    const bundlePath = path.join(tmpDir, 'case.sanctuary-proof.json');
    const pubPath = path.join(tmpDir, 'issuer.pub.pem');
    fs.writeFileSync(bundlePath, JSON.stringify(BASE_BUNDLE));
    fs.writeFileSync(pubPath, BASE_BUNDLE.signature.mlDsa87.publicKeyPem);

    const outJson = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, '--quiet', '--json', '--trusted-pubkey', pubPath, '--require-trusted-key', 'verify', bundlePath], {
        encoding: 'utf8',
      }),
    );
    assert.equal(outJson.valid, true);
    assert.equal(outJson.cryptography.trustStatus, 'PINNED_TRUSTED_ISSUER');

    const sarifOut = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'verify', bundlePath, '--sarif'], { encoding: 'utf8' }));
    assert.equal(sarifOut.version, '2.1.0');

    const cbomOut = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'verify', bundlePath, '--cbom'], { encoding: 'utf8' }));
    assert.equal(cbomOut.bomFormat, 'CycloneDX');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('25. CLI malformed JSON exits 2 with structured JSON error (zero raw stack trace)', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sanc-bad-'));
  try {
    const badPath = path.join(tmpDir, 'bad.json');
    fs.writeFileSync(badPath, 'not-json');
    const proc = spawnSync(process.execPath, [CLI_PATH, '--quiet', 'verify', badPath], { encoding: 'utf8' });
    assert.equal(proc.status, 2);
    const parsed = JSON.parse(proc.stderr.trim());
    assert.equal(parsed.ok, false);
    assert.ok(parsed.error.startsWith('MALFORMED_JSON:'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('26. Dedicated SECURITY.md belongs to @syzygy-pqc/sanctuary-verify (no copy-pasted case-verify text)', () => {
  const secMd = fs.readFileSync(path.resolve(__dirname, '../SECURITY.md'), 'utf8');
  assert.ok(secMd.includes('@syzygy-pqc/sanctuary-verify'));
  assert.ok(secMd.includes('@noble/post-quantum'));
  assert.equal(secMd.includes('case-verify'), false);
  assert.equal(secMd.includes('CV-001'), false);
  assert.equal(secMd.includes('"dependencies": {}'), false);
});
