import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  generateSelfTestBundle,
  verifySanctuaryBundle,
} from '../src/index.mjs';

test('Offline Dual-PQC (ML-DSA-87 + SLH-DSA-SHAKE-256s) bundle passes all 12 evidentiary rules', () => {
  const bundle = generateSelfTestBundle();
  const report = verifySanctuaryBundle(bundle);
  assert.equal(report.valid, true);
  assert.equal(report.summary.passed, 12);
  assert.equal(report.summary.failed, 0);
  assert.equal(report.cryptography.mlDsa87Valid, true);
  assert.equal(report.cryptography.slhDsa256sValid, true);
  assert.equal(report.cryptography.dualHashValid, true);
  assert.equal(report.cryptography.merkleRootValid, true);
});

test('1-byte payload tamper fails digest, ML-DSA-87, SLH-DSA-256s & canonical binding', () => {
  const bundle = generateSelfTestBundle();
  bundle.canonicalPayload = `${bundle.canonicalPayload} `;
  const report = verifySanctuaryBundle(bundle);
  assert.equal(report.valid, false);
  assert.equal(report.cryptography.mlDsa87Valid, false);
  assert.equal(report.cryptography.slhDsa256sValid, false);
  assert.equal(report.cryptography.dualHashValid, false);
});

test('1-bit ML-DSA-87 signature flip is rejected offline', () => {
  const bundle = generateSelfTestBundle();
  const sigHex = bundle.signature.mlDsa87.signatureHex;
  const flipped = (sigHex[0] === '0' ? '1' : '0') + sigHex.slice(1);
  bundle.signature.mlDsa87.signatureHex = flipped;
  const report = verifySanctuaryBundle(bundle);
  assert.equal(report.valid, false);
  assert.equal(report.cryptography.mlDsa87Valid, false);
});

test('Local raw evidence file SHA-512 verification (--verify-files) passes on exact file and fails on altered file', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sanctuary-verify-'));
  try {
    const bundle = generateSelfTestBundle();
    const filePath = path.join(tmpDir, 'selftest_evidence.png');
    fs.writeFileSync(filePath, 'syzygy-sanctuary-selftest-bytes');
    const ok = verifySanctuaryBundle(bundle, { verifyFilesDir: tmpDir });
    assert.equal(ok.valid, true);

    fs.writeFileSync(filePath, 'tampered-evidence-bytes');
    const bad = verifySanctuaryBundle(bundle, { verifyFilesDir: tmpDir });
    assert.equal(bad.valid, false);
    assert.equal(bad.rules.find((r) => r.id === 'SANC-12')?.pass, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
