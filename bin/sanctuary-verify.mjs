#!/usr/bin/env node
/* SYZYGY_W87_LICENSE_PLG_HOOK */
import {
  resolveSyzygyLicense as __syzResolveLic,
  verifySyzygyLicenseOffline as __syzVerifyLic,
  formatCiAttestationBadge as __syzFmtBadge,
  emitProUpgradeCta as __syzEmitCta,
} from './_syzygyLicenseClient.mjs';
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'sanctuary-verify', starterSkuId: 'syzygy-sanctuary-shelter-annual', cliffSlug: 'cnsa2-cra-nis2-jan1', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/sanctuary-verify CLI
 * Usage:
 *   sanctuary-verify verify <bundle.sanctuary-proof.json> [--verify-files <dir>] [--json]
 *   sanctuary-verify hash <file>
 *   sanctuary-verify selftest
 */

import fs from 'node:fs';
import {
  PACKAGE_VERSION,
  generateSelfTestBundle,
  hashLocalFileSha512,
  verifySanctuaryBundle,
} from '../src/index.mjs';

function printHelp() {
  console.log(`@syzygy-pqc/sanctuary-verify v${PACKAGE_VERSION} (Apache-2.0 · Offline Courtroom Evidence Verifier)
  Zero network calls. Verifies SYZ-SANCTUARY-OS Dual-PQC (FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-256s) bundles.

Usage:
  sanctuary-verify verify <file.sanctuary-proof.json> [--verify-files <dir>] [--json]
  sanctuary-verify hash <local-evidence-file>
  sanctuary-verify selftest
  sanctuary-verify --version
`);
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    printHelp();
    process.exit(0);
  }
  if (args.includes('-v') || args.includes('--version')) {
    console.log(PACKAGE_VERSION);
    process.exit(0);
  }

  const cmd = args[0];

  if (cmd === 'selftest') {
    const bundle = generateSelfTestBundle();
    const res = verifySanctuaryBundle(bundle);
    const tampered = structuredClone(bundle);
    tampered.canonicalPayload = `${tampered.canonicalPayload} TAMPERED`;
    const tamperedRes = verifySanctuaryBundle(tampered);

    if (res.valid && !tamperedRes.valid) {
      console.log(`[PASS] @syzygy-pqc/sanctuary-verify v${PACKAGE_VERSION} offline Dual-PQC selftest PASSED (${res.summary.passed}/${res.summary.total} rules, tamper rejected).`);
      process.exit(0);
    }
    console.error('[FAIL] Selftest failed:', JSON.stringify({ res, tamperedRes }, null, 2));
    process.exit(1);
  }

  if (cmd === 'hash') {
    const filePath = args[1];
    if (!filePath || !fs.existsSync(filePath)) {
      console.error('Error: supply an existing file path to hash.');
      process.exit(2);
    }
    console.log(JSON.stringify(hashLocalFileSha512(filePath), null, 2));
    process.exit(0);
  }

  if (cmd === 'verify') {
    const bundlePath = args[1];
    if (!bundlePath || !fs.existsSync(bundlePath)) {
      console.error(`Error: bundle file not found: ${bundlePath || '(missing)'}`);
      process.exit(2);
    }
    const jsonFlag = args.includes('--json');
    const vfIdx = args.indexOf('--verify-files');
    const verifyFilesDir = vfIdx >= 0 ? args[vfIdx + 1] : undefined;
    const raw = JSON.parse(fs.readFileSync(bundlePath, 'utf8'));
    const report = verifySanctuaryBundle(raw, { verifyFilesDir });
    if (jsonFlag) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`\nSYZYGY SANCTUARY-VERIFY v${PACKAGE_VERSION} — Offline Courtroom Evidence Audit`);
      console.log(`Bundle ID : ${report.bundleId || 'UNKNOWN'}`);
      console.log(`Verdict   : ${report.valid ? 'VALID (CRYPTOGRAPHICALLY INTACT)' : 'INVALID / TAMPERED'}`);
      console.log(`Score     : ${report.summary.passed}/${report.summary.total} evidentiary rules passed\n`);
      for (const r of report.rules) {
        console.log(`  [${r.pass ? 'PASS' : 'FAIL'}] ${r.id} ${r.title} (${r.citation})`);
        console.log(`         ${r.detail}`);
      }
      console.log('');
    }
    process.exit(report.valid ? 0 : 1);
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(2);
}

main();
