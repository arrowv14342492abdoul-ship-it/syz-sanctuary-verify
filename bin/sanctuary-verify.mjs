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
  const __syzJson = __syzArgv.includes('--json') || __syzArgv.includes('--sarif') || __syzArgv.includes('--cbom') || __syzArgv.some((a) => a.startsWith('--format=json') || a.startsWith('--format=sarif') || a.startsWith('--format=cbom'));
  const __syzQuiet = __syzArgv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';
  const __syzLic = __syzResolveLic(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = __syzVerifyLic(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = __syzFmtBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}\n`);
  }
  process.on('exit', (code) => {
    try {
      __syzEmitCta({ pkgSlug: 'sanctuary-verify', starterSkuId: 'syzygy-sanctuary-shelter-annual', cliffSlug: 'sanctuary-court-admissibility', quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === 'number' ? code : 0 });
    } catch {}
  });
} catch {}
/* END_SYZYGY_W87_LICENSE_PLG_HOOK */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * `@syzygy-pqc/sanctuary-verify` v1.1.0 CLI — Offline Dual-PQC Courtroom Evidence Verifier
 */

import fs from 'node:fs';
import process from 'node:process';
import {
  PACKAGE_VERSION,
  generateSelfTestBundle,
  hashLocalFileSha512,
  toCycloneDx16Cbom,
  toSarif210,
  verifySanctuaryBundle,
} from '../src/index.mjs';

const VALUE_FLAGS = new Set([
  '--verify-files',
  '--trusted-pubkey',
  '--trusted-slh-pubkey',
  '--format',
  '--license',
  '--crl',
]);
const BOOL_FLAGS = new Set([
  '-h',
  '--help',
  '-v',
  '--version',
  '--json',
  '--sarif',
  '--cbom',
  '--quiet',
  '--require-trusted-key',
  '--require-rfc3161-token',
]);

function parseCliArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token.startsWith('--') && token.includes('=')) {
      const eq = token.indexOf('=');
      flags[token.slice(0, eq)] = token.slice(eq + 1);
      continue;
    }
    if (VALUE_FLAGS.has(token)) {
      flags[token] = argv[i + 1] ?? '';
      i += 1;
      continue;
    }
    if (BOOL_FLAGS.has(token)) {
      flags[token] = true;
      continue;
    }
    positionals.push(token);
  }
  return { positionals, flags };
}

function resolveOutputFormat(flags) {
  if (flags['--sarif']) return 'sarif';
  if (flags['--cbom']) return 'cbom';
  if (flags['--json']) return 'json';
  const fmt = String(flags['--format'] || 'text').trim().toLowerCase();
  return ['text', 'json', 'sarif', 'cbom'].includes(fmt) ? fmt : 'text';
}

function printHelp() {
  console.log(`@syzygy-pqc/sanctuary-verify v${PACKAGE_VERSION} (Apache-2.0 · Offline Courtroom Evidence Verifier · 1 runtime dep: @noble/post-quantum)
  Zero network calls. Verifies SYZ-SANCTUARY-OS Dual-PQC (FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-256s) bundles.

Usage:
  sanctuary-verify verify <file.sanctuary-proof.json> [options]
  sanctuary-verify hash <local-evidence-file>
  sanctuary-verify selftest [--json|--sarif|--cbom]
  sanctuary-verify --version

Options (accepted before or after subcommand):
  --trusted-pubkey <ml.pub.pem>      Pin trusted FIPS 204 ML-DSA-87 issuer SPKI PEM (recommended for court use)
  --trusted-slh-pubkey <slh.pub.pem> Pin trusted FIPS 205 SLH-DSA-256s issuer SPKI PEM
  --require-trusted-key              Fail closed unless --trusted-pubkey is supplied & matched
  --require-rfc3161-token            Require real ASN.1 DER RFC 3161 TimeStampToken (reject unsigned descriptors)
  --verify-files <dir>               Cross-check local raw media SHA-512/SHA3-512/size + scan for GPS EXIF leaks
  --format <text|json|sarif|cbom>    Output format (aliases: --json, --sarif, --cbom)
  --license <path|b64>               Optional offline .syzygy-lic.json license
  --crl <path>                       Optional offline signed revocation list
  --quiet                            Suppress non-essential stderr output
`);
}

function main() {
  const { positionals, flags } = parseCliArgs(process.argv.slice(2));
  if (flags['-v'] || flags['--version']) {
    console.log(PACKAGE_VERSION);
    process.exit(0);
  }
  const cmd = positionals[0];
  if (!cmd || flags['-h'] || flags['--help'] || cmd === 'help') {
    printHelp();
    process.exit(0);
  }

  const format = resolveOutputFormat(flags);

  try {
    if (cmd === 'selftest') {
      const bundle = generateSelfTestBundle();
      const res = verifySanctuaryBundle(bundle, {
        trustedMlDsaPubKeyPem: bundle.signature.mlDsa87.publicKeyPem,
        trustedSlhDsaPubKeyPem: bundle.signature.slhDsa256s.publicKeyPem,
        requireTrustedKey: true,
        requireRfc3161Token: true,
      });
      const tampered = structuredClone(bundle);
      tampered.canonicalPayload = `${tampered.canonicalPayload} TAMPERED`;
      const tamperedRes = verifySanctuaryBundle(tampered, {
        trustedMlDsaPubKeyPem: bundle.signature.mlDsa87.publicKeyPem,
      });

      if (format === 'sarif') {
        console.log(JSON.stringify(toSarif210(res, 'selftest.sanctuary-proof.json'), null, 2));
      } else if (format === 'cbom') {
        console.log(JSON.stringify(toCycloneDx16Cbom(res), null, 2));
      } else if (format === 'json') {
        console.log(JSON.stringify({ ok: res.valid && !tamperedRes.valid, report: res, tamperRejected: !tamperedRes.valid }, null, 2));
      } else if (res.valid && !tamperedRes.valid) {
        console.log(`[PASS] @syzygy-pqc/sanctuary-verify v${PACKAGE_VERSION} offline Dual-PQC selftest PASSED (${res.summary.passed}/${res.summary.total} rules, tamper rejected).`);
      } else {
        console.error('[FAIL] Selftest failed:', JSON.stringify({ res, tamperedRes }, null, 2));
        process.exit(2);
      }
      process.exit(res.valid && !tamperedRes.valid ? 0 : 2);
    }

    if (cmd === 'hash') {
      const filePath = positionals[1];
      if (!filePath || !fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
        console.error(JSON.stringify({ ok: false, error: 'FILE_NOT_FOUND_FOR_HASH', filePath: filePath || null }));
        process.exit(2);
      }
      console.log(JSON.stringify(hashLocalFileSha512(filePath), null, 2));
      process.exit(0);
    }

    if (cmd === 'verify') {
      const bundlePath = positionals[1];
      if (!bundlePath || !fs.existsSync(bundlePath) || !fs.statSync(bundlePath).isFile()) {
        console.error(JSON.stringify({ ok: false, error: 'BUNDLE_FILE_NOT_FOUND', bundlePath: bundlePath || null }));
        process.exit(2);
      }
      let raw;
      try {
        raw = JSON.parse(fs.readFileSync(bundlePath, 'utf8'));
      } catch (parseErr) {
        console.error(JSON.stringify({ ok: false, error: `MALFORMED_JSON:${parseErr instanceof Error ? parseErr.message : String(parseErr)}` }));
        process.exit(2);
      }

      const verifyOpts = {
        verifyFilesDir: flags['--verify-files'] || undefined,
        trustedMlDsaPubKeyPem: flags['--trusted-pubkey'] ? fs.readFileSync(String(flags['--trusted-pubkey']), 'utf8') : undefined,
        trustedSlhDsaPubKeyPem: flags['--trusted-slh-pubkey'] ? fs.readFileSync(String(flags['--trusted-slh-pubkey']), 'utf8') : undefined,
        requireTrustedKey: Boolean(flags['--require-trusted-key']),
        requireRfc3161Token: Boolean(flags['--require-rfc3161-token']),
      };

      const report = verifySanctuaryBundle(raw, verifyOpts);
      if (format === 'sarif') {
        console.log(JSON.stringify(toSarif210(report, bundlePath), null, 2));
      } else if (format === 'cbom') {
        console.log(JSON.stringify(toCycloneDx16Cbom(report), null, 2));
      } else if (format === 'json') {
        console.log(JSON.stringify(report, null, 2));
      } else {
        console.log(`\nSYZYGY SANCTUARY-VERIFY v${PACKAGE_VERSION} — Offline Courtroom Evidence Audit`);
        console.log(`Bundle ID : ${report.bundleId || 'UNKNOWN'}`);
        console.log(`Verdict   : ${report.valid ? 'VALID (CRYPTOGRAPHICALLY INTACT)' : 'INVALID / TAMPERED'}`);
        console.log(`Trust     : ${report.cryptography.trustStatus} | TSA: ${report.cryptography.tsaStatus}`);
        console.log(`Score     : ${report.summary.passed}/${report.summary.total} evidentiary rules passed\n`);
        for (const r of report.rules) {
          console.log(`  [${r.pass ? 'PASS' : 'FAIL'}] ${r.id} ${r.title} (${r.citation})`);
          console.log(`         ${r.detail}`);
        }
        if (report.warnings.length > 0) {
          console.log('\nWarnings:');
          for (const w of report.warnings) console.log(`  [WARN] ${w}`);
        }
        console.log('');
      }
      process.exit(report.valid ? 0 : 2);
    }

    console.error(JSON.stringify({ ok: false, error: `UNKNOWN_COMMAND:${cmd}` }));
    process.exit(2);
  } catch (err) {
    console.error(JSON.stringify({ ok: false, error: err instanceof Error ? err.message : String(err) }));
    process.exit(2);
  }
}

main();
