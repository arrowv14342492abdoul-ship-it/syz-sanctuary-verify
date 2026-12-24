/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/sanctuary-verify — Offline Dual-PQC Courtroom Evidence Verifier
 *
 * Verifies SYZ-SANCTUARY-OS `.sanctuary-proof.json` evidence bundles 100% offline:
 *  - Recomputes domain-separated Dual-Family digests (`SHA-512 || SHA3-512`)
 *  - Recomputes the canonical Dual-Hash Merkle root over incidents + local file digests
 *  - Verifies FIPS 204 `ML-DSA-87` and FIPS 205 `SLH-DSA-SHAKE-256s` / `SLH-DSA-SHA2-256s`
 *    signatures purely offline via `@noble/post-quantum` (extracting raw public keys from SPKI PEM)
 *  - Optionally verifies local raw media files against sealed SHA-512 digests (zero uploads)
 *  - Runs 12 deterministic evidentiary rules aligned with EU Directive 2024/1385, eIDAS 2.0 & US FRE 902(14)
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s, slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';

export const PACKAGE_VERSION = '1.0.0';
export const EVIDENCE_LEAF_DOMAIN = 'SANCTUARY-LEX-LEAF-V1';
export const EVIDENCE_NODE_DOMAIN = 'SANCTUARY-LEX-NODE-V1';

export function dualHashV2(input, domain) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(String(input), 'utf8');
  const sha512Hex = crypto
    .createHash('sha512')
    .update(Buffer.from(`SYZYGY-V2-SHA2:${domain}:`, 'utf8'))
    .update(buf)
    .digest('hex');
  const sha3_512Hex = crypto
    .createHash('sha3-512')
    .update(Buffer.from(`SYZYGY-V2-SHA3:${domain}:`, 'utf8'))
    .update(buf)
    .digest('hex');
  return {
    algorithm: 'SHA-512||SHA3-512',
    domain,
    sha512Hex,
    sha3_512Hex,
    combinedHex: `${sha512Hex}${sha3_512Hex}`,
  };
}

export function computeDualMerkleRoot(canonicalLeaves) {
  const effectiveLeaves = canonicalLeaves.length > 0 ? canonicalLeaves : ['SANCTUARY-EMPTY-TIMELINE'];
  const leafDigestsHex = effectiveLeaves.map(
    (leaf) => dualHashV2(leaf, EVIDENCE_LEAF_DOMAIN).combinedHex,
  );
  let level = [...leafDigestsHex];
  while (level.length > 1) {
    const nextLevel = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] ?? level[i];
      nextLevel.push(dualHashV2(`${left}|${right}`, EVIDENCE_NODE_DOMAIN).combinedHex);
    }
    level = nextLevel;
  }
  const merkleRootHex = level[0];
  return {
    algorithm: 'SHA-512||SHA3-512-MERKLE',
    leafDomain: EVIDENCE_LEAF_DOMAIN,
    nodeDomain: EVIDENCE_NODE_DOMAIN,
    leafCount: effectiveLeaves.length,
    leafDigestsHex,
    merkleRootHex,
    merkleRootSha512Hex: merkleRootHex.slice(0, 128),
    merkleRootSha3_512Hex: merkleRootHex.slice(128, 256),
  };
}

export function pemToDer(pem) {
  const b64 = String(pem || '')
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, '')
    .replace(/-----END [A-Z0-9 ]+-----/g, '')
    .replace(/\s+/g, '');
  return Buffer.from(b64, 'base64');
}

/**
 * Extracts raw public key bytes from an X.509 SubjectPublicKeyInfo (SPKI) BIT STRING.
 * Works cleanly for FIPS 204 ML-DSA-87 (2,592 bytes) and FIPS 205 SLH-DSA-256s (64 bytes).
 */
export function extractRawPublicKeyFromSpkiPem(pem, expectedBytes) {
  const der = pemToDer(pem);
  if (der.length < expectedBytes) {
    throw new Error(`SPKI DER too short (${der.length} B < expected ${expectedBytes} B)`);
  }
  return new Uint8Array(der.subarray(der.length - expectedBytes));
}

export function buildDualSigTranscript(payloadBuf, dualDigest, kid, artifactClass, tier) {
  return Buffer.concat([
    Buffer.from(`SYZYGY-DUAL-PQC-V2|${tier}|${kid}|${artifactClass}|${dualDigest.combinedHex}|`, 'utf8'),
    payloadBuf,
  ]);
}

function timingSafeHexEq(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || a.length === 0) {
    return false;
  }
  try {
    return crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
  } catch {
    return false;
  }
}

export function hashLocalFileSha512(filePath) {
  const bytes = fs.readFileSync(filePath);
  return {
    fileName: path.basename(filePath),
    byteSize: bytes.length,
    sha512Hex: crypto.createHash('sha512').update(bytes).digest('hex'),
    sha3_512Hex: crypto.createHash('sha3-512').update(bytes).digest('hex'),
  };
}

/**
 * Verifies a `.sanctuary-proof.json` evidence bundle 100% offline with 12 deterministic evidentiary rules.
 */
export function verifySanctuaryBundle(bundle, options = {}) {
  const rules = [];
  const addRule = (id, title, pass, detail, citation) => {
    rules.push({ id, title, pass: Boolean(pass), detail, citation });
  };

  if (!bundle || typeof bundle !== 'object') {
    return {
      valid: false,
      bundleId: null,
      verifierVersion: PACKAGE_VERSION,
      summary: { passed: 0, failed: 1, total: 1 },
      rules: [{ id: 'SANC-01', title: 'Valid JSON Bundle Structure', pass: false, detail: 'Bundle is null or not an object', citation: 'FRE 902(14)' }],
    };
  }

  const manifest = bundle.evidenceManifest;
  const sig = bundle.signature;
  const canonicalPayload =
    typeof bundle.canonicalPayload === 'string' && bundle.canonicalPayload.length > 0
      ? bundle.canonicalPayload
      : manifest
      ? JSON.stringify(manifest)
      : '';

  // Rule 1: Schema & Canonical Binding
  const schemaOk =
    bundle.schema === 'syz.sanctuary.evidence-bundle.v1' &&
    manifest?.schema === 'syz.sanctuary.evidence-manifest.v1' &&
    typeof canonicalPayload === 'string' &&
    canonicalPayload === JSON.stringify(manifest);
  addRule(
    'SANC-01',
    'Canonical Manifest Serialization Binding',
    schemaOk,
    schemaOk ? 'canonicalPayload matches JSON.stringify(evidenceManifest) byte-for-byte' : 'Manifest schema mismatch or canonicalPayload drift detected',
    'FRE 902(14) / eIDAS 2.0 Art. 41',
  );

  // Rule 2: Zero-PII & Zero Raw Media Upload Guarantee
  const zeroPiiOk = manifest?.zeroPiiServerGuarantee === true && manifest?.rawMediaUploadedBytes === 0;
  addRule(
    'SANC-02',
    'Zero-PII & Local-Only Media Custody Guarantee',
    zeroPiiOk,
    zeroPiiOk ? 'rawMediaUploadedBytes=0; survivor retains exclusive custody of raw photos/audio' : 'Zero-PII custody flags missing or non-zero media upload',
    'GDPR Art. 25 / EU Directive 2024/1385',
  );

  // Rule 3: Dual-Family SHA-512 || SHA3-512 Payload Digest
  const artifactClass = sig?.artifactClass || 'SANCTUARY-COURT-EVIDENCE';
  const expectedDomain = `DUAL-SIG-V2:${artifactClass}`;
  const recomputedDigest = dualHashV2(canonicalPayload, expectedDomain);
  const digestOk =
    Boolean(sig?.dualDigest) &&
    sig.dualDigest.algorithm === 'SHA-512||SHA3-512' &&
    timingSafeHexEq(sig.dualDigest.sha512Hex, recomputedDigest.sha512Hex) &&
    timingSafeHexEq(sig.dualDigest.sha3_512Hex, recomputedDigest.sha3_512Hex) &&
    timingSafeHexEq(sig.dualDigest.combinedHex, recomputedDigest.combinedHex);
  addRule(
    'SANC-03',
    'Dual-Family SHA-512 || SHA3-512 Digest Integrity',
    digestOk,
    digestOk ? `Verified 1024-bit combined digest (${recomputedDigest.sha512Hex.slice(0, 16)}...)` : 'Payload digest mismatch — bundle content was modified after sealing',
    'NIST FIPS 180-4 & FIPS 202',
  );

  // Rule 4: Merkle Root Recomputation Over Incidents & Local File Hashes
  const incidents = Array.isArray(manifest?.incidents) ? manifest.incidents : [];
  const standaloneFiles = Array.isArray(manifest?.standaloneClientFileHashes) ? manifest.standaloneClientFileHashes : [];
  const leaves = [...incidents.map((x) => JSON.stringify(x)), ...standaloneFiles.map((x) => JSON.stringify(x))];
  const recomputedMerkle = computeDualMerkleRoot(leaves);
  const merkleOk =
    Boolean(manifest?.merkleRoot?.merkleRootHex) &&
    timingSafeHexEq(manifest.merkleRoot.merkleRootHex, recomputedMerkle.merkleRootHex) &&
    Number(manifest.merkleRoot.leafCount) === recomputedMerkle.leafCount;
  addRule(
    'SANC-04',
    'Dual-Hash Incident & Media Merkle Root Recomputation',
    merkleOk,
    merkleOk ? `Recomputed Merkle root over ${recomputedMerkle.leafCount} leaf entries matches sealed root` : 'Merkle root mismatch against incidents/file hashes',
    'ISO/IEC 27037 / RFC 6962',
  );

  // Rule 5: FIPS 204 ML-DSA-87 Cryptographic Signature Verification (Offline)
  let mlDsaOk = false;
  let mlDsaDetail = 'Missing ML-DSA-87 signature or SPKI public key';
  try {
    if (sig?.mlDsa87?.publicKeyPem && sig?.mlDsa87?.signatureHex) {
      const pubBytes = extractRawPublicKeyFromSpkiPem(sig.mlDsa87.publicKeyPem, 2592);
      const sigBytes = new Uint8Array(Buffer.from(sig.mlDsa87.signatureHex, 'hex'));
      const transcript = buildDualSigTranscript(
        Buffer.from(canonicalPayload, 'utf8'),
        recomputedDigest,
        sig.kid,
        artifactClass,
        sig.tier,
      );
      mlDsaOk = ml_dsa87.verify(sigBytes, new Uint8Array(transcript), pubBytes);
      mlDsaDetail = mlDsaOk
        ? `Valid FIPS 204 ML-DSA-87 signature (${sigBytes.length} B, kid=${sig.kid})`
        : 'ML-DSA-87 lattice signature verification FAILED';
    }
  } catch (err) {
    mlDsaDetail = `ML-DSA-87 verify error: ${err instanceof Error ? err.message : String(err)}`;
  }
  addRule('SANC-05', 'Offline FIPS 204 ML-DSA-87 Signature Verification', mlDsaOk, mlDsaDetail, 'NIST FIPS 204 (CNSA 2.0 Cat-5)');

  // Rule 6: FIPS 205 SLH-DSA-256s Stateless Hash-Based Signature Verification (Offline)
  let slhDsaOk = false;
  let slhDsaDetail = 'SLH-DSA-256s secondary signature not present';
  const expectsSlh = sig?.tier === 'DUAL-LATTICE+HASH-STATELESS' || Boolean(sig?.slhDsa256s);
  try {
    if (sig?.slhDsa256s?.publicKeyPem && sig?.slhDsa256s?.signatureHex) {
      const pubBytes = extractRawPublicKeyFromSpkiPem(sig.slhDsa256s.publicKeyPem, 64);
      const sigBytes = new Uint8Array(Buffer.from(sig.slhDsa256s.signatureHex, 'hex'));
      const transcript = buildDualSigTranscript(
        Buffer.from(canonicalPayload, 'utf8'),
        recomputedDigest,
        sig.kid,
        artifactClass,
        sig.tier,
      );
      const algName = String(sig.slhDsa256s.algorithm || '').toUpperCase();
      if (algName.includes('SHA2')) {
        slhDsaOk = slh_dsa_sha2_256s.verify(sigBytes, new Uint8Array(transcript), pubBytes);
      } else {
        slhDsaOk = slh_dsa_shake_256s.verify(sigBytes, new Uint8Array(transcript), pubBytes);
      }
      slhDsaDetail = slhDsaOk
        ? `Valid FIPS 205 ${sig.slhDsa256s.algorithm} stateless hash signature (${sigBytes.length} B)`
        : `FIPS 205 ${sig.slhDsa256s.algorithm} signature verification FAILED`;
    } else if (!expectsSlh) {
      slhDsaOk = true;
      slhDsaDetail = 'Single-tier ML-DSA-87 bundle (SLH-DSA optional)';
    }
  } catch (err) {
    slhDsaDetail = `SLH-DSA-256s verify error: ${err instanceof Error ? err.message : String(err)}`;
  }
  addRule('SANC-06', 'Offline FIPS 205 SLH-DSA-256s Stateless Signature Verification', slhDsaOk, slhDsaDetail, 'NIST FIPS 205 (Hash-Based Long-Term Court Retention)');

  // Rule 7: Key Fingerprint Consistency
  let fpOk = false;
  try {
    if (sig?.mlDsa87?.publicKeyPem && sig?.mlDsa87?.keyFingerprintSha512) {
      const fp = crypto.createHash('sha512').update(sig.mlDsa87.publicKeyPem, 'utf8').digest('hex');
      fpOk = timingSafeHexEq(fp, sig.mlDsa87.keyFingerprintSha512);
    }
  } catch {
    fpOk = false;
  }
  addRule('SANC-07', 'Embedded SPKI Public Key SHA-512 Fingerprint Match', fpOk, fpOk ? 'Embedded ML-DSA-87 SPKI PEM matches keyFingerprintSha512' : 'SPKI fingerprint mismatch', 'X.509 / RFC 5280');

  // Rule 8: RFC 3161 TSA Imprint Binding
  const tsaOk =
    Boolean(manifest?.rfc3161TsaDescriptor?.messageImprintHex) &&
    timingSafeHexEq(manifest.rfc3161TsaDescriptor.messageImprintHex, recomputedMerkle.merkleRootSha512Hex) &&
    manifest.rfc3161TsaDescriptor.hashAlgorithmOid === '2.16.840.1.101.3.4.2.3';
  addRule('SANC-08', 'RFC 3161 SHA-512 Timestamp Imprint Binding', tsaOk, tsaOk ? 'RFC 3161 messageImprintHex binds to Merkle SHA-512 root (OID 2.16.840.1.101.3.4.2.3)' : 'RFC 3161 imprint mismatch', 'RFC 3161 / eIDAS QTS');

  // Rule 9: Statutory Jurisdiction Citation Completeness
  const jurOk = Boolean(manifest?.jurisdiction?.legalCitation && manifest?.jurisdiction?.admissibilityStandard);
  addRule('SANC-09', 'Statutory Jurisdiction & Admissibility Metadata', jurOk, jurOk ? `${manifest.jurisdiction.region}: ${manifest.jurisdiction.legalCitation}` : 'Missing statutory jurisdiction block', 'EU Directive 2024/1385 / VAWA');

  // Rule 10: Chronological Timestamp Validity
  const tsOk =
    Boolean(manifest?.sealedAtIso && !Number.isNaN(Date.parse(manifest.sealedAtIso))) &&
    incidents.every((inc) => Boolean(inc.timestampIso && !Number.isNaN(Date.parse(inc.timestampIso))));
  addRule('SANC-10', 'ISO-8601 Evidentiary Timestamp Integrity', tsOk, tsOk ? `Sealed ${manifest?.sealedAtIso} with ${incidents.length} valid incident timestamps` : 'Malformed or missing ISO-8601 timestamp', 'ISO/IEC 21043-3');

  // Rule 11: Non-Empty Evidentiary Record
  const nonEmptyOk = incidents.length > 0 || standaloneFiles.length > 0;
  addRule('SANC-11', 'Non-Empty Evidentiary Record Check', nonEmptyOk, nonEmptyOk ? `${incidents.length} incidents, ${standaloneFiles.length} standalone local file hashes` : 'No incidents or file hashes found', 'FRE 901 / 902(14)');

  // Rule 12: Optional Local Media File Verification (--verify-files <dir>)
  let localFilesOk = true;
  let localFilesDetail = 'Skipped (no --verify-files directory supplied; bundle hashes verified intact)';
  if (options.verifyFilesDir) {
    const allSealedFiles = [
      ...standaloneFiles,
      ...incidents.flatMap((inc) => (Array.isArray(inc.localAttachmentHashes) ? inc.localAttachmentHashes : [])),
    ];
    let matched = 0;
    const mismatches = [];
    for (const f of allSealedFiles) {
      const candidate = path.join(options.verifyFilesDir, path.basename(f.fileName));
      if (!fs.existsSync(candidate)) {
        mismatches.push(`MISSING:${f.fileName}`);
        continue;
      }
      const actual = hashLocalFileSha512(candidate);
      if (!timingSafeHexEq(actual.sha512Hex, f.sha512Hex)) {
        mismatches.push(`HASH_MISMATCH:${f.fileName}`);
      } else {
        matched += 1;
      }
    }
    localFilesOk = mismatches.length === 0;
    localFilesDetail = localFilesOk
      ? `All ${matched}/${allSealedFiles.length} local raw evidence files matched sealed SHA-512 digests`
      : `Local media verification failures: ${mismatches.join(', ')}`;
  }
  addRule('SANC-12', 'Local Raw Media File SHA-512 Custody Match', localFilesOk, localFilesDetail, 'FRE 902(14) Chain of Custody');

  const passed = rules.filter((r) => r.pass).length;
  const failed = rules.length - passed;
  return {
    valid: failed === 0,
    bundleId: manifest?.bundleId || bundle.bundleId || null,
    verifierVersion: PACKAGE_VERSION,
    cryptography: {
      mlDsa87Valid: mlDsaOk,
      slhDsa256sValid: expectsSlh ? slhDsaOk : null,
      dualHashValid: digestOk,
      merkleRootValid: merkleOk,
      kid: sig?.kid || null,
    },
    summary: { passed, failed, total: rules.length },
    rules,
  };
}

/**
 * Generates a self-contained real Dual-PQC test bundle using @noble/post-quantum for offline CLI selftest.
 */
export function generateSelfTestBundle() {
  const mlKeys = ml_dsa87.keygen(crypto.randomBytes(32));
  const slhKeys = slh_dsa_shake_256s.keygen(crypto.randomBytes(96));
  const spkiMlHeader = Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex');
  const spkiSlhHeader = Buffer.from('3052300b060960864801650304031d034100', 'hex');
  const toPem = (buf) =>
    `-----BEGIN PUBLIC KEY-----\n${buf.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END PUBLIC KEY-----\n`;

  const mlPem = toPem(Buffer.concat([spkiMlHeader, Buffer.from(mlKeys.publicKey)]));
  const slhPem = toPem(Buffer.concat([spkiSlhHeader, Buffer.from(slhKeys.publicKey)]));

  const incidents = [
    {
      index: 1,
      timestampIso: '2026-12-23T12:00:00.000Z',
      category: 'BLE_TRACKER_FOLLOW',
      summary: 'Selftest chronological stalking incident entry sealed purely offline.',
      locationGeneral: 'Public Transit Hub',
      witnessInitials: 'J.D.',
      localAttachmentHashes: [],
    },
  ];
  const standaloneClientFileHashes = [
    {
      fileName: 'selftest_evidence.png',
      sha512Hex: crypto.createHash('sha512').update('syzygy-sanctuary-selftest-bytes').digest('hex'),
      byteSize: 31,
      hashedLocallyOnDevice: true,
    },
  ];
  const merkleTree = computeDualMerkleRoot([
    ...incidents.map((i) => JSON.stringify(i)),
    ...standaloneClientFileHashes.map((f) => JSON.stringify(f)),
  ]);
  const bundleId = `SANC-SELFTEST-${merkleTree.merkleRootSha512Hex.slice(0, 10).toUpperCase()}`;
  const evidenceManifest = {
    schema: 'syz.sanctuary.evidence-manifest.v1',
    bundleId,
    sealedAtIso: new Date().toISOString(),
    caseAlias: 'SELFTEST-CASE',
    zeroPiiServerGuarantee: true,
    rawMediaUploadedBytes: 0,
    jurisdiction: {
      id: 'nl_eu',
      region: 'Netherlands / EU',
      statuteTitle: 'Wetboek van Strafrecht Art. 285b / EU Directive 2024/1385',
      legalCitation: 'Art. 285b Sr & Regulation (EU) 2024/1183 (eIDAS 2.0)',
      filingAuthority: 'Rechtbank / Politie',
      admissibilityStandard: 'eIDAS 2.0 Qualified Electronic Seal & FRE 902(14) Equivalent',
    },
    triageRiskBand: 'HIGH',
    incidentCount: 1,
    localFileHashCount: 1,
    merkleRoot: {
      algorithm: merkleTree.algorithm,
      leafDomain: merkleTree.leafDomain,
      nodeDomain: merkleTree.nodeDomain,
      leafCount: merkleTree.leafCount,
      merkleRootHex: merkleTree.merkleRootHex,
      merkleRootSha512Hex: merkleTree.merkleRootSha512Hex,
      merkleRootSha3_512Hex: merkleTree.merkleRootSha3_512Hex,
    },
    rfc3161TsaDescriptor: {
      standard: 'RFC 3161 Time-Stamp Protocol (TSP)',
      hashAlgorithm: 'SHA-512',
      hashAlgorithmOid: '2.16.840.1.101.3.4.2.3',
      messageImprintHex: merkleTree.merkleRootSha512Hex,
      companionSha3_512Hex: merkleTree.merkleRootSha3_512Hex,
      nonceHex: merkleTree.merkleRootSha3_512Hex.slice(0, 32),
      certReq: true,
    },
    incidents,
    standaloneClientFileHashes,
  };

  const canonicalPayload = JSON.stringify(evidenceManifest);
  const artifactClass = 'SANCTUARY-COURT-EVIDENCE';
  const tier = 'DUAL-LATTICE+HASH-STATELESS';
  const kid = 'syz-selftest-ep1';
  const dualDigest = dualHashV2(canonicalPayload, `DUAL-SIG-V2:${artifactClass}`);
  const transcript = buildDualSigTranscript(Buffer.from(canonicalPayload, 'utf8'), dualDigest, kid, artifactClass, tier);
  const mlSig = ml_dsa87.sign(new Uint8Array(transcript), mlKeys.secretKey);
  const slhSig = slh_dsa_shake_256s.sign(new Uint8Array(transcript), slhKeys.secretKey);

  return {
    schema: 'syz.sanctuary.evidence-bundle.v1',
    status: 'SEALED_AND_VERIFIED',
    bundleId,
    evidenceManifest,
    canonicalPayload,
    merkleTree,
    signature: {
      version: 2,
      algorithm: 'FIPS-204-ML-DSA-87+FIPS-205-SLH-DSA-256s',
      tier,
      kid,
      artifactClass,
      signedAtIso: new Date().toISOString(),
      dualDigest,
      mlDsa87: {
        algorithm: 'FIPS-204-ML-DSA-87',
        signatureHex: Buffer.from(mlSig).toString('hex'),
        signatureBytes: mlSig.length,
        publicKeyPem: mlPem,
        keyFingerprintSha512: crypto.createHash('sha512').update(mlPem, 'utf8').digest('hex'),
        nativeOpenSsl: false,
      },
      slhDsa256s: {
        algorithm: 'SLH-DSA-SHAKE-256s',
        signatureHex: Buffer.from(slhSig).toString('hex'),
        signatureBytes: slhSig.length,
        publicKeyPem: slhPem,
        keyFingerprintSha512: crypto.createHash('sha512').update(slhPem, 'utf8').digest('hex'),
        nativeOpenSsl: false,
      },
    },
  };
}
