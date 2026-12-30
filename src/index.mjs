/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * `@syzygy-pqc/sanctuary-verify` v1.1.0 — Offline Dual-PQC Courtroom Evidence Verifier
 * Runtime dependencies (`deps=1`): `@noble/post-quantum@^0.8.0` (FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-256s).
 *
 * Wave 89 Security & Legal Integrity Upgrades:
 *  - RFC 9881 ML-DSA-87 SPKI OID (`2.16.840.1.101.3.4.3.19`) & RFC 9909 SLH-DSA-SHAKE-256s SPKI OID
 *    (`2.16.840.1.101.3.4.3.30`, fixing v1.0.0 `.29` `shake-192f` OID bug!) + SHA2-256s (`.24`).
 *  - Issuer trust-anchor pinning (`--trusted-pubkey` / `--require-trusted-key`); flags unpinned bundles
 *    explicitly as `SELF_SIGNED_UNPINNED` so self-signed attacker forgeries cannot pass strict court checks.
 *  - Forbids silent `SLH-DSA-256s` downgrade (requires Dual-PQC unless caller explicitly opts in).
 *  - Real RFC 3161 ASN.1 DER `TimeStampToken` parser + legally honest eIDAS *Advanced* vs *Qualified (QTSP)* labeling.
 *  - Survivor safety PII & binary GPS-EXIF safe-house leak scanning (`SANC-02`), strict chronological
 *    incident ordering + `<= sealedAtIso <= now` (`SANC-10`), true RFC 6962 odd-leaf Merkle hashing
 *    (`SANC-04`), RFC 8785 JCS canonicalization (`SANC-01`), and `sha512 + sha3_512 + byteSize` custody match (`SANC-12`).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_sha2_256s, slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';
import {
  buildSelfTestRfc3161TokenDer,
  parseRfc3161TimeStampTokenDer,
  scanMediaBufferForGpsExifLeak,
} from './asn1Rfc3161.mjs';
import { toCycloneDx16Cbom, toSarif210 } from './exporters.mjs';

export const PACKAGE_VERSION = '1.1.0';
export const EVIDENCE_LEAF_DOMAIN = 'SANCTUARY-LEX-LEAF-V1';
export const EVIDENCE_NODE_DOMAIN = 'SANCTUARY-LEX-NODE-V1';

export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
export const ML_DSA_87_SIGNATURE_BYTES = 4627;
export const SLH_DSA_256S_PUBLIC_KEY_BYTES = 64;
export const SLH_DSA_256S_SIGNATURE_BYTES = 29792;

/** RFC 9881 id-ml-dsa-87 (2.16.840.1.101.3.4.3.19) */
export const SPKI_HEADER_ML_DSA_87_HEX = '30820a32300b060960864801650304031303820a2100';
/** RFC 9909 id-slh-dsa-shake-256s (2.16.840.1.101.3.4.3.30 — 0x1e) */
export const SPKI_HEADER_SLH_DSA_SHAKE_256S_HEX = '3052300b060960864801650304031e034100';
/** RFC 9909 id-slh-dsa-sha2-256s (2.16.840.1.101.3.4.3.24 — 0x18) */
export const SPKI_HEADER_SLH_DSA_SHA2_256S_HEX = '3052300b0609608648016503040318034100';

const ALLOWED_SLH_ALGS = new Set(['SLH-DSA-SHAKE-256S', 'SLH-DSA-SHA2-256S']);
const MAX_CLOCK_SKEW_MS = 5 * 60_000;

export {
  buildSelfTestRfc3161TokenDer,
  parseRfc3161TimeStampTokenDer,
  scanMediaBufferForGpsExifLeak,
  toCycloneDx16Cbom,
  toSarif210,
};

/** RFC 8785-style deterministic deep-key-sorted JSON canonicalization. */
export function canonicalizeJsonJcs(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((x) => canonicalizeJsonJcs(x)).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJsonJcs(value[k])}`).join(',')}}`;
}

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

function largestPowerOfTwoLessThan(n) {
  let k = 1;
  while ((k << 1) < n) k <<= 1;
  return k;
}

function computeRfc6962SubtreeHash(leafDigests) {
  const n = leafDigests.length;
  if (n === 1) return leafDigests[0];
  const k = largestPowerOfTwoLessThan(n);
  const left = computeRfc6962SubtreeHash(leafDigests.slice(0, k));
  const right = computeRfc6962SubtreeHash(leafDigests.slice(k));
  return dualHashV2(`${left}|${right}`, EVIDENCE_NODE_DOMAIN).combinedHex;
}

/**
 * True RFC 6962 Section 2.1 Merkle Tree Hash (splits at largest power-of-2 `k < n`;
 * eliminates odd-leaf duplication ambiguity!).
 */
export function computeDualMerkleRoot(canonicalLeaves) {
  const effectiveLeaves = canonicalLeaves.length > 0 ? canonicalLeaves : ['SANCTUARY-EMPTY-TIMELINE'];
  const leafDigestsHex = effectiveLeaves.map(
    (leaf) => dualHashV2(leaf, EVIDENCE_LEAF_DOMAIN).combinedHex,
  );
  const merkleRootHex = computeRfc6962SubtreeHash(leafDigestsHex);
  return {
    algorithm: 'RFC6962-SHA512-SHA3-512-MERKLE',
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
  if (!b64) throw new Error('EMPTY_PEM');
  return Buffer.from(b64, 'base64');
}

/**
 * Strictly validates X.509 SPKI DER length and exact RFC 9881 / RFC 9909 OID header
 * before extracting raw FIPS 204 ML-DSA-87 (2,592 B) or FIPS 205 SLH-DSA-256s (64 B) key bytes.
 */
export function extractRawPublicKeyFromSpkiPem(pem, expectedBytes, allowedHeaderHexes = null) {
  const der = pemToDer(pem);
  if (Array.isArray(allowedHeaderHexes) && allowedHeaderHexes.length > 0) {
    let matchedHeader = null;
    for (const hex of allowedHeaderHexes) {
      const hdr = Buffer.from(hex, 'hex');
      if (der.length === hdr.length + expectedBytes && crypto.timingSafeEqual(der.subarray(0, hdr.length), hdr)) {
        matchedHeader = hdr;
        break;
      }
    }
    if (!matchedHeader) {
      throw new Error(`SPKI_DER_OID_OR_LENGTH_MISMATCH (len=${der.length})`);
    }
    return new Uint8Array(der.subarray(matchedHeader.length));
  }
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
    return crypto.timingSafeEqual(Buffer.from(a.toLowerCase(), 'utf8'), Buffer.from(b.toLowerCase(), 'utf8'));
  } catch {
    return false;
  }
}

function isStrictHexOfBytes(hex, byteLen) {
  return typeof hex === 'string' && hex.length === byteLen * 2 && /^[0-9a-f]+$/i.test(hex);
}

/**
 * Scans survivor incident text & metadata for accidental PII or exact home/safe-house coordinates.
 */
export function scanManifestForSurvivorPiiLeaks(manifest) {
  const hits = [];
  const texts = [
    manifest?.caseAlias || '',
    ...(Array.isArray(manifest?.incidents)
      ? manifest.incidents.flatMap((i) => [i?.summary || '', i?.locationGeneral || ''])
      : []),
  ];
  const combined = texts.map(String).join('\n');
  if (/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i.test(combined)) hits.push('EMAIL_ADDRESS_DETECTED');
  if (/(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)\d{3,4}[\s.-]?\d{3,4}/.test(combined)) {
    hits.push('PHONE_NUMBER_DETECTED');
  }
  if (/\b\d{1,5}\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?\s+(?:St|Street|Ave|Avenue|Rd|Road|Ln|Lane|Blvd|Dr|Drive|Way|Straat|Laan|Weg)\b/i.test(combined)) {
    hits.push('STREET_ADDRESS_DETECTED');
  }
  if (/(?:^|\s)[+-]?(?:[1-8]?\d(?:\.\d{4,})|90\.0+)\s*,\s*[+-]?(?:1[0-7]\d(?:\.\d{4,})|[1-9]?\d(?:\.\d{4,}))/.test(combined)) {
    hits.push('EXACT_GPS_COORDINATES_IN_TEXT');
  }
  if (/\b\d{3}-\d{2}-\d{4}\b/.test(combined)) hits.push('SSN_PATTERN_DETECTED');
  return { clean: hits.length === 0, hits };
}

export function hashLocalFileSha512(filePath) {
  const bytes = fs.readFileSync(filePath);
  const exif = scanMediaBufferForGpsExifLeak(bytes);
  return {
    fileName: path.basename(filePath),
    byteSize: bytes.length,
    sha512Hex: crypto.createHash('sha512').update(bytes).digest('hex'),
    sha3_512Hex: crypto.createHash('sha3-512').update(bytes).digest('hex'),
    gpsExifLeakDetected: exif.hasGpsExifLeak,
    gpsExifFindings: exif.findings,
  };
}

/**
 * Verifies a `.sanctuary-proof.json` evidence bundle 100% offline with 12 hardened evidentiary rules.
 */
export function verifySanctuaryBundle(bundle, options = {}) {
  const rules = [];
  const warnings = [];
  const nowMs = options.nowMs ?? Date.now();
  const addRule = (id, title, pass, detail, citation) => {
    rules.push({ id, title, pass: Boolean(pass), detail, citation });
  };

  if (!bundle || typeof bundle !== 'object') {
    return {
      valid: false,
      bundleId: null,
      verifierVersion: PACKAGE_VERSION,
      cryptography: { mlDsa87Valid: false, slhDsa256sValid: false, dualHashValid: false, merkleRootValid: false, trustStatus: 'UNVERIFIED', tsaStatus: 'UNVERIFIED', kid: null },
      summary: { passed: 0, failed: 1, total: 1 },
      rules: [{ id: 'SANC-01', title: 'Valid JSON Bundle Structure', pass: false, detail: 'Bundle is null or not an object', citation: 'FRE 902(14)' }],
      warnings,
    };
  }

  const manifest = bundle.evidenceManifest;
  const sig = bundle.signature;
  const canonicalPayload =
    typeof bundle.canonicalPayload === 'string' && bundle.canonicalPayload.length > 0
      ? bundle.canonicalPayload
      : '';

  // Rule 1: RFC 8785 JCS Canonical Manifest Serialization Binding
  const jcsCanonical = manifest ? canonicalizeJsonJcs(manifest) : '';
  const legacyRawCanonical = manifest ? JSON.stringify(manifest) : '';
  const jcsMatched = Boolean(canonicalPayload) && canonicalPayload === jcsCanonical;
  const legacyMatched = Boolean(canonicalPayload) && canonicalPayload === legacyRawCanonical;
  const schemaOk =
    bundle.schema === 'syz.sanctuary.evidence-bundle.v1' &&
    manifest?.schema === 'syz.sanctuary.evidence-manifest.v1' &&
    (jcsMatched || legacyMatched);
  if (legacyMatched && !jcsMatched) {
    warnings.push('LEGACY_NON_JCS_CANONICALIZATION: upgrade producer to RFC 8785 JCS key-sorted JSON');
  }
  addRule(
    'SANC-01',
    'RFC 8785 JCS Canonical Manifest Serialization Binding',
    schemaOk,
    schemaOk
      ? jcsMatched
        ? 'canonicalPayload matches RFC 8785 JCS sorted manifest byte-for-byte'
        : 'canonicalPayload matches legacy JSON.stringify(evidenceManifest) byte-for-byte'
      : 'Manifest schema mismatch or canonicalPayload drift detected',
    'FRE 902(14) / RFC 8785 / eIDAS 2.0 Art. 41',
  );

  // Rule 2: Zero-PII, Local-Only Media Custody & Survivor Safe-House PII / GPS-EXIF Leak Check
  const piiScan = scanManifestForSurvivorPiiLeaks(manifest);
  const exifFindings = [];
  if (options.verifyFilesDir && fs.existsSync(options.verifyFilesDir) && fs.statSync(options.verifyFilesDir).isDirectory()) {
    const allFilesForExif = [
      ...(Array.isArray(manifest?.standaloneClientFileHashes) ? manifest.standaloneClientFileHashes : []),
      ...(Array.isArray(manifest?.incidents)
        ? manifest.incidents.flatMap((inc) => (Array.isArray(inc?.localAttachmentHashes) ? inc.localAttachmentHashes : []))
        : []),
    ];
    for (const f of allFilesForExif) {
      if (typeof f?.fileName !== 'string' || !f.fileName.trim()) continue;
      const cand = path.join(options.verifyFilesDir, path.basename(f.fileName));
      if (fs.existsSync(cand) && fs.statSync(cand).isFile()) {
        const ex = scanMediaBufferForGpsExifLeak(fs.readFileSync(cand));
        if (ex.hasGpsExifLeak) exifFindings.push(`${path.basename(f.fileName)}:${ex.findings.join('+')}`);
      }
    }
  }
  const zeroPiiOk =
    manifest?.zeroPiiServerGuarantee === true &&
    manifest?.rawMediaUploadedBytes === 0 &&
    piiScan.clean &&
    exifFindings.length === 0;
  addRule(
    'SANC-02',
    'Zero-PII, Local Custody & Survivor GPS-EXIF Safety Scan',
    zeroPiiOk,
    zeroPiiOk
      ? 'rawMediaUploadedBytes=0; zero survivor PII in text and zero GPS-EXIF safe-house metadata detected'
      : `Safety/privacy check failed: ${[
          manifest?.zeroPiiServerGuarantee !== true || manifest?.rawMediaUploadedBytes !== 0 ? 'MISSING_ZERO_UPLOAD_FLAGS' : '',
          ...piiScan.hits,
          ...exifFindings,
        ]
          .filter(Boolean)
          .join(', ')}`,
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
    digestOk
      ? `Verified 1024-bit combined digest (${recomputedDigest.sha512Hex.slice(0, 16)}...)`
      : 'Payload digest mismatch — bundle content was modified after sealing',
    'NIST FIPS 180-4 & FIPS 202',
  );

  // Rule 4: RFC 6962 Dual-Hash Merkle Root Recomputation (no odd-leaf duplication)
  const incidents = Array.isArray(manifest?.incidents) ? manifest.incidents : [];
  const standaloneFiles = Array.isArray(manifest?.standaloneClientFileHashes) ? manifest.standaloneClientFileHashes : [];
  const leaves = [...incidents.map((x) => canonicalizeJsonJcs(x)), ...standaloneFiles.map((x) => canonicalizeJsonJcs(x))];
  const recomputedMerkle = computeDualMerkleRoot(leaves);
  const merkleOk =
    Boolean(manifest?.merkleRoot?.merkleRootHex) &&
    timingSafeHexEq(manifest.merkleRoot.merkleRootHex, recomputedMerkle.merkleRootHex) &&
    Number(manifest.merkleRoot.leafCount) === recomputedMerkle.leafCount;
  addRule(
    'SANC-04',
    'RFC 6962 Dual-Hash Incident & Media Merkle Root Recomputation',
    merkleOk,
    merkleOk
      ? `Recomputed RFC 6962 Merkle root over ${recomputedMerkle.leafCount} leaf entries matches sealed root`
      : 'Merkle root mismatch against incidents/file hashes',
    'ISO/IEC 27037 / RFC 6962 §2.1',
  );

  // Trust-Anchor Pinning Check (`--trusted-pubkey` / `options.trustedMlDsaPubKeyPem`)
  const pinnedMlPem = typeof options.trustedMlDsaPubKeyPem === 'string' ? options.trustedMlDsaPubKeyPem.trim() : '';
  const pinnedSlhPem = typeof options.trustedSlhDsaPubKeyPem === 'string' ? options.trustedSlhDsaPubKeyPem.trim() : '';
  const embeddedMlPem = typeof sig?.mlDsa87?.publicKeyPem === 'string' ? sig.mlDsa87.publicKeyPem.trim() : '';
  const embeddedSlhPem = typeof sig?.slhDsa256s?.publicKeyPem === 'string' ? sig.slhDsa256s.publicKeyPem.trim() : '';

  let trustStatus = 'UNVERIFIED';
  let trustPinMismatch = false;
  if (pinnedMlPem) {
    if (embeddedMlPem && !timingSafeHexEq(
      crypto.createHash('sha512').update(embeddedMlPem, 'utf8').digest('hex'),
      crypto.createHash('sha512').update(pinnedMlPem, 'utf8').digest('hex'),
    )) {
      trustPinMismatch = true;
      trustStatus = 'UNTRUSTED_KEY_MISMATCH';
    } else {
      trustStatus = 'PINNED_TRUSTED_ISSUER';
    }
  } else if (options.requireTrustedKey) {
    trustStatus = 'TRUSTED_KEY_REQUIRED_MISSING';
  } else if (embeddedMlPem) {
    trustStatus = 'SELF_SIGNED_UNPINNED';
    warnings.push('SELF_SIGNED_UNPINNED: bundle verified only against its embedded key; supply --trusted-pubkey for court issuer authentication');
  }

  // Rule 5: Offline FIPS 204 ML-DSA-87 Cryptographic Signature Verification (strict OID + 4,627 B sig)
  let mlDsaOk = false;
  let mlDsaDetail = 'Missing ML-DSA-87 signature or SPKI public key';
  try {
    const useMlPem = pinnedMlPem || embeddedMlPem;
    if (trustPinMismatch) {
      mlDsaDetail = 'Embedded ML-DSA-87 public key does NOT match pinned --trusted-pubkey';
    } else if (useMlPem && isStrictHexOfBytes(sig?.mlDsa87?.signatureHex, ML_DSA_87_SIGNATURE_BYTES)) {
      const pubBytes = extractRawPublicKeyFromSpkiPem(useMlPem, ML_DSA_87_PUBLIC_KEY_BYTES, [SPKI_HEADER_ML_DSA_87_HEX]);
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
        ? `Valid FIPS 204 ML-DSA-87 signature (${sigBytes.length} B, RFC 9881 OID .19, kid=${sig.kid}, trust=${trustStatus})`
        : 'ML-DSA-87 lattice signature verification FAILED';
    } else if (sig?.mlDsa87?.signatureHex) {
      mlDsaDetail = `Invalid ML-DSA-87 signature hex encoding or length (expected ${ML_DSA_87_SIGNATURE_BYTES} B)`;
    }
  } catch (err) {
    mlDsaDetail = `ML-DSA-87 verify error: ${err instanceof Error ? err.message : String(err)}`;
  }
  addRule('SANC-05', 'Offline FIPS 204 ML-DSA-87 Signature Verification', mlDsaOk, mlDsaDetail, 'NIST FIPS 204 / RFC 9881 (CNSA 2.0 Cat-5)');

  // Rule 6: Mandatory Dual-PQC FIPS 205 SLH-DSA-256s Verification (NO silent downgrade!)
  let slhDsaOk = false;
  let slhDsaDetail = 'Missing mandatory FIPS 205 SLH-DSA-256s signature (silent downgrade blocked)';
  const requireDualPqc = options.allowSingleTier !== true;
  try {
    const algUpper = String(sig?.slhDsa256s?.algorithm || '').trim().toUpperCase();
    const useSlhPem = pinnedSlhPem || embeddedSlhPem;
    const slhPinMismatch =
      Boolean(pinnedSlhPem && embeddedSlhPem) &&
      !timingSafeHexEq(
        crypto.createHash('sha512').update(embeddedSlhPem, 'utf8').digest('hex'),
        crypto.createHash('sha512').update(pinnedSlhPem, 'utf8').digest('hex'),
      );

    if (slhPinMismatch) {
      slhDsaDetail = 'Embedded SLH-DSA-256s public key does NOT match pinned --trusted-slh-pubkey';
    } else if (useSlhPem && sig?.slhDsa256s?.signatureHex) {
      if (!ALLOWED_SLH_ALGS.has(algUpper)) {
        slhDsaDetail = `Unsupported SLH-DSA algorithm identifier: ${algUpper || 'missing'}`;
      } else if (!isStrictHexOfBytes(sig.slhDsa256s.signatureHex, SLH_DSA_256S_SIGNATURE_BYTES)) {
        slhDsaDetail = `Invalid SLH-DSA-256s signature hex encoding or length (expected ${SLH_DSA_256S_SIGNATURE_BYTES} B)`;
      } else {
        const expectedHeader =
          algUpper === 'SLH-DSA-SHA2-256S' ? SPKI_HEADER_SLH_DSA_SHA2_256S_HEX : SPKI_HEADER_SLH_DSA_SHAKE_256S_HEX;
        const pubBytes = extractRawPublicKeyFromSpkiPem(useSlhPem, SLH_DSA_256S_PUBLIC_KEY_BYTES, [expectedHeader]);
        const sigBytes = new Uint8Array(Buffer.from(sig.slhDsa256s.signatureHex, 'hex'));
        const transcript = buildDualSigTranscript(
          Buffer.from(canonicalPayload, 'utf8'),
          recomputedDigest,
          sig.kid,
          artifactClass,
          sig.tier,
        );
        slhDsaOk =
          algUpper === 'SLH-DSA-SHA2-256S'
            ? slh_dsa_sha2_256s.verify(sigBytes, new Uint8Array(transcript), pubBytes)
            : slh_dsa_shake_256s.verify(sigBytes, new Uint8Array(transcript), pubBytes);
        slhDsaDetail = slhDsaOk
          ? `Valid FIPS 205 ${sig.slhDsa256s.algorithm} stateless hash signature (${sigBytes.length} B, RFC 9909 OID ${algUpper === 'SLH-DSA-SHA2-256S' ? '.24' : '.30'})`
          : `FIPS 205 ${sig.slhDsa256s.algorithm} signature verification FAILED`;
      }
    } else if (!requireDualPqc) {
      slhDsaOk = true;
      slhDsaDetail = 'Single-tier ML-DSA-87 explicitly allowed by caller option';
    }
  } catch (err) {
    slhDsaDetail = `SLH-DSA-256s verify error: ${err instanceof Error ? err.message : String(err)}`;
  }
  addRule('SANC-06', 'Offline FIPS 205 SLH-DSA-256s Stateless Signature Verification', slhDsaOk, slhDsaDetail, 'NIST FIPS 205 / RFC 9909');

  // Rule 7: Key Fingerprint Consistency & Issuer Trust-Anchor Enforcement
  let fpOk = false;
  let fpDetail = 'SPKI fingerprint mismatch or missing public key';
  try {
    if (options.requireTrustedKey && !pinnedMlPem) {
      fpOk = false;
      fpDetail = 'TRUSTED_PUBLIC_KEY_REQUIRED: supply --trusted-pubkey <issuer.pub.pem> in strict mode';
    } else if (trustPinMismatch) {
      fpOk = false;
      fpDetail = 'Pinned --trusted-pubkey does NOT match bundle ML-DSA-87 publicKeyPem';
    } else if (embeddedMlPem && sig?.mlDsa87?.keyFingerprintSha512) {
      const fpTrim = crypto.createHash('sha512').update(embeddedMlPem, 'utf8').digest('hex');
      const fpRaw = crypto.createHash('sha512').update(String(sig.mlDsa87.publicKeyPem), 'utf8').digest('hex');
      fpOk = timingSafeHexEq(fpTrim, sig.mlDsa87.keyFingerprintSha512) || timingSafeHexEq(fpRaw, sig.mlDsa87.keyFingerprintSha512);
      fpDetail = fpOk
        ? `Embedded ML-DSA-87 SPKI PEM matches keyFingerprintSha512 (trust=${trustStatus})`
        : 'SPKI fingerprint mismatch';
    }
  } catch {
    fpOk = false;
  }
  addRule('SANC-07', 'SPKI Public Key SHA-512 Fingerprint & Issuer Pin Check', fpOk, fpDetail, 'X.509 / RFC 5280 / RFC 9881');

  // Rule 8: RFC 3161 ASN.1 DER TimeStampToken Parser & Imprint Binding (honest QTSP distinction)
  let tsaOk = false;
  let tsaStatus = 'UNVERIFIED';
  let tsaDetail = 'RFC 3161 imprint mismatch or missing descriptor';
  const tsaDesc = manifest?.rfc3161TsaDescriptor;
  if (tsaDesc?.timeStampTokenDerB64) {
    const parsedTok = parseRfc3161TimeStampTokenDer(tsaDesc.timeStampTokenDerB64);
    const imprintMatch =
      parsedTok.valid &&
      parsedTok.isSha512 &&
      timingSafeHexEq(parsedTok.hashedMessageHex, recomputedMerkle.merkleRootSha512Hex);
    tsaOk = imprintMatch;
    tsaStatus = imprintMatch ? 'RFC3161_DER_IMPRINT_VERIFIED_QTSP_CERT_EXTERNAL' : 'RFC3161_DER_INVALID';
    tsaDetail = imprintMatch
      ? `Parsed RFC 3161 ASN.1 DER TimeStampToken (genTime=${parsedTok.genTimeIso}, OID 2.16.840.1.101.3.4.2.3); external EU Trust-List QTSP cert validation required for eIDAS QTS`
      : `RFC 3161 DER TimeStampToken verification failed (${parsedTok.error || 'imprint mismatch'})`;
  } else if (
    !options.requireRfc3161Token &&
    Boolean(tsaDesc?.messageImprintHex) &&
    timingSafeHexEq(tsaDesc.messageImprintHex, recomputedMerkle.merkleRootSha512Hex) &&
    tsaDesc.hashAlgorithmOid === '2.16.840.1.101.3.4.2.3'
  ) {
    tsaOk = true;
    tsaStatus = 'UNSIGNED_DESCRIPTOR_ONLY_NOT_QTS';
    warnings.push('UNSIGNED_RFC3161_DESCRIPTOR: no DER TimeStampToken attached; does not prove third-party time or eIDAS QTS');
    tsaDetail = 'Unsigned RFC 3161 descriptor matches Merkle SHA-512 root (NOT an independent QTSP timestamp)';
  }
  addRule('SANC-08', 'RFC 3161 SHA-512 Timestamp Token & Imprint Binding', tsaOk, tsaDetail, 'RFC 3161 / eIDAS 2.0 Art. 42');

  // Rule 9: Statutory Jurisdiction & Honest Admissibility Metadata (no unlawful self-signed QES claim)
  const jurOk = Boolean(manifest?.jurisdiction?.legalCitation && manifest?.jurisdiction?.admissibilityStandard);
  addRule(
    'SANC-09',
    'Statutory Jurisdiction & Admissibility Metadata',
    jurOk,
    jurOk ? `${manifest.jurisdiction.region}: ${manifest.jurisdiction.legalCitation}` : 'Missing statutory jurisdiction block',
    'EU Directive 2024/1385 / VAWA / eIDAS 2.0 Art. 35',
  );

  // Rule 10: Strict Chronological ISO-8601 Ordering & Anti-Future-Timestamp Integrity
  const sealedMs = manifest?.sealedAtIso ? Date.parse(manifest.sealedAtIso) : NaN;
  let tsOk = Number.isFinite(sealedMs) && sealedMs <= nowMs + MAX_CLOCK_SKEW_MS;
  let tsDetail = '';
  let prevIncMs = -Infinity;
  if (!tsOk) {
    tsDetail = 'sealedAtIso is missing, malformed, or in the future';
  } else {
    for (let i = 0; i < incidents.length; i += 1) {
      const incMs = Date.parse(String(incidents[i]?.timestampIso || ''));
      if (!Number.isFinite(incMs)) {
        tsOk = false;
        tsDetail = `Incident #${i} has malformed timestampIso`;
        break;
      }
      if (incMs < prevIncMs) {
        tsOk = false;
        tsDetail = `Incident #${i} breaks chronological order (${incidents[i].timestampIso})`;
        break;
      }
      if (incMs > sealedMs + MAX_CLOCK_SKEW_MS || incMs > nowMs + MAX_CLOCK_SKEW_MS) {
        tsOk = false;
        tsDetail = `Incident #${i} timestamp (${incidents[i].timestampIso}) exceeds sealedAtIso or current time`;
        break;
      }
      prevIncMs = incMs;
    }
    if (tsOk) {
      tsDetail = `Sealed ${manifest.sealedAtIso} with ${incidents.length} chronologically ordered, non-future incident timestamps`;
    }
  }
  addRule('SANC-10', 'Chronological ISO-8601 Timestamp Integrity', tsOk, tsDetail, 'ISO/IEC 21043-3');

  // Rule 11: Non-Empty Evidentiary Record
  const nonEmptyOk = incidents.length > 0 || standaloneFiles.length > 0;
  addRule(
    'SANC-11',
    'Non-Empty Evidentiary Record Check',
    nonEmptyOk,
    nonEmptyOk ? `${incidents.length} incidents, ${standaloneFiles.length} standalone local file hashes` : 'No incidents or file hashes found',
    'FRE 901 / 902(14)',
  );

  // Rule 12: Local Media Custody Match (--verify-files: SHA-512 + SHA3-512 + byteSize + null-safe)
  let localFilesOk = true;
  let localFilesDetail = 'Skipped (no --verify-files directory supplied; bundle hashes verified intact)';
  if (options.verifyFilesDir) {
    if (!fs.existsSync(options.verifyFilesDir) || !fs.statSync(options.verifyFilesDir).isDirectory()) {
      localFilesOk = false;
      localFilesDetail = `Invalid --verify-files directory: ${options.verifyFilesDir}`;
    } else {
      const allSealedFiles = [
        ...standaloneFiles,
        ...incidents.flatMap((inc) => (Array.isArray(inc?.localAttachmentHashes) ? inc.localAttachmentHashes : [])),
      ];
      if (allSealedFiles.length === 0) {
        localFilesOk = false;
        localFilesDetail = '--verify-files supplied but bundle contains 0 sealed file hashes';
      } else {
        let matched = 0;
        const mismatches = [];
        for (const f of allSealedFiles) {
          if (typeof f?.fileName !== 'string' || !f.fileName.trim()) {
            mismatches.push('INVALID_FILENAME');
            continue;
          }
          const baseName = path.basename(f.fileName);
          const candidate = path.join(options.verifyFilesDir, baseName);
          if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) {
            mismatches.push(`MISSING:${baseName}`);
            continue;
          }
          const actual = hashLocalFileSha512(candidate);
          if (!timingSafeHexEq(actual.sha512Hex, f.sha512Hex)) {
            mismatches.push(`SHA512_MISMATCH:${baseName}`);
          } else if (f.sha3_512Hex && !timingSafeHexEq(actual.sha3_512Hex, f.sha3_512Hex)) {
            mismatches.push(`SHA3_512_MISMATCH:${baseName}`);
          } else if (typeof f.byteSize === 'number' && actual.byteSize !== f.byteSize) {
            mismatches.push(`SIZE_MISMATCH:${baseName}`);
          } else {
            matched += 1;
          }
        }
        localFilesOk = mismatches.length === 0;
        localFilesDetail = localFilesOk
          ? `All ${matched}/${allSealedFiles.length} local raw evidence files matched sealed SHA-512, SHA3-512 & byteSize`
          : `Local media verification failures: ${mismatches.join(', ')}`;
      }
    }
  }
  addRule('SANC-12', 'Local Raw Media File SHA-512/SHA3-512 Custody Match', localFilesOk, localFilesDetail, 'FRE 902(14) Chain of Custody');

  const passed = rules.filter((r) => r.pass).length;
  const failed = rules.length - passed;
  return {
    valid: failed === 0,
    bundleId: manifest?.bundleId || bundle.bundleId || null,
    verifierVersion: PACKAGE_VERSION,
    cryptography: {
      mlDsa87Valid: mlDsaOk,
      slhDsa256sValid: slhDsaOk,
      dualHashValid: digestOk,
      merkleRootValid: merkleOk,
      trustStatus,
      tsaStatus,
      kid: sig?.kid || null,
    },
    summary: { passed, failed, total: rules.length },
    rules,
    warnings,
  };
}

/**
 * Generates a real Dual-PQC (ML-DSA-87 + SLH-DSA-SHAKE-256s) test bundle using `@noble/post-quantum`
 * with exact RFC 9881 (.19) + RFC 9909 (.30) SPKI OIDs, RFC 6962 Merkle root, RFC 8785 JCS,
 * and structural RFC 3161 DER TimeStampToken.
 */
export function generateSelfTestBundle() {
  const mlKeys = ml_dsa87.keygen(crypto.randomBytes(32));
  const slhKeys = slh_dsa_shake_256s.keygen(crypto.randomBytes(96));
  const spkiMlHeader = Buffer.from(SPKI_HEADER_ML_DSA_87_HEX, 'hex');
  const spkiSlhHeader = Buffer.from(SPKI_HEADER_SLH_DSA_SHAKE_256S_HEX, 'hex');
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
  const sampleBytes = Buffer.from('syzygy-sanctuary-selftest-bytes', 'utf8');
  const standaloneClientFileHashes = [
    {
      fileName: 'selftest_evidence.png',
      sha512Hex: crypto.createHash('sha512').update(sampleBytes).digest('hex'),
      sha3_512Hex: crypto.createHash('sha3-512').update(sampleBytes).digest('hex'),
      byteSize: sampleBytes.length,
      hashedLocallyOnDevice: true,
    },
  ];
  const merkleTree = computeDualMerkleRoot([
    ...incidents.map((i) => canonicalizeJsonJcs(i)),
    ...standaloneClientFileHashes.map((f) => canonicalizeJsonJcs(f)),
  ]);
  const bundleId = `SANC-SELFTEST-${merkleTree.merkleRootSha512Hex.slice(0, 10).toUpperCase()}`;
  const sealedDate = new Date();
  const tsaDerB64 = buildSelfTestRfc3161TokenDer(merkleTree.merkleRootSha512Hex, sealedDate).toString('base64');

  const evidenceManifest = {
    schema: 'syz.sanctuary.evidence-manifest.v1',
    bundleId,
    sealedAtIso: sealedDate.toISOString(),
    caseAlias: 'SELFTEST-CASE',
    zeroPiiServerGuarantee: true,
    rawMediaUploadedBytes: 0,
    jurisdiction: {
      id: 'nl_eu',
      region: 'Netherlands / EU',
      statuteTitle: 'Wetboek van Strafrecht Art. 285b / EU Directive 2024/1385',
      legalCitation: 'Art. 285b Sr & Regulation (EU) 2024/1183 (eIDAS 2.0)',
      filingAuthority: 'Rechtbank / Politie',
      admissibilityStandard:
        'eIDAS 2.0 Art. 35/41 Advanced Electronic Seal (Non-Qualified unless issued by EU Trust-List QTSP) & FRE 902(14) Forensic Hash Verification',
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
      timeStampTokenDerB64: tsaDerB64,
    },
    incidents,
    standaloneClientFileHashes,
  };

  const canonicalPayload = canonicalizeJsonJcs(evidenceManifest);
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
      signedAtIso: sealedDate.toISOString(),
      dualDigest,
      mlDsa87: {
        algorithm: 'FIPS-204-ML-DSA-87',
        signatureHex: Buffer.from(mlSig).toString('hex'),
        signatureBytes: mlSig.length,
        publicKeyPem: mlPem,
        keyFingerprintSha512: crypto.createHash('sha512').update(mlPem.trim(), 'utf8').digest('hex'),
        nativeOpenSsl: false,
      },
      slhDsa256s: {
        algorithm: 'SLH-DSA-SHAKE-256s',
        signatureHex: Buffer.from(slhSig).toString('hex'),
        signatureBytes: slhSig.length,
        publicKeyPem: slhPem,
        keyFingerprintSha512: crypto.createHash('sha512').update(slhPem.trim(), 'utf8').digest('hex'),
        nativeOpenSsl: false,
      },
    },
  };
}
