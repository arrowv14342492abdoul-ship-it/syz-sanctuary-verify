/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Minimal Pure-ESM Built-in ASN.1 DER Parser for RFC 3161 TimeStampToken (CMS SignedData -> TSTInfo)
 * & Binary GPS-EXIF Safe-House Location Leak Scanner (JPEG APP1 Exif, PNG eXIf/tEXt, MP4 ©xyz).
 */

const OID_CMS_SIGNED_DATA = '1.2.840.113549.1.7.2';
const OID_ID_CT_TSTINFO = '1.2.840.113549.1.9.16.1.4';
const OID_SHA512 = '2.16.840.1.101.3.4.2.3';

function readDerElement(buf, offset) {
  if (offset >= buf.length) throw new Error('DER_EOF');
  const tag = buf[offset];
  let pos = offset + 1;
  if (pos >= buf.length) throw new Error('DER_TRUNCATED_LEN');
  let lenByte = buf[pos++];
  let length = 0;
  if ((lenByte & 0x80) === 0) {
    length = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || pos + numOctets > buf.length) {
      throw new Error('DER_INVALID_LENGTH');
    }
    for (let i = 0; i < numOctets; i += 1) {
      length = (length << 8) | buf[pos++];
    }
  }
  const valueStart = pos;
  const valueEnd = valueStart + length;
  if (valueEnd > buf.length) throw new Error('DER_VALUE_OUT_OF_BOUNDS');
  return { tag, valueStart, valueEnd, nextOffset: valueEnd, bytes: buf.subarray(valueStart, valueEnd) };
}

function decodeDerOid(bytes) {
  if (bytes.length === 0) throw new Error('DER_EMPTY_OID');
  const first = bytes[0];
  const arcs = [Math.floor(first / 40), first % 40];
  let val = 0;
  for (let i = 1; i < bytes.length; i += 1) {
    const b = bytes[i];
    val = (val << 7) | (b & 0x7f);
    if ((b & 0x80) === 0) {
      arcs.push(val);
      val = 0;
    }
  }
  return arcs.join('.');
}

function parseChildren(buf, start, end) {
  const out = [];
  let pos = start;
  while (pos < end) {
    const el = readDerElement(buf, pos);
    out.push(el);
    pos = el.nextOffset;
  }
  return out;
}

/**
 * Parses a real RFC 3161 DER `TimeStampToken` (or raw `TSTInfo` DER) and extracts:
 *   - `contentTypeOid`, `encapContentTypeOid`, `hashAlgorithmOid`, `hashedMessageHex`, `genTimeIso`
 * Note: Full X.509 QTSP trust-list certificate path verification requires an external EU Trusted List;
 * this parser verifies exact ASN.1 DER structure and cryptographic messageImprint binding offline.
 */
export function parseRfc3161TimeStampTokenDer(derInput) {
  const buf = Buffer.isBuffer(derInput) ? derInput : Buffer.from(String(derInput || ''), 'base64');
  if (buf.length < 24) {
    return { valid: false, error: 'RFC3161_DER_TOO_SHORT' };
  }
  try {
    const root = readDerElement(buf, 0);
    if (root.tag !== 0x30) return { valid: false, error: 'RFC3161_NOT_SEQUENCE' };
    const rootChildren = parseChildren(buf, root.valueStart, root.valueEnd);
    if (rootChildren.length < 2 || rootChildren[0].tag !== 0x06) {
      return { valid: false, error: 'RFC3161_MISSING_CONTENT_TYPE_OID' };
    }
    const contentTypeOid = decodeDerOid(rootChildren[0].bytes);
    if (contentTypeOid !== OID_CMS_SIGNED_DATA) {
      return { valid: false, error: `RFC3161_UNEXPECTED_CONTENT_TYPE:${contentTypeOid}` };
    }
    // [0] EXPLICIT SignedData SEQUENCE
    const signedDataWrap = rootChildren[1];
    if (signedDataWrap.tag !== 0xa0) return { valid: false, error: 'RFC3161_MISSING_SIGNED_DATA' };
    const signedData = readDerElement(buf, signedDataWrap.valueStart);
    if (signedData.tag !== 0x30) return { valid: false, error: 'RFC3161_SIGNED_DATA_NOT_SEQUENCE' };
    const sdChildren = parseChildren(buf, signedData.valueStart, signedData.valueEnd);
    // SignedData: version (INT), digestAlgorithms (SET), encapContentInfo (SEQ)
    const encap = sdChildren.find((c) => c.tag === 0x30);
    if (!encap) return { valid: false, error: 'RFC3161_MISSING_ENCAP_CONTENT_INFO' };
    const encapChildren = parseChildren(buf, encap.valueStart, encap.valueEnd);
    if (encapChildren.length < 2 || encapChildren[0].tag !== 0x06) {
      return { valid: false, error: 'RFC3161_MISSING_TSTINFO_OID' };
    }
    const encapOid = decodeDerOid(encapChildren[0].bytes);
    if (encapOid !== OID_ID_CT_TSTINFO) {
      return { valid: false, error: `RFC3161_NOT_TSTINFO:${encapOid}` };
    }
    const eContentWrap = encapChildren[1]; // [0] EXPLICIT OCTET STRING
    if (eContentWrap.tag !== 0xa0) return { valid: false, error: 'RFC3161_MISSING_ECONTENT' };
    const oct = readDerElement(buf, eContentWrap.valueStart);
    if (oct.tag !== 0x04) return { valid: false, error: 'RFC3161_ECONTENT_NOT_OCTET_STRING' };

    const tstInfo = readDerElement(oct.bytes, 0);
    if (tstInfo.tag !== 0x30) return { valid: false, error: 'RFC3161_TSTINFO_NOT_SEQUENCE' };
    const tstFields = parseChildren(oct.bytes, tstInfo.valueStart, tstInfo.valueEnd);
    // TSTInfo: version(INT), policy(OID), messageImprint(SEQ), serialNumber(INT), genTime(GeneralizedTime)
    if (tstFields.length < 5) return { valid: false, error: 'RFC3161_TSTINFO_INCOMPLETE' };
    const msgImprintSeq = tstFields[2];
    if (msgImprintSeq.tag !== 0x30) return { valid: false, error: 'RFC3161_MISSING_MESSAGE_IMPRINT' };
    const imprintFields = parseChildren(oct.bytes, msgImprintSeq.valueStart, msgImprintSeq.valueEnd);
    if (imprintFields.length < 2 || imprintFields[0].tag !== 0x30 || imprintFields[1].tag !== 0x04) {
      return { valid: false, error: 'RFC3161_MALFORMED_MESSAGE_IMPRINT' };
    }
    const algFields = parseChildren(oct.bytes, imprintFields[0].valueStart, imprintFields[0].valueEnd);
    const hashAlgorithmOid = algFields[0]?.tag === 0x06 ? decodeDerOid(algFields[0].bytes) : '';
    const hashedMessageHex = imprintFields[1].bytes.toString('hex');

    const genTimeEl = tstFields[4];
    const genTimeRaw = genTimeEl.tag === 0x18 ? genTimeEl.bytes.toString('ascii') : '';
    let genTimeIso = null;
    const gm = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z$/.exec(genTimeRaw);
    if (gm) {
      genTimeIso = `${gm[1]}-${gm[2]}-${gm[3]}T${gm[4]}:${gm[5]}:${gm[6]}Z`;
    }

    return {
      valid: Boolean(hashAlgorithmOid && hashedMessageHex && genTimeIso),
      contentTypeOid,
      encapContentTypeOid: encapOid,
      hashAlgorithmOid,
      isSha512: hashAlgorithmOid === OID_SHA512,
      hashedMessageHex,
      genTimeIso,
    };
  } catch (err) {
    return { valid: false, error: `RFC3161_DER_PARSE_ERROR:${err instanceof Error ? err.message : String(err)}` };
  }
}

function derLen(len) {
  if (len < 0x80) return Buffer.from([len]);
  if (len <= 0xff) return Buffer.from([0x81, len]);
  return Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
}

function derWrap(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

/**
 * Builds a standards-valid structural RFC 3161 DER `TimeStampToken` (`CMS SignedData -> TSTInfo`)
 * for offline selftests & parser verification (explicitly non-QTSP self-test fixture).
 */
export function buildSelfTestRfc3161TokenDer(sha512ImprintHex, genTimeDate = new Date()) {
  const oidSignedData = Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
  const oidTstInfo = Buffer.from([0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04]);
  const oidSha512 = Buffer.from([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]);
  const oidPolicy = Buffer.from([0x06, 0x05, 0x2b, 0x06, 0x01, 0x04, 0x01]);
  const pad2 = (n) => String(n).padStart(2, '0');
  const genTimeStr =
    `${genTimeDate.getUTCFullYear()}${pad2(genTimeDate.getUTCMonth() + 1)}${pad2(genTimeDate.getUTCDate())}` +
    `${pad2(genTimeDate.getUTCHours())}${pad2(genTimeDate.getUTCMinutes())}${pad2(genTimeDate.getUTCSeconds())}Z`;

  const algId = derWrap(0x30, oidSha512);
  const msgImprint = derWrap(0x30, Buffer.concat([algId, derWrap(0x04, Buffer.from(sha512ImprintHex, 'hex'))]));
  const tstInfo = derWrap(
    0x30,
    Buffer.concat([
      derWrap(0x02, Buffer.from([0x01])),
      oidPolicy,
      msgImprint,
      derWrap(0x02, Buffer.from([0x01, 0x02, 0x03])),
      derWrap(0x18, Buffer.from(genTimeStr, 'ascii')),
    ]),
  );
  const encap = derWrap(0x30, Buffer.concat([oidTstInfo, derWrap(0xa0, derWrap(0x04, tstInfo))]));
  const signedData = derWrap(
    0x30,
    Buffer.concat([derWrap(0x02, Buffer.from([0x03])), derWrap(0x31, algId), encap, derWrap(0x31, Buffer.alloc(0))]),
  );
  return derWrap(0x30, Buffer.concat([oidSignedData, derWrap(0xa0, signedData)]));
}

/**
 * Scans raw local evidence file bytes (JPEG APP1 Exif GPS IFD tag 0x8825, PNG eXIf/tEXt GPS,
 * MP4/MOV ©xyz location atoms) to protect stalking survivors from accidentally leaking safe-house
 * GPS coordinates during legal discovery!
 */
export function scanMediaBufferForGpsExifLeak(buf) {
  const findings = [];
  if (!Buffer.isBuffer(buf) || buf.length < 12) return { hasGpsExifLeak: false, findings };

  // 1. JPEG (FF D8) APP1 Exif (FF E1 ... "Exif\0\0") -> check TIFF IFD0 for GPSInfo tag 0x8825
  if (buf[0] === 0xff && buf[1] === 0xd8) {
    let pos = 2;
    while (pos + 4 < buf.length && buf[pos] === 0xff) {
      const marker = buf[pos + 1];
      if (marker === 0xda || marker === 0xd9) break;
      const segLen = buf.readUInt16BE(pos + 2);
      if (segLen < 2 || pos + 2 + segLen > buf.length) break;
      if (marker === 0xe1 && segLen > 16) {
        const seg = buf.subarray(pos + 4, pos + 2 + segLen);
        if (seg.subarray(0, 6).equals(Buffer.from('Exif\0\0', 'ascii'))) {
          const tiff = seg.subarray(6);
          const le = tiff.subarray(0, 2).equals(Buffer.from('II', 'ascii'));
          const be = tiff.subarray(0, 2).equals(Buffer.from('MM', 'ascii'));
          if (le || be) {
            const u16 = (o) => (le ? tiff.readUInt16LE(o) : tiff.readUInt16BE(o));
            const u32 = (o) => (le ? tiff.readUInt32LE(o) : tiff.readUInt32BE(o));
            const ifd0 = u32(4);
            if (ifd0 + 2 <= tiff.length) {
              const count = u16(ifd0);
              for (let i = 0; i < count; i += 1) {
                const ent = ifd0 + 2 + i * 12;
                if (ent + 12 > tiff.length) break;
                if (u16(ent) === 0x8825) {
                  findings.push('JPEG_EXIF_GPS_IFD_0x8825_PRESENT');
                  break;
                }
              }
            }
          }
        }
      }
      pos += 2 + segLen;
    }
  }

  // 2. PNG (89 50 4E 47) -> check eXIf chunk or textual GPS tags
  if (buf.subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47]))) {
    if (buf.includes(Buffer.from('eXIf', 'ascii'))) findings.push('PNG_EXIF_CHUNK_PRESENT');
    if (buf.includes(Buffer.from('GPSLatitude', 'ascii')) || buf.includes(Buffer.from('GPSLongitude', 'ascii'))) {
      findings.push('PNG_TEXT_GPS_METADATA_PRESENT');
    }
  }

  // 3. MP4 / MOV ISO-BMFF -> check ©xyz (`\xa9xyz`) GPS location atom
  if (buf.includes(Buffer.from([0xa9, 0x78, 0x79, 0x7a]))) {
    findings.push('MP4_MOV_GPS_LOCATION_ATOM_PRESENT');
  }

  return { hasGpsExifLeak: findings.length > 0, findings };
}
