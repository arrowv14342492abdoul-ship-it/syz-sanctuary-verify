/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OASIS SARIF 2.1.0 & OWASP CycloneDX 1.6 CBOM Exporters for `@syzygy-pqc/sanctuary-verify`.
 */

export function toSarif210(report, targetUri = 'evidence.sanctuary-proof.json') {
  const rules = Array.isArray(report?.rules) ? report.rules : [];
  const results = rules
    .filter((r) => !r.pass)
    .map((r) => ({
      ruleId: r.id,
      level: 'error',
      message: { text: `${r.title}: ${r.detail} (${r.citation})` },
      locations: [{ physicalLocation: { artifactLocation: { uri: targetUri } } }],
    }));

  if (Array.isArray(report?.warnings)) {
    for (const w of report.warnings) {
      results.push({
        ruleId: String(w).split(':')[0],
        level: 'warning',
        message: { text: String(w) },
        locations: [{ physicalLocation: { artifactLocation: { uri: targetUri } } }],
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: '@syzygy-pqc/sanctuary-verify',
            version: report?.verifierVersion || '1.1.0',
            informationUri: 'https://syzygy-pqc.eu/?dealroom=commercial&pkg=sanctuary-verify',
            rules: rules.map((r) => ({
              id: r.id,
              shortDescription: { text: r.title },
              help: { text: r.citation },
            })),
          },
        },
        results,
      },
    ],
  };
}

export function toCycloneDx16Cbom(report) {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: '@syzygy-pqc/sanctuary-verify',
            version: report?.verifierVersion || '1.1.0',
            licenses: [{ license: { id: 'Apache-2.0' } }],
          },
        ],
      },
      properties: [
        { name: 'syzygy:verificationValid', value: String(Boolean(report?.valid)) },
        { name: 'syzygy:trustStatus', value: String(report?.cryptography?.trustStatus || 'UNVERIFIED') },
        { name: 'syzygy:tsaStatus', value: String(report?.cryptography?.tsaStatus || 'UNVERIFIED') },
        { name: 'syzygy:rulesPassed', value: `${report?.summary?.passed ?? 0}/${report?.summary?.total ?? 12}` },
      ],
    },
    components: [
      {
        type: 'cryptographic-asset',
        name: 'FIPS-204-ML-DSA-87',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.3.19',
          algorithmProperties: { primitive: 'signature', parameterSetIdentifier: '87', nistQuantumSecurityLevel: 5 },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'FIPS-205-SLH-DSA-SHAKE-256s',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.3.30',
          algorithmProperties: { primitive: 'signature', parameterSetIdentifier: 'SHAKE-256s', nistQuantumSecurityLevel: 5 },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'SHA-512',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.2.3',
          algorithmProperties: { primitive: 'hash', nistQuantumSecurityLevel: 5 },
        },
      },
      {
        type: 'cryptographic-asset',
        name: 'SHA3-512',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.2.10',
          algorithmProperties: { primitive: 'hash', nistQuantumSecurityLevel: 5 },
        },
      },
    ],
  };
}
