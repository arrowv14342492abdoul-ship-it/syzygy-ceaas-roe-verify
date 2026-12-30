/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ceaas-roe-verify — OASIS SARIF 2.1.0, CycloneDX 1.6 CBOM & IG/GAO Receipt Exporters
 */

import { computeDualDigest, FIPS_204_ML_DSA_87_SIG_BYTES, FIPS_205_SLH_DSA_256S_SIG_BYTES } from './crypto.mjs';
import { RULES } from './rules.mjs';

export const PACKAGE_NAME = '@syzygy-pqc/ceaas-roe-verify';
export const PACKAGE_VERSION = '1.0.0';

/** Emits OASIS SARIF 2.1.0 report covering all evaluated rules and failures. */
export function buildSarifReport(auditResult, artifactUri = 'ceaas-oversight-bundle.json') {
  const sarifLevel = (sev) => (sev === 'CRITICAL' || sev === 'HIGH' ? 'error' : 'warning');
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            informationUri: 'https://syzygy-pqc.eu/?dealroom=commercial&pkg=ceaas-roe-verify',
            rules: RULES.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: `${r.id}: ${r.title}` },
              fullDescription: { text: `${r.standard} — ${r.title}` },
              defaultConfiguration: { level: sarifLevel(r.severity) },
              properties: { module: r.moduleId, standard: r.standard, severity: r.severity },
            })),
          },
        },
        results: auditResult.results
          .filter((r) => !r.pass)
          .map((f) => ({
            ruleId: f.id,
            level: sarifLevel(f.severity),
            message: { text: `[${f.id}] ${f.detail}` },
            locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri } } }],
          })),
      },
    ],
  };
}

/**
 * Emits OWASP CycloneDX 1.6 CBOM explicitly separating NSA CNSA 2.0 approved algorithms
 * from orthogonal NIST FIPS 205 archival signing per NSA CNSA 2.0 FAQ v2.2.
 */
export function buildCycloneDxCbom(auditResult) {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      timestamp: auditResult.auditedAtIso,
      tools: {
        components: [
          { type: 'application', name: PACKAGE_NAME, version: PACKAGE_VERSION, licenses: [{ license: { id: 'Apache-2.0' } }] },
        ],
      },
    },
    components: [
      {
        type: 'cryptographic-asset',
        name: 'ML-KEM-1024',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.4.3',
          algorithmProperties: { primitive: 'kem', parameterSetIdentifier: '1024', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
        },
        properties: [{ name: 'syzygy:classification', value: 'NSA_CNSA_2_0_APPROVED' }],
      },
      {
        type: 'cryptographic-asset',
        name: 'ML-DSA-87',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.3.19',
          algorithmProperties: { primitive: 'signature', parameterSetIdentifier: '87', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
        },
        properties: [
          { name: 'syzygy:classification', value: 'NSA_CNSA_2_0_APPROVED' },
          { name: 'syzygy:signatureBytes', value: String(FIPS_204_ML_DSA_87_SIG_BYTES) },
        ],
      },
      {
        type: 'cryptographic-asset',
        name: 'SLH-DSA-SHAKE-256s',
        cryptoProperties: {
          assetType: 'algorithm',
          oid: '2.16.840.1.101.3.4.3.30',
          algorithmProperties: { primitive: 'signature', parameterSetIdentifier: '256s', classicalSecurityLevel: 256, nistQuantumSecurityLevel: 5 },
        },
        properties: [
          { name: 'syzygy:classification', value: 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0' },
          { name: 'syzygy:signatureBytes', value: String(FIPS_205_SLH_DSA_256S_SIG_BYTES) },
        ],
      },
      {
        type: 'cryptographic-asset',
        name: 'SHA-512||SHA3-512',
        cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'hash', classicalSecurityLevel: 256 } },
        properties: [{ name: 'syzygy:classification', value: 'DUAL_FAMILY_LENGTH_EXTENSION_SAFE' }],
      },
      {
        type: 'cryptographic-asset',
        name: 'VOLE-PSI+Goldilocks-64q-FRI',
        cryptoProperties: { assetType: 'protocol', protocolProperties: { type: 'zero-knowledge-deconfliction' } },
        properties: [{ name: 'syzygy:fieldPrime', value: '2^64-2^32+1' }],
      },
    ],
  };
}

/** Builds a deterministic Inspector General / GAO Reproducibility Receipt. */
export function buildIgGaoReceipt(auditResult, bundle) {
  const bundleDigest = computeDualDigest(bundle);
  const verdictCore = {
    verifier: `${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    profile: auditResult.profile,
    passed: auditResult.passed,
    exitCode: auditResult.exitCode,
    passedCount: auditResult.summary.passed,
    failedCount: auditResult.summary.failed,
    failedRuleIds: auditResult.results.filter((r) => !r.pass).map((r) => r.id),
    bundleDualDigestHex: bundleDigest.combinedHex,
  };
  const receiptDigest = computeDualDigest(verdictCore);
  return {
    format: 'syzygy.ceaas.ig-gao-receipt.v1',
    ...verdictCore,
    bundleDigest,
    receiptDigest,
    nonWeaponizedAttestation: 'STRICTLY_NON_WEAPONIZED_DEFENSIVE_AND_CRYPTOGRAPHIC_OVERSIGHT_ONLY',
  };
}
