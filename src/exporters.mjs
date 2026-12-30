/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ceaas-roe-verify v1.1.0 — OASIS SARIF 2.1.0, Dynamic CycloneDX 1.6 CBOM & IG/GAO Receipt Exporters
 */

import { computeDualDigest, verifyDualPqcEnvelope, verifyGoldilocksFriProof } from './crypto.mjs';
import { RULES } from './rules.mjs';

export const PACKAGE_NAME = '@syzygy-pqc/ceaas-roe-verify';
export const PACKAGE_VERSION = '1.1.0';

const KNOWN_OIDS = Object.freeze({
  'ML-KEM-1024': { oid: '2.16.840.1.101.3.4.4.3', primitive: 'kem', param: '1024', qLevel: 5, cLevel: 256, cnsa2: true },
  'ML-DSA-87': { oid: '2.16.840.1.101.3.4.3.19', primitive: 'signature', param: '87', qLevel: 5, cLevel: 256, cnsa2: true },
  'SLH-DSA-SHAKE-256s': { oid: '2.16.840.1.101.3.4.3.30', primitive: 'signature', param: '256s', qLevel: 5, cLevel: 256, cnsa2: false },
});

/** Emits OASIS SARIF 2.1.0 report covering all evaluated rules and failures (§3.20.14 compliant). */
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
        invocations: [{ executionSuccessful: true }],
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
 * Dynamically emits OWASP CycloneDX 1.6 CBOM strictly reflecting the audited bundle's actual
 * cryptographic algorithms & verification outcomes (zero hardcoded PQC on empty or RSA bundles!).
 */
export function buildCycloneDxCbom(auditResult, bundle = null) {
  const components = [];
  const env = bundle?.pqcEnvelope;
  const envCheck = env ? verifyDualPqcEnvelope(env) : { mlDsa87Verified: false, slhDsa256sVerified: false };

  if (env && typeof env === 'object') {
    if (typeof env.kemAlgorithm === 'string' && env.kemAlgorithm.trim()) {
      const name = env.kemAlgorithm.trim();
      const meta = KNOWN_OIDS[name];
      components.push({
        type: 'cryptographic-asset',
        name,
        cryptoProperties: {
          assetType: 'algorithm',
          ...(meta ? { oid: meta.oid } : {}),
          algorithmProperties: {
            primitive: meta?.primitive || 'kem',
            ...(meta ? { parameterSetIdentifier: meta.param, classicalSecurityLevel: meta.cLevel, nistQuantumSecurityLevel: meta.qLevel } : {}),
            cryptoFunctions: ['encapsulate', 'decapsulate'],
          },
        },
        properties: [
          { name: 'syzygy:classification', value: meta?.cnsa2 ? 'NSA_CNSA_2_0_APPROVED' : 'NON_CNSA_2_0_OBSERVED' },
        ],
      });
    }

    if (typeof env.primarySigAlgorithm === 'string' && env.primarySigAlgorithm.trim()) {
      const name = env.primarySigAlgorithm.trim();
      const meta = KNOWN_OIDS[name];
      components.push({
        type: 'cryptographic-asset',
        name,
        cryptoProperties: {
          assetType: 'algorithm',
          ...(meta ? { oid: meta.oid } : {}),
          algorithmProperties: {
            primitive: 'signature',
            ...(meta ? { parameterSetIdentifier: meta.param, classicalSecurityLevel: meta.cLevel, nistQuantumSecurityLevel: meta.qLevel } : {}),
            cryptoFunctions: ['sign', 'verify'],
          },
        },
        properties: [
          { name: 'syzygy:classification', value: meta?.cnsa2 ? 'NSA_CNSA_2_0_APPROVED' : 'NON_CNSA_2_0_OBSERVED' },
          { name: 'syzygy:cryptoSignatureVerified', value: String(Boolean(envCheck.mlDsa87Verified)) },
          ...(env.mlDsa87SigBytes != null ? [{ name: 'syzygy:signatureBytes', value: String(env.mlDsa87SigBytes) }] : []),
        ],
      });
    }

    if (typeof env.archivalSigAlgorithm === 'string' && env.archivalSigAlgorithm.trim()) {
      const name = env.archivalSigAlgorithm.trim();
      const meta = KNOWN_OIDS[name];
      components.push({
        type: 'cryptographic-asset',
        name,
        cryptoProperties: {
          assetType: 'algorithm',
          ...(meta ? { oid: meta.oid } : {}),
          algorithmProperties: {
            primitive: 'signature',
            ...(meta ? { parameterSetIdentifier: meta.param, classicalSecurityLevel: meta.cLevel, nistQuantumSecurityLevel: meta.qLevel } : {}),
            cryptoFunctions: ['sign', 'verify'],
          },
        },
        properties: [
          {
            name: 'syzygy:classification',
            value: name === 'SLH-DSA-SHAKE-256s' ? 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0' : 'OBSERVED_ARCHIVAL_SIG',
          },
          { name: 'syzygy:cryptoSignatureVerified', value: String(Boolean(envCheck.slhDsa256sVerified)) },
          ...(env.slhDsa256sSigBytes != null ? [{ name: 'syzygy:signatureBytes', value: String(env.slhDsa256sSigBytes) }] : []),
        ],
      });
    }

    if (env.legacyFallbackAllowed === true) {
      components.push({
        type: 'cryptographic-asset',
        name: 'LEGACY-CLASSICAL-FALLBACK-ENABLED',
        cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'other' } },
        properties: [{ name: 'syzygy:classification', value: 'NON_COMPLIANT_LEGACY_FALLBACK_VIOLATION' }],
      });
    }
  }

  if (Array.isArray(bundle?.auditLedger) && bundle.auditLedger.length > 0) {
    components.push({
      type: 'cryptographic-asset',
      name: 'SHA-512||SHA3-512',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: { primitive: 'hash', classicalSecurityLevel: 256, cryptoFunctions: ['digest'] },
      },
      properties: [
        { name: 'syzygy:classification', value: 'DUAL_FAMILY_LENGTH_EXTENSION_SAFE' },
        { name: 'syzygy:ledgerBlocks', value: String(bundle.auditLedger.length) },
      ],
    });
  }

  const deconflict = bundle?.title10C2?.deconfliction;
  if (deconflict?.protocol) {
    const friCheck = verifyGoldilocksFriProof(deconflict.friProof);
    components.push({
      type: 'cryptographic-asset',
      name: String(deconflict.protocol),
      cryptoProperties: { assetType: 'protocol', protocolProperties: { type: 'other' } },
      properties: [
        { name: 'syzygy:friTranscriptCommitmentValid', value: String(friCheck.valid) },
        ...(deconflict.friProof?.fieldPrime ? [{ name: 'syzygy:fieldPrime', value: String(deconflict.friProof.fieldPrime) }] : []),
      ],
    });
  }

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
    components,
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
