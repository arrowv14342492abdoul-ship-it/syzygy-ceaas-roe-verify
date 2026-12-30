/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ceaas-roe-verify v1.1.0 — Public ESM API (`@noble/post-quantum` FIPS 204/205 Verified)
 * 35 deterministic IG/GAO cryptographic oversight rules (CEAAS-001..CEAAS-035).
 */

import { PROFILES, RULES, createGoldenCeaasBundle } from './rules.mjs';
import { buildCycloneDxCbom, buildIgGaoReceipt, buildSarifReport, PACKAGE_NAME, PACKAGE_VERSION } from './exporters.mjs';
import {
  canonicalizeJson,
  computeDualDigest,
  computeFriTranscriptCommitment,
  generateMlDsa87Keypair,
  generateSlhDsa256sKeypair,
  sealLedgerChain,
  signMlDsa87Payload,
  signSlhDsa256sPayload,
  verifyDualPqcEnvelope,
  verifyGoldilocksFriProof,
  verifyLedgerChainContinuity,
  verifyMlDsa87Signature,
  verifyQuorumSignatures,
  verifySlhDsa256sSignature,
} from './crypto.mjs';

export function auditCeaasBundle(bundle, opts = {}) {
  const profile = opts.profile || 'all';
  const strict = Boolean(opts.strict);
  const selectedIds = PROFILES[profile];
  if (!selectedIds) {
    throw new Error(`UNKNOWN_PROFILE:${profile}`);
  }
  const idSet = new Set(selectedIds);
  const selectedRules = RULES.filter((r) => idSet.has(r.id));

  const results = selectedRules.map((rule) => {
    const out = rule.check(bundle);
    return {
      id: rule.id,
      moduleId: rule.moduleId,
      severity: rule.severity,
      standard: rule.standard,
      title: rule.title,
      pass: Boolean(out?.pass),
      detail: String(out?.detail || ''),
    };
  });

  const failedCriticalOrHigh = results.filter((r) => !r.pass && (r.severity === 'CRITICAL' || r.severity === 'HIGH'));
  const failedAdvisory = results.filter((r) => !r.pass && r.severity !== 'CRITICAL' && r.severity !== 'HIGH');
  const passed = failedCriticalOrHigh.length === 0 && (!strict || failedAdvisory.length === 0);
  const exitCode = failedCriticalOrHigh.length > 0 || (strict && failedAdvisory.length > 0)
    ? 2
    : failedAdvisory.length > 0
      ? 3
      : 0;

  const baseResult = {
    verifier: `${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    profile,
    strict,
    auditedAtIso: opts.auditedAtIso || new Date().toISOString(),
    passed,
    exitCode,
    summary: {
      total: results.length,
      passed: results.filter((r) => r.pass).length,
      failed: results.filter((r) => !r.pass).length,
      criticalOrHighFailures: failedCriticalOrHigh.length,
      advisoryFailures: failedAdvisory.length,
    },
    results,
  };

  return {
    ...baseResult,
    igGaoReceipt: buildIgGaoReceipt(baseResult, bundle),
  };
}

export {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  RULES,
  PROFILES,
  createGoldenCeaasBundle,
  buildSarifReport,
  buildCycloneDxCbom,
  buildIgGaoReceipt,
  canonicalizeJson,
  computeDualDigest,
  computeFriTranscriptCommitment,
  generateMlDsa87Keypair,
  generateSlhDsa256sKeypair,
  sealLedgerChain,
  signMlDsa87Payload,
  signSlhDsa256sPayload,
  verifyDualPqcEnvelope,
  verifyGoldilocksFriProof,
  verifyLedgerChainContinuity,
  verifyMlDsa87Signature,
  verifyQuorumSignatures,
  verifySlhDsa256sSignature,
};
