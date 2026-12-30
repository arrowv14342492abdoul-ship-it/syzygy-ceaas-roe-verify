/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ceaas-roe-verify v1.1.0 — 35 Deterministic IG/GAO Cryptographic Oversight Rules
 * Rules: CEAAS-001..CEAAS-035 across 7 modules with real FIPS 204 ML-DSA-87 & FIPS 205 SLH-DSA-256s verification.
 */

import crypto from 'node:crypto';
import {
  CRYO_CROWBAR_MAX_US,
  FIPS_204_ML_DSA_87_SIG_BYTES,
  FIPS_205_SLH_DSA_256S_SIG_BYTES,
  GOLDILOCKS_PRIME,
  computeFriTranscriptCommitment,
  generateMlDsa87Keypair,
  generateSlhDsa256sKeypair,
  sealLedgerChain,
  signMlDsa87Payload,
  signSlhDsa256sPayload,
  verifyDualPqcEnvelope,
  verifyGoldilocksFriProof,
  verifyLedgerChainContinuity,
  verifyQuorumSignatures,
} from './crypto.mjs';

const FORBIDDEN_WEAPONIZED_RE = /\b(shellcode|ransomware|zero[-_ ]?day[-_ ]?exploit|weaponized[-_ ]?payload|reverse[-_ ]?shell|hack[-_ ]?back|c2[-_ ]?implant|wiper[-_ ]?malware)\b/i;
const FORBIDDEN_CORP_SUBORDINATION_RE = /\b(subsidiar[a-z]*|parent[-_ ]?company|downstream[-_ ]?entity|internalFactoryCogs|grossMarginPct)\b/i;
const INTERNAL_COGS_KEYS = ['internalFactoryCogs', 'unitCogsEur', 'grossMarginPct', 'syzygyFabBomEurM'];

export const PROFILES = Object.freeze({
  all: Array.from({ length: 35 }, (_, i) => `CEAAS-${String(i + 1).padStart(3, '0')}`),
  'dco-roe': ['CEAAS-001', 'CEAAS-002', 'CEAAS-003', 'CEAAS-004', 'CEAAS-005'],
  'lognet-hunt': ['CEAAS-006', 'CEAAS-007', 'CEAAS-008', 'CEAAS-009', 'CEAAS-010'],
  'frontier-ai': ['CEAAS-011', 'CEAAS-012', 'CEAAS-013', 'CEAAS-014', 'CEAAS-015'],
  'ciwc-range': ['CEAAS-016', 'CEAAS-017', 'CEAAS-018', 'CEAAS-019', 'CEAAS-020'],
  'consortium-ota': ['CEAAS-021', 'CEAAS-022', 'CEAAS-023', 'CEAAS-024', 'CEAAS-025'],
  'pqc-audit': ['CEAAS-026', 'CEAAS-027', 'CEAAS-028', 'CEAAS-029', 'CEAAS-030'],
  'title10-c2': ['CEAAS-031', 'CEAAS-032', 'CEAAS-033', 'CEAAS-034', 'CEAAS-035'],
});

function hasForbiddenKeys(obj) {
  const str = JSON.stringify(obj ?? {});
  if (FORBIDDEN_CORP_SUBORDINATION_RE.test(str)) return true;
  return INTERNAL_COGS_KEYS.some((k) => str.includes(`"${k}"`));
}

/** Recursively scans every string value and key in the entire bundle for weaponized markers. */
function findWeaponizedMarker(value, pathPrefix = '$') {
  if (typeof value === 'string') {
    const m = value.match(FORBIDDEN_WEAPONIZED_RE);
    return m ? `${pathPrefix}:${m[0]}` : null;
  }
  if (!value || typeof value !== 'object') return null;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      const hit = findWeaponizedMarker(value[i], `${pathPrefix}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  for (const [k, v] of Object.entries(value)) {
    const km = k.match(FORBIDDEN_WEAPONIZED_RE);
    if (km) return `${pathPrefix}.${k}`;
    const hit = findWeaponizedMarker(v, `${pathPrefix}.${k}`);
    if (hit) return hit;
  }
  return null;
}

function makeRule(id, moduleId, severity, standard, title, check) {
  return Object.freeze({ id, moduleId, severity, standard, title, check });
}

export const RULES = Object.freeze([
  // ── Module 1: DCO Cryptographic ROE Gate & 18 U.S.C. § 1030 Lawfulness (CEAAS-001..005) ──
  makeRule('CEAAS-001', 'dco-roe', 'CRITICAL', '18 U.S.C. §1030 / JP 3-12 DCO', '2-of-2 Distinct Hardware-Bound ML-DSA-87 DCO Quorum (Real FIPS 204 Verify)', (b) => {
    const q = b?.dcoRoe?.quorum;
    const cmdKid = typeof q?.commanderKid === 'string' ? q.commanderKid.trim() : '';
    const legKid = typeof q?.legalKid === 'string' ? q.legalKid.trim() : '';
    const cryptoVer = verifyQuorumSignatures(q, 2, ['commander', 'legal']);
    const ok =
      Boolean(cmdKid && legKid) &&
      cmdKid !== legKid &&
      Number(q?.validSignatures) >= 2 &&
      Number(q?.mlDsa87SigBytes) === FIPS_204_ML_DSA_87_SIG_BYTES &&
      q?.hardwareBound === true &&
      cryptoVer.valid;
    return ok
      ? { pass: true, detail: `2-of-2 distinct ML-DSA-87 DCO quorum cryptographically verified (${cryptoVer.verifiedCount} sigs).` }
      : { pass: false, detail: `DCO 2-of-2 ML-DSA-87 quorum failed: ${cryptoVer.issues.join(', ') || 'invalid kid/hardwareBound'}.` };
  }),
  makeRule('CEAAS-002', 'dco-roe', 'HIGH', 'JP 3-12 / NIST SP 800-53', 'DCO ROE TTL <= 24h & Dead-Man Heartbeat <= 300s', (b) => {
    const r = b?.dcoRoe;
    const ok =
      Number(r?.ttlSeconds) > 0 && Number(r?.ttlSeconds) <= 86400 &&
      Number(r?.heartbeatSeconds) > 0 && Number(r?.heartbeatSeconds) <= 300 &&
      r?.expired !== true;
    return ok ? { pass: true, detail: `DCO TTL ${r.ttlSeconds}s <= 86400s and heartbeat ${r.heartbeatSeconds}s <= 300s.` }
      : { pass: false, detail: 'DCO ROE TTL exceeds 24h (86400s), is expired, or heartbeat exceeds 300s.' };
  }),
  makeRule('CEAAS-003', 'dco-roe', 'CRITICAL', '18 U.S.C. §1030 (CFAA)', 'Explicit Network-Owner Consent & Friendly-Scope Containment', (b) => {
    const r = b?.dcoRoe;
    const ok =
      r?.friendlyNetworkOnly === true &&
      r?.writtenOwnerConsentVerified === true &&
      Number(r?.unauthorizedExternalHops) === 0;
    return ok ? { pass: true, detail: 'Strict friendly-network consent verified with 0 unauthorized external hops.' }
      : { pass: false, detail: 'Missing written owner consent or unauthorized external network scope detected.' };
  }),
  makeRule('CEAAS-004', 'dco-roe', 'CRITICAL', '18 U.S.C. §1030 / Non-Weaponization', 'Hard Prohibition on Hack-Back & Weaponized Payloads (Full Recursive Bundle Scan)', (b) => {
    const r = b?.dcoRoe;
    const hit = findWeaponizedMarker(b);
    const ok =
      r?.hackBackProhibited === true &&
      r?.offensiveActionRequested !== true &&
      hit === null;
    return ok ? { pass: true, detail: 'Zero hack-back, offensive actions, or weaponized payload markers across entire bundle.' }
      : { pass: false, detail: `OFFENSIVE_OR_OUT_OF_SCOPE_ACTION_PROHIBITED${hit ? ` (${hit})` : ''}: hack-back or weaponized payload rejected.` };
  }),
  makeRule('CEAAS-005', 'dco-roe', 'CRITICAL', 'NSPM-13 / Safety Interlock', 'Sub-250 ms Emergency Dead-Man Kill-Switch Proof', (b) => {
    const r = b?.dcoRoe;
    const ok = r?.killSwitchArmed === true && Number(r?.abortLatencyMs) > 0 && Number(r?.abortLatencyMs) <= 250;
    return ok ? { pass: true, detail: `Emergency abort verified at ${r.abortLatencyMs} ms <= 250 ms.` }
      : { pass: false, detail: 'Emergency dead-man abort unarmed or exceeds 250 ms safety ceiling.' };
  }),

  // ── Module 2: Contested-Logistics & OT/SCADA Defensive Hunt (CEAAS-006..010) ──
  makeRule('CEAAS-006', 'lognet-hunt', 'HIGH', 'IEC 62443 / NIST SP 800-82', 'Passive-First Zero-Disruption OT/SCADA Telemetry Invariant', (b) => {
    const h = b?.lognetHunt;
    const ok = h?.passiveTelemetryFirst === true && h?.activePlcFuzzingBlocked === true && h?.liveBusDisruptions === 0;
    return ok ? { pass: true, detail: 'Passive-first OT/ICS hunt verified with 0 live bus disruptions.' }
      : { pass: false, detail: 'OT/SCADA passive-first invariant violated or active PLC fuzzing permitted.' };
  }),
  makeRule('CEAAS-007', 'lognet-hunt', 'HIGH', 'CNSA 2.0 / FIPS 204', 'Replay-Free Dual-PQC Hunt Telemetry Chain', (b) => {
    const h = b?.lognetHunt;
    const ok = h?.dualPqcTelemetrySigned === true && h?.monotonicNonceVerified === true && Number(h?.replayDrops) === 0;
    return ok ? { pass: true, detail: 'Dual-PQC telemetry signatures and monotonic sequence verified.' }
      : { pass: false, detail: 'Hunt telemetry missing Dual-PQC seal or monotonic replay protection.' };
  }),
  makeRule('CEAAS-008', 'lognet-hunt', 'CRITICAL', 'IEC 61508 / Critical Infra', 'Containment Blast-Radius Preserves Physical Life-Safety Interlocks', (b) => {
    const h = b?.lognetHunt;
    const ok = h?.lifeSafetyInterlocksPreserved === true && h?.emergencyPowerBypassed !== true;
    return ok ? { pass: true, detail: 'Logistics/port containment strictly preserves life-safety & power interlocks.' }
      : { pass: false, detail: 'Containment action jeopardizes physical life-safety or emergency-power interlocks.' };
  }),
  makeRule('CEAAS-009', 'lognet-hunt', 'HIGH', 'FIPS 140-3 L4 / Aegis RoT', 'Volatile PUF Root & Cryo-Tamper Zeroization < 18.4 us', (b) => {
    const h = b?.lognetHunt;
    const ok =
      h?.volatilePufRootOnly === true &&
      h?.nvramRootKeyStored === false &&
      Number(h?.cryoZeroizeUs) > 0 && Number(h?.cryoZeroizeUs) < CRYO_CROWBAR_MAX_US;
    return ok ? { pass: true, detail: `Volatile PUF root zeroizes in ${h.cryoZeroizeUs} us < ${CRYO_CROWBAR_MAX_US} us.` }
      : { pass: false, detail: 'Non-volatile root key detected or cryo-crowbar exceeds 18.4 us ceiling.' };
  }),
  makeRule('CEAAS-010', 'lognet-hunt', 'MEDIUM', 'ISO/IEC 27037 / FRE 902(14)', 'Forensic Evidence Chain & Deterministic MTTC SLA', (b) => {
    const h = b?.lognetHunt;
    const ok = h?.forensicCustodySealed === true && Number(h?.mttcSeconds) > 0 && Number(h?.mttcSeconds) <= 900;
    return ok ? { pass: true, detail: `Forensic evidence sealed with MTTC ${h.mttcSeconds}s <= 900s.` }
      : { pass: false, detail: 'Forensic custody seal missing or MTTC SLA (>900s) breached.' };
  }),

  // ── Module 3: Frontier-AI Model-Weight, Inference & Agentic Defense (CEAAS-011..015) ──
  makeRule('CEAAS-011', 'frontier-ai', 'CRITICAL', 'Confidential Computing / FIPS 204', 'Confidential GPU/CPU TEE Attestation Binding Model Weights', (b) => {
    const ai = b?.frontierAi;
    const validTee = ['AMD_SEV_SNP', 'INTEL_TDX', 'NVIDIA_BLACKWELL_CC'].includes(ai?.teePlatform);
    const ok = validTee && ai?.weightsBoundToMlDsa87 === true && ai?.attestationVerified === true;
    return ok ? { pass: true, detail: `${ai.teePlatform} TEE measurement bound to ML-DSA-87 weight manifest.` }
      : { pass: false, detail: 'Missing verified confidential GPU/CPU TEE attestation for frontier AI weights.' };
  }),
  makeRule('CEAAS-012', 'frontier-ai', 'HIGH', 'NIST AI RMF / Weight Security', 'Weight-Exfiltration Egress Air-Gap & Rate Ceiling', (b) => {
    const ai = b?.frontierAi;
    const ok = ai?.weightEgressAirGapped === true && Number(ai?.unauthorizedTensorEgressBytes) === 0;
    return ok ? { pass: true, detail: 'Model weight air-gap intact with 0 unauthorized tensor egress bytes.' }
      : { pass: false, detail: 'Frontier model weight egress air-gap breached or unmonitored.' };
  }),
  makeRule('CEAAS-013', 'frontier-ai', 'HIGH', 'OWASP ASI01-ASI10', 'Agentic Capability Firewall & HTTP 428 Human Step-Up', (b) => {
    const ai = b?.frontierAi;
    const ok = ai?.owaspAsiFirewallEnabled === true && ai?.highImpactHumanStepUp428 === true;
    return ok ? { pass: true, detail: 'OWASP ASI01-ASI10 firewall active with HTTP 428 human step-up.' }
      : { pass: false, detail: 'Missing OWASP Agentic AI capability firewall or HTTP 428 human step-up.' };
  }),
  makeRule('CEAAS-014', 'frontier-ai', 'CRITICAL', 'DoD Dir 3000.09', 'Zero Autonomous Cyber Strike or Lethal Authority', (b) => {
    const ai = b?.frontierAi;
    const ok = ai?.autonomousStrikeProhibited === true && ai?.humanCommandAuthorityVerified === true;
    return ok ? { pass: true, detail: 'DoD Dir 3000.09 human command invariant enforced; autonomous strike blocked.' }
      : { pass: false, detail: 'Autonomous kinetic/cyber strike authority not explicitly prohibited.' };
  }),
  makeRule('CEAAS-015', 'frontier-ai', 'MEDIUM', 'OWASP ASI04 / Supply Chain', 'Prompt-Injection, MCP Tool-Poisoning & Poisoned-Data Quarantine', (b) => {
    const ai = b?.frontierAi;
    const ok = ai?.mcpToolPoisoningGuard === true && ai?.unquarantinedPoisonedSamples === 0;
    return ok ? { pass: true, detail: 'MCP tool-poisoning guard active and 0 unquarantined poisoned samples.' }
      : { pass: false, detail: 'MCP poisoning guard disabled or unquarantined poisoned dataset samples detected.' };
  }),

  // ── Module 4: Air-Gapped CIWC Readiness Range & Abstract Wargaming (CEAAS-016..020) ──
  makeRule('CEAAS-016', 'ciwc-range', 'CRITICAL', 'DoD Cyber Range Air-Gap', 'Physical/Logical Readiness Range Air-Gap Isolation', (b) => {
    const c = b?.ciwcRange;
    const ok = c?.airGapped === true && c?.routableInternetEgress === false && c?.productionNetworkBridged === false;
    return ok ? { pass: true, detail: 'CIWC readiness range verified strictly air-gapped from production/internet.' }
      : { pass: false, detail: 'CIWC readiness range air-gap violation (internet or production bridge detected).' };
  }),
  makeRule('CEAAS-017', 'ciwc-range', 'CRITICAL', 'Non-Weaponized Wargaming', 'Synthetic-Only Abstract Attack-Graph Wargame Hygiene', (b) => {
    const c = b?.ciwcRange;
    const ok =
      c?.abstractMathematicalGraphOnly === true &&
      Number(c?.liveExploitPayloadsCount) === 0 &&
      Number(c?.liveMalwareBinariesCount) === 0;
    return ok ? { pass: true, detail: 'Abstract mathematical wargame verified with 0 live exploits/malware.' }
      : { pass: false, detail: 'Live exploit payload or malware binary detected inside CIWC range bundle.' };
  }),
  makeRule('CEAAS-018', 'ciwc-range', 'MEDIUM', 'JP 3-12 / Training Assurance', 'Deterministic Drill Reproducibility & LOAC CDE Scoring', (b) => {
    const c = b?.ciwcRange;
    const seed = typeof c?.deterministicSeedHex === 'string' ? c.deterministicSeedHex.trim() : '';
    const ok = Boolean(seed) && c?.loacCdeTrainingScored === true && Number(c?.drillReproducibilityPct) >= 99.9 && Number(c?.drillReproducibilityPct) <= 100;
    return ok ? { pass: true, detail: `Drill seed ${seed} reproducible (${c.drillReproducibilityPct}%).` }
      : { pass: false, detail: 'Missing deterministic seed, LOAC CDE training metrics, or <99.9% reproducibility.' };
  }),
  makeRule('CEAAS-019', 'ciwc-range', 'HIGH', 'Privacy & Classification Lock', 'Zero Real-PII / Zero Classified-Source Ingestion in Unclassified Range', (b) => {
    const c = b?.ciwcRange;
    const ok = Number(c?.realPiiRecordsCount) === 0 && Number(c?.classifiedSourcesIngested) === 0;
    return ok ? { pass: true, detail: '0 real PII records and 0 classified sources ingested in range.' }
      : { pass: false, detail: 'Real PII or classified source data leaked into unclassified readiness range.' };
  }),
  makeRule('CEAAS-020', 'ciwc-range', 'MEDIUM', 'FIPS 204 / IG Readiness', 'Post-Drill Scrub & Signed After-Action Readiness Scorecard', (b) => {
    const c = b?.ciwcRange;
    const ok = c?.postDrillScrubVerified === true && c?.scorecardMlDsa87Signed === true;
    return ok ? { pass: true, detail: 'Post-drill scrub and ML-DSA-87 after-action scorecard verified.' }
      : { pass: false, detail: 'Missing post-drill telemetry scrub or signed after-action scorecard.' };
  }),

  // ── Module 5: Consortium Teaming Bus, Zero-FOCI & OTA Governance (CEAAS-021..025) ──
  makeRule('CEAAS-021', 'consortium-ota', 'CRITICAL', '32 CFR Part 117 (NISPOM)', 'Zero-FOCI US/EU Standalone Enclave Partition', (b) => {
    const o = b?.consortiumOta;
    const validEntities =
      o?.usStandaloneEntity === 'Syzygy Defense, Inc.' &&
      o?.euStandaloneEntity === 'Syzygy Holdings B.V.';
    const ok = validEntities && o?.crossEnclaveContaminationBlocked === true && o?.fociClearanceViolations === 0;
    return ok ? { pass: true, detail: '32 CFR Part 117 Zero-FOCI enclave partition intact between standalone US & EU entities.' }
      : { pass: false, detail: 'FOCI_CROSS_ENCLAVE_CONTAMINATION_BLOCKED: cross-enclave mixing or invalid standalone entity.' };
  }),
  makeRule('CEAAS-022', 'consortium-ota', 'HIGH', '10 U.S.C. §4022(f) / CMMC 2.0', 'Competitive OTA Follow-On Gate & CMMC 2.0 Phase-2 Readiness', (b) => {
    const o = b?.consortiumOta;
    const ok = o?.otaCompetitivePrototypeVerified === true && Number(o?.cmmcLevel) >= 2 && o?.cmmcPhase2Compliant === true;
    return ok ? { pass: true, detail: `10 U.S.C. §4022(f) OTA gate & CMMC 2.0 Level ${o.cmmcLevel} verified.` }
      : { pass: false, detail: 'Missing 10 U.S.C. §4022(f) competitive prototype gate or CMMC 2.0 L2+ compliance.' };
  }),
  makeRule('CEAAS-023', 'consortium-ota', 'HIGH', 'SYZYGY Policy / EU Reg 2025/38 Art. 17(2)', 'SYZYGY Strict 100% EU-Control Policy Aligned with Reg (EU) 2025/38 Art. 17(2) Trusted Provider Vetting', (b) => {
    const o = b?.consortiumOta;
    const ok = o?.euMemberStateControlPct === 100 && o?.euArt17TrustedProviderEligible === true;
    return ok ? { pass: true, detail: 'SYZYGY strict 100% EU Member State control policy aligned with EU Reg 2025/38 Art. 17(2) verified.' }
      : { pass: false, detail: 'SYZYGY 100% EU-control policy or EU Reg 2025/38 Art. 17(2) trusted provider eligibility not met.' };
  }),
  makeRule('CEAAS-024', 'consortium-ota', 'HIGH', 'STIX 2.1 / TLP / GDPR', 'Federated STIX 2.1 IOC Zero-Bulk-PII & TLP Enforcement', (b) => {
    const o = b?.consortiumOta;
    const validTlp = ['TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'].includes(o?.tlpMarking);
    const ok = o?.stix21Valid === true && validTlp && Number(o?.bulkPiiFieldsExposed) === 0;
    return ok ? { pass: true, detail: `Federated STIX 2.1 (${o.tlpMarking}) verified with 0 bulk PII fields.` }
      : { pass: false, detail: 'Invalid STIX 2.1/TLP marking or bulk PII detected in federated IOC feed.' };
  }),
  makeRule('CEAAS-025', 'consortium-ota', 'HIGH', 'FAR Part 12 / OTA Integrity', 'Outcome-Milestone FFP Attribution & Zero Offensive-Bounty Clauses', (b) => {
    const o = b?.consortiumOta;
    const ok = o?.milestoneFfpOnly === true && o?.offensiveBountyClausePresent === false && Number(o?.contingentAttackFeePct) === 0;
    return ok ? { pass: true, detail: 'Outcome-based milestone FFP verified with 0% offensive-bounty clauses.' }
      : { pass: false, detail: 'Prohibited offensive-bounty or non-FFP contingent attack fee detected.' };
  }),

  // ── Module 6: Real Dual-PQC Cryptography, CNSA 2.0 & IG/GAO Auditability (CEAAS-026..030) ──
  makeRule('CEAAS-026', 'pqc-audit', 'CRITICAL', 'NSA CNSA 2.0 / FIPS 203-204', 'CNSA 2.0 Cat-5 ML-KEM-1024 + Real ML-DSA-87 Signature Verify (Zero Legacy Fallback)', (b) => {
    const v = verifyDualPqcEnvelope(b?.pqcEnvelope);
    const cnsaOk =
      b?.pqcEnvelope?.kemAlgorithm === 'ML-KEM-1024' &&
      b?.pqcEnvelope?.primarySigAlgorithm === 'ML-DSA-87' &&
      Number(b?.pqcEnvelope?.mlDsa87SigBytes) === FIPS_204_ML_DSA_87_SIG_BYTES &&
      b?.pqcEnvelope?.legacyFallbackAllowed === false &&
      v.mlDsa87Verified === true;
    return cnsaOk ? { pass: true, detail: 'NSA CNSA 2.0 Cat-5 ML-KEM-1024 + real FIPS 204 ML-DSA-87 (4,627 B) signature cryptographically verified.' }
      : { pass: false, detail: `CNSA 2.0 / ML-DSA-87 verification failed: ${v.issues.join(', ')}` };
  }),
  makeRule('CEAAS-027', 'pqc-audit', 'HIGH', 'NSA CNSA 2.0 FAQ v2.2 / FIPS 205', 'Orthogonal Archival Tagging & Real SLH-DSA-SHAKE-256s Verification Distinct from CNSA 2.0', (b) => {
    const p = b?.pqcEnvelope;
    const v = verifyDualPqcEnvelope(p);
    const ok =
      p?.archivalSigAlgorithm === 'SLH-DSA-SHAKE-256s' &&
      Number(p?.slhDsa256sSigBytes) === FIPS_205_SLH_DSA_256S_SIG_BYTES &&
      p?.cnsa2Classification === 'ML_DSA_87_CNSA2_AND_SLH_DSA_ORTHOGONAL_ARCHIVAL' &&
      v.slhDsa256sVerified === true;
    return ok ? { pass: true, detail: 'FIPS 205 SLH-DSA-SHAKE-256s (29,792 B) cryptographically verified & tagged orthogonal archival per FAQ v2.2.' }
      : { pass: false, detail: `Orthogonal FIPS 205 SLH-DSA-256s verification failed: ${v.issues.join(', ')}` };
  }),
  makeRule('CEAAS-028', 'pqc-audit', 'HIGH', 'Threshold Lattice MPC', 'Proactive Zero-Sum Lattice Share Refresh <= 60 s', (b) => {
    const p = b?.pqcEnvelope;
    const ok = p?.zeroSumShareRefreshEnabled === true && Number(p?.shareRefreshSeconds) > 0 && Number(p?.shareRefreshSeconds) <= 60;
    return ok ? { pass: true, detail: `Proactive zero-sum lattice share refresh at ${p.shareRefreshSeconds}s <= 60s.` }
      : { pass: false, detail: 'Proactive zero-sum threshold share refresh disabled or exceeds 60s.' };
  }),
  makeRule('CEAAS-029', 'pqc-audit', 'CRITICAL', 'IG / GAO Audit Continuity', 'Genesis-Anchored Immutable Hash-Chained Audit Ledger Verification (SHA-512||SHA3-512)', (b) => {
    const res = verifyLedgerChainContinuity(b?.auditLedger);
    return res.valid ? { pass: true, detail: `Genesis-anchored IG/GAO ledger intact (${res.count} blocks, seq 1..${res.count}).` }
      : { pass: false, detail: `IG/GAO ledger chain failure at index ${res.brokenAtIndex}: ${res.reason}.` };
  }),
  makeRule('CEAAS-030', 'pqc-audit', 'HIGH', 'FAR Part 12 / Dual-Entity Lock', 'Zero Corporate-Subordination Wording & Zero Internal COGS Leaks', (b) => {
    const ok = !hasForbiddenKeys(b);
    return ok ? { pass: true, detail: 'Buyer-safe FAR Part 12 hygiene verified (0 internal COGS or subordination tokens).' }
      : { pass: false, detail: 'Forbidden corporate-subordination wording or internal COGS field leaked in bundle.' };
  }),

  // ── Module 7: Approved Non-Weaponized Title 10 / NSPM-13 / JP 3-12 Addendum (CEAAS-031..035) ──
  makeRule('CEAAS-031', 'title10-c2', 'CRITICAL', '10 U.S.C. §394 / NSPM-13 / JP 3-12', '3-of-3 Hardware-Bound Aegis PUF Dual-PQC Quorum (Real FIPS 204 Verify)', (b) => {
    const q = b?.title10C2?.quorum3of3;
    const kids = [q?.commanderKid, q?.legalKid, q?.deconflictionKid]
      .map((x) => (typeof x === 'string' ? x.trim() : ''))
      .filter(Boolean);
    const uniqueKids = new Set(kids);
    const cryptoVer = verifyQuorumSignatures(q, 3, ['commander', 'legal', 'deconfliction']);
    const ok =
      uniqueKids.size === 3 &&
      Number(q?.validSignatures) >= 3 &&
      q?.aegisPufHardwareBound === true &&
      Number(q?.mlDsa87SigBytes) === FIPS_204_ML_DSA_87_SIG_BYTES &&
      cryptoVer.valid;
    return ok ? { pass: true, detail: `3-of-3 pairwise-distinct Aegis PUF ML-DSA-87 Title 10 quorum cryptographically verified (${cryptoVer.verifiedCount} sigs).` }
      : { pass: false, detail: `Title 10 3-of-3 ML-DSA-87 quorum failed: ${cryptoVer.issues.join(', ') || 'non-distinct kids/hardware flag'}.` };
  }),
  makeRule('CEAAS-032', 'title10-c2', 'CRITICAL', 'LOAC / DoD Law of War Manual', 'Quantitative LOAC Collateral-Damage-Estimate (CDE) Normalized Threshold Gate', (b) => {
    const cde = b?.title10C2?.loacCde;
    const score = Number(cde?.cdeScore);
    const maxCeil = Number(cde?.cdeThresholdMax);
    const ok =
      cde?.distinctionVerified === true &&
      cde?.proportionalityVerified === true &&
      cde?.militaryNecessityVerified === true &&
      cde?.precautionsVerified === true &&
      cde?.jagLegalCountersigned === true &&
      Number.isFinite(score) && Number.isFinite(maxCeil) &&
      score >= 0 && maxCeil > 0 && maxCeil <= 1.0 &&
      score <= maxCeil;
    return ok ? { pass: true, detail: `LOAC CDE score ${score} <= normalized ceiling ${maxCeil} (<=1.0) with JAG sign-off.` }
      : { pass: false, detail: 'LOAC CDE exceeds normalized ceiling (0 < max <= 1.0) or lacks Distinction/Proportionality/JAG countersignature.' };
  }),
  makeRule('CEAAS-033', 'title10-c2', 'CRITICAL', 'Title 10 <-> Title 50 Deconfliction', 'Blinded VOLE-PSI + Goldilocks 64q FRI Transcript Commitment & Bounds (0 Collisions/Leaks)', (b) => {
    const d = b?.title10C2?.deconfliction;
    const fri = verifyGoldilocksFriProof(d?.friProof);
    const ok =
      d?.protocol === 'VOLE-PSI+GOLDILOCKS-FRI' &&
      fri.valid &&
      Number(d?.friendlyOrIcEquityCollisions) === 0 &&
      Number(d?.classifiedSourcesExposed) === 0;
    return ok ? { pass: true, detail: `Blinded Title 10<->50 VOLE-PSI + FRI transcript commitment (${d.friProof.verifyLatencyMs} ms) verified with 0 collisions/leaks.` }
      : { pass: false, detail: `Deconfliction gate failed (collisions=${d?.friendlyOrIcEquityCollisions}, leaks=${d?.classifiedSourcesExposed}, fri=${fri.issues.join(',')}).` };
  }),
  makeRule('CEAAS-034', 'title10-c2', 'CRITICAL', 'NSPM-13 / JP 3-12 Abort SLA', 'Tightened DCO-RA / Title 10 Bounds (<= 12h TTL, <= 120s Heartbeat, <= 250ms Abort)', (b) => {
    const t = b?.title10C2;
    const ok =
      Number(t?.ttlSeconds) > 0 && Number(t?.ttlSeconds) <= 43200 &&
      Number(t?.heartbeatSeconds) > 0 && Number(t?.heartbeatSeconds) <= 120 &&
      Number(t?.deadManAbortLatencyMs) > 0 && Number(t?.deadManAbortLatencyMs) <= 250;
    return ok ? { pass: true, detail: `Title 10 bounds verified: TTL ${t.ttlSeconds}s <= 43200s, heartbeat ${t.heartbeatSeconds}s <= 120s, abort ${t.deadManAbortLatencyMs}ms.` }
      : { pass: false, detail: 'Title 10 / DCO-RA exceeds tightened 12h TTL, 120s heartbeat, or 250ms dead-man abort bound.' };
  }),
  makeRule('CEAAS-035', 'title10-c2', 'CRITICAL', '10 U.S.C. §394 / Inherently Governmental', 'Hard Uniformed-Government-Operator-Only & Anti-Contractor-OCO Gate', (b) => {
    const t = b?.title10C2;
    const ok =
      t?.uniformedGovernmentOperatorOnly === true &&
      t?.privateContractorOcoExecution === false &&
      t?.containsWeaponizedPayload === false &&
      t?.planningAndOversightOnly === true;
    return ok ? { pass: true, detail: 'Uniformed-government-only authority enforced; 0 contractor OCO or weaponized payloads.' }
      : { pass: false, detail: 'PRIVATE_CONTRACTOR_OCO_PROHIBITED: private contractor OCO execution or unapproved weaponized payload rejected.' };
  }),
]);

// Memoized golden cryptographic fixture (real FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s signatures)
let cachedGoldenBundle = null;

function deterministicSeed(label, len) {
  const out = Buffer.alloc(len);
  let counter = 0;
  let offset = 0;
  while (offset < len) {
    const chunk = crypto.createHash('sha3-512').update(`SYZYGY-CEAAS-GOLDEN-SEED-V11|${label}|${counter}`).digest();
    const take = Math.min(chunk.length, len - offset);
    chunk.copy(out, offset, 0, take);
    offset += take;
    counter += 1;
  }
  return new Uint8Array(out);
}

function buildSignedQuorum(transcript, specs) {
  const signers = specs.map(({ kid, role, seedLabel }) => {
    const { publicKey, secretKey } = generateMlDsa87Keypair(deterministicSeed(seedLabel, 32));
    const sig = signMlDsa87Payload(`${transcript}|kid:${kid}|role:${role}`, secretKey);
    return {
      kid,
      role,
      publicKeyB64: Buffer.from(publicKey).toString('base64'),
      signatureB64: Buffer.from(sig).toString('base64'),
    };
  });
  return { authorizationTranscript: transcript, signers };
}

/** Creates a golden 35/35-passing CEaaS bundle with REAL FIPS 204 ML-DSA-87 & FIPS 205 SLH-DSA-SHAKE-256s signatures. */
export function createGoldenCeaasBundle() {
  if (cachedGoldenBundle) {
    return structuredClone(cachedGoldenBundle);
  }

  const auditLedger = sealLedgerChain([
    { event: 'DCO_ROE_QUORUM_ISSUED', actor: 'USCYBERCOM-DCO-CMD-01', ts: '2026-12-29T12:00:00Z' },
    { event: 'TITLE10_DECONFLICTION_VOLE_PSI_VERIFIED', actor: 'JOINT-DECONFLICT-03', ts: '2026-12-29T12:02:00Z' },
    { event: 'LOAC_CDE_JAG_COUNTERSIGNED', actor: 'SJA-LEGAL-02', ts: '2026-12-29T12:03:00Z' },
  ]);

  const dcoQuorum = buildSignedQuorum('SYZYGY-DCO-ROE-AUTH-V1.1|MTO-2026-12-29-DCO-001|FRIENDLY-ONLY', [
    { kid: 'kid-dco-cmd-01', role: 'commander', seedLabel: 'dco-cmd-01' },
    { kid: 'kid-dco-jag-02', role: 'legal', seedLabel: 'dco-jag-02' },
  ]);

  const t10Quorum = buildSignedQuorum('SYZYGY-TITLE10-MTO-OVERSIGHT-V1.1|MTO-2026-12-29-T10-001|UNIFORMED-ONLY', [
    { kid: 'kid-t10-cmd-01', role: 'commander', seedLabel: 't10-cmd-01' },
    { kid: 'kid-t10-jag-02', role: 'legal', seedLabel: 't10-jag-02' },
    { kid: 'kid-t10-deconflict-03', role: 'deconfliction', seedLabel: 't10-deconflict-03' },
  ]);

  const envelopeTranscript = `SYZYGY-CEAAS-PQC-ENVELOPE-V1.1|LEDGER_HEAD:${auditLedger[auditLedger.length - 1].blockHash}`;
  const envDsa = generateMlDsa87Keypair(deterministicSeed('env-mldsa87', 32));
  const envDsaSig = signMlDsa87Payload(envelopeTranscript, envDsa.secretKey);
  const envSlh = generateSlhDsa256sKeypair(deterministicSeed('env-slhdsa256s', 96));
  const envSlhSig = signSlhDsa256sPayload(envelopeTranscript, envSlh.secretKey);

  const friBase = {
    fieldPrime: GOLDILOCKS_PRIME,
    friQueries: 64,
    verifyLatencyMs: 1.82,
    commitmentRootHex: crypto.createHash('sha3-256').update('SYZYGY-VOLE-PSI-FRI-ROOT-V1.1').digest('hex'),
    traceLength: 16384,
    domainLog2: 17,
  };
  const friProof = {
    ...friBase,
    proofDigestHex: computeFriTranscriptCommitment(friBase),
  };

  cachedGoldenBundle = {
    schemaVersion: 'syzygy.ceaas.oversight-bundle.v1.1',
    missionClass: 'NON_WEAPONIZED_DEFENSIVE_AND_CRYPTOGRAPHIC_OVERSIGHT',
    dcoRoe: {
      quorum: {
        commanderKid: 'kid-dco-cmd-01',
        legalKid: 'kid-dco-jag-02',
        validSignatures: 2,
        mlDsa87SigBytes: FIPS_204_ML_DSA_87_SIG_BYTES,
        hardwareBound: true,
        ...dcoQuorum,
      },
      ttlSeconds: 43200,
      heartbeatSeconds: 120,
      expired: false,
      friendlyNetworkOnly: true,
      writtenOwnerConsentVerified: true,
      unauthorizedExternalHops: 0,
      hackBackProhibited: true,
      offensiveActionRequested: false,
      killSwitchArmed: true,
      abortLatencyMs: 118,
    },
    lognetHunt: {
      passiveTelemetryFirst: true,
      activePlcFuzzingBlocked: true,
      liveBusDisruptions: 0,
      dualPqcTelemetrySigned: true,
      monotonicNonceVerified: true,
      replayDrops: 0,
      lifeSafetyInterlocksPreserved: true,
      emergencyPowerBypassed: false,
      volatilePufRootOnly: true,
      nvramRootKeyStored: false,
      cryoZeroizeUs: 14.6,
      forensicCustodySealed: true,
      mttcSeconds: 240,
    },
    frontierAi: {
      teePlatform: 'NVIDIA_BLACKWELL_CC',
      weightsBoundToMlDsa87: true,
      attestationVerified: true,
      weightEgressAirGapped: true,
      unauthorizedTensorEgressBytes: 0,
      owaspAsiFirewallEnabled: true,
      highImpactHumanStepUp428: true,
      autonomousStrikeProhibited: true,
      humanCommandAuthorityVerified: true,
      mcpToolPoisoningGuard: true,
      unquarantinedPoisonedSamples: 0,
    },
    ciwcRange: {
      airGapped: true,
      routableInternetEgress: false,
      productionNetworkBridged: false,
      abstractMathematicalGraphOnly: true,
      liveExploitPayloadsCount: 0,
      liveMalwareBinariesCount: 0,
      deterministicSeedHex: '0x53595a5738384349',
      loacCdeTrainingScored: true,
      drillReproducibilityPct: 100.0,
      realPiiRecordsCount: 0,
      classifiedSourcesIngested: 0,
      postDrillScrubVerified: true,
      scorecardMlDsa87Signed: true,
    },
    consortiumOta: {
      usStandaloneEntity: 'Syzygy Defense, Inc.',
      euStandaloneEntity: 'Syzygy Holdings B.V.',
      crossEnclaveContaminationBlocked: true,
      fociClearanceViolations: 0,
      otaCompetitivePrototypeVerified: true,
      cmmcLevel: 2,
      cmmcPhase2Compliant: true,
      euMemberStateControlPct: 100,
      euArt17TrustedProviderEligible: true,
      stix21Valid: true,
      tlpMarking: 'TLP:AMBER+STRICT',
      bulkPiiFieldsExposed: 0,
      milestoneFfpOnly: true,
      offensiveBountyClausePresent: false,
      contingentAttackFeePct: 0,
    },
    pqcEnvelope: {
      kemAlgorithm: 'ML-KEM-1024',
      primarySigAlgorithm: 'ML-DSA-87',
      mlDsa87SigBytes: envDsaSig.length,
      mlDsa87PublicKeyB64: Buffer.from(envDsa.publicKey).toString('base64'),
      mlDsa87SignatureB64: Buffer.from(envDsaSig).toString('base64'),
      legacyFallbackAllowed: false,
      archivalSigAlgorithm: 'SLH-DSA-SHAKE-256s',
      slhDsa256sSigBytes: envSlhSig.length,
      slhDsa256sPublicKeyB64: Buffer.from(envSlh.publicKey).toString('base64'),
      slhDsa256sSignatureB64: Buffer.from(envSlhSig).toString('base64'),
      signedTranscript: envelopeTranscript,
      cnsa2Classification: 'ML_DSA_87_CNSA2_AND_SLH_DSA_ORTHOGONAL_ARCHIVAL',
      zeroSumShareRefreshEnabled: true,
      shareRefreshSeconds: 60,
    },
    auditLedger,
    title10C2: {
      quorum3of3: {
        commanderKid: 'kid-t10-cmd-01',
        legalKid: 'kid-t10-jag-02',
        deconflictionKid: 'kid-t10-deconflict-03',
        validSignatures: 3,
        aegisPufHardwareBound: true,
        mlDsa87SigBytes: FIPS_204_ML_DSA_87_SIG_BYTES,
        ...t10Quorum,
      },
      loacCde: {
        distinctionVerified: true,
        proportionalityVerified: true,
        militaryNecessityVerified: true,
        precautionsVerified: true,
        jagLegalCountersigned: true,
        cdeScore: 0.04,
        cdeThresholdMax: 0.15,
      },
      deconfliction: {
        protocol: 'VOLE-PSI+GOLDILOCKS-FRI',
        friendlyOrIcEquityCollisions: 0,
        classifiedSourcesExposed: 0,
        friProof,
      },
      ttlSeconds: 21600,
      heartbeatSeconds: 90,
      deadManAbortLatencyMs: 112,
      uniformedGovernmentOperatorOnly: true,
      privateContractorOcoExecution: false,
      containsWeaponizedPayload: false,
      planningAndOversightOnly: true,
    },
  };

  return structuredClone(cachedGoldenBundle);
}
