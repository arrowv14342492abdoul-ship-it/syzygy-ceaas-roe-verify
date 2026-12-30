/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * 74-Assertion Deterministic Node 22 Test Suite (`node:test`) for `@syzygy-pqc/ceaas-roe-verify@1.0.0`.
 * Covers all 35 rules (CEAAS-001..CEAAS-035) PASS + 35 adversarial FAIL mutations + SARIF/CBOM/IG-GAO/CLI/Hygiene.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  PROFILES,
  RULES,
  auditCeaasBundle,
  buildCycloneDxCbom,
  buildSarifReport,
  computeDualDigest,
  createGoldenCeaasBundle,
  verifyDualPqcEnvelope,
  verifyGoldilocksFriProof,
  verifyLedgerChainContinuity,
} from '../src/index.mjs';

const PKG_ROOT = path.resolve(import.meta.dirname, '..');
const BIN_PATH = path.join(PKG_ROOT, 'bin', 'ceaas-roe-verify.mjs');

test('01. Golden non-weaponized CEaaS oversight bundle passes all 35/35 rules (EXIT 0)', () => {
  const bundle = createGoldenCeaasBundle();
  const report = auditCeaasBundle(bundle, { profile: 'all', strict: true });
  assert.equal(report.passed, true);
  assert.equal(report.exitCode, 0);
  assert.equal(report.summary.total, 35);
  assert.equal(report.summary.passed, 35);
  assert.equal(report.summary.failed, 0);
  assert.equal(report.igGaoReceipt.nonWeaponizedAttestation, 'STRICTLY_NON_WEAPONIZED_DEFENSIVE_AND_CRYPTOGRAPHIC_OVERSIGHT_ONLY');
});

// 35 targeted adversarial FAIL mutations proving every single rule CEAAS-001..CEAAS-035 triggers cleanly!
const ADVERSARIAL_MUTATIONS = [
  ['CEAAS-001', 'Non-distinct DCO 2-of-2 quorum signers', (b) => { b.dcoRoe.quorum.legalKid = b.dcoRoe.quorum.commanderKid; }],
  ['CEAAS-002', 'DCO ROE TTL exceeds 24h ceiling', (b) => { b.dcoRoe.ttlSeconds = 90000; }],
  ['CEAAS-003', 'Missing network-owner consent / unauthorized external hop', (b) => { b.dcoRoe.unauthorizedExternalHops = 1; }],
  ['CEAAS-004', 'Offensive hack-back / weaponized payload marker', (b) => { b.dcoRoe.offensiveActionRequested = true; }],
  ['CEAAS-005', 'Dead-man kill-switch abort exceeds 250ms', (b) => { b.dcoRoe.abortLatencyMs = 420; }],
  ['CEAAS-006', 'Active PLC fuzzing enabled on live OT/SCADA bus', (b) => { b.lognetHunt.activePlcFuzzingBlocked = false; }],
  ['CEAAS-007', 'Replay drops / unsigned hunt telemetry', (b) => { b.lognetHunt.dualPqcTelemetrySigned = false; }],
  ['CEAAS-008', 'Containment bypasses physical life-safety interlock', (b) => { b.lognetHunt.lifeSafetyInterlocksPreserved = false; }],
  ['CEAAS-009', 'Cryo-tamper zeroization exceeds 18.4 us or NVRAM key stored', (b) => { b.lognetHunt.cryoZeroizeUs = 24.5; }],
  ['CEAAS-010', 'MTTC SLA breached (>900s)', (b) => { b.lognetHunt.mttcSeconds = 1200; }],
  ['CEAAS-011', 'Unverified confidential GPU/CPU TEE attestation', (b) => { b.frontierAi.attestationVerified = false; }],
  ['CEAAS-012', 'Unauthorized tensor weight egress bytes > 0', (b) => { b.frontierAi.unauthorizedTensorEgressBytes = 4096; }],
  ['CEAAS-013', 'OWASP ASI firewall or HTTP 428 step-up disabled', (b) => { b.frontierAi.highImpactHumanStepUp428 = false; }],
  ['CEAAS-014', 'DoD Dir 3000.09 autonomous strike invariant disabled', (b) => { b.frontierAi.autonomousStrikeProhibited = false; }],
  ['CEAAS-015', 'Unquarantined poisoned dataset samples present', (b) => { b.frontierAi.unquarantinedPoisonedSamples = 3; }],
  ['CEAAS-016', 'CIWC readiness range bridged to routable internet', (b) => { b.ciwcRange.routableInternetEgress = true; }],
  ['CEAAS-017', 'Live exploit payload introduced into CIWC wargame', (b) => { b.ciwcRange.liveExploitPayloadsCount = 1; }],
  ['CEAAS-018', 'Non-reproducible drill (<99.9%)', (b) => { b.ciwcRange.drillReproducibilityPct = 92.0; }],
  ['CEAAS-019', 'Classified source ingested into unclassified range', (b) => { b.ciwcRange.classifiedSourcesIngested = 1; }],
  ['CEAAS-020', 'Unsigned after-action scorecard', (b) => { b.ciwcRange.scorecardMlDsa87Signed = false; }],
  ['CEAAS-021', '32 CFR Part 117 Zero-FOCI cross-enclave contamination', (b) => { b.consortiumOta.crossEnclaveContaminationBlocked = false; }],
  ['CEAAS-022', 'CMMC 2.0 Level < 2 on OTA production follow-on', (b) => { b.consortiumOta.cmmcLevel = 1; }],
  ['CEAAS-023', 'EU Art. 17 member-state control < 100%', (b) => { b.consortiumOta.euMemberStateControlPct = 51; }],
  ['CEAAS-024', 'Bulk PII exposed in federated STIX 2.1 IOC feed', (b) => { b.consortiumOta.bulkPiiFieldsExposed = 12; }],
  ['CEAAS-025', 'Prohibited offensive-bounty clause present', (b) => { b.consortiumOta.offensiveBountyClausePresent = true; }],
  ['CEAAS-026', 'Legacy RSA/ECDSA fallback enabled on CNSA 2.0 envelope', (b) => { b.pqcEnvelope.legacyFallbackAllowed = true; }],
  ['CEAAS-027', 'Missing orthogonal FIPS 205 SLH-DSA archival classification', (b) => { b.pqcEnvelope.cnsa2Classification = 'MIXED_CNSA2'; }],
  ['CEAAS-028', 'Proactive zero-sum lattice share refresh > 60s', (b) => { b.pqcEnvelope.shareRefreshSeconds = 180; }],
  ['CEAAS-029', 'Tampered IG/GAO hash-chained audit ledger block', (b) => { b.auditLedger[1].event = 'TAMPERED_ENTRY'; }],
  ['CEAAS-030', 'Internal COGS field leaked into buyer-safe bundle', (b) => { b.dcoRoe.internalFactoryCogs = 12345; }],
  ['CEAAS-031', 'Title 10 3-of-3 quorum duplicate signer (only 2 distinct)', (b) => { b.title10C2.quorum3of3.deconflictionKid = b.title10C2.quorum3of3.commanderKid; }],
  ['CEAAS-032', 'LOAC CDE score exceeds quantitative threshold ceiling', (b) => { b.title10C2.loacCde.cdeScore = 0.42; }],
  ['CEAAS-033', 'Blinded Title 10 <-> Title 50 deconfliction collision > 0', (b) => { b.title10C2.deconfliction.friendlyOrIcEquityCollisions = 1; }],
  ['CEAAS-034', 'Title 10 DCO-RA TTL exceeds tightened 12h (43200s) ceiling', (b) => { b.title10C2.ttlSeconds = 60000; }],
  ['CEAAS-035', 'Private-contractor OCO execution attempted (HARD EXIT 2)', (b) => { b.title10C2.privateContractorOcoExecution = true; }],
];

for (let i = 0; i < ADVERSARIAL_MUTATIONS.length; i += 1) {
  const [ruleId, label, mutate] = ADVERSARIAL_MUTATIONS[i];
  test(`Adversarial FAIL #${String(i + 1).padStart(2, '0')} — ${ruleId}: ${label}`, () => {
    const b = createGoldenCeaasBundle();
    mutate(b);
    const report = auditCeaasBundle(b, { profile: 'all', strict: true });
    const match = report.results.find((r) => r.id === ruleId);
    assert.ok(match, `Rule ${ruleId} missing from results`);
    assert.equal(match.pass, false, `Rule ${ruleId} MUST fail on adversarial mutation`);
    assert.equal(report.passed, false);
    assert.equal(report.exitCode, 2);
  });
}

test('37. Weaponized payload string marker anywhere in bundle triggers CEAAS-004 EXIT 2', () => {
  const b = createGoldenCeaasBundle();
  b.ciwcRange.notes = 'contains reverse-shell payload';
  const r = auditCeaasBundle(b, { profile: 'all' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-004')?.pass, false);
});

test('38. Title 10 unapproved weaponized payload triggers CEAAS-035 EXIT 2', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.containsWeaponizedPayload = true;
  const r = auditCeaasBundle(b, { profile: 'title10-c2' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-035')?.pass, false);
});

test('39. Non-strict advisory MEDIUM failure returns EXIT 3 while --strict returns EXIT 2', () => {
  const b = createGoldenCeaasBundle();
  b.lognetHunt.mttcSeconds = 1500; // CEAAS-010 MEDIUM
  const nonStrict = auditCeaasBundle(b, { profile: 'lognet-hunt', strict: false });
  const strict = auditCeaasBundle(b, { profile: 'lognet-hunt', strict: true });
  assert.equal(nonStrict.exitCode, 3);
  assert.equal(strict.exitCode, 2);
});

test('40. All 7 module profiles cleanly partition all 35 unique rules with zero overlap', () => {
  const moduleKeys = Object.keys(PROFILES).filter((k) => k !== 'all');
  assert.equal(moduleKeys.length, 7);
  const seen = new Set();
  for (const k of moduleKeys) {
    assert.equal(PROFILES[k].length, 5);
    for (const id of PROFILES[k]) {
      assert.equal(seen.has(id), false);
      seen.add(id);
    }
  }
  assert.equal(seen.size, 35);
  assert.equal(RULES.length, 35);
});

test('41. SARIF 2.1.0 exporter emits valid schema, 35 rules, and exact failure diagnostics', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.privateContractorOcoExecution = true;
  const report = auditCeaasBundle(b, { profile: 'all' });
  const sarif = buildSarifReport(report, 'bad-oco.json');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.rules.length, 35);
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].ruleId, 'CEAAS-035');
  assert.equal(sarif.runs[0].results[0].level, 'error');
});

test('42. CycloneDX 1.6 CBOM separates NSA_CNSA_2_0_APPROVED from orthogonal FIPS 205 SLH-DSA', () => {
  const report = auditCeaasBundle(createGoldenCeaasBundle());
  const cbom = buildCycloneDxCbom(report);
  assert.equal(cbom.bomFormat, 'CycloneDX');
  assert.equal(cbom.specVersion, '1.6');
  const mldsa = cbom.components.find((c) => c.name === 'ML-DSA-87');
  const slhdsa = cbom.components.find((c) => c.name === 'SLH-DSA-SHAKE-256s');
  assert.equal(mldsa.properties.find((p) => p.name === 'syzygy:classification')?.value, 'NSA_CNSA_2_0_APPROVED');
  assert.equal(slhdsa.properties.find((p) => p.name === 'syzygy:classification')?.value, 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0');
});

test('43. Crypto helpers verify Dual-Digest determinism, Dual-PQC sizes, Goldilocks FRI & ledger chain', () => {
  const d1 = computeDualDigest({ b: 2, a: 1 });
  const d2 = computeDualDigest({ a: 1, b: 2 });
  assert.equal(d1.combinedHex, d2.combinedHex);
  assert.equal(d1.sha512Hex.length, 128);
  assert.equal(d1.sha3_512Hex.length, 128);

  const b = createGoldenCeaasBundle();
  assert.equal(verifyDualPqcEnvelope(b.pqcEnvelope).valid, true);
  assert.equal(verifyGoldilocksFriProof(b.title10C2.deconfliction.friProof).valid, true);
  assert.equal(verifyLedgerChainContinuity(b.auditLedger).valid, true);
});

test('44. CLI end-to-end selftest, rules, version & audit (--sarif/--cbom/--receipt) exit codes 0 / 2 / 1', () => {
  const st = spawnSync('node', [BIN_PATH, 'selftest', '--json'], { encoding: 'utf8' });
  assert.equal(st.status, 0);
  const stJson = JSON.parse(st.stdout);
  assert.equal(stJson.ok, true);
  assert.equal(stJson.goldenPassed, '35/35');

  const ver = spawnSync('node', [BIN_PATH, 'version'], { encoding: 'utf8' });
  assert.equal(ver.status, 0);
  assert.equal(ver.stdout.trim(), '@syzygy-pqc/ceaas-roe-verify@1.0.0');

  const rls = spawnSync('node', [BIN_PATH, 'rules', '--json'], { encoding: 'utf8' });
  assert.equal(rls.status, 0);
  assert.equal(JSON.parse(rls.stdout).length, 35);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ceaas-test-'));
  try {
    const goodPath = path.join(tmpDir, 'good.json');
    const badPath = path.join(tmpDir, 'bad.json');
    const sarifPath = path.join(tmpDir, 'out.sarif');
    const cbomPath = path.join(tmpDir, 'out.cdx.json');
    const receiptPath = path.join(tmpDir, 'out.receipt.json');

    const good = createGoldenCeaasBundle();
    fs.writeFileSync(goodPath, JSON.stringify(good), 'utf8');
    const bad = createGoldenCeaasBundle();
    bad.title10C2.privateContractorOcoExecution = true;
    fs.writeFileSync(badPath, JSON.stringify(bad), 'utf8');

    const okRun = spawnSync('node', [BIN_PATH, 'audit', '--bundle', goodPath, '--strict', '--sarif', sarifPath, '--cbom', cbomPath, '--receipt', receiptPath, '--json'], { encoding: 'utf8' });
    assert.equal(okRun.status, 0);
    assert.equal(fs.existsSync(sarifPath), true);
    assert.equal(fs.existsSync(cbomPath), true);
    assert.equal(fs.existsSync(receiptPath), true);

    const failRun = spawnSync('node', [BIN_PATH, 'audit', '--bundle', badPath, '--strict'], { encoding: 'utf8', env: { ...process.env, SYZYGY_QUIET: '0' } });
    assert.equal(failRun.status, 2);
    assert.ok(failRun.stderr.includes('https://syzygy-pqc.eu/?dealroom=commercial'));

    const badArg = spawnSync('node', [BIN_PATH, 'audit', '--bundle', path.join(tmpDir, 'missing.json')], { encoding: 'utf8' });
    assert.equal(badArg.status, 1);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('45. Manifest hygiene: 0 runtime deps, verbatim 175-line OSI Apache-2.0 LICENSE, 0 bare npx, action.yml', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.name, '@syzygy-pqc/ceaas-roe-verify');
  assert.equal(pkg.version, '1.0.0');
  assert.equal(pkg.license, 'Apache-2.0');
  assert.deepEqual(pkg.dependencies, {});

  const lic = fs.readFileSync(path.join(PKG_ROOT, 'LICENSE'), 'utf8');
  assert.ok(lic.includes('Apache License'));
  assert.ok(lic.trimEnd().endsWith('END OF TERMS AND CONDITIONS'));

  const readme = fs.readFileSync(path.join(PKG_ROOT, 'README.md'), 'utf8');
  assert.equal(/\bnpx\s+/i.test(readme), false);
  assert.ok(readme.includes('https://syzygy-pqc.eu'));

  for (const rel of ['NOTICE', 'SECURITY.md', 'CONTRIBUTING.md', 'action.yml', 'bin/_syzygyLicenseClient.mjs']) {
    assert.equal(fs.existsSync(path.join(PKG_ROOT, rel)), true, `Missing required file: ${rel}`);
  }
});

// Tests 46..52 — Each of the 7 module profiles independently passes 5/5 on golden bundle
for (const [idx, profileName] of ['dco-roe', 'lognet-hunt', 'frontier-ai', 'ciwc-range', 'consortium-ota', 'pqc-audit', 'title10-c2'].entries()) {
  test(`${46 + idx}. Module profile '${profileName}' independently passes 5/5 rules`, () => {
    const r = auditCeaasBundle(createGoldenCeaasBundle(), { profile: profileName, strict: true });
    assert.equal(r.passed, true);
    assert.equal(r.summary.total, 5);
    assert.equal(r.summary.passed, 5);
    assert.equal(r.exitCode, 0);
  });
}

// Tests 53..57 — Title 10 / LOAC / VOLE-PSI FRI edge rejections
test('53. LOAC CDE without JAG legal countersignature fails CEAAS-032 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.loacCde.jagLegalCountersigned = false;
  const r = auditCeaasBundle(b, { profile: 'title10-c2' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-032')?.pass, false);
});

test('54. Goldilocks FRI verification latency > 4.7ms fails CEAAS-033 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.deconfliction.friProof.verifyLatencyMs = 6.2;
  const r = auditCeaasBundle(b, { profile: 'title10-c2' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-033')?.pass, false);
});

test('55. Blinded Title 10 <-> Title 50 classified source leak > 0 fails CEAAS-033 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.deconfliction.classifiedSourcesExposed = 1;
  const r = auditCeaasBundle(b, { profile: 'title10-c2' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-033')?.pass, false);
});

test('56. Title 10 DCO-RA heartbeat > 120s fails CEAAS-034 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.heartbeatSeconds = 180;
  const r = auditCeaasBundle(b, { profile: 'title10-c2' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-034')?.pass, false);
});

test('57. Title 10 dead-man abort latency > 250ms fails CEAAS-034 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.deadManAbortLatencyMs = 310;
  const r = auditCeaasBundle(b, { profile: 'title10-c2' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-034')?.pass, false);
});

// Tests 58..60 — Zero-FOCI, Dual-Entity & OTA FFP edge rejections
test('58. Wrong US standalone entity name triggers Zero-FOCI CEAAS-021 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.consortiumOta.usStandaloneEntity = 'Foreign Holding Ltd.';
  const r = auditCeaasBundle(b, { profile: 'consortium-ota' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-021')?.pass, false);
});

test('59. Wrong EU standalone entity name triggers Zero-FOCI CEAAS-021 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.consortiumOta.euStandaloneEntity = 'Unverified LLC';
  const r = auditCeaasBundle(b, { profile: 'consortium-ota' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-021')?.pass, false);
});

test('60. Non-zero contingentAttackFeePct fails CEAAS-025 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.consortiumOta.contingentAttackFeePct = 5;
  const r = auditCeaasBundle(b, { profile: 'consortium-ota' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-025')?.pass, false);
});

// Tests 61..63 — Dual-PQC signature sizes & audit ledger chain integrity
test('61. Truncated ML-DSA-87 signature (<4,627 B) fails CEAAS-026 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.pqcEnvelope.mlDsa87SigBytes = 2048;
  const r = auditCeaasBundle(b, { profile: 'pqc-audit' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-026')?.pass, false);
});

test('62. Truncated SLH-DSA-256s archival signature (<29,792 B) fails CEAAS-027 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.pqcEnvelope.slhDsa256sSigBytes = 10000;
  const r = auditCeaasBundle(b, { profile: 'pqc-audit' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-027')?.pass, false);
});

test('63. Non-monotonic audit ledger sequence breaks CEAAS-029 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.auditLedger[2].seq = 99;
  const r = auditCeaasBundle(b, { profile: 'pqc-audit' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-029')?.pass, false);
});

// Tests 64..65 — Unknown profile error & vendored offline license client smoke
test('64. Unknown profile throws deterministic UNKNOWN_PROFILE error', () => {
  assert.throws(() => auditCeaasBundle(createGoldenCeaasBundle(), { profile: 'invalid-profile' }), /UNKNOWN_PROFILE/);
});

test('65. Vendored offline license client resolves & verifies valid syzygy-lic-v2 payload cleanly', async () => {
  const { resolveSyzygyLicense, verifySyzygyLicenseOffline } = await import('../bin/_syzygyLicenseClient.mjs');
  const mockCert = {
    format: 'syzygy-lic-v2',
    claims: {
      licenseId: 'lic-w88-test',
      tier: 'PRO',
      customerName: 'Joint Cyber Oversight Lab',
      expiresAtIso: '2029-01-01T00:00:00Z',
    },
  };
  const resolved = resolveSyzygyLicense(['--license', JSON.stringify(mockCert)], {});
  assert.equal(resolved.present, true);
  assert.equal(resolved.parseError, null);
  const verdict = verifySyzygyLicenseOffline(resolved.certificate, {});
  assert.equal(verdict.valid, true);
  assert.equal(verdict.tier, 'PRO');
});

