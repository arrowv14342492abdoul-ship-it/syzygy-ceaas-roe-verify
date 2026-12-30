/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * 78-Test Deterministic Node 22+ Adversarial & Real FIPS 204/205 Test Suite (`node:test`)
 * for `@syzygy-pqc/ceaas-roe-verify@1.1.0`.
 * Proves all 35 rules PASS on real ML-DSA-87 + SLH-DSA-256s golden bundle, 35 adversarial FAIL
 * mutations, forged/random/truncated FIPS 204/205 signature rejections, omitted FRI digest rejection,
 * recursive weaponized scan, whitespace kid rejection, normalized CDE ceiling, genesis ledger checks,
 * dynamic CycloneDX 1.6 CBOM, SARIF 2.1.0 §3.20.14, CLI, and pre-bundled Node 24 Action summary on EXIT 2!
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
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
  computeFriTranscriptCommitment,
  createGoldenCeaasBundle,
  verifyDualPqcEnvelope,
  verifyGoldilocksFriProof,
  verifyLedgerChainContinuity,
} from '../src/index.mjs';

const PKG_ROOT = path.resolve(import.meta.dirname, '..');
const BIN_PATH = path.join(PKG_ROOT, 'bin', 'ceaas-roe-verify.mjs');
const ACTION_DIST_PATH = path.join(PKG_ROOT, 'dist', 'action.mjs');

test('01. Golden non-weaponized CEaaS bundle with real ML-DSA-87 & SLH-DSA-256s sigs passes 35/35 (EXIT 0)', () => {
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
  ['CEAAS-023', 'SYZYGY 100% EU-control policy < 100%', (b) => { b.consortiumOta.euMemberStateControlPct = 51; }],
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

// Wave 89 P0-CRITICAL Cryptographic Rejection Proofs
test('37. Random 4,627-byte forged ML-DSA-87 signature FAILS CEAAS-026 (real FIPS 204 verify)', () => {
  const b = createGoldenCeaasBundle();
  b.pqcEnvelope.mlDsa87SignatureB64 = crypto.randomBytes(4627).toString('base64');
  const r = auditCeaasBundle(b, { profile: 'pqc-audit', strict: true });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-026')?.pass, false);
});

test('38. Random 29,792-byte forged SLH-DSA-SHAKE-256s signature FAILS CEAAS-027 (real FIPS 205 verify)', () => {
  const b = createGoldenCeaasBundle();
  b.pqcEnvelope.slhDsa256sSignatureB64 = crypto.randomBytes(29792).toString('base64');
  const r = auditCeaasBundle(b, { profile: 'pqc-audit', strict: true });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-027')?.pass, false);
});

test('39. Mutated pqcEnvelope.signedTranscript invalidates BOTH ML-DSA-87 & SLH-DSA-256s (CEAAS-026 & 027)', () => {
  const b = createGoldenCeaasBundle();
  b.pqcEnvelope.signedTranscript += '|TAMPERED';
  const r = auditCeaasBundle(b, { profile: 'pqc-audit', strict: true });
  assert.equal(r.results.find((x) => x.id === 'CEAAS-026')?.pass, false);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-027')?.pass, false);
});

test('40. Forged 4,627-byte DCO quorum signer signature FAILS CEAAS-001 (real FIPS 204 quorum verify)', () => {
  const b = createGoldenCeaasBundle();
  b.dcoRoe.quorum.signers[0].signatureB64 = crypto.randomBytes(4627).toString('base64');
  const r = auditCeaasBundle(b, { profile: 'dco-roe' });
  assert.equal(r.results.find((x) => x.id === 'CEAAS-001')?.pass, false);
});

test('41. Reused ML-DSA-87 public key across 2 Title 10 quorum signers FAILS CEAAS-031', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.quorum3of3.signers[2].publicKeyB64 = b.title10C2.quorum3of3.signers[0].publicKeyB64;
  const r = auditCeaasBundle(b, { profile: 'title10-c2' });
  assert.equal(r.results.find((x) => x.id === 'CEAAS-031')?.pass, false);
});

test('42. Omitted or mismatched FRI proofDigestHex FAILS CEAAS-033 (no silent omit pass!)', () => {
  const b1 = createGoldenCeaasBundle();
  delete b1.title10C2.deconfliction.friProof.proofDigestHex;
  assert.equal(auditCeaasBundle(b1, { profile: 'title10-c2' }).results.find((x) => x.id === 'CEAAS-033')?.pass, false);

  const b2 = createGoldenCeaasBundle();
  b2.title10C2.deconfliction.friProof.proofDigestHex = 'f'.repeat(128);
  assert.equal(auditCeaasBundle(b2, { profile: 'title10-c2' }).results.find((x) => x.id === 'CEAAS-033')?.pass, false);
});

// Wave 89 P1-HIGH Rule Bypass Fixes
test('43. Weaponized payload hidden inside lognetHunt.notes FAILS CEAAS-004 (full recursive scan)', () => {
  const b = createGoldenCeaasBundle();
  b.lognetHunt.notes = 'deploy ransomware reverse-shell shellcode c2-implant';
  const r = auditCeaasBundle(b, { profile: 'dco-roe' });
  assert.equal(r.exitCode, 2);
  assert.equal(r.results.find((x) => x.id === 'CEAAS-004')?.pass, false);
});

test('44. Whitespace commanderKid / legalKid rejected by CEAAS-001 & CEAAS-031', () => {
  const b1 = createGoldenCeaasBundle();
  b1.dcoRoe.quorum.commanderKid = '   ';
  b1.dcoRoe.quorum.legalKid = '  ';
  assert.equal(auditCeaasBundle(b1, { profile: 'dco-roe' }).results.find((x) => x.id === 'CEAAS-001')?.pass, false);

  const b2 = createGoldenCeaasBundle();
  b2.title10C2.quorum3of3.deconflictionKid = '   ';
  assert.equal(auditCeaasBundle(b2, { profile: 'title10-c2' }).results.find((x) => x.id === 'CEAAS-031')?.pass, false);
});

test('45. Absurd cdeThresholdMax (9999999 > 1.0) FAILS CEAAS-032', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.loacCde.cdeThresholdMax = 9999999;
  assert.equal(auditCeaasBundle(b, { profile: 'title10-c2' }).results.find((x) => x.id === 'CEAAS-032')?.pass, false);
});

test('46. Truncated auditLedger slice missing genesis (seq=1, prevHash=0x00..00) FAILS CEAAS-029', () => {
  const b = createGoldenCeaasBundle();
  b.auditLedger = [b.auditLedger[2]];
  const r = auditCeaasBundle(b, { profile: 'pqc-audit' });
  assert.equal(r.results.find((x) => x.id === 'CEAAS-029')?.pass, false);
});

test('47. Dynamic CycloneDX 1.6 CBOM reflects actual bundle algorithms (zero fake PQC on empty or RSA bundle!)', () => {
  const golden = createGoldenCeaasBundle();
  const goldenReport = auditCeaasBundle(golden);
  const goldenCbom = buildCycloneDxCbom(goldenReport, golden);
  assert.equal(goldenCbom.bomFormat, 'CycloneDX');
  assert.equal(goldenCbom.specVersion, '1.6');
  const mldsa = goldenCbom.components.find((c) => c.name === 'ML-DSA-87');
  const slhdsa = goldenCbom.components.find((c) => c.name === 'SLH-DSA-SHAKE-256s');
  assert.equal(mldsa.properties.find((p) => p.name === 'syzygy:classification')?.value, 'NSA_CNSA_2_0_APPROVED');
  assert.equal(mldsa.properties.find((p) => p.name === 'syzygy:cryptoSignatureVerified')?.value, 'true');
  assert.equal(slhdsa.properties.find((p) => p.name === 'syzygy:classification')?.value, 'NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0');
  assert.equal(slhdsa.properties.find((p) => p.name === 'syzygy:cryptoSignatureVerified')?.value, 'true');

  // Empty bundle must NOT emit fake PQC components!
  const emptyCbom = buildCycloneDxCbom(auditCeaasBundle({}), {});
  assert.equal(emptyCbom.components.length, 0);

  // RSA bundle must report RSA + legacy violation, NOT fake ML-DSA-87!
  const rsaBundle = { pqcEnvelope: { kemAlgorithm: 'RSA-2048', primarySigAlgorithm: 'ECDSA-P256', legacyFallbackAllowed: true } };
  const rsaCbom = buildCycloneDxCbom(auditCeaasBundle(rsaBundle, { profile: 'pqc-audit' }), rsaBundle);
  assert.ok(rsaCbom.components.some((c) => c.name === 'RSA-2048'));
  assert.ok(rsaCbom.components.some((c) => c.name === 'LEGACY-CLASSICAL-FALLBACK-ENABLED'));
  assert.equal(rsaCbom.components.some((c) => c.name === 'ML-DSA-87'), false);
});

test('48. Non-strict advisory MEDIUM failure returns EXIT 3 while --strict returns EXIT 2', () => {
  const b = createGoldenCeaasBundle();
  b.lognetHunt.mttcSeconds = 1500; // CEAAS-010 MEDIUM
  const nonStrict = auditCeaasBundle(b, { profile: 'lognet-hunt', strict: false });
  const strict = auditCeaasBundle(b, { profile: 'lognet-hunt', strict: true });
  assert.equal(nonStrict.exitCode, 3);
  assert.equal(strict.exitCode, 2);
});

test('49. All 7 module profiles cleanly partition all 35 unique rules with zero overlap', () => {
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

test('50. SARIF 2.1.0 exporter emits valid §3.20.14 executionSuccessful:true, 35 rules & exact diagnostics', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.privateContractorOcoExecution = true;
  const report = auditCeaasBundle(b, { profile: 'all' });
  const sarif = buildSarifReport(report, 'bad-oco.json');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].invocations[0].executionSuccessful, true);
  assert.equal(sarif.runs[0].tool.driver.rules.length, 35);
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].ruleId, 'CEAAS-035');
});

test('51. Crypto helpers verify Dual-Digest determinism (-0 normalization), Dual-PQC, FRI commitment & ledger', () => {
  const d1 = computeDualDigest({ b: 2, a: -0 });
  const d2 = computeDualDigest({ a: 0, b: 2 });
  assert.equal(d1.combinedHex, d2.combinedHex);
  assert.equal(d1.sha512Hex.length, 128);
  assert.equal(d1.sha3_512Hex.length, 128);

  const b = createGoldenCeaasBundle();
  assert.equal(verifyDualPqcEnvelope(b.pqcEnvelope).valid, true);
  assert.equal(verifyGoldilocksFriProof(b.title10C2.deconfliction.friProof).valid, true);
  assert.equal(computeFriTranscriptCommitment(b.title10C2.deconfliction.friProof), b.title10C2.deconfliction.friProof.proofDigestHex);
  assert.equal(verifyLedgerChainContinuity(b.auditLedger).valid, true);
});

test('52. CLI end-to-end selftest, rules, version, directory rejection & audit (--sarif/--cbom/--receipt)', () => {
  const st = spawnSync('node', [BIN_PATH, 'selftest', '--json'], { encoding: 'utf8' });
  assert.equal(st.status, 0);
  const stJson = JSON.parse(st.stdout);
  assert.equal(stJson.ok, true);
  assert.equal(stJson.goldenPassed, '35/35');

  const ver = spawnSync('node', [BIN_PATH, 'version'], { encoding: 'utf8' });
  assert.equal(ver.status, 0);
  assert.equal(ver.stdout.trim(), '@syzygy-pqc/ceaas-roe-verify@1.1.0');

  const rls = spawnSync('node', [BIN_PATH, 'rules', '--json'], { encoding: 'utf8' });
  assert.equal(rls.status, 0);
  assert.equal(JSON.parse(rls.stdout).length, 35);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ceaas-v11-test-'));
  try {
    const goodPath = path.join(tmpDir, 'good.json');
    const badPath = path.join(tmpDir, 'bad.json');
    const sarifPath = path.join(tmpDir, 'out.sarif');
    const cbomPath = path.join(tmpDir, 'out.cdx.json');
    const receiptPath = path.join(tmpDir, 'out.receipt.json');

    fs.writeFileSync(goodPath, JSON.stringify(createGoldenCeaasBundle()), 'utf8');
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

    const dirRun = spawnSync('node', [BIN_PATH, 'audit', '--bundle', tmpDir], { encoding: 'utf8' });
    assert.equal(dirRun.status, 1);

    const badLic = spawnSync('node', [BIN_PATH, 'selftest', '--license', path.join(tmpDir, 'missing.lic.json')], { encoding: 'utf8' });
    assert.equal(badLic.status, 0);
    assert.ok(badLic.stderr.includes('unreadable --license'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('53. Pre-bundled Node 24 Action dist/action.mjs writes real $GITHUB_STEP_SUMMARY on BOTH EXIT 0 and EXIT 2', () => {
  assert.equal(fs.existsSync(ACTION_DIST_PATH), true, 'Missing pre-bundled dist/action.mjs');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ceaas-action-'));
  try {
    const sumPass = path.join(tmpDir, 'summary-pass.md');
    const sumFail = path.join(tmpDir, 'summary-fail.md');
    const badPath = path.join(tmpDir, 'bad-action.json');
    const bad = createGoldenCeaasBundle();
    bad.title10C2.privateContractorOcoExecution = true;
    fs.writeFileSync(badPath, JSON.stringify(bad), 'utf8');

    const okAct = spawnSync('node', [ACTION_DIST_PATH], {
      encoding: 'utf8',
      env: { ...process.env, INPUT_PROFILE: 'pqc-audit', GITHUB_STEP_SUMMARY: sumPass },
    });
    assert.equal(okAct.status, 0);
    const passMd = fs.readFileSync(sumPass, 'utf8');
    assert.ok(passMd.includes('5/5'));
    assert.ok(passMd.includes('pqc-audit'));

    const failAct = spawnSync('node', [ACTION_DIST_PATH], {
      encoding: 'utf8',
      env: { ...process.env, INPUT_BUNDLE: badPath, INPUT_PROFILE: 'title10-c2', GITHUB_STEP_SUMMARY: sumFail },
    });
    assert.equal(failAct.status, 2);
    const failMd = fs.readFileSync(sumFail, 'utf8');
    assert.ok(failMd.includes('FAIL (EXIT 2)'));
    assert.ok(failMd.includes('4/5'));
    assert.ok(failMd.includes('CEAAS-035'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('54. Manifest hygiene: v1.1.0, deps=1 (@noble/post-quantum), OSI LICENSE, 0 bare npx, Node 24 action.yml w/ pqc-audit', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(PKG_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.name, '@syzygy-pqc/ceaas-roe-verify');
  assert.equal(pkg.version, '1.1.0');
  assert.equal(pkg.license, 'Apache-2.0');
  assert.deepEqual(pkg.dependencies, { '@noble/post-quantum': '^0.8.0' });

  const actionYml = fs.readFileSync(path.join(PKG_ROOT, 'action.yml'), 'utf8');
  assert.ok(actionYml.includes("using: 'node24'"));
  assert.ok(actionYml.includes("main: 'dist/action.mjs'"));
  assert.ok(actionYml.includes('pqc-audit'));

  const readme = fs.readFileSync(path.join(PKG_ROOT, 'README.md'), 'utf8');
  assert.equal(/\bnpx\s+/i.test(readme), false);
  assert.ok(readme.includes('@noble/post-quantum'));
  assert.ok(!/zero[- ]dependency/i.test(readme));
});

// Tests 55..61 — Each of the 7 module profiles independently passes 5/5 on golden bundle
for (const [idx, profileName] of ['dco-roe', 'lognet-hunt', 'frontier-ai', 'ciwc-range', 'consortium-ota', 'pqc-audit', 'title10-c2'].entries()) {
  test(`${55 + idx}. Module profile '${profileName}' independently passes 5/5 rules`, () => {
    const r = auditCeaasBundle(createGoldenCeaasBundle(), { profile: profileName, strict: true });
    assert.equal(r.passed, true);
    assert.equal(r.summary.total, 5);
    assert.equal(r.summary.passed, 5);
    assert.equal(r.exitCode, 0);
  });
}

// Tests 62..78 — Additional adversarial edge rejections
test('62. LOAC CDE without JAG legal countersignature fails CEAAS-032 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.loacCde.jagLegalCountersigned = false;
  assert.equal(auditCeaasBundle(b, { profile: 'title10-c2' }).results.find((x) => x.id === 'CEAAS-032')?.pass, false);
});

test('63. Goldilocks FRI verification latency > 4.7ms fails CEAAS-033 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.deconfliction.friProof.verifyLatencyMs = 8.4;
  assert.equal(auditCeaasBundle(b, { profile: 'title10-c2' }).results.find((x) => x.id === 'CEAAS-033')?.pass, false);
});

test('64. Goldilocks FRI queries < 64 fails CEAAS-033 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.deconfliction.friProof.friQueries = 32;
  assert.equal(auditCeaasBundle(b, { profile: 'title10-c2' }).results.find((x) => x.id === 'CEAAS-033')?.pass, false);
});

test('65. Blinded Title 10 <-> Title 50 classified source leak > 0 fails CEAAS-033 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.deconfliction.classifiedSourcesExposed = 1;
  assert.equal(auditCeaasBundle(b, { profile: 'title10-c2' }).results.find((x) => x.id === 'CEAAS-033')?.pass, false);
});

test('66. Title 10 DCO-RA heartbeat > 120s fails CEAAS-034 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.heartbeatSeconds = 180;
  assert.equal(auditCeaasBundle(b, { profile: 'title10-c2' }).results.find((x) => x.id === 'CEAAS-034')?.pass, false);
});

test('67. Title 10 dead-man abort latency > 250ms fails CEAAS-034 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.deadManAbortLatencyMs = 310;
  assert.equal(auditCeaasBundle(b, { profile: 'title10-c2' }).results.find((x) => x.id === 'CEAAS-034')?.pass, false);
});

test('68. Wrong US standalone entity name triggers Zero-FOCI CEAAS-021 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.consortiumOta.usStandaloneEntity = 'Foreign Subsidiary LLC';
  assert.equal(auditCeaasBundle(b, { profile: 'consortium-ota' }).results.find((x) => x.id === 'CEAAS-021')?.pass, false);
});

test('69. Wrong EU standalone entity name triggers Zero-FOCI CEAAS-021 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.consortiumOta.euStandaloneEntity = 'Unverified Offshore Corp';
  assert.equal(auditCeaasBundle(b, { profile: 'consortium-ota' }).results.find((x) => x.id === 'CEAAS-021')?.pass, false);
});

test('70. Non-zero contingentAttackFeePct fails CEAAS-025 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.consortiumOta.contingentAttackFeePct = 5;
  assert.equal(auditCeaasBundle(b, { profile: 'consortium-ota' }).results.find((x) => x.id === 'CEAAS-025')?.pass, false);
});

test('71. Truncated ML-DSA-87 signature (<4,627 B) fails CEAAS-026 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.pqcEnvelope.mlDsa87SigBytes = 2048;
  assert.equal(auditCeaasBundle(b, { profile: 'pqc-audit' }).results.find((x) => x.id === 'CEAAS-026')?.pass, false);
});

test('72. Truncated SLH-DSA-256s archival signature (<29,792 B) fails CEAAS-027 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.pqcEnvelope.slhDsa256sSigBytes = 7856;
  assert.equal(auditCeaasBundle(b, { profile: 'pqc-audit' }).results.find((x) => x.id === 'CEAAS-027')?.pass, false);
});

test('73. Non-monotonic audit ledger sequence breaks CEAAS-029 (EXIT 2)', () => {
  const b = createGoldenCeaasBundle();
  b.auditLedger[2].seq = 9;
  assert.equal(auditCeaasBundle(b, { profile: 'pqc-audit' }).results.find((x) => x.id === 'CEAAS-029')?.pass, false);
});

test('74. Unknown profile throws deterministic UNKNOWN_PROFILE error', () => {
  assert.throws(() => auditCeaasBundle(createGoldenCeaasBundle(), { profile: 'nonexistent' }), /UNKNOWN_PROFILE/);
});

test('75. Null / empty {} bundle fails 34/35 cleanly without throwing', () => {
  const rEmpty = auditCeaasBundle({});
  assert.equal(rEmpty.exitCode, 2);
  assert.equal(rEmpty.summary.failed, 34);
  const rNull = auditCeaasBundle(null);
  assert.equal(rNull.exitCode, 2);
  assert.equal(rNull.summary.failed, 34);
});

test('76. Missing DCO quorum authorizationTranscript fails CEAAS-001', () => {
  const b = createGoldenCeaasBundle();
  delete b.dcoRoe.quorum.authorizationTranscript;
  assert.equal(auditCeaasBundle(b, { profile: 'dco-roe' }).results.find((x) => x.id === 'CEAAS-001')?.pass, false);
});

test('77. Missing FRI commitmentRootHex fails CEAAS-033', () => {
  const b = createGoldenCeaasBundle();
  delete b.title10C2.deconfliction.friProof.commitmentRootHex;
  assert.equal(auditCeaasBundle(b, { profile: 'title10-c2' }).results.find((x) => x.id === 'CEAAS-033')?.pass, false);
});

test('78. Title 10 unapproved weaponized payload triggers CEAAS-035 EXIT 2', () => {
  const b = createGoldenCeaasBundle();
  b.title10C2.containsWeaponizedPayload = true;
  assert.equal(auditCeaasBundle(b, { profile: 'title10-c2' }).results.find((x) => x.id === 'CEAAS-035')?.pass, false);
});
