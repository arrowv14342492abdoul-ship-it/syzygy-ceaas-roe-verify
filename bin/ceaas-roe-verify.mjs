#!/usr/bin/env node
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ceaas-roe-verify v1.1.0 — Node 22+ ESM CLI (`@noble/post-quantum` FIPS 204/205 Verified)
 * 35 Deterministic IG/GAO Oversight Rules (CEAAS-001..CEAAS-035).
 * Strictly Non-Weaponized Defensive & Cryptographic Oversight Only.
 */

import fs from 'node:fs';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PROFILES,
  RULES,
  auditCeaasBundle,
  buildCycloneDxCbom,
  buildSarifReport,
  createGoldenCeaasBundle,
} from '../src/index.mjs';
import {
  emitProUpgradeCta,
  formatCiAttestationBadge,
  resolveSyzygyLicense,
  verifySyzygyLicenseOffline,
} from './_syzygyLicenseClient.mjs';

function getArg(args, flag) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) return args[idx + 1];
  const eq = args.find((a) => a.startsWith(`${flag}=`));
  return eq ? eq.slice(flag.length + 1) : null;
}

function printHelp() {
  console.log(`${PACKAGE_NAME}@${PACKAGE_VERSION} — Offline 35-Rule IG/GAO CEaaS ROE & Title 10 Oversight Verifier (Apache-2.0)

USAGE (yarn / node only):
  ceaas-roe-verify audit --bundle <file.json> [--profile all|dco-roe|lognet-hunt|frontier-ai|ciwc-range|consortium-ota|pqc-audit|title10-c2] [--sarif out.sarif] [--cbom out.cdx.json] [--receipt out.json] [--strict] [--json] [--license <file.syzygy-lic.json>]
  ceaas-roe-verify selftest [--json]
  ceaas-roe-verify rules [--profile <name>] [--json]
  ceaas-roe-verify version

EXIT CODES:
  0  All applicable rules PASS
  2  CRITICAL or HIGH rule failure (incl. private-contractor OCO, weaponized payload, FOCI breach, invalid ML-DSA-87/SLH-DSA sig, or --strict WARN)
  3  Advisory MEDIUM warning(s) only (non-strict mode)
  1  Malformed CLI arguments or unreadable JSON`);
}

function runSelftest(asJson) {
  const golden = createGoldenCeaasBundle();
  const passReport = auditCeaasBundle(golden, { profile: 'all', strict: true });

  // Verify hard EXIT 2 rejection of private-contractor OCO & weaponized payloads (CEAAS-004 & CEAAS-035)
  const badOco = structuredClone(golden);
  badOco.title10C2.privateContractorOcoExecution = true;
  badOco.title10C2.uniformedGovernmentOperatorOnly = false;
  badOco.dcoRoe.offensiveActionRequested = true;
  const failReport = auditCeaasBundle(badOco, { profile: 'all', strict: true });

  const failedIds = failReport.results.filter((r) => !r.pass).map((r) => r.id);
  const ok =
    passReport.passed === true &&
    passReport.exitCode === 0 &&
    passReport.summary.passed === 35 &&
    failReport.passed === false &&
    failReport.exitCode === 2 &&
    failedIds.includes('CEAAS-004') &&
    failedIds.includes('CEAAS-035');

  const payload = {
    ok,
    verifier: `${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    goldenPassed: `${passReport.summary.passed}/${passReport.summary.total}`,
    adversarialBlockedExitCode: failReport.exitCode,
    adversarialTriggeredRules: failedIds,
    receiptDigestHex: passReport.igGaoReceipt.receiptDigest.combinedHex,
  };

  if (asJson) {
    console.log(JSON.stringify(payload, null, 2));
  } else {
    console.log(
      `[${ok ? 'PASS' : 'FAIL'}] ${PACKAGE_NAME}@${PACKAGE_VERSION} selftest: ${payload.goldenPassed} golden PASS (real ML-DSA-87 + SLH-DSA-256s), contractor-OCO/offensive hard-blocked (EXIT ${failReport.exitCode}: ${failedIds.join(', ')}).`,
    );
  }
  return ok ? 0 : 2;
}

export function main(argv = process.argv.slice(2)) {
  if (argv.length === 0 || argv.includes('--help') || argv.includes('-h')) {
    printHelp();
    return 0;
  }

  const cmd = argv[0];
  const asJson = argv.includes('--json');
  const quiet = argv.includes('--quiet') || process.env.SYZYGY_QUIET === '1';

  const lic = resolveSyzygyLicense(argv, process.env);
  if (lic.present) {
    if (lic.parseError || !lic.certificate) {
      if (!quiet) {
        process.stderr.write(`[SYZYGY] Warning: unreadable --license payload (${lic.parseError || 'invalid JSON'}).\n`);
      }
    } else {
      const verdict = verifySyzygyLicenseOffline(lic.certificate, { crlObj: lic.crl, env: process.env });
      const badge = formatCiAttestationBadge(verdict);
      if (badge && !asJson && !quiet) process.stderr.write(`${badge}\n`);
    }
  }

  if (cmd === 'version' || cmd === '--version') {
    console.log(`${PACKAGE_NAME}@${PACKAGE_VERSION}`);
    return 0;
  }

  if (cmd === 'rules') {
    const profile = getArg(argv, '--profile') || 'all';
    const ids = PROFILES[profile];
    if (!ids) {
      console.error(`Unknown profile: ${profile}`);
      return 1;
    }
    const idSet = new Set(ids);
    const list = RULES.filter((r) => idSet.has(r.id)).map(({ id, moduleId, severity, standard, title }) => ({
      id, moduleId, severity, standard, title,
    }));
    if (asJson) console.log(JSON.stringify(list, null, 2));
    else for (const r of list) console.log(`${r.id} [${r.severity}] (${r.moduleId}) ${r.title} — ${r.standard}`);
    return 0;
  }

  if (cmd === 'selftest' || cmd === 'self-test') {
    return runSelftest(asJson);
  }

  if (cmd === 'audit') {
    const bundlePath = getArg(argv, '--bundle');
    if (!bundlePath || !fs.existsSync(bundlePath) || fs.statSync(bundlePath).isDirectory()) {
      console.error('Error: `audit` requires an existing JSON file path via `--bundle <file.json>`.');
      return 1;
    }
    let bundle;
    try {
      bundle = JSON.parse(fs.readFileSync(bundlePath, 'utf8'));
    } catch (err) {
      console.error(`Error: Failed to parse bundle JSON: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }

    const profile = getArg(argv, '--profile') || 'all';
    if (!PROFILES[profile]) {
      console.error(`Error: Unknown profile '${profile}'. Valid: ${Object.keys(PROFILES).join(', ')}`);
      return 1;
    }
    const strict = argv.includes('--strict');
    const report = auditCeaasBundle(bundle, { profile, strict });

    const sarifOut = getArg(argv, '--sarif');
    if (sarifOut) fs.writeFileSync(sarifOut, JSON.stringify(buildSarifReport(report, bundlePath), null, 2) + '\n', 'utf8');

    const cbomOut = getArg(argv, '--cbom');
    if (cbomOut) fs.writeFileSync(cbomOut, JSON.stringify(buildCycloneDxCbom(report, bundle), null, 2) + '\n', 'utf8');

    const receiptOut = getArg(argv, '--receipt');
    if (receiptOut) fs.writeFileSync(receiptOut, JSON.stringify(report.igGaoReceipt, null, 2) + '\n', 'utf8');

    if (asJson) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`[${report.passed ? 'PASS' : 'FAIL'}] ${PACKAGE_NAME}@${PACKAGE_VERSION} (${profile}): ${report.summary.passed}/${report.summary.total} passed (exit ${report.exitCode})`);
      for (const f of report.results.filter((r) => !r.pass)) {
        console.log(`  - [${f.severity}] ${f.id}: ${f.detail}`);
      }
      console.log(`  IG/GAO Dual-Digest: ${report.igGaoReceipt.receiptDigest.combinedHex.slice(0, 48)}...`);
    }

    emitProUpgradeCta({
      pkgSlug: 'ceaas-roe-verify',
      starterSkuId: 'syz-pqc-radar-mtc-starter-mo',
      cliffSlug: 'cnsa2-cra-nis2-jan1',
      quiet,
      jsonMode: asJson,
      exitCode: report.exitCode,
    });
    return report.exitCode;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  return 1;
}

const isDirect =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  (process.argv[1].endsWith('ceaas-roe-verify.mjs') || process.argv[1].endsWith('ceaas-roe-verify'));

if (isDirect) {
  process.exit(main());
}
