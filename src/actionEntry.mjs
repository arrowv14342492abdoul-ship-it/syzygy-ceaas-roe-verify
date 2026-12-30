/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pre-bundled Node 24 GitHub Action entrypoint (`dist/action.mjs`) for `@syzygy-pqc/ceaas-roe-verify@1.1.0`.
 * Self-contained with `@noble/post-quantum` inlined (zero runtime `npm install`), guarantees
 * `$GITHUB_STEP_SUMMARY` is written even on EXIT 2 failures with real rule counts & verdict.
 */

import fs from 'node:fs';
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PROFILES,
  auditCeaasBundle,
  buildCycloneDxCbom,
  buildSarifReport,
  createGoldenCeaasBundle,
} from './index.mjs';

function readInput(name, fallback = '') {
  const key = `INPUT_${name.replace(/[^A-Za-z0-9]/g, '_').toUpperCase()}`;
  return (process.env[key] || fallback).trim();
}

function writeStepSummary({ profile, passed, exitCode, passedCount, totalCount, failedIds }) {
  const summaryPath = (process.env.GITHUB_STEP_SUMMARY || '').trim();
  if (!summaryPath) return;
  const statusBadge = passed ? 'PASS' : `FAIL (EXIT ${exitCode})`;
  const rows = [
    `### SYZYGY CEaaS IG/GAO Oversight Audit — \`${PACKAGE_NAME}@${PACKAGE_VERSION}\``,
    '',
    '| Verdict | Rules Verified | Profile | Crypto Engine | Portal |',
    '| :---: | :---: | :---: | :---: | :--- |',
    `| **${statusBadge}** | ${passedCount}/${totalCount} | \`${profile}\` | \`@noble/post-quantum\` FIPS 204/205 | [syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial&pkg=ceaas-roe-verify) |`,
  ];
  if (failedIds.length > 0) {
    rows.push('', `**Failed Rules:** ${failedIds.map((id) => `\`${id}\``).join(', ')}`);
  }
  rows.push('');
  fs.appendFileSync(summaryPath, rows.join('\n'), 'utf8');
}

export function runAction() {
  const bundlePath = readInput('bundle', '');
  const profile = readInput('profile', 'all') || 'all';
  const strict = readInput('strict', 'false').toLowerCase() === 'true';
  const sarifOut = readInput('sarif-out', '');
  const cbomOut = readInput('cbom-out', '');

  if (!PROFILES[profile]) {
    console.error(`Error: Unknown profile '${profile}'. Valid: ${Object.keys(PROFILES).join(', ')}`);
    return 1;
  }

  let bundle;
  let artifactLabel = 'golden-selftest.json';
  if (!bundlePath) {
    bundle = createGoldenCeaasBundle();
  } else {
    if (!fs.existsSync(bundlePath) || fs.statSync(bundlePath).isDirectory()) {
      console.error(`Error: Bundle file not found or is a directory: ${bundlePath}`);
      return 1;
    }
    try {
      bundle = JSON.parse(fs.readFileSync(bundlePath, 'utf8'));
      artifactLabel = bundlePath;
    } catch (err) {
      console.error(`Error: Invalid JSON bundle: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  }

  const report = auditCeaasBundle(bundle, { profile, strict });
  if (sarifOut) {
    fs.writeFileSync(sarifOut, JSON.stringify(buildSarifReport(report, artifactLabel), null, 2) + '\n', 'utf8');
  }
  if (cbomOut) {
    fs.writeFileSync(cbomOut, JSON.stringify(buildCycloneDxCbom(report, bundle), null, 2) + '\n', 'utf8');
  }

  const failedIds = report.results.filter((r) => !r.pass).map((r) => r.id);
  console.log(`[${report.passed ? 'PASS' : 'FAIL'}] ${PACKAGE_NAME}@${PACKAGE_VERSION} (${profile}): ${report.summary.passed}/${report.summary.total} passed (exit ${report.exitCode})`);
  for (const f of report.results.filter((r) => !r.pass)) {
    console.log(`  - [${f.severity}] ${f.id}: ${f.detail}`);
  }

  writeStepSummary({
    profile,
    passed: report.passed,
    exitCode: report.exitCode,
    passedCount: report.summary.passed,
    totalCount: report.summary.total,
    failedIds,
  });

  return report.exitCode;
}

if (typeof process !== 'undefined' && Array.isArray(process.argv) && process.argv[1] && (process.argv[1].endsWith('action.mjs') || process.argv[1].endsWith('actionEntry.mjs'))) {
  process.exit(runAction());
}
