# `@syzygy-pqc/ceaas-roe-verify`

<!-- SYZYGY_W87_BADGES_START -->
[![npm version](https://img.shields.io/npm/v/%40syzygy-pqc%2Fceaas-roe-verify?color=06b6d4&label=npm)](https://www.npmjs.com/package/@syzygy-pqc/ceaas-roe-verify)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-10b981.svg)](./LICENSE)
[![Node.js >=22](https://img.shields.io/badge/node-%3E%3D22-3b82f6.svg)](https://nodejs.org)
[![Commercial Pro & x402](https://img.shields.io/badge/SYZYGY%20Pro%20%26%20x402-syzygy--pqc.eu-8b5cf6.svg)](https://syzygy-pqc.eu/?dealroom=commercial&pkg=ceaas-roe-verify&cliff=cnsa2-cra-nis2-jan1&sku=syz-pqc-radar-mtc-starter-mo)
<!-- SYZYGY_W87_BADGES_END -->

**Apache-2.0 (`€0 Forever`) Offline IG / GAO Cryptographic Oversight Verifier (`v1.1.0`, `35` Deterministic Rules: `CEAAS-001`..`CEAAS-035`)** for Strictly Non-Weaponized Defensive Cyber-Effect-as-a-Service (CEaaS) ROE, **real FIPS 204 `ML-DSA-87` & FIPS 205 `SLH-DSA-SHAKE-256s` cryptographic verification** (powered by 1 audited runtime dependency: `@noble/post-quantum` — portable across Node 20/22/24), `2-of-2` DCO & `3-of-3` Title 10 / `NSPM-13` / `JP 3-12` Quorums, Quantitative `LOAC` CDE Normalized Gates, Goldilocks FRI Transcript Commitment Verification, `32 CFR Part 117` Zero-FOCI Partitioning, `10 U.S.C. § 4022(f)` OTA Governance, and Dynamic CycloneDX 1.6 CBOM + OASIS SARIF 2.1.0 Exports.

> **Strictly Non-Weaponized Safety & Legal Boundary (`18 U.S.C. § 1030` / `10 U.S.C. § 394` / `NSPM-13` / `JP 3-12`):** Contains **ZERO** exploit payloads, **ZERO** malware, and **ZERO** external attack code. Any bundle asserting private-contractor OCO execution, hack-back, or weaponized payload markers anywhere in the JSON tree is deterministically rejected with **`EXIT 2`** (`CEAAS-004`, `CEAAS-035`).

## Cryptographic Verification Scope (`v1.1.0` Honest Disclosure)

- **Real Cryptographic Verification (`@noble/post-quantum`):** `CEAAS-001` (`2-of-2` DCO), `CEAAS-031` (`3-of-3` Title 10), `CEAAS-026` (`ML-DSA-87`, `4,627 B` sig / `2,592 B` pk), and `CEAAS-027` (`SLH-DSA-SHAKE-256s`, `29,792 B` sig / `64 B` pk) execute full real FIPS 204 / FIPS 205 signature verification — random or zeroed bytes of matching length fail immediately.
- **Genesis-Anchored Dual-Hash Ledger (`CEAAS-029`):** Real `SHA-512 || SHA3-512` hash-chain verification strictly anchored at `seq === 1` and `prevHash === 0x00..00` (truncated tail slices are rejected).
- **FRI Transcript Commitment & Bounds (`CEAAS-033`):** Deterministic Goldilocks (`2^64 - 2^32 + 1`) FRI transcript commitment & parameter-bound verifier enforcing mandatory `proofDigestHex`, `commitmentRootHex`, `>= 64` queries, and `<= 4.7 ms` verifier latency (not a full polynomial-IOP prover/verifier).
- **Runtime Dependencies:** `1` audited pure-JS dependency (`@noble/post-quantum@^0.8.0`). GitHub Action (`action.yml`) ships pre-bundled (`dist/action.mjs`, `using: 'node24'`) with zero runtime `npm install`.

## 7 Deterministic Oversight Modules (`CEAAS-001`..`CEAAS-035`)

| Module | Rules | Statutory & Cryptographic Scope |
| :--- | :---: | :--- |
| **`dco-roe`** | `CEAAS-001..005` | Real `2-of-2` distinct hardware-bound `ML-DSA-87` DCO Quorum, `<= 24 h` TTL / `<= 300 s` heartbeat, `18 U.S.C. § 1030` friendly-network consent, full-bundle recursive anti-hack-back / anti-weaponization veto, `<= 250 ms` emergency kill-switch. |
| **`lognet-hunt`** | `CEAAS-006..010` | Passive-first OT/SCADA hunt (`IEC 62443`), Dual-PQC replay-free telemetry, life-safety interlock preservation, volatile PUF `-55°C` `< 18.4 µs` cryo-crowbar, `ISO/IEC 27037` forensic seal. |
| **`frontier-ai`** | `CEAAS-011..015` | Confidential GPU/CPU TEE (`Blackwell CC`/`SEV-SNP`/`TDX`) weight attestation, tensor air-gap, `OWASP ASI01–ASI10` + `HTTP 428` HITL, `DoD Dir 3000.09` zero autonomous strike, MCP poisoning quarantine. |
| **`ciwc-range`** | `CEAAS-016..020` | Physical/logical range air-gap, synthetic-only abstract attack-graph wargames (`0` live exploits/malware), deterministic seed & `LOAC` CDE training scores, `0` real PII/classified ingestion, signed after-action scorecard. |
| **`consortium-ota`** | `CEAAS-021..025` | `32 CFR Part 117` Zero-FOCI standalone US (`Syzygy Defense, Inc.`) vs EU (`Syzygy Holdings B.V.`) partition, `10 U.S.C. § 4022(f)` OTA + `CMMC 2.0` Phase-2, SYZYGY strict `100%` EU-control policy aligned with `EU Reg 2025/38 Art. 17(2)` trusted provider vetting, `STIX 2.1`/`TLP` zero-PII, milestone FFP (`0%` offensive bounty). |
| **`pqc-audit`** | `CEAAS-026..030` | Real `ML-DSA-87` (`4,627 B`, `NSA CNSA 2.0`) & real orthogonal archival `FIPS 205 SLH-DSA-SHAKE-256s` (`29,792 B`, `FAQ v2.2`), `<= 60 s` zero-sum share refresh, genesis-anchored `SHA-512||SHA3-512` hash-chain, `FAR Part 12` Buyer-Safe hygiene. |
| **`title10-c2`** | `CEAAS-031..035` | Real **`3-of-3` Aegis PUF `ML-DSA-87` Quorum** (`commander` + `legal` + `deconfliction` pairwise distinct keys & kids), normalized quantitative `LOAC` CDE (`0 < max <= 1.0`) + JAG sign-off, **Blinded `Title 10 ↔ Title 50` `VOLE-PSI` + 64q Goldilocks FRI transcript commitment**, tightened `<= 12 h` TTL / `<= 120 s` heartbeat / `<= 250 ms` abort, and **hard uniformed-government-only / anti-contractor-OCO `EXIT 2` gate**. |

## Installation & Usage (`yarn` / `node` Only)

```bash
yarn add @syzygy-pqc/ceaas-roe-verify

# Run built-in 35-rule selftest (real ML-DSA-87 + SLH-DSA-256s verification + contractor-OCO EXIT 2 test)
yarn ceaas-roe-verify selftest

# Audit an oversight bundle with SARIF 2.1.0, dynamic CycloneDX 1.6 CBOM & IG/GAO Receipt
yarn ceaas-roe-verify audit --bundle oversight-bundle.json --profile all --strict \
  --sarif out.sarif --cbom out.cdx.json --receipt out.receipt.json

# List all 35 rules or check version
yarn ceaas-roe-verify rules
yarn ceaas-roe-verify version

# Run local Node 22+ test suite (78 adversarial tests)
node --test test/ceaasRoeVerify.test.mjs
```

### Exit Codes
- `0`: All applicable rules passed.
- `2`: One or more `CRITICAL`/`HIGH` failures (or advisory `MEDIUM` failures under `--strict`), including invalid ML-DSA-87/SLH-DSA signatures, private-contractor OCO execution, weaponized payload detection, or FOCI cross-enclave contamination.
- `3`: Advisory `MEDIUM` warnings only (non-strict mode).
- `1`: Malformed CLI arguments or unreadable JSON.

<!-- SYZYGY_W87_PLG_START -->
---

## Commercial Pro, Enterprise Fleet & Autonomous `x402` API

This CLI is **€0 Forever (Apache-2.0)** for offline IG/GAO and CI/CD verification.

- **Offline ML-DSA-87 License Verification:** Pass `--license ./org.syzygy-lic.json` (or `SYZYGY_LICENSE`) for offline FIPS 204 ML-DSA-87 CI attestation badges.
- **Sovereign Commercial Portal & Security Contact:** [https://syzygy-pqc.eu/?dealroom=commercial&pkg=ceaas-roe-verify](https://syzygy-pqc.eu/?dealroom=commercial&pkg=ceaas-roe-verify) · `security@syzygy-pqc.eu`.
- **Independent Standalone Entities:** Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity), with independent arm's-length US compliance interoperability for standalone **Syzygy Defense, Inc.** (Delaware · Zero FOCI).
<!-- SYZYGY_W87_PLG_END -->
