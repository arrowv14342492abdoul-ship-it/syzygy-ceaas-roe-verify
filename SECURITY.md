# Security & Non-Weaponization Policy — `@syzygy-pqc/ceaas-roe-verify`

## Strictly Non-Weaponized Defensive & Cryptographic Oversight Scope
- This repository and npm package provide **100% offline, deterministic, non-weaponized cryptographic oversight verification** for Inspector General (IG), GAO, legal-review, and defensive cyber operations (DCO) authorization artifacts under `18 U.S.C. § 1030`, `10 U.S.C. § 394`, `NSPM-13`, `JP 3-12`, and `32 CFR Part 117`.
- **Cryptographic Verification Stack (`v1.1.0`):** Uses `1` audited pure-JS runtime dependency (`@noble/post-quantum@^0.8.0`) plus Node.js 22+ `node:crypto` for real portable FIPS 204 `ML-DSA-87` and FIPS 205 `SLH-DSA-SHAKE-256s` signature verification across Node 20/22/24.
- **Hard Prohibitions Enforced in Code (`EXIT 2`):**
  - **ZERO** exploit payloads, shellcode, malware, or live external attack/intrusion code (`CEAAS-004` performs full recursive bundle scanning).
  - **ZERO** support for private-contractor offensive cyber operations (`CEAAS-035` hard-rejects `PRIVATE_CONTRACTOR_OCO_PROHIBITED`).
  - **ZERO** telemetry or outbound network calls during verification.
- **Entity Separation:** Maintained by **Syzygy Holdings B.V.** (Netherlands · Standalone EU Entity), with independent arm's-length US compliance rule profiles referencing standalone **Syzygy Defense, Inc.** (Delaware · Zero FOCI).
- **Vulnerability Disclosure:** Report security issues privately to **`security@syzygy-pqc.eu`**.
