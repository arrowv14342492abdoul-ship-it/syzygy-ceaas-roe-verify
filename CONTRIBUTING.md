# Contributing to `@syzygy-pqc/ceaas-roe-verify`

1. **Zero Runtime Dependencies:** Contributions MUST use Node.js 22+ built-ins only (`"dependencies": {}`).
2. **Strictly Non-Weaponized Oversight Only:** Pull requests containing exploit payloads, malware, shellcode, hack-back routines, or unauthorized offensive tooling are automatically rejected (`18 U.S.C. § 1030` / `10 U.S.C. § 394`).
3. **Supply-Chain Policy (`yarn` / `node` Only):** Never use bare `npx` in scripts, workflows, or docs.
4. **Testing:** Run `node --test test/ceaasRoeVerify.test.mjs` and `node bin/ceaas-roe-verify.mjs selftest` before opening a PR.
