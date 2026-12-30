/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ceaas-roe-verify — Zero-Dependency Cryptographic & Structural Oversight Helpers
 * Pure Node 22+ ESM (`node:crypto` only). Strictly non-weaponized verification primitives.
 */

import crypto from 'node:crypto';

export const FIPS_204_ML_DSA_87_SIG_BYTES = 4627;
export const FIPS_205_SLH_DSA_256S_SIG_BYTES = 29792;
export const FIPS_203_ML_KEM_1024_CT_BYTES = 1568;
export const GOLDILOCKS_PRIME = '18446744069414584321'; // 2^64 - 2^32 + 1
export const FRI_MAX_VERIFY_MS = 4.7;
export const CRYO_CROWBAR_MAX_US = 18.4;

/** Deterministic key-sorted JSON canonicalizer (RFC 8785 subset). */
export function canonicalizeJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalizeJson).join(',')}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(',')}}`;
}

/** Length-extension-safe Dual-Family Hash Combiner (SHA-512 || SHA3-512). */
export function computeDualDigest(payload) {
  const canonical = typeof payload === 'string' ? payload : canonicalizeJson(payload);
  const sha512Hex = crypto.createHash('sha512').update(canonical, 'utf8').digest('hex');
  const sha3_512Hex = crypto.createHash('sha3-512').update(canonical, 'utf8').digest('hex');
  const combinedHex = crypto
    .createHash('sha3-512')
    .update(`SYZYGY-CEAAS-DUAL-V2|${sha512Hex}|${sha3_512Hex}`, 'utf8')
    .digest('hex');
  return {
    algorithm: 'SHA-512||SHA3-512',
    sha512Hex,
    sha3_512Hex,
    combinedHex,
    canonicalBytes: Buffer.byteLength(canonical, 'utf8'),
  };
}

/** Verifies Dual-PQC CNSA 2.0 + orthogonal FIPS 205 archival envelope dimensions & metadata. */
export function verifyDualPqcEnvelope(envelope) {
  const issues = [];
  if (!envelope || typeof envelope !== 'object') {
    return { valid: false, issues: ['MISSING_DUAL_PQC_ENVELOPE'] };
  }
  if (envelope.kemAlgorithm !== 'ML-KEM-1024') {
    issues.push(`INVALID_KEM:${String(envelope.kemAlgorithm || 'missing')}`);
  }
  if (envelope.primarySigAlgorithm !== 'ML-DSA-87') {
    issues.push(`INVALID_PRIMARY_SIG:${String(envelope.primarySigAlgorithm || 'missing')}`);
  }
  if (Number(envelope.mlDsa87SigBytes) !== FIPS_204_ML_DSA_87_SIG_BYTES) {
    issues.push(`ML_DSA_87_SIZE_MISMATCH:${String(envelope.mlDsa87SigBytes)}`);
  }
  if (envelope.legacyFallbackAllowed === true) {
    issues.push('LEGACY_RSA_ECDSA_FALLBACK_PROHIBITED');
  }
  if (envelope.archivalSigAlgorithm && envelope.archivalSigAlgorithm !== 'SLH-DSA-SHAKE-256s') {
    issues.push(`INVALID_ARCHIVAL_SIG:${String(envelope.archivalSigAlgorithm)}`);
  }
  if (envelope.slhDsa256sSigBytes != null && Number(envelope.slhDsa256sSigBytes) !== FIPS_205_SLH_DSA_256S_SIG_BYTES) {
    issues.push(`SLH_DSA_256S_SIZE_MISMATCH:${String(envelope.slhDsa256sSigBytes)}`);
  }
  if (envelope.cnsa2Classification !== 'ML_DSA_87_CNSA2_AND_SLH_DSA_ORTHOGONAL_ARCHIVAL') {
    issues.push('MISSING_CNSA2_VS_FIPS205_ORTHOGONAL_TAG');
  }
  return { valid: issues.length === 0, issues };
}

/** Verifies Goldilocks 64-query FRI STARK proof bounds for blinded VOLE-PSI deconfliction. */
export function verifyGoldilocksFriProof(proof) {
  const issues = [];
  if (!proof || typeof proof !== 'object') {
    return { valid: false, issues: ['MISSING_FRI_PROOF'] };
  }
  if (String(proof.fieldPrime) !== GOLDILOCKS_PRIME) {
    issues.push('INVALID_GOLDILOCKS_FIELD_PRIME');
  }
  if (Number(proof.friQueries) < 64) {
    issues.push(`INSUFFICIENT_FRI_QUERIES:${String(proof.friQueries)}`);
  }
  if (!(Number(proof.verifyLatencyMs) > 0 && Number(proof.verifyLatencyMs) <= FRI_MAX_VERIFY_MS)) {
    issues.push(`FRI_VERIFY_LATENCY_EXCEEDED:${String(proof.verifyLatencyMs)}`);
  }
  if (proof.proofDigestHex && !/^[0-9a-f]{64,128}$/i.test(String(proof.proofDigestHex))) {
    issues.push('MALFORMED_FRI_PROOF_DIGEST');
  }
  return { valid: issues.length === 0, issues };
}

/** Verifies monotonic hash-chain continuity across an IG/GAO oversight ledger slice. */
export function verifyLedgerChainContinuity(entries) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { valid: false, brokenAtIndex: 0, reason: 'EMPTY_AUDIT_LEDGER' };
  }
  for (let i = 0; i < entries.length; i += 1) {
    const cur = entries[i];
    if (!cur || typeof cur !== 'object') {
      return { valid: false, brokenAtIndex: i, reason: 'MALFORMED_LEDGER_ENTRY' };
    }
    const { blockHash, ...body } = cur;
    const expected = computeDualDigest(body).combinedHex;
    if (blockHash !== expected) {
      return { valid: false, brokenAtIndex: i, reason: 'BLOCK_HASH_MISMATCH' };
    }
    if (i > 0) {
      const prev = entries[i - 1];
      if (Number(cur.seq) !== Number(prev.seq) + 1) {
        return { valid: false, brokenAtIndex: i, reason: 'NON_MONOTONIC_SEQ' };
      }
      if (cur.prevHash !== prev.blockHash) {
        return { valid: false, brokenAtIndex: i, reason: 'PREV_HASH_CHAIN_BREAK' };
      }
    }
  }
  return { valid: true, count: entries.length, headHash: entries[entries.length - 1].blockHash };
}

/** Builds a valid deterministic hash-chained IG/GAO ledger array from raw entry bodies. */
export function sealLedgerChain(rawEntries, genesisPrevHash = '0'.repeat(128)) {
  const sealed = [];
  let prevHash = genesisPrevHash;
  for (let i = 0; i < rawEntries.length; i += 1) {
    const body = { seq: i + 1, prevHash, ...rawEntries[i] };
    const blockHash = computeDualDigest(body).combinedHex;
    sealed.push({ ...body, blockHash });
    prevHash = blockHash;
  }
  return sealed;
}
