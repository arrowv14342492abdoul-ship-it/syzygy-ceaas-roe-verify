/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ceaas-roe-verify v1.1.0 — Real FIPS 204/205 Cryptographic & Oversight Verification Helpers
 * Uses `@noble/post-quantum` (`ml_dsa87` & `slh_dsa_shake_256s`) + Node 22+ `node:crypto`.
 * Strictly non-weaponized defensive & cryptographic oversight verification primitives.
 */

import crypto from 'node:crypto';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_256s } from '@noble/post-quantum/slh-dsa.js';

export const FIPS_204_ML_DSA_87_PK_BYTES = 2592;
export const FIPS_204_ML_DSA_87_SIG_BYTES = 4627;
export const FIPS_205_SLH_DSA_256S_PK_BYTES = 64;
export const FIPS_205_SLH_DSA_256S_SIG_BYTES = 29792;
export const FIPS_203_ML_KEM_1024_CT_BYTES = 1568;
export const GOLDILOCKS_PRIME = '18446744069414584321'; // 2^64 - 2^32 + 1
export const FRI_MAX_VERIFY_MS = 4.7;
export const CRYO_CROWBAR_MAX_US = 18.4;
export const GENESIS_PREV_HASH = '0'.repeat(128);

/** Deterministic key-sorted JSON canonicalizer (RFC 8785 subset, normalizes -0). */
export function canonicalizeJson(value) {
  if (typeof value === 'number' && Object.is(value, -0)) {
    return '0';
  }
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

/** Decodes hex or base64 encoded byte strings cleanly into Uint8Array. */
export function decodeBytes(raw) {
  if (raw instanceof Uint8Array) return raw;
  if (typeof raw !== 'string') return null;
  const s = raw.trim();
  if (!s) return null;
  if (/^[0-9a-f]+$/i.test(s) && s.length % 2 === 0) {
    return new Uint8Array(Buffer.from(s, 'hex'));
  }
  if (/^[A-Za-z0-9+/]+=*$/.test(s)) {
    return new Uint8Array(Buffer.from(s, 'base64'));
  }
  return null;
}

function toMessageBytes(payload) {
  if (payload instanceof Uint8Array) return payload;
  const str = typeof payload === 'string' ? payload : canonicalizeJson(payload);
  return new Uint8Array(Buffer.from(str, 'utf8'));
}

/** Real FIPS 204 ML-DSA-87 signing via @noble/post-quantum. */
export function signMlDsa87Payload(payload, secretKey) {
  const msg = toMessageBytes(payload);
  const sk = decodeBytes(secretKey);
  if (!sk) throw new Error('INVALID_ML_DSA_87_SECRET_KEY');
  return ml_dsa87.sign(msg, sk);
}

/** Real FIPS 204 ML-DSA-87 cryptographic verification via @noble/post-quantum. */
export function verifyMlDsa87Signature(signature, payload, publicKey) {
  try {
    const sig = decodeBytes(signature);
    const pk = decodeBytes(publicKey);
    if (!sig || !pk) return { valid: false, reason: 'MISSING_OR_MALFORMED_BYTES' };
    if (pk.length !== FIPS_204_ML_DSA_87_PK_BYTES) {
      return { valid: false, reason: `ML_DSA_87_PK_SIZE_MISMATCH:${pk.length}` };
    }
    if (sig.length !== FIPS_204_ML_DSA_87_SIG_BYTES) {
      return { valid: false, reason: `ML_DSA_87_SIG_SIZE_MISMATCH:${sig.length}` };
    }
    const ok = ml_dsa87.verify(sig, toMessageBytes(payload), pk);
    return ok ? { valid: true, reason: 'OK' } : { valid: false, reason: 'ML_DSA_87_SIGNATURE_INVALID' };
  } catch (err) {
    return { valid: false, reason: `ML_DSA_87_VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}` };
  }
}

/** Real FIPS 205 SLH-DSA-SHAKE-256s signing via @noble/post-quantum. */
export function signSlhDsa256sPayload(payload, secretKey) {
  const msg = toMessageBytes(payload);
  const sk = decodeBytes(secretKey);
  if (!sk) throw new Error('INVALID_SLH_DSA_256S_SECRET_KEY');
  return slh_dsa_shake_256s.sign(msg, sk);
}

/** Real FIPS 205 SLH-DSA-SHAKE-256s cryptographic verification via @noble/post-quantum. */
export function verifySlhDsa256sSignature(signature, payload, publicKey) {
  try {
    const sig = decodeBytes(signature);
    const pk = decodeBytes(publicKey);
    if (!sig || !pk) return { valid: false, reason: 'MISSING_OR_MALFORMED_BYTES' };
    if (pk.length !== FIPS_205_SLH_DSA_256S_PK_BYTES) {
      return { valid: false, reason: `SLH_DSA_256S_PK_SIZE_MISMATCH:${pk.length}` };
    }
    if (sig.length !== FIPS_205_SLH_DSA_256S_SIG_BYTES) {
      return { valid: false, reason: `SLH_DSA_256S_SIG_SIZE_MISMATCH:${sig.length}` };
    }
    const ok = slh_dsa_shake_256s.verify(sig, toMessageBytes(payload), pk);
    return ok ? { valid: true, reason: 'OK' } : { valid: false, reason: 'SLH_DSA_256S_SIGNATURE_INVALID' };
  } catch (err) {
    return { valid: false, reason: `SLH_DSA_256S_VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}` };
  }
}

/** Deterministic ML-DSA-87 keypair generation from 32-byte seed (for reproducible test/demo sealing). */
export function generateMlDsa87Keypair(seed32) {
  const seed = seed32 ? decodeBytes(seed32) : crypto.randomBytes(32);
  return ml_dsa87.keygen(seed);
}

/** Deterministic SLH-DSA-SHAKE-256s keypair generation from 96-byte seed. */
export function generateSlhDsa256sKeypair(seed96) {
  const seed = seed96 ? decodeBytes(seed96) : crypto.randomBytes(96);
  return slh_dsa_shake_256s.keygen(seed);
}

/**
 * Cryptographically verifies a Dual-PQC CNSA 2.0 (ML-DSA-87) + orthogonal NIST FIPS 205
 * (SLH-DSA-SHAKE-256s) envelope using real `@noble/post-quantum` signature verification.
 */
export function verifyDualPqcEnvelope(envelope, boundPayloadOverride = null) {
  const issues = [];
  if (!envelope || typeof envelope !== 'object') {
    return { valid: false, mlDsa87Verified: false, slhDsa256sVerified: false, issues: ['MISSING_DUAL_PQC_ENVELOPE'] };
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
  if (envelope.legacyFallbackAllowed !== false) {
    issues.push('LEGACY_RSA_ECDSA_FALLBACK_PROHIBITED');
  }
  if (envelope.archivalSigAlgorithm !== 'SLH-DSA-SHAKE-256s') {
    issues.push(`INVALID_ARCHIVAL_SIG:${String(envelope.archivalSigAlgorithm || 'missing')}`);
  }
  if (Number(envelope.slhDsa256sSigBytes) !== FIPS_205_SLH_DSA_256S_SIG_BYTES) {
    issues.push(`SLH_DSA_256S_SIZE_MISMATCH:${String(envelope.slhDsa256sSigBytes)}`);
  }
  if (envelope.cnsa2Classification !== 'ML_DSA_87_CNSA2_AND_SLH_DSA_ORTHOGONAL_ARCHIVAL') {
    issues.push('MISSING_CNSA2_VS_FIPS205_ORTHOGONAL_TAG');
  }

  const transcript = boundPayloadOverride ?? envelope.signedTranscript;
  if (typeof transcript !== 'string' || transcript.trim().length < 16) {
    issues.push('MISSING_SIGNED_TRANSCRIPT');
    return { valid: false, mlDsa87Verified: false, slhDsa256sVerified: false, issues };
  }

  const dsaRes = verifyMlDsa87Signature(envelope.mlDsa87SignatureB64, transcript, envelope.mlDsa87PublicKeyB64);
  if (!dsaRes.valid) {
    issues.push(`ML_DSA_87_CRYPTO_FAIL:${dsaRes.reason}`);
  }

  const slhRes = verifySlhDsa256sSignature(envelope.slhDsa256sSignatureB64, transcript, envelope.slhDsa256sPublicKeyB64);
  if (!slhRes.valid) {
    issues.push(`SLH_DSA_256S_CRYPTO_FAIL:${slhRes.reason}`);
  }

  return {
    valid: issues.length === 0 && dsaRes.valid && slhRes.valid,
    mlDsa87Verified: dsaRes.valid,
    slhDsa256sVerified: slhRes.valid,
    issues,
  };
}

/**
 * Cryptographically verifies an M-of-M distinct hardware-bound ML-DSA-87 quorum
 * (e.g., 2-of-2 DCO ROE in CEAAS-001 or 3-of-3 Title 10 MTO in CEAAS-031).
 */
export function verifyQuorumSignatures(quorum, requiredCount, expectedRoles = []) {
  const issues = [];
  if (!quorum || typeof quorum !== 'object') {
    return { valid: false, verifiedCount: 0, issues: ['MISSING_QUORUM_OBJECT'] };
  }
  const transcript = quorum.authorizationTranscript;
  if (typeof transcript !== 'string' || transcript.trim().length < 16) {
    issues.push('MISSING_AUTHORIZATION_TRANSCRIPT');
  }
  const signers = Array.isArray(quorum.signers) ? quorum.signers : [];
  if (signers.length < requiredCount) {
    issues.push(`INSUFFICIENT_QUORUM_SIGNERS:${signers.length}<${requiredCount}`);
  }

  const seenKids = new Set();
  const seenPubKeyHashes = new Set();
  const seenRoles = new Set();
  let verifiedCount = 0;

  for (const s of signers) {
    const kid = typeof s?.kid === 'string' ? s.kid.trim() : '';
    const role = typeof s?.role === 'string' ? s.role.trim().toLowerCase() : '';
    if (!kid) {
      issues.push('EMPTY_OR_WHITESPACE_SIGNER_KID');
      continue;
    }
    if (seenKids.has(kid)) {
      issues.push(`DUPLICATE_SIGNER_KID:${kid}`);
      continue;
    }
    seenKids.add(kid);
    if (role) seenRoles.add(role);

    const pkBytes = decodeBytes(s?.publicKeyB64);
    if (!pkBytes || pkBytes.length !== FIPS_204_ML_DSA_87_PK_BYTES) {
      issues.push(`INVALID_SIGNER_PK:${kid}`);
      continue;
    }
    const pkHash = crypto.createHash('sha3-256').update(pkBytes).digest('hex');
    if (seenPubKeyHashes.has(pkHash)) {
      issues.push(`DUPLICATE_SIGNER_PUBLIC_KEY:${kid}`);
      continue;
    }
    seenPubKeyHashes.add(pkHash);

    if (typeof transcript === 'string' && transcript.trim().length >= 16) {
      const signerTranscript = `${transcript}|kid:${kid}|role:${role || 'signer'}`;
      const res = verifyMlDsa87Signature(s?.signatureB64, signerTranscript, pkBytes);
      if (!res.valid) {
        issues.push(`SIGNER_ML_DSA_87_INVALID:${kid}:${res.reason}`);
        continue;
      }
      verifiedCount += 1;
    }
  }

  for (const reqRole of expectedRoles) {
    if (!seenRoles.has(reqRole.toLowerCase())) {
      issues.push(`MISSING_REQUIRED_ROLE:${reqRole}`);
    }
  }

  return {
    valid: issues.length === 0 && verifiedCount >= requiredCount && seenKids.size >= requiredCount && seenPubKeyHashes.size >= requiredCount,
    verifiedCount,
    issues,
  };
}

/** Computes the deterministic Goldilocks FRI transcript commitment digest. */
export function computeFriTranscriptCommitment({ fieldPrime, friQueries, commitmentRootHex, traceLength, domainLog2 }) {
  return computeDualDigest({
    protocol: 'VOLE-PSI+GOLDILOCKS-FRI-TRANSCRIPT-V1',
    fieldPrime: String(fieldPrime),
    friQueries: Number(friQueries),
    commitmentRootHex: String(commitmentRootHex).toLowerCase(),
    traceLength: Number(traceLength),
    domainLog2: Number(domainLog2),
  }).combinedHex;
}

/**
 * Deterministic Goldilocks 64-query FRI Transcript Commitment & Parameter Bound Verifier.
 * Enforces mandatory Goldilocks prime (2^64 - 2^32 + 1), >= 64 queries, <= 4.7 ms latency bound,
 * valid Merkle commitment root, and exact SHA-512||SHA3-512 transcript commitment binding
 * (never silently passing omitted or mismatched proofDigestHex).
 */
export function verifyGoldilocksFriProof(proof) {
  const issues = [];
  if (!proof || typeof proof !== 'object') {
    return { valid: false, verificationScope: 'TRANSCRIPT_COMMITMENT_AND_BOUNDS', issues: ['MISSING_FRI_PROOF'] };
  }
  if (String(proof.fieldPrime) !== GOLDILOCKS_PRIME) {
    issues.push('INVALID_GOLDILOCKS_FIELD_PRIME');
  }
  if (!Number.isInteger(Number(proof.friQueries)) || Number(proof.friQueries) < 64) {
    issues.push(`INSUFFICIENT_FRI_QUERIES:${String(proof.friQueries)}`);
  }
  if (!(Number(proof.verifyLatencyMs) > 0 && Number(proof.verifyLatencyMs) <= FRI_MAX_VERIFY_MS)) {
    issues.push(`FRI_VERIFY_LATENCY_EXCEEDED:${String(proof.verifyLatencyMs)}`);
  }
  if (typeof proof.commitmentRootHex !== 'string' || !/^[0-9a-f]{64,128}$/i.test(proof.commitmentRootHex)) {
    issues.push('MISSING_OR_MALFORMED_COMMITMENT_ROOT');
  }
  if (!Number.isInteger(Number(proof.traceLength)) || Number(proof.traceLength) < 64) {
    issues.push('INVALID_TRACE_LENGTH');
  }
  if (!Number.isInteger(Number(proof.domainLog2)) || Number(proof.domainLog2) < 8) {
    issues.push('INVALID_DOMAIN_LOG2');
  }
  if (typeof proof.proofDigestHex !== 'string' || !/^[0-9a-f]{128}$/i.test(proof.proofDigestHex)) {
    issues.push('MISSING_OR_MALFORMED_FRI_PROOF_DIGEST');
  } else if (issues.length === 0) {
    const expected = computeFriTranscriptCommitment(proof);
    if (proof.proofDigestHex.toLowerCase() !== expected) {
      issues.push('FRI_TRANSCRIPT_COMMITMENT_MISMATCH');
    }
  }
  return {
    valid: issues.length === 0,
    verificationScope: 'TRANSCRIPT_COMMITMENT_AND_BOUNDS',
    issues,
  };
}

/**
 * Verifies full monotonic hash-chain continuity from genesis (`seq === 1`, `prevHash === 0x00..00`)
 * across an IG/GAO oversight ledger slice (rejects truncated tail slices missing genesis).
 */
export function verifyLedgerChainContinuity(entries, expectedGenesisPrevHash = GENESIS_PREV_HASH) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { valid: false, brokenAtIndex: 0, reason: 'EMPTY_AUDIT_LEDGER' };
  }
  for (let i = 0; i < entries.length; i += 1) {
    const cur = entries[i];
    if (!cur || typeof cur !== 'object') {
      return { valid: false, brokenAtIndex: i, reason: 'MALFORMED_LEDGER_ENTRY' };
    }
    if (i === 0) {
      if (Number(cur.seq) !== 1) {
        return { valid: false, brokenAtIndex: 0, reason: 'GENESIS_SEQ_MUST_EQUAL_1' };
      }
      if (cur.prevHash !== expectedGenesisPrevHash) {
        return { valid: false, brokenAtIndex: 0, reason: 'GENESIS_PREV_HASH_MISMATCH' };
      }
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
export function sealLedgerChain(rawEntries, genesisPrevHash = GENESIS_PREV_HASH) {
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
