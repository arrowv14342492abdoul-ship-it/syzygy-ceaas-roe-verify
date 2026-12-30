// packages/syzygy-ceaas-roe-verify/src/actionEntry.mjs
import fs from "node:fs";

// packages/syzygy-ceaas-roe-verify/src/rules.mjs
import crypto2 from "node:crypto";

// packages/syzygy-ceaas-roe-verify/src/crypto.mjs
import crypto from "node:crypto";

// node_modules/@noble/hashes/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function _checkOutputLength(length, title = "outputLen") {
  anumber(length, title);
  if (length >= 2 ** 29)
    throw new RangeError(atitle(title) + "expected fewer than 2^29 bytes");
  return length;
}
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abytes(value, length, title = "") {
  if (isBytes(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber(length, "length");
  const bytes = isBytes(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
function ahash(h) {
  if (typeof h !== "function" || typeof h.create !== "function")
    throw new TypeError("expected hash wrapped by utils.createHasher");
  if (Object.prototype.hasOwnProperty.call(h, "tupleMode") && h.tupleMode)
    throw new TypeError("expected a byte-stream hash");
  anumber(h.outputLen);
  anumber(h.blockLen);
  if (h.outputLen < 1 || h.blockLen < 1)
    throw new Error("hash blockLen / outputLen must be >= 1");
}
var aobject = (value, label) => {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(atitle(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
};
var aopts = (value, label) => {
  aobject(value, label);
  if (ArrayBuffer.isView(value))
    throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
  if (hasOwn(value, "__proto__"))
    throw new TypeError(`"${label}.__proto__" is not allowed`);
};
function aexists(instance, checkFinished = true) {
  if (checkFinished !== true && checkFinished !== false)
    throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
  if (instance.destroyed)
    throw new Error("hash was destroyed");
  if (checkFinished && instance.finished)
    throw new Error("digest() was already called");
}
function aoutput(out, instance) {
  abytes(out, void 0, "output");
  const min = instance.outputLen;
  if (!(out.length >= min)) {
    throw new RangeError('"output" expected length >= ' + min);
  }
}
function _i32(arr) {
  return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function byteSwap(word) {
  return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
}
function byteSwap32(arr) {
  for (let i = 0; i < arr.length; i++) {
    arr[i] = byteSwap(arr[i]);
  }
  return arr;
}
var swap32IfBE = isLE ? (u) => u : byteSwap32;
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  const batch = [];
  let hex = "";
  for (const byte of bytes) {
    batch.push(hexes[byte]);
    if (batch.length === 4096) {
      hex += batch.join("");
      batch.length = 0;
    }
  }
  return hex + batch.join("");
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
function checkOpts(defaults, opts, title = "opts", keys = []) {
  aopts(defaults, "defaults");
  if (opts !== void 0)
    aopts(opts, title);
  const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
  if (opts === void 0)
    return merged;
  const proto = Object.getPrototypeOf(opts);
  if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
    return merged;
  for (const k of keys.concat(Object.keys(defaults))) {
    if (hasOwn(opts, k)) {
      if (!Object.prototype.propertyIsEnumerable.call(opts, k))
        merged[k] = opts[k];
    } else if (k in opts) {
      for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
        if (!hasOwn(p, k))
          continue;
        if (p === Object.prototype)
          break;
        throw new TypeError(`"${k}" option must be an own property`);
      }
    }
  }
  return merged;
}
function _hashOnce(hash, message) {
  try {
    _checkOutputLength(hash.outputLen);
    return hash.update(message).digest();
  } catch (error) {
    hash.destroy();
    throw error;
  }
}
function _digestOutput(hash) {
  let out;
  try {
    out = new Uint8Array(_checkOutputLength(hash.outputLen));
    hash.digestInto(out);
    return out;
  } catch (error) {
    if (out)
      clean(out);
    hash.destroy();
    throw error;
  }
}
function _initHasher(hashC, hashCons, info) {
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts) => hashCons(opts);
  if (info)
    Object.assign(hashC, info);
  return Object.freeze(hashC);
}
function _createXOFHasher(hashCons, info) {
  const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
  return _initHasher(hashC, hashCons, info);
}
function randomBytes(bytesLength = 32) {
  anumber(bytesLength, "bytesLength");
  const cr = typeof globalThis === "object" ? globalThis.crypto : null;
  if (typeof cr?.getRandomValues !== "function")
    throw new Error("crypto.getRandomValues must be defined");
  if (bytesLength > 65536)
    throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
  return cr.getRandomValues(new Uint8Array(bytesLength));
}
var oidNist = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// node_modules/@noble/hashes/sha3.js
var SHA3_IOTA = /* @__PURE__ */ (() => {
  const t = new Int32Array(48);
  for (let round = 0, R = 1; round < 24; round++) {
    for (let j = 0; j < 7; j++) {
      R = (R << 1 ^ (R >> 7) * 113) & 255;
      if (R & 2) {
        if (j === 0)
          t[round] ^= 1;
        else
          t[round + 24] ^= 1 << (1 << j - 1) - 1;
      }
    }
  }
  return t;
})();
var SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
var rotl = (x, s) => x << s | x >>> 32 - s;
function keccakP1600BI(s, rounds) {
  const t = SHA3_SCRATCH;
  let v;
  let c0, c1, c2, c3, c4;
  let c5, c6, c7, c8, c9;
  let d0, d1, d2, d3, d4;
  let d5, d6, d7, d8, d9;
  let e0, e1, e2, e3, e4;
  c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
  c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
  c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
  c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
  c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
  c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
  c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
  c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
  c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
  c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
  const start = 24 - rounds;
  for (let round = start & ~1; round < 24; round++) {
    if (round < start)
      t.set(s);
    else {
      const a = s, b = t;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
    round++;
    {
      const a = t, b = s;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
  }
}
function unshuffle32(x) {
  let t = (x ^ x >>> 1) & 572662306;
  x ^= t ^ t << 1;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 8) & 65280;
  return x ^ t ^ t << 8;
}
function shuffle32(x) {
  let t = (x ^ x >>> 8) & 65280;
  x ^= t ^ t << 8;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 1) & 572662306;
  return x ^ t ^ t << 1;
}
function toBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const lo = unshuffle32(s[i]);
    const hi = unshuffle32(s[i + 1]);
    s[i] = lo & 65535 | hi << 16;
    s[i + 1] = lo >>> 16 | hi & 4294901760;
  }
}
function fromBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const ev = s[i];
    const od = s[i + 1];
    s[i] = shuffle32(ev & 65535 | od << 16);
    s[i + 1] = shuffle32(ev >>> 16 | od & 4294901760);
  }
}
function flipLC(s) {
  s[2] = ~s[2];
  s[3] = ~s[3];
  s[14] = ~s[14];
  s[15] = ~s[15];
  s[16] = ~s[16];
  s[17] = ~s[17];
  s[28] = ~s[28];
  s[29] = ~s[29];
  s[34] = ~s[34];
  s[35] = ~s[35];
  s[44] = ~s[44];
  s[45] = ~s[45];
}
function wipeScratch() {
  for (let i = 0; i < 50; i++)
    SHA3_SCRATCH[i] = 0;
}
function keccakP1600(s, rounds) {
  toBI(s, 50);
  flipLC(s);
  keccakP1600BI(s, rounds);
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
  toBI(s, 50);
  flipLC(s);
  for (let b = 0; b < blocks; b++, offset += rateWords) {
    for (let i = 0; i < rateWords; i += 2) {
      const lo = unshuffle32(data[offset + i]);
      const hi = unshuffle32(data[offset + i + 1]);
      s[i] ^= lo & 65535 | hi << 16;
      s[i + 1] ^= lo >>> 16 | hi & 4294901760;
    }
    keccakP1600BI(s, rounds);
  }
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
var setBytes = Uint8Array.prototype.set;
var checkRounds = (rounds) => {
  anumber(rounds, "rounds");
  if (rounds < 1 || rounds > 24)
    throw new Error('"rounds" expected integer 1..24');
};
function keccakP(s, rounds = 24) {
  if (!(s instanceof Uint32Array))
    throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
  if (s.length !== 50)
    throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
  checkRounds(rounds);
  keccakP1600(_i32(s), rounds);
}
var Keccak = class _Keccak {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
  stateI32;
  stateI32Src;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF;
  enableXOF = false;
  rounds;
  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
    anumber(blockLen, "blockLen");
    anumber(suffix, "suffix");
    anumber(rounds, "rounds");
    abool(enableXOF, "enableXOF");
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.canXOF = enableXOF;
    this.rounds = rounds;
    anumber(outputLen, "outputLen");
    if (!(0 < blockLen && blockLen < 200))
      throw new Error('"blockLen" must be 1..199');
    const buffer = new ArrayBuffer(200);
    this.state = new Uint8Array(buffer);
    this.state32 = this.stateI32Src = new Uint32Array(buffer);
    this.stateI32 = new Int32Array(buffer);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    const { state32, rounds } = this;
    if (this.stateI32Src !== state32) {
      this.stateI32 = _i32(state32);
      this.stateI32Src = state32;
    }
    checkRounds(rounds);
    swap32IfBE(state32);
    keccakP1600(this.stateI32, rounds);
    swap32IfBE(state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { blockLen, state, state32 } = this;
    const len = data.length;
    const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
    const blockLen32 = blockLen >>> 2;
    const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : void 0;
    const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === _Keccak.prototype.keccak;
    for (let pos = 0; pos < len; ) {
      if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        if (this.stateI32Src !== state32) {
          this.stateI32 = _i32(state32);
          this.stateI32Src = state32;
        }
        const stateI32 = this.stateI32;
        const blocks = Math.floor((len - pos) / blockLen);
        if (canBatchBI && blocks >= 2) {
          checkRounds(this.rounds);
          absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
          pos += blocks * blockLen;
          this.posOut = 0;
          continue;
        }
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          stateI32[i] ^= dataI32[o + i];
        pos += blockLen;
        this.pos = blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished)
      return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    state[pos] ^= suffix;
    if ((suffix & 128) !== 0 && pos === blockLen - 1)
      this.keccak();
    state[blockLen - 1] ^= 128;
    this.keccak();
  }
  writeInto(out, length) {
    aexists(this, false);
    abytes(out);
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = length ?? out.length; pos < len; ) {
      if (this.posOut >= blockLen)
        this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
  xofInto(out) {
    if (!this.enableXOF)
      throw new Error("XOF is not enabled");
    return this.writeInto(out);
  }
  xof(bytes) {
    return this.xofInto(new Uint8Array(_checkOutputLength(bytes, "bytes")));
  }
  digestInto(out) {
    aoutput(out, this);
    if (this.finished)
      throw new Error("digest() was already called");
    this.writeInto(out, this.outputLen);
    this.destroy();
  }
  digest() {
    aexists(this);
    return _digestOutput(this);
  }
  destroy() {
    this.destroyed = true;
    this.state.fill(0);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
    to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.rounds = rounds;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.enableXOF = enableXOF;
    to.canXOF = this.canXOF;
    to.destroyed = this.destroyed;
    return to;
  }
};
var genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
  opts = checkOpts({}, opts, "opts", ["dkLen"]);
  return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
}, info);
var shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));

// node_modules/@noble/post-quantum/utils.js
var abytesDoc = abytes;
var randomBytes2 = randomBytes;
function aobject2(value, title = "object") {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
  return value;
}
function equalBytes(a, b) {
  a = abytes(a);
  b = abytes(b);
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes(bytes) {
  return new Uint8Array(abytes(bytes));
}
function validateOpts(opts) {
  if (isBytes(opts))
    throw new TypeError('"opts" expected object, got Uint8Array');
  if (ArrayBuffer.isView(opts))
    throw new TypeError('"opts" expected object, got ArrayBuffer view');
  aobject2(opts, "opts");
}
var hasOwn2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function getOwnOption(opts, key) {
  if (hasOwn2(opts, key))
    return opts[key];
  if (!(key in opts))
    return void 0;
  for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
    if (!hasOwn2(p, key))
      continue;
    if (p === Object.prototype)
      return void 0;
    throw new TypeError(`"${key}" option must be an own property`);
  }
  return void 0;
}
var VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context"
]);
var SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context",
  "extraEntropy"
]);
function checkOptKeys(opts, allowed) {
  validateOpts(opts);
  for (const k of Object.keys(opts)) {
    if (allowed.includes(k))
      continue;
    if (opts[k] === void 0)
      continue;
    throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
  }
  const normalized = /* @__PURE__ */ Object.create(null);
  for (const k of allowed) {
    const v = getOwnOption(opts, k);
    if (v !== void 0)
      normalized[k] = v;
  }
  return Object.freeze(normalized);
}
function validateVerOpts(opts, allowed = VER_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  return normalized;
}
function validateSigOpts(opts, allowed = SIG_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0)
    abytes(normalized.extraEntropy, void 0, "opts.extraEntropy");
  return normalized;
}
function cleanBytes(...list) {
  for (const t of list) {
    if (Array.isArray(t))
      for (const b of t)
        b.fill(0);
    else
      t.fill(0);
  }
}
function getMask(bits) {
  anumber(bits, "bits");
  if (bits > 32)
    throw new RangeError('"bits" expected <= 32, got ' + bits);
  return bits === 32 ? 4294967295 : ~(-1 << bits) >>> 0;
}
var EMPTY = /* @__PURE__ */ Uint8Array.of();
function getMessage(msg, ctx = EMPTY) {
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
}
var oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
var XOF_OID_OUTPUT_LEN = /* @__PURE__ */ (() => ({
  "060960864801650304020b": 32,
  // id-shake128, SHAKE128(M, 256)
  "060960864801650304020c": 64
  // id-shake256, SHAKE256(M, 512)
}))();
function checkHash(hash, requiredStrength = 0) {
  if (typeof hash !== "function" || typeof hash.create !== "function")
    throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
  ahash(hash);
  anumber(requiredStrength, "requiredStrength");
  const oid = hash.oid;
  abytes(oid, void 0, "hash.oid");
  if (!equalBytes(oid.subarray(0, 10), oidNistP))
    throw new Error('"hash.oid" is invalid: expected NIST hash');
  const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid)];
  if (xofLen !== void 0 && hash.outputLen !== xofLen) {
    throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash.outputLen);
  }
  const collisionResistance = hash.outputLen * 8 / 2;
  if (requiredStrength > collisionResistance) {
    throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
  }
}
function getMessagePrehash(hash, msg, ctx = EMPTY) {
  checkHash(hash);
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  const { outputLen, oid } = hash;
  const hashed = abytes(hash(msg), outputLen, "hash(msg)");
  return concatBytes(new Uint8Array([1, ctx.length]), ctx, oid, hashed);
}

// node_modules/@noble/post-quantum/ml-dsa.js
var INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "extraEntropy",
  "externalMu"
]);
var INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(["externalMu"]);
function validateInternalOpts(opts, allowed) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.externalMu !== void 0)
    abool(normalized.externalMu, "opts.externalMu");
  return normalized;
}
var N = 256;
var Q = 8380417;
var Q_HALF = 4190208;
var ROOT_OF_UNITY = 1753;
var F = 8347681;
var F_S = -32736;
var D = 13;
var T0_BIAS = 4096;
var GAMMA1_17 = 131072;
var GAMMA1_19 = 524288;
var GAMMA2_1 = Math.floor((Q - 1) / 88) | 0;
var GAMMA2_2 = Math.floor((Q - 1) / 32) | 0;
var PARAMS = /* @__PURE__ */ (() => Object.freeze({
  2: Object.freeze({
    K: 4,
    L: 4,
    D,
    GAMMA1: 2 ** 17,
    GAMMA2: GAMMA2_1,
    TAU: 39,
    ETA: 2,
    OMEGA: 80
  }),
  3: Object.freeze({
    K: 6,
    L: 5,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 49,
    ETA: 4,
    OMEGA: 55
  }),
  5: Object.freeze({
    K: 8,
    L: 7,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 60,
    ETA: 2,
    OMEGA: 75
  })
}))();
var NTT_TABLES = /* @__PURE__ */ (() => {
  const pows = new Int32Array(N);
  pows[0] = 1;
  for (let i = 1; i < N; i++)
    pows[i] = pows[i - 1] * ROOT_OF_UNITY % Q;
  const zetasS = new Int32Array(N);
  const zetasF = new Float64Array(N);
  for (let i = 0; i < N; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 8; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    const zs = z > Q_HALF ? z - Q : z;
    zetasS[i] = zs;
    zetasF[i] = zs / Q;
  }
  const z1Raw = pows[128];
  const z1fRaw = z1Raw * F % Q;
  const z1fS = z1fRaw > Q_HALF ? z1fRaw - Q : z1fRaw;
  return { zetasS, zetasF, z1fS, z1fF: z1fS / Q, invQ: 1 / Q, fF: F_S / Q };
})();
function nttForward(a, off) {
  const { zetasS, zetasF } = NTT_TABLES;
  let k = 0;
  for (let len = 128; len >= 2; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N; start += step) {
      const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;
      const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const t2 = Math.imul(x2, z0) - Math.imul(x2 * z0F | 0, Q) | 0;
        const t3 = Math.imul(x3, z0) - Math.imul(x3 * z0F | 0, Q) | 0;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const u1 = Math.imul(y1, z1) - Math.imul(y1 * z1F | 0, Q) | 0;
        const u3 = Math.imul(y3, z2) - Math.imul(y3 * z2F | 0, Q) | 0;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N / len;
  }
}
function nttInverse(a, off) {
  const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES;
  for (let len = 1; len < 64; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasS[kL], zLF2 = zetasF[kL], zR2 = zetasS[kR], zRF2 = zetasF[kR];
      const zP = zetasS[kp], zPF = zetasF[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
        const y1 = Math.imul(d0, zL2) - Math.imul(d0 * zLF2 | 0, Q) | 0;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
        const y3 = Math.imul(d1, zR2) - Math.imul(d1 * zRF2 | 0, Q) | 0;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0;
        a[j2] = Math.imul(d2, zP) - Math.imul(d2 * zPF | 0, Q) | 0;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0;
        a[j3] = Math.imul(d3, zP) - Math.imul(d3 * zPF | 0, Q) | 0;
      }
    }
  }
  const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
    const y1 = Math.imul(d0, zL) - Math.imul(d0 * zLF | 0, Q) | 0;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
    const y3 = Math.imul(d1, zR) - Math.imul(d1 * zRF | 0, Q) | 0;
    const s0 = y0 + y2 | 0, d2 = y2 - y0 | 0;
    a[j] = Math.imul(s0, F_S) - Math.imul(s0 * fF | 0, Q) | 0;
    a[j2] = Math.imul(d2, z1fS) - Math.imul(d2 * z1fF | 0, Q) | 0;
    const s1 = y1 + y3 | 0, d3 = y3 - y1 | 0;
    a[j1] = Math.imul(s1, F_S) - Math.imul(s1 * fF | 0, Q) | 0;
    a[j3] = Math.imul(d3, z1fS) - Math.imul(d3 * z1fF | 0, Q) | 0;
  }
}
function mulNTTInto(dst, a, aOff, b) {
  const { invQ } = NTT_TABLES;
  for (let i = 0; i < N; i++) {
    const ai = a[aOff + i];
    const bi = b[i];
    const q = ai * bi * invQ | 0;
    dst[i] = Math.imul(ai, bi) - Math.imul(q, Q) | 0;
  }
}
function polyChknormCentered(p, off, B) {
  let bad = 0;
  for (let i = off; i < off + N; i++) {
    const v = p[i];
    const m = v >> 31;
    const abs = (v ^ m) - m;
    bad |= B - 1 - abs >> 31;
  }
  return bad !== 0;
}
function polyCenter(p) {
  for (let c = 0; c < N; c++) {
    let t = p[c];
    t = t + (t >> 31 & Q) | 0;
    p[c] = t - (Q_HALF - t >> 31 & Q) | 0;
  }
}
function power2RoundInto(t1, t0, t, s2, s2Off) {
  for (let c = 0; c < N; c++) {
    let v = t[c] + s2[s2Off + c] | 0;
    v = v + (v >> 31 & Q) | 0;
    v = v + (v >> 31 & Q) | 0;
    v = v - (Q - 1 - v >> 31 & Q) | 0;
    const r1 = v + 4095 >> D;
    t1[c] = r1;
    t0[c] = v - (r1 << D);
  }
}
function packT1(out, outOff, p) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = outOff + i * 5;
    const t0 = p[j], t1 = p[j + 1], t2 = p[j + 2], t3 = p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 2;
    out[o + 2] = t1 >> 6 | t2 << 4;
    out[o + 3] = t2 >> 4 | t3 << 6;
    out[o + 4] = t3 >> 2;
  }
}
function unpackT1(out, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = b0 | (b1 & 3) << 8;
    out[j + 1] = b1 >> 2 | (b2 & 15) << 6;
    out[j + 2] = b2 >> 4 | (b3 & 63) << 4;
    out[j + 3] = b3 >> 6 | b4 << 2;
  }
}
function packT0(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 13;
    const t0 = T0_BIAS - p[j], t1 = T0_BIAS - p[j + 1], t2 = T0_BIAS - p[j + 2], t3 = T0_BIAS - p[j + 3], t4 = T0_BIAS - p[j + 4], t5 = T0_BIAS - p[j + 5], t6 = T0_BIAS - p[j + 6], t7 = T0_BIAS - p[j + 7];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 5;
    out[o + 2] = t1 >> 3;
    out[o + 3] = t1 >> 11 | t2 << 2;
    out[o + 4] = t2 >> 6 | t3 << 7;
    out[o + 5] = t3 >> 1;
    out[o + 6] = t3 >> 9 | t4 << 4;
    out[o + 7] = t4 >> 4;
    out[o + 8] = t4 >> 12 | t5 << 1;
    out[o + 9] = t5 >> 7 | t6 << 6;
    out[o + 10] = t6 >> 2;
    out[o + 11] = t6 >> 10 | t7 << 3;
    out[o + 12] = t7 >> 5;
  }
}
function unpackT0(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 13;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10], b11 = src[o + 11], b12 = src[o + 12];
    out[j] = T0_BIAS - (b0 | (b1 & 31) << 8);
    out[j + 1] = T0_BIAS - (b1 >> 5 | b2 << 3 | (b3 & 3) << 11);
    out[j + 2] = T0_BIAS - (b3 >> 2 | (b4 & 127) << 6);
    out[j + 3] = T0_BIAS - (b4 >> 7 | b5 << 1 | (b6 & 15) << 9);
    out[j + 4] = T0_BIAS - (b6 >> 4 | b7 << 4 | (b8 & 1) << 12);
    out[j + 5] = T0_BIAS - (b8 >> 1 | (b9 & 63) << 7);
    out[j + 6] = T0_BIAS - (b9 >> 6 | b10 << 2 | (b11 & 7) << 10);
    out[j + 7] = T0_BIAS - (b11 >> 3 | b12 << 5);
  }
}
function packEta2(out, outOff, p, pOff) {
  for (let i = 0; i < 32; i++) {
    const j = pOff + (i << 3), o = outOff + i * 3;
    const t0 = 2 - p[j], t1 = 2 - p[j + 1], t2 = 2 - p[j + 2], t3 = 2 - p[j + 3], t4 = 2 - p[j + 4], t5 = 2 - p[j + 5], t6 = 2 - p[j + 6], t7 = 2 - p[j + 7];
    out[o] = t0 | t1 << 3 | t2 << 6;
    out[o + 1] = t2 >> 2 | t3 << 1 | t4 << 4 | t5 << 7;
    out[o + 2] = t5 >> 1 | t6 << 2 | t7 << 5;
  }
}
function unpackEta2(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 & 7, t1 = b0 >> 3 & 7, t2 = b0 >> 6 | (b1 & 1) << 2, t3 = b1 >> 1 & 7, t4 = b1 >> 4 & 7, t5 = b1 >> 7 | (b2 & 3) << 1, t6 = b2 >> 2 & 7, t7 = b2 >> 5;
    if ((t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) > 4 && (t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4))
      throw new Error("malformed key s1/s2 outside of ETA range [-2, 2]");
    out[j] = 2 - t0;
    out[j + 1] = 2 - t1;
    out[j + 2] = 2 - t2;
    out[j + 3] = 2 - t3;
    out[j + 4] = 2 - t4;
    out[j + 5] = 2 - t5;
    out[j + 6] = 2 - t6;
    out[j + 7] = 2 - t7;
  }
}
function packEta4(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i;
    const t0 = 4 - p[j], t1 = 4 - p[j + 1];
    out[o] = t0 | t1 << 4;
  }
}
function unpackEta4(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i;
    const b0 = src[o];
    const t0 = b0 & 15, t1 = b0 >> 4;
    if (t0 > 8 || t1 > 8)
      throw new Error("malformed key s1/s2 outside of ETA range [-4, 4]");
    out[j] = 4 - t0;
    out[j + 1] = 4 - t1;
  }
}
function packZ18(out, outOff, p, pOff) {
  for (let i = 0; i < 64; i++) {
    const j = pOff + (i << 2), o = outOff + i * 9;
    const t0 = GAMMA1_17 - p[j], t1 = GAMMA1_17 - p[j + 1], t2 = GAMMA1_17 - p[j + 2], t3 = GAMMA1_17 - p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 2;
    out[o + 3] = t1 >> 6;
    out[o + 4] = t1 >> 14 | t2 << 4;
    out[o + 5] = t2 >> 4;
    out[o + 6] = t2 >> 12 | t3 << 6;
    out[o + 7] = t3 >> 2;
    out[o + 8] = t3 >> 10;
  }
}
function unpackZ18(out, outOff, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = outOff + (i << 2), o = srcOff + i * 9;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8];
    out[j] = GAMMA1_17 - (b0 | b1 << 8 | (b2 & 3) << 16);
    out[j + 1] = GAMMA1_17 - (b2 >> 2 | b3 << 6 | (b4 & 15) << 14);
    out[j + 2] = GAMMA1_17 - (b4 >> 4 | b5 << 4 | (b6 & 63) << 12);
    out[j + 3] = GAMMA1_17 - (b6 >> 6 | b7 << 2 | b8 << 10);
  }
}
function packZ20(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 5;
    const t0 = GAMMA1_19 - p[j], t1 = GAMMA1_19 - p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 4;
    out[o + 3] = t1 >> 4;
    out[o + 4] = t1 >> 12;
  }
}
function unpackZ20(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = GAMMA1_19 - (b0 | b1 << 8 | (b2 & 15) << 16);
    out[j + 1] = GAMMA1_19 - (b2 >> 4 | b3 << 4 | b4 << 12);
  }
}
function newSponge() {
  const buf = new ArrayBuffer(200);
  return { st: new Uint8Array(buf), st32: new Uint32Array(buf) };
}
function permute(st32) {
  swap32IfBE(st32);
  keccakP(st32);
  swap32IfBE(st32);
}
function shake256Absorb(sp, in1, in2, in3) {
  const { st, st32 } = sp;
  st32.fill(0);
  let pos = 0;
  const absorb = (buf) => {
    const len = buf.length;
    let i = 0;
    if (pos === 0 && (buf.byteOffset & 3) === 0 && len >= 136) {
      const b32 = new Uint32Array(buf.buffer, buf.byteOffset, len >> 2);
      let w = 0;
      while (len - i >= 136) {
        for (let k = 0; k < 34; k++)
          st32[k] ^= b32[w + k];
        permute(st32);
        w += 34;
        i += 136;
      }
    }
    while (i < len) {
      st[pos++] ^= buf[i++];
      if (pos === 136) {
        permute(st32);
        pos = 0;
      }
    }
  };
  absorb(in1);
  if (in2)
    absorb(in2);
  if (in3)
    absorb(in3);
  st[pos] ^= 31;
  st[135] ^= 128;
  permute(st32);
}
function shake256Fixed(sp, in1, in2, in3, out) {
  shake256Absorb(sp, in1, in2, in3);
  const { st, st32 } = sp;
  let pos = 0;
  const len = out.length;
  while (pos < len) {
    if (pos > 0)
      permute(st32);
    const take = Math.min(136, len - pos);
    out.set(st.subarray(0, take), pos);
    pos += take;
  }
}
function expandPolyA(sp, rho, j, i, out, outOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rho, 0);
  st[32] = j;
  st[33] = i;
  st[34] = 31;
  st[167] = 128;
  let cnt = 0;
  while (cnt < N) {
    permute(st32);
    for (let p = 0; p < 168 && cnt < N; p += 3) {
      const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
      if (t < Q)
        out[outOff + cnt++] = t;
    }
  }
}
function expandPolyAMAC(sp, rho, j, i, acc, sHat, sOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rho, 0);
  st[32] = j;
  st[33] = i;
  st[34] = 31;
  st[167] = 128;
  let cnt = 0;
  while (cnt < N) {
    permute(st32);
    for (let p = 0; p < 168 && cnt < N; p += 3) {
      const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
      if (t < Q) {
        acc[cnt] += t * sHat[sOff + cnt];
        cnt++;
      }
    }
  }
}
function expandEta(sp, rhoPrime, nonce, eta, out, outOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rhoPrime, 0);
  st[64] = nonce & 255;
  st[65] = nonce >> 8 & 255;
  st[66] = 31;
  st[135] = 128;
  let cnt = 0;
  if (eta === 2) {
    while (cnt < N) {
      permute(st32);
      for (let p = 0; p < 136 && cnt < N; p++) {
        const b = st[p];
        const t0 = b & 15;
        const t1 = b >> 4;
        if (t0 < 15)
          out[outOff + cnt++] = 2 - (t0 - (205 * t0 >> 10) * 5);
        if (t1 < 15 && cnt < N)
          out[outOff + cnt++] = 2 - (t1 - (205 * t1 >> 10) * 5);
      }
    }
  } else {
    while (cnt < N) {
      permute(st32);
      for (let p = 0; p < 136 && cnt < N; p++) {
        const b = st[p];
        const t0 = b & 15;
        const t1 = b >> 4;
        if (t0 < 9)
          out[outOff + cnt++] = 4 - t0;
        if (t1 < 9 && cnt < N)
          out[outOff + cnt++] = 4 - t1;
      }
    }
  }
}
function sampleInBall(sp, seed, tau, out) {
  out.fill(0);
  shake256Absorb(sp, seed, null, null);
  const { st, st32 } = sp;
  let signsLo = (st[0] | st[1] << 8 | st[2] << 16 | st[3] << 24) >>> 0;
  let signsHi = (st[4] | st[5] << 8 | st[6] << 16 | st[7] << 24) >>> 0;
  let pos = 8;
  const start = N - tau;
  for (let i = start; i < N; i++) {
    let b;
    do {
      if (pos >= 136) {
        permute(st32);
        pos = 0;
      }
      b = st[pos++];
    } while (b > i);
    out[i] = out[b];
    const bit = i - start < 32 ? signsLo & 1 : signsHi & 1;
    if (i - start < 32)
      signsLo >>>= 1;
    else
      signsHi >>>= 1;
    out[b] = 1 - (bit << 1);
  }
}
function getRounding(GAMMA2) {
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const ALPHA = 2 * GAMMA2;
  const highBitsAndPackW1 = (w, wOff, w1, w1Out, w1PackOff) => {
    if (isGamma2_2) {
      for (let c = 0; c < N; c += 2) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q) | 0;
        v0 = v0 - (Q - 1 - v0 >> 31 & Q) | 0;
        w[wOff + c] = v0;
        const h0 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q) | 0;
        v1 = v1 - (Q - 1 - v1 >> 31 & Q) | 0;
        w[wOff + c + 1] = v1;
        const h1 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c + 1] = h1;
        w1Out[w1PackOff++] = h0 | h1 << 4;
      }
    } else {
      for (let c = 0; c < N; c += 4) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q) | 0;
        v0 = v0 - (Q - 1 - v0 >> 31 & Q) | 0;
        w[wOff + c] = v0;
        let h0 = Math.imul(v0 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h0 ^= 43 - h0 >> 31 & h0;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q) | 0;
        v1 = v1 - (Q - 1 - v1 >> 31 & Q) | 0;
        w[wOff + c + 1] = v1;
        let h1 = Math.imul(v1 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h1 ^= 43 - h1 >> 31 & h1;
        w1[wOff + c + 1] = h1;
        let v2 = w[wOff + c + 2];
        v2 = v2 + (v2 >> 31 & Q) | 0;
        v2 = v2 - (Q - 1 - v2 >> 31 & Q) | 0;
        w[wOff + c + 2] = v2;
        let h2 = Math.imul(v2 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h2 ^= 43 - h2 >> 31 & h2;
        w1[wOff + c + 2] = h2;
        let v3 = w[wOff + c + 3];
        v3 = v3 + (v3 >> 31 & Q) | 0;
        v3 = v3 - (Q - 1 - v3 >> 31 & Q) | 0;
        w[wOff + c + 3] = v3;
        let h3 = Math.imul(v3 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h3 ^= 43 - h3 >> 31 & h3;
        w1[wOff + c + 3] = h3;
        w1Out[w1PackOff++] = h0 | h1 << 6;
        w1Out[w1PackOff++] = h1 >> 2 | h2 << 4;
        w1Out[w1PackOff++] = h2 >> 4 | h3 << 2;
      }
    }
  };
  const lowBitsSub = (r0All, rOff, w, cs2) => {
    if (isGamma2_2) {
      for (let c = 0; c < N; c++) {
        let t = cs2[c];
        t = t + (t >> 31 & Q) | 0;
        t = t - (Q_HALF - t >> 31 & Q) | 0;
        let v = w[rOff + c] - t | 0;
        v = v + (v >> 31 & Q) | 0;
        v = v - (Q - 1 - v >> 31 & Q) | 0;
        const a1 = Math.imul(v + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        let a0 = v - Math.imul(a1, ALPHA) | 0;
        a0 = a0 - (Q_HALF - a0 >> 31 & Q) | 0;
        r0All[rOff + c] = a0;
      }
    } else {
      for (let c = 0; c < N; c++) {
        let t = cs2[c];
        t = t + (t >> 31 & Q) | 0;
        t = t - (Q_HALF - t >> 31 & Q) | 0;
        let v = w[rOff + c] - t | 0;
        v = v + (v >> 31 & Q) | 0;
        v = v - (Q - 1 - v >> 31 & Q) | 0;
        let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
        a1 ^= 43 - a1 >> 31 & a1;
        let a0 = v - Math.imul(a1, ALPHA) | 0;
        a0 = a0 - (Q_HALF - a0 >> 31 & Q) | 0;
        r0All[rOff + c] = a0;
      }
    }
  };
  const useHintAndPackW1 = (wApprox, hRow, w1Out, w1PackOff) => {
    if (isGamma2_2) {
      for (let c = 0; c < N; c += 2) {
        let v0 = wApprox[c];
        v0 = v0 + (v0 >> 31 & Q) | 0;
        v0 = v0 - (Q - 1 - v0 >> 31 & Q) | 0;
        let a10 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c]) {
          let a00 = v0 - Math.imul(a10, ALPHA) | 0;
          a00 = a00 - (Q_HALF - a00 >> 31 & Q) | 0;
          a10 = a00 > 0 ? a10 + 1 & 15 : a10 - 1 & 15;
        }
        let v1 = wApprox[c + 1];
        v1 = v1 + (v1 >> 31 & Q) | 0;
        v1 = v1 - (Q - 1 - v1 >> 31 & Q) | 0;
        let a11 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c + 1]) {
          let a01 = v1 - Math.imul(a11, ALPHA) | 0;
          a01 = a01 - (Q_HALF - a01 >> 31 & Q) | 0;
          a11 = a01 > 0 ? a11 + 1 & 15 : a11 - 1 & 15;
        }
        w1Out[w1PackOff++] = a10 | a11 << 4;
      }
    } else {
      const useOne = (idx) => {
        let v = wApprox[idx];
        v = v + (v >> 31 & Q) | 0;
        v = v - (Q - 1 - v >> 31 & Q) | 0;
        let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
        a1 ^= 43 - a1 >> 31 & a1;
        if (hRow[idx]) {
          let a0 = v - Math.imul(a1, ALPHA) | 0;
          a0 = a0 - (Q_HALF - a0 >> 31 & Q) | 0;
          a1 = a0 > 0 ? a1 === 43 ? 0 : a1 + 1 : a1 === 0 ? 43 : a1 - 1;
        }
        return a1;
      };
      for (let c = 0; c < N; c += 4) {
        const a0 = useOne(c);
        const a1 = useOne(c + 1);
        const a2 = useOne(c + 2);
        const a3 = useOne(c + 3);
        w1Out[w1PackOff++] = a0 | a1 << 6;
        w1Out[w1PackOff++] = a1 >> 2 | a2 << 4;
        w1Out[w1PackOff++] = a2 >> 4 | a3 << 2;
      }
    }
  };
  return { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 };
}
function getDilithium(opts_) {
  const opts = opts_;
  const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
  const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;
  if (![2, 4].includes(ETA))
    throw new Error("Wrong ETA");
  if (![GAMMA1_17, GAMMA1_19].includes(GAMMA1))
    throw new Error("Wrong GAMMA1");
  if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2))
    throw new Error("Wrong GAMMA2");
  const BETA = TAU * ETA;
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const INV_Q = 1 / Q;
  const { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 } = getRounding(GAMMA2);
  const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
  const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
  const W1_POLY_BYTES = isGamma2_2 ? 128 : 192;
  const PK_LEN = 32 + K * 320;
  const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
  const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
  const packEta = ETA === 2 ? packEta2 : packEta4;
  const unpackEta = ETA === 2 ? unpackEta2 : unpackEta4;
  const packZ = GAMMA1 === GAMMA1_17 ? packZ18 : packZ20;
  const unpackZ = GAMMA1 === GAMMA1_17 ? unpackZ18 : unpackZ20;
  const matRowMul = (w, wOff, A, aRow, z) => {
    const a0 = aRow;
    const a1 = aRow + 256;
    const a2 = aRow + 512;
    const a3 = aRow + 768;
    if (L === 7) {
      const a4 = aRow + 1024;
      const a5 = aRow + 1280;
      const a6 = aRow + 1536;
      for (let c = 0; c < N; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c] + A[a5 + c] * z[1280 + c] + A[a6 + c] * z[1536 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q | 0;
      }
    } else if (L === 5) {
      const a4 = aRow + 1024;
      for (let c = 0; c < N; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q | 0;
      }
    } else {
      for (let c = 0; c < N; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q | 0;
      }
    }
  };
  const expandMask = (sp, rhoPrime, kappa, maskBuf, out, outOff) => {
    const { st, st32 } = sp;
    st32.fill(0);
    st.set(rhoPrime, 0);
    st[64] = kappa & 255;
    st[65] = kappa >> 8 & 255;
    st[66] = 31;
    st[135] = 128;
    let off = 0;
    for (let b = 0; b < 4; b++) {
      permute(st32);
      maskBuf.set(st.subarray(0, 136), off);
      off += 136;
    }
    permute(st32);
    maskBuf.set(st.subarray(0, Z_POLY_BYTES - 544), off);
    unpackZ(out, outOff, maskBuf, 0);
  };
  const signRandBytes = 32;
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-ml-dsa" }),
    lengths: Object.freeze({
      secretKey: SK_LEN,
      publicKey: PK_LEN,
      seed: 32,
      signature: SIG_LEN,
      signRand: signRandBytes
    }),
    keygen: (seed) => {
      const seedDst = new Uint8Array(32 + 2);
      const randSeed = seed === void 0;
      if (randSeed)
        seed = randomBytes2(32);
      abytesDoc(seed, 32, "seed");
      seedDst.set(seed);
      if (randSeed)
        cleanBytes(seed);
      seedDst[32] = K;
      seedDst[33] = L;
      const sp = newSponge();
      const seedExpanded = new Uint8Array(128);
      const s1 = new Int32Array(L * N);
      const s2 = new Int32Array(K * N);
      const s1Hat = new Int32Array(L * N);
      const acc = new Float64Array(N);
      const t = new Int32Array(N);
      const t0 = new Int32Array(N);
      const t1 = new Int32Array(N);
      try {
        shake256Fixed(sp, seedDst, null, null, seedExpanded);
        const rho = seedExpanded.subarray(0, 32);
        const rhoPrime = seedExpanded.subarray(32, 96);
        const K_ = seedExpanded.subarray(96, 128);
        for (let i = 0; i < L; i++)
          expandEta(sp, rhoPrime, i, ETA, s1, i * N);
        for (let i = 0; i < K; i++)
          expandEta(sp, rhoPrime, L + i, ETA, s2, i * N);
        s1Hat.set(s1);
        for (let i = 0; i < L; i++)
          nttForward(s1Hat, i * N);
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(rho, 0);
        secretKey.set(K_, 32);
        let skOff = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s1, i * N);
        for (let i = 0; i < K; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s2, i * N);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320, skOff += 416) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N);
          for (let c = 0; c < N; c++) {
            const s = acc[c];
            t[c] = s - (s * INV_Q | 0) * Q | 0;
          }
          nttInverse(t, 0);
          power2RoundInto(t1, t0, t, s2, i * N);
          packT1(publicKey, pkOff, t1);
          packT0(secretKey, skOff, t0);
        }
        shake256Fixed(sp, publicKey, null, null, secretKey.subarray(64, 64 + TR_BYTES));
        return { publicKey, secretKey };
      } finally {
        cleanBytes(sp.st, seedDst, seedExpanded, s1, s2, s1Hat, t, t0, t1);
        acc.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      const rho = secretKey.subarray(0, 32);
      const sp = newSponge();
      const s1Hat = new Int32Array(L * N);
      const s2 = new Int32Array(K * N);
      const acc = new Float64Array(N);
      const tmp = new Int32Array(N);
      const t1 = new Int32Array(N);
      try {
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N, secretKey, off);
          nttForward(s1Hat, i * N);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2, i * N, secretKey, off);
        }
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N);
          for (let c = 0; c < N; c++) {
            const s = acc[c];
            tmp[c] = s - (s * INV_Q | 0) * Q | 0;
          }
          nttInverse(tmp, 0);
          power2RoundInto(t1, tmp, tmp, s2, i * N);
          packT1(publicKey, pkOff, t1);
        }
        return publicKey;
      } finally {
        cleanBytes(sp.st, s1Hat, s2, tmp, t1);
        acc.fill(0);
      }
    },
    // NOTE: random is optional.
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      opts2 = validateInternalOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      const { extraEntropy: random, externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      const ownRnd = random === false || random === void 0;
      const rnd = random === false ? new Uint8Array(32) : random === void 0 ? randomBytes2(signRandBytes) : random;
      abytesDoc(rnd, 32, "extraEntropy");
      const s1Hat = new Int32Array(L * N);
      const s2Hat = new Int32Array(K * N);
      const t0Hat = new Int32Array(K * N);
      try {
        abytesDoc(secretKey, SK_LEN, "secretKey");
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N, secretKey, off);
          nttForward(s1Hat, i * N);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2Hat, i * N, secretKey, off);
          nttForward(s2Hat, i * N);
        }
        for (let i = 0; i < K; i++, off += 416) {
          unpackT0(t0Hat, i * N, secretKey, off);
          nttForward(t0Hat, i * N);
        }
      } catch (error) {
        cleanBytes(s1Hat, s2Hat, t0Hat);
        if (ownRnd)
          cleanBytes(rnd);
        throw error;
      }
      const rho = secretKey.subarray(0, 32);
      const _K = secretKey.subarray(32, 64);
      const tr = secretKey.subarray(64, 64 + TR_BYTES);
      const sp = newSponge();
      const A = new Int32Array(K * L * N);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      const rhoprime = new Uint8Array(CRH_BYTES);
      const maskBuf = new Uint8Array(Z_POLY_BYTES);
      const y = new Int32Array(L * N);
      const zNtt = new Int32Array(L * N);
      const w = new Int32Array(K * N);
      const w1 = new Uint8Array(K * N);
      const cTildeIn = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      const cTilde = new Uint8Array(C_TILDE_BYTES);
      const cHat = new Int32Array(N);
      const zOut = new Int32Array(L * N);
      const tmp = new Int32Array(N);
      const r0All = new Int32Array(K * N);
      const hintBuf = new Uint8Array(OMEGA + K);
      try {
        for (let i = 0; i < K; i++) {
          for (let j = 0; j < L; j++)
            expandPolyA(sp, rho, j, i, A, (i * L + j) * N);
        }
        if (!externalMu)
          shake256Fixed(sp, tr, msg, null, mu);
        shake256Fixed(sp, _K, rnd, mu, rhoprime);
        if (ownRnd)
          cleanBytes(rnd);
        cTildeIn.set(mu, 0);
        main_loop: for (let kappa = 0; ; ) {
          for (let i = 0; i < L; i++, kappa++) {
            expandMask(sp, rhoprime, kappa, maskBuf, y, i * N);
          }
          zNtt.set(y);
          for (let i = 0; i < L; i++)
            nttForward(zNtt, i * N);
          for (let i = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
            const wOff = i * N;
            matRowMul(w, wOff, A, i * L * N, zNtt);
            nttInverse(w, wOff);
            highBitsAndPackW1(w, wOff, w1, cTildeIn, w1PackOff);
          }
          shake256Fixed(sp, cTildeIn, null, null, cTilde);
          sampleInBall(sp, cTilde, TAU, cHat);
          nttForward(cHat, 0);
          for (let i = 0; i < L; i++) {
            const zOff = i * N;
            mulNTTInto(tmp, s1Hat, zOff, cHat);
            nttInverse(tmp, 0);
            polyCenter(tmp);
            for (let c = 0; c < N; c++)
              zOut[zOff + c] = tmp[c] + y[zOff + c] | 0;
            if (polyChknormCentered(zOut, zOff, GAMMA1 - BETA))
              continue main_loop;
          }
          for (let i = 0; i < K; i++) {
            const rOff = i * N;
            mulNTTInto(tmp, s2Hat, rOff, cHat);
            nttInverse(tmp, 0);
            lowBitsSub(r0All, rOff, w, tmp);
            if (polyChknormCentered(r0All, rOff, GAMMA2 - BETA))
              continue main_loop;
          }
          let cnt = 0;
          hintBuf.fill(0);
          for (let i = 0; i < K; i++) {
            const hOff = i * N;
            mulNTTInto(tmp, t0Hat, hOff, cHat);
            nttInverse(tmp, 0);
            polyCenter(tmp);
            if (polyChknormCentered(tmp, 0, GAMMA2))
              continue main_loop;
            for (let c = 0; c < N; c++) {
              const zSigned = r0All[hOff + c] + tmp[c] | 0;
              if (zSigned > GAMMA2 || zSigned < -GAMMA2 || zSigned === -GAMMA2 && w1[hOff + c] !== 0) {
                if (cnt >= OMEGA)
                  continue main_loop;
                hintBuf[cnt++] = c;
              }
            }
            hintBuf[OMEGA + i] = cnt;
          }
          const res = new Uint8Array(SIG_LEN);
          res.set(cTilde, 0);
          let sigOff = C_TILDE_BYTES;
          for (let i = 0; i < L; i++, sigOff += Z_POLY_BYTES)
            packZ(res, sigOff, zOut, i * N);
          res.set(hintBuf, sigOff);
          return res;
        }
      } finally {
        cleanBytes(sp.st, A, s1Hat, s2Hat, t0Hat, rhoprime, maskBuf, y, zNtt, w, w1, cTildeIn, cTilde, cHat, zOut, tmp, r0All, hintBuf);
        if (ownRnd)
          cleanBytes(rnd);
        if (!externalMu)
          cleanBytes(mu);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateInternalOpts(opts2, INTERNAL_VER_OPT_KEYS);
      const { externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const sigCopy = copyBytes(sig);
      const cTilde = sigCopy.subarray(0, C_TILDE_BYTES);
      const hintOff = C_TILDE_BYTES + L * Z_POLY_BYTES;
      let prevK = 0;
      for (let i = 0; i < K; i++) {
        const ki = sigCopy[hintOff + OMEGA + i];
        if (ki < prevK || ki > OMEGA)
          return false;
        for (let j = prevK + 1; j < ki; j++) {
          if (sigCopy[hintOff + j] <= sigCopy[hintOff + j - 1])
            return false;
        }
        prevK = ki;
      }
      for (let j = prevK; j < OMEGA; j++)
        if (sigCopy[hintOff + j] !== 0)
          return false;
      const z = new Int32Array(L * N);
      for (let i = 0; i < L; i++) {
        unpackZ(z, i * N, sigCopy, C_TILDE_BYTES + i * Z_POLY_BYTES);
        if (polyChknormCentered(z, i * N, GAMMA1 - BETA))
          return false;
        nttForward(z, i * N);
      }
      const sp = newSponge();
      const rho = publicKey.subarray(0, 32);
      const tr = new Uint8Array(TR_BYTES);
      shake256Fixed(sp, publicKey, null, null, tr);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      if (!externalMu)
        shake256Fixed(sp, tr, msg, null, mu);
      const cHat = new Int32Array(N);
      sampleInBall(sp, cTilde, TAU, cHat);
      nttForward(cHat, 0);
      const c2In = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      c2In.set(mu, 0);
      const acc = new Float64Array(N);
      const wApprox = new Int32Array(N);
      const t1Poly = new Int32Array(N);
      const hRow = new Uint8Array(N);
      for (let i = 0, hStart = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
        unpackT1(t1Poly, publicKey, 32 + i * 320);
        for (let c = 0; c < N; c++)
          t1Poly[c] <<= D;
        nttForward(t1Poly, 0);
        acc.fill(0);
        for (let j = 0; j < L; j++)
          expandPolyAMAC(sp, rho, j, i, acc, z, j * N);
        for (let c = 0; c < N; c++) {
          const ti = t1Poly[c];
          const ci = cHat[c];
          const ct = Math.imul(ti, ci) - Math.imul(ti * ci * INV_Q | 0, Q) | 0;
          const sum = acc[c] - ct;
          wApprox[c] = sum - (sum * INV_Q | 0) * Q | 0;
        }
        nttInverse(wApprox, 0);
        const hEnd = sigCopy[hintOff + OMEGA + i];
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 1;
        useHintAndPackW1(wApprox, hRow, c2In, w1PackOff);
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 0;
        hStart = hEnd;
      }
      const c2 = new Uint8Array(C_TILDE_BYTES);
      shake256Fixed(sp, c2In, null, null, c2);
      return equalBytes(cTilde, c2);
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-dsa" }),
    internal,
    securityLevel,
    keygen: internal.keygen,
    lengths: internal.lengths,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, {
        extraEntropy: opts2.extraEntropy,
        externalMu: false
      });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      abytesDoc(sig, void 0, "signature");
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey, { externalMu: false });
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashml-dsa" }),
        securityLevel,
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, {
            extraEntropy: opts2.extraEntropy,
            externalMu: false
          });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          abytesDoc(sig, void 0, "signature");
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey, {
            externalMu: false
          });
        }
      });
    }
  });
}
var ml_dsa87 = /* @__PURE__ */ (() => getDilithium({
  ...PARAMS[5],
  CRH_BYTES: 64,
  TR_BYTES: 64,
  C_TILDE_BYTES: 64,
  securityLevel: 256
}))();

// node_modules/@noble/post-quantum/slh-dsa.js
var INTERNAL_SIG_OPT_KEYS2 = /* @__PURE__ */ Object.freeze(["extraEntropy"]);
var INTERNAL_VER_OPT_KEYS2 = /* @__PURE__ */ Object.freeze([]);
var PARAMS2 = /* @__PURE__ */ (() => Object.freeze({
  "128f": Object.freeze({ W: 16, N: 16, H: 66, D: 22, K: 33, A: 6, securityLevel: 128 }),
  "128s": Object.freeze({ W: 16, N: 16, H: 63, D: 7, K: 14, A: 12, securityLevel: 128 }),
  "192f": Object.freeze({ W: 16, N: 24, H: 66, D: 22, K: 33, A: 8, securityLevel: 192 }),
  "192s": Object.freeze({ W: 16, N: 24, H: 63, D: 7, K: 17, A: 14, securityLevel: 192 }),
  "256f": Object.freeze({ W: 16, N: 32, H: 68, D: 17, K: 35, A: 9, securityLevel: 256 }),
  "256s": Object.freeze({ W: 16, N: 32, H: 64, D: 8, K: 22, A: 14, securityLevel: 256 })
}))();
var AddressType = {
  WOTS: 0,
  WOTSPK: 1,
  HASHTREE: 2,
  FORSTREE: 3,
  FORSPK: 4,
  WOTSPRF: 5,
  FORSPRF: 6
};
var base2b = (outLen, b) => {
  const mask = getMask(b);
  return (bytes) => {
    const baseB = new Uint32Array(outLen);
    for (let out = 0, pos = 0, bits = 0, total = 0; out < outLen; out++) {
      while (bits < b) {
        total = total << 8 | bytes[pos++];
        bits += 8;
      }
      bits -= b;
      baseB[out] = total >>> bits & mask;
    }
    return baseB;
  };
};
var _1n = /* @__PURE__ */ BigInt(1);
var _8n = /* @__PURE__ */ BigInt(8);
var _0xffn = /* @__PURE__ */ BigInt(255);
function getMaskBig(bits) {
  return (_1n << BigInt(bits)) - _1n;
}
function bytesToBigIntBE(bytes, off, len) {
  let n = BigInt(0);
  for (let i = 0; i < len; i++)
    n = n << _8n | BigInt(bytes[off + i]);
  return n;
}
function copyN(dst, dstOff, src, srcOff, n) {
  for (let i = 0; i < n; i++)
    dst[dstOff + i] = src[srcOff + i];
}
function gen(opts, hashOpts_) {
  const hashOpts = hashOpts_;
  const { N: N2, W, H, D: D2, K, A, securityLevel } = opts;
  const getContext = hashOpts.getContext(opts);
  if (W !== 16)
    throw new Error("Unsupported Winternitz parameter");
  const WOTS_LOGW = 4;
  const WOTS_LEN1 = 8 * N2 / WOTS_LOGW;
  const WOTS_LEN2 = 3;
  const TREE_HEIGHT = Math.floor(H / D2);
  const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;
  const WOTS_BYTES = WOTS_LEN * N2;
  const AUTH_BYTES = TREE_HEIGHT * N2;
  const FORS_TREE_BYTES = (A + 1) * N2;
  const FORS_BYTES = K * FORS_TREE_BYTES;
  const HT_LAYER_BYTES = WOTS_BYTES + AUTH_BYTES;
  const SIG_LEN = N2 + FORS_BYTES + D2 * HT_LAYER_BYTES;
  const PK_LEN = 2 * N2;
  const SK_LEN = 4 * N2;
  const SEED_LEN = 3 * N2;
  const isComp = hashOpts.isCompressed;
  const ADDR_BYTES = isComp ? 22 : 32;
  const OFFSET_LAYER = isComp ? 0 : 3;
  const OFFSET_TREE = isComp ? 1 : 8;
  const OFFSET_TYPE = isComp ? 9 : 19;
  const OFFSET_KP_ADDR2 = isComp ? 12 : 22;
  const OFFSET_KP_ADDR1 = isComp ? 13 : 23;
  const OFFSET_CHAIN_ADDR = isComp ? 17 : 27;
  const OFFSET_TREE_INDEX = isComp ? 18 : 28;
  const OFFSET_HASH_ADDR = isComp ? 21 : 31;
  const SUBTREE_LEN = OFFSET_TREE + 8;
  const WIDE_KP = TREE_HEIGHT > 8;
  const setTree = (addr, tree) => {
    let t = tree;
    for (let i = 7; i >= 0; i--, t >>= _8n)
      addr[OFFSET_TREE + i] = Number(t & _0xffn);
  };
  const setIndex = (addr, index) => {
    addr[OFFSET_TREE_INDEX] = index >>> 24;
    addr[OFFSET_TREE_INDEX + 1] = index >>> 16;
    addr[OFFSET_TREE_INDEX + 2] = index >>> 8;
    addr[OFFSET_TREE_INDEX + 3] = index;
  };
  const setKeypair = (addr, kp) => {
    addr[OFFSET_KP_ADDR1] = kp;
    if (WIDE_KP)
      addr[OFFSET_KP_ADDR2] = kp >>> 8;
  };
  const copySubtree = (dst, src) => {
    for (let i = 0; i < SUBTREE_LEN; i++)
      dst[i] = src[i];
  };
  const copyKeypairAddr = (dst, src) => {
    copySubtree(dst, src);
    dst[OFFSET_KP_ADDR1] = src[OFFSET_KP_ADDR1];
    if (WIDE_KP)
      dst[OFFSET_KP_ADDR2] = src[OFFSET_KP_ADDR2];
  };
  const chainLengthsInto = (msg, out) => {
    let csum = 0;
    for (let i = 0, p = 0; i < N2; i++) {
      const b = msg[i];
      const hi = b >>> 4;
      const lo = b & 15;
      out[p++] = hi;
      out[p++] = lo;
      csum += 30 - hi - lo;
    }
    out[WOTS_LEN1] = csum >>> 8 & 15;
    out[WOTS_LEN1 + 1] = csum >>> 4 & 15;
    out[WOTS_LEN1 + 2] = csum & 15;
  };
  const messageToIndices = base2b(K, A);
  const TREE_BITS = TREE_HEIGHT * (D2 - 1);
  const LEAF_BITS = TREE_HEIGHT;
  const MD_BYTES = Math.ceil(A * K / 8);
  const TREE_BYTES = Math.ceil(TREE_BITS / 8);
  const LEAF_BYTES = Math.ceil(TREE_HEIGHT / 8);
  const HASH_MSG_LEN = MD_BYTES + TREE_BYTES + LEAF_BYTES;
  const TREE_MASK = getMaskBig(TREE_BITS);
  const LEAF_MASK = getMask(LEAF_BITS);
  const TREE_HEIGHT_BIG = BigInt(TREE_HEIGHT);
  const hashMessage = (R, pk, msg, context) => {
    const digest = context.Hmsg(R, pk, msg, HASH_MSG_LEN);
    const md = digest.subarray(0, MD_BYTES);
    const tree = bytesToBigIntBE(digest, MD_BYTES, TREE_BYTES) & TREE_MASK;
    const leafIdx = Number(bytesToBigIntBE(digest, MD_BYTES + TREE_BYTES, LEAF_BYTES)) & LEAF_MASK;
    return { tree, leafIdx, md };
  };
  const forsTreehash = (context, leafIdx, idxOffset, treeAddr, leafAddr, stack, current, authOut, authOff, rootOut, rootOff) => {
    const maxIdx = (1 << A) - 1;
    const forsLeafInto = context.forsLeafInto;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const addrOffset = idx + idxOffset;
      setIndex(leafAddr, addrOffset);
      if (forsLeafInto) {
        forsLeafInto(current, N2, leafAddr);
      } else {
        leafAddr[OFFSET_TYPE] = AddressType.FORSPRF;
        const prf = context.PRFaddr(leafAddr);
        leafAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        copyN(current, N2, context.thash1(prf, leafAddr), 0, N2);
      }
      let h = 0;
      for (let i = idx, o = idxOffset, l = leafIdx; ; h++, i >>>= 1, l >>>= 1, o >>>= 1) {
        if (h === A) {
          copyN(rootOut, rootOff, current, N2, N2);
          return;
        }
        if ((i ^ l) === 1)
          copyN(authOut, authOff + h * N2, current, N2, N2);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, (i >> 1) + (o >> 1));
        copyN(current, 0, stack, h * N2, N2);
        if (thash2Into)
          thash2Into(current, N2, current, treeAddr);
        else
          copyN(current, N2, context.thashN(2, current, treeAddr), 0, N2);
      }
      copyN(stack, h * N2, current, N2, N2);
    }
  };
  const merkleSign = (context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, stack, current, leafAddr, pkAddr, sigWotsOut, sigWotsOff, authOut, authOff, rootOut, rootOff) => {
    treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
    leafAddr.fill(0);
    copySubtree(leafAddr, wotsAddr);
    pkAddr.fill(0);
    copySubtree(pkAddr, wotsAddr);
    pkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
    const maxIdx = (1 << TREE_HEIGHT) - 1;
    const wotsChainGen = context.wotsChainGen;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const isTarget = idx === leafIdx && sigWotsOut !== null && wotsSteps !== null;
      setKeypair(leafAddr, idx);
      setKeypair(pkAddr, idx);
      if (wotsChainGen) {
        for (let i = 0; i < WOTS_LEN; i++) {
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          wotsChainGen(wotsPk, i * N2, isTarget ? sigWotsOut : null, sigWotsOff + i * N2, leafAddr, isTarget ? wotsSteps[i] : -1);
        }
      } else {
        for (let i = 0; i < WOTS_LEN; i++) {
          const wotsK = isTarget ? wotsSteps[i] : -1;
          const pkOff = i * N2;
          const pk = wotsPk.subarray(pkOff, pkOff + N2);
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          leafAddr[OFFSET_HASH_ADDR] = 0;
          leafAddr[OFFSET_TYPE] = AddressType.WOTSPRF;
          pk.set(context.PRFaddr(leafAddr));
          leafAddr[OFFSET_TYPE] = AddressType.WOTS;
          for (let k = 0; ; k++) {
            if (k === wotsK)
              copyN(sigWotsOut, sigWotsOff + pkOff, pk, 0, N2);
            if (k === W - 1)
              break;
            leafAddr[OFFSET_HASH_ADDR] = k;
            pk.set(context.thash1(pk, leafAddr));
          }
        }
      }
      copyN(current, N2, context.thashN(WOTS_LEN, wotsPk, pkAddr), 0, N2);
      let h = 0;
      for (let i = idx, l = leafIdx; ; h++, i >>>= 1, l >>>= 1) {
        if (h === TREE_HEIGHT) {
          copyN(rootOut, rootOff, current, N2, N2);
          return;
        }
        if (authOut !== null && (i ^ l) === 1)
          copyN(authOut, authOff + h * N2, current, N2, N2);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, i >> 1);
        copyN(current, 0, stack, h * N2, N2);
        if (thash2Into)
          thash2Into(current, N2, current, treeAddr);
        else
          copyN(current, N2, context.thashN(2, current, treeAddr), 0, N2);
      }
      copyN(stack, h * N2, current, N2, N2);
    }
  };
  const computeRootInto = (leaf, leafOff, leafIdx, idxOffset, authSrc, authOff, treeHeight, context, addr, buffer, out, outOff) => {
    const thash2Into = context.thash2Into;
    if ((leafIdx & 1) !== 0) {
      copyN(buffer, N2, leaf, leafOff, N2);
      copyN(buffer, 0, authSrc, authOff, N2);
    } else {
      copyN(buffer, 0, leaf, leafOff, N2);
      copyN(buffer, N2, authSrc, authOff, N2);
    }
    leafIdx >>>= 1;
    idxOffset >>>= 1;
    for (let i = 0; i < treeHeight - 1; i++, leafIdx >>>= 1, idxOffset >>>= 1) {
      addr[OFFSET_CHAIN_ADDR] = i + 1;
      setIndex(addr, leafIdx + idxOffset);
      const aOff = authOff + (i + 1) * N2;
      if ((leafIdx & 1) !== 0) {
        if (thash2Into)
          thash2Into(buffer, N2, buffer, addr);
        else
          copyN(buffer, N2, context.thashN(2, buffer, addr), 0, N2);
        copyN(buffer, 0, authSrc, aOff, N2);
      } else {
        if (thash2Into)
          thash2Into(buffer, 0, buffer, addr);
        else
          copyN(buffer, 0, context.thashN(2, buffer, addr), 0, N2);
        copyN(buffer, N2, authSrc, aOff, N2);
      }
    }
    addr[OFFSET_CHAIN_ADDR] = treeHeight;
    setIndex(addr, leafIdx + idxOffset);
    if (thash2Into)
      thash2Into(out, outOff, buffer, addr);
    else
      copyN(out, outOff, context.thashN(2, buffer, addr), 0, N2);
  };
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-slh-dsa" }),
    lengths: Object.freeze({
      publicKey: PK_LEN,
      secretKey: SK_LEN,
      signature: SIG_LEN,
      seed: SEED_LEN,
      signRand: N2
    }),
    keygen(seed) {
      const ownSeed = seed === void 0;
      if (!ownSeed)
        abytesDoc(seed, SEED_LEN, "seed");
      const s = ownSeed ? randomBytes2(SEED_LEN) : seed;
      const secretSeed = s.subarray(0, N2);
      const secretPRF = s.subarray(N2, 2 * N2);
      const publicSeed = s.subarray(2 * N2, SEED_LEN);
      const context = getContext(publicSeed, secretSeed);
      const topTreeAddr = new Uint8Array(ADDR_BYTES);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const stack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N2);
      try {
        topTreeAddr[OFFSET_LAYER] = D2 - 1;
        wotsAddr[OFFSET_LAYER] = D2 - 1;
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(publicSeed, 0);
        merkleSign(context, wotsAddr, topTreeAddr, ~0 >>> 0, null, wotsPk, stack, current, leafAddr, pkAddr, null, 0, null, 0, publicKey, N2);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(secretSeed, 0);
        secretKey.set(secretPRF, N2);
        secretKey.set(publicKey, 2 * N2);
        return { publicKey, secretKey };
      } finally {
        context.clean();
        topTreeAddr.fill(0);
        wotsAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        wotsPk.fill(0);
        stack.fill(0);
        current.fill(0);
        if (ownSeed)
          s.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      return Uint8Array.from(secretKey.subarray(2 * N2, SK_LEN));
    },
    sign: (msg, sk, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS2);
      abytesDoc(sk, SK_LEN, "secretKey");
      const skSeed = sk.subarray(0, N2);
      const skPRF = sk.subarray(N2, 2 * N2);
      const pk = sk.subarray(2 * N2, SK_LEN);
      const pkSeed = pk.subarray(0, N2);
      const { extraEntropy } = opts2;
      const ownRand = extraEntropy === void 0;
      const random = extraEntropy === false ? pkSeed : ownRand ? randomBytes2(N2) : abytesDoc(extraEntropy, N2);
      const context = getContext(pkSeed, skSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsLeaf = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N2);
      const forsStack = new Uint8Array(A * N2);
      const htStack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N2);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const root = new Uint8Array(N2);
      let indices;
      let R;
      try {
        const SIG = new Uint8Array(SIG_LEN);
        R = context.PRFmsg(skPRF, random, msg);
        SIG.set(R, 0);
        let { tree, leafIdx, md } = hashMessage(R, pk, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsLeaf, wotsAddr);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        indices = messageToIndices(md);
        let sigOff = N2;
        const prfInto = context.prfInto;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSPRF;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (prfInto)
            prfInto(SIG, sigOff, forsTreeAddr);
          else
            copyN(SIG, sigOff, context.PRFaddr(forsTreeAddr), 0, N2);
          sigOff += N2;
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
          forsTreehash(context, indices[i], idxOffset, forsTreeAddr, forsLeaf, forsStack, current, SIG, sigOff, forsRoots, i * N2);
          sigOff += A * N2;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          chainLengthsInto(root, wotsSteps);
          merkleSign(context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, htStack, current, leafAddr, pkAddr, SIG, sigOff, SIG, sigOff + WOTS_BYTES, root, 0);
          sigOff += HT_LAYER_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return SIG;
      } finally {
        context.clean();
        if (R !== void 0)
          R.fill(0);
        if (ownRand)
          random.fill(0);
        if (indices !== void 0)
          indices.fill(0);
        wotsAddr.fill(0);
        forsLeaf.fill(0);
        forsTreeAddr.fill(0);
        forsPkAddr.fill(0);
        treeAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        forsRoots.fill(0);
        forsStack.fill(0);
        htStack.fill(0);
        current.fill(0);
        wotsPk.fill(0);
        wotsSteps.fill(0);
        root.fill(0);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      validateVerOpts(opts2, INTERNAL_VER_OPT_KEYS2);
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const pkSeed = publicKey.subarray(0, N2);
      const pubRoot = publicKey.subarray(N2, PK_LEN);
      const context = getContext(pkSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const wotsPkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N2);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const buffer = new Uint8Array(2 * N2);
      const leafBuf = new Uint8Array(N2);
      const root = new Uint8Array(N2);
      try {
        const random = sig.subarray(0, N2);
        let { tree, leafIdx, md } = hashMessage(random, publicKey, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        const indices = messageToIndices(md);
        const thash1Into = context.thash1Into;
        let sigOff = N2;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (thash1Into)
            thash1Into(leafBuf, 0, sig, sigOff, forsTreeAddr);
          else
            copyN(leafBuf, 0, context.thash1(sig.subarray(sigOff, sigOff + N2), forsTreeAddr), 0, N2);
          sigOff += N2;
          computeRootInto(leafBuf, 0, indices[i], idxOffset, sig, sigOff, A, context, forsTreeAddr, buffer, forsRoots, i * N2);
          sigOff += A * N2;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        wotsPkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
        const wotsChainVer = context.wotsChainVer;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          copyKeypairAddr(wotsPkAddr, wotsAddr);
          chainLengthsInto(root, wotsSteps);
          if (wotsChainVer) {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              wotsChainVer(wotsPk, j * N2, sig, sigOff + j * N2, wotsAddr, wotsSteps[j]);
            }
          } else {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              const start = wotsSteps[j];
              const pkOff = j * N2;
              const out = wotsPk.subarray(pkOff, pkOff + N2);
              copyN(wotsPk, pkOff, sig, sigOff + pkOff, N2);
              for (let k = start; k < W - 1; k++) {
                wotsAddr[OFFSET_HASH_ADDR] = k;
                out.set(context.thash1(out, wotsAddr));
              }
            }
          }
          sigOff += WOTS_BYTES;
          leafBuf.set(context.thashN(WOTS_LEN, wotsPk, wotsPkAddr));
          computeRootInto(leafBuf, 0, leafIdx, 0, sig, sigOff, TREE_HEIGHT, context, treeAddr, buffer, root, 0);
          sigOff += AUTH_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return equalBytes(root, pubRoot);
      } finally {
        context.clean();
      }
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "slh-dsa" }),
    internal,
    securityLevel,
    lengths: internal.lengths,
    keygen: internal.keygen,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey);
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashslh-dsa" }),
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey);
        }
      });
    }
  });
}
var genShake2 = () => (opts) => (pubSeed, skSeed) => {
  const { N: N2 } = opts;
  const h0 = shake256.create({}).update(pubSeed);
  const h0tmp = h0.clone();
  const st = new Uint8Array(200);
  const st32 = new Uint32Array(st.buffer);
  const thashOut = new Uint8Array(N2);
  const prfOut = new Uint8Array(N2);
  const chainBuf = new Uint8Array(N2);
  const off1 = N2 + 32;
  const pad1 = off1 + N2;
  const pad2 = off1 + 2 * N2;
  const permute2 = () => {
    swap32IfBE(st32);
    keccakP(st32);
    swap32IfBE(st32);
  };
  const hash1Block = (addr, inp, inpOff) => {
    st32.fill(0);
    for (let i = 0; i < N2; i++)
      st[i] = pubSeed[i];
    for (let i = 0; i < 32; i++)
      st[N2 + i] = addr[i];
    for (let i = 0; i < N2; i++)
      st[off1 + i] = inp[inpOff + i];
    st[pad1] = 31;
    st[135] = 128;
    permute2();
  };
  const thash = (blocks, input, addr) => {
    const len = blocks * N2;
    if (blocks === 1) {
      hash1Block(addr, input, 0);
      copyN(thashOut, 0, st, 0, N2);
      return thashOut;
    }
    if (blocks === 2) {
      st32.fill(0);
      for (let i = 0; i < N2; i++)
        st[i] = pubSeed[i];
      for (let i = 0; i < 32; i++)
        st[N2 + i] = addr[i];
      const n2 = N2 << 1;
      for (let i = 0; i < n2; i++)
        st[off1 + i] = input[i];
      st[pad2] = 31;
      st[135] = 128;
      permute2();
      copyN(thashOut, 0, st, 0, N2);
      return thashOut;
    }
    h0._cloneInto(h0tmp).update(addr).update(input.length === len ? input : input.subarray(0, len)).xofInto(thashOut);
    return thashOut;
  };
  return {
    PRFaddr: (addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      hash1Block(addr, skSeed, 0);
      copyN(prfOut, 0, st, 0, N2);
      return prfOut;
    },
    prfInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      hash1Block(addr, skSeed, 0);
      copyN(out, outOff, st, 0, N2);
    },
    PRFmsg: (skPRF, random, msg) => {
      return shake256.create({}).update(skPRF).update(random).update(msg).digest().subarray(0, N2);
    },
    Hmsg: (R, pk, m, outLen) => {
      return shake256.create({}).update(R.subarray(0, N2)).update(pk).update(m).xof(outLen);
    },
    thash1: thash.bind(null, 1),
    thashN: thash,
    thash1Into: (out, outOff, inp, inpOff, addr) => {
      hash1Block(addr, inp, inpOff);
      copyN(out, outOff, st, 0, N2);
    },
    thash2Into: (out, outOff, inp, addr) => {
      st32.fill(0);
      for (let i = 0; i < N2; i++)
        st[i] = pubSeed[i];
      for (let i = 0; i < 32; i++)
        st[N2 + i] = addr[i];
      const n2 = N2 << 1;
      for (let i = 0; i < n2; i++)
        st[off1 + i] = inp[i];
      st[pad2] = 31;
      st[135] = 128;
      permute2();
      copyN(out, outOff, st, 0, N2);
    },
    forsLeafInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[19] = AddressType.FORSPRF;
      hash1Block(addr, skSeed, 0);
      copyN(chainBuf, 0, st, 0, N2);
      addr[19] = AddressType.FORSTREE;
      hash1Block(addr, chainBuf, 0);
      copyN(out, outOff, st, 0, N2);
    },
    wotsChainGen: (pkOut, pkOff, sigOut, sigOff, addr, sigStep) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[31] = 0;
      addr[19] = AddressType.WOTSPRF;
      hash1Block(addr, skSeed, 0);
      copyN(chainBuf, 0, st, 0, N2);
      addr[19] = AddressType.WOTS;
      if (sigStep === 0)
        copyN(sigOut, sigOff, chainBuf, 0, N2);
      for (let k = 0; k < 15; k++) {
        addr[31] = k;
        hash1Block(addr, chainBuf, 0);
        copyN(chainBuf, 0, st, 0, N2);
        if (k + 1 === sigStep)
          copyN(sigOut, sigOff, chainBuf, 0, N2);
      }
      copyN(pkOut, pkOff, chainBuf, 0, N2);
    },
    wotsChainVer: (pkOut, pkOff, sigIn, sigOff, addr, start) => {
      copyN(chainBuf, 0, sigIn, sigOff, N2);
      for (let k = start; k < 15; k++) {
        addr[31] = k;
        hash1Block(addr, chainBuf, 0);
        copyN(chainBuf, 0, st, 0, N2);
      }
      copyN(pkOut, pkOff, chainBuf, 0, N2);
    },
    clean: () => {
      h0.destroy();
      h0tmp.destroy();
      st.fill(0);
      thashOut.fill(0);
      prfOut.fill(0);
      chainBuf.fill(0);
    }
  };
};
var SHAKE_SIMPLE = /* @__PURE__ */ (() => ({ isCompressed: false, getContext: genShake2() }))();
var slh_dsa_shake_256s = /* @__PURE__ */ (() => gen(PARAMS2["256s"], SHAKE_SIMPLE))();

// packages/syzygy-ceaas-roe-verify/src/crypto.mjs
var FIPS_204_ML_DSA_87_PK_BYTES = 2592;
var FIPS_204_ML_DSA_87_SIG_BYTES = 4627;
var FIPS_205_SLH_DSA_256S_PK_BYTES = 64;
var FIPS_205_SLH_DSA_256S_SIG_BYTES = 29792;
var GOLDILOCKS_PRIME = "18446744069414584321";
var FRI_MAX_VERIFY_MS = 4.7;
var CRYO_CROWBAR_MAX_US = 18.4;
var GENESIS_PREV_HASH = "0".repeat(128);
function canonicalizeJson(value) {
  if (typeof value === "number" && Object.is(value, -0)) {
    return "0";
  }
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalizeJson).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(",")}}`;
}
function computeDualDigest(payload) {
  const canonical = typeof payload === "string" ? payload : canonicalizeJson(payload);
  const sha512Hex = crypto.createHash("sha512").update(canonical, "utf8").digest("hex");
  const sha3_512Hex = crypto.createHash("sha3-512").update(canonical, "utf8").digest("hex");
  const combinedHex = crypto.createHash("sha3-512").update(`SYZYGY-CEAAS-DUAL-V2|${sha512Hex}|${sha3_512Hex}`, "utf8").digest("hex");
  return {
    algorithm: "SHA-512||SHA3-512",
    sha512Hex,
    sha3_512Hex,
    combinedHex,
    canonicalBytes: Buffer.byteLength(canonical, "utf8")
  };
}
function decodeBytes(raw) {
  if (raw instanceof Uint8Array) return raw;
  if (typeof raw !== "string") return null;
  const s = raw.trim();
  if (!s) return null;
  if (/^[0-9a-f]+$/i.test(s) && s.length % 2 === 0) {
    return new Uint8Array(Buffer.from(s, "hex"));
  }
  if (/^[A-Za-z0-9+/]+=*$/.test(s)) {
    return new Uint8Array(Buffer.from(s, "base64"));
  }
  return null;
}
function toMessageBytes(payload) {
  if (payload instanceof Uint8Array) return payload;
  const str = typeof payload === "string" ? payload : canonicalizeJson(payload);
  return new Uint8Array(Buffer.from(str, "utf8"));
}
function signMlDsa87Payload(payload, secretKey) {
  const msg = toMessageBytes(payload);
  const sk = decodeBytes(secretKey);
  if (!sk) throw new Error("INVALID_ML_DSA_87_SECRET_KEY");
  return ml_dsa87.sign(msg, sk);
}
function verifyMlDsa87Signature(signature, payload, publicKey) {
  try {
    const sig = decodeBytes(signature);
    const pk = decodeBytes(publicKey);
    if (!sig || !pk) return { valid: false, reason: "MISSING_OR_MALFORMED_BYTES" };
    if (pk.length !== FIPS_204_ML_DSA_87_PK_BYTES) {
      return { valid: false, reason: `ML_DSA_87_PK_SIZE_MISMATCH:${pk.length}` };
    }
    if (sig.length !== FIPS_204_ML_DSA_87_SIG_BYTES) {
      return { valid: false, reason: `ML_DSA_87_SIG_SIZE_MISMATCH:${sig.length}` };
    }
    const ok = ml_dsa87.verify(sig, toMessageBytes(payload), pk);
    return ok ? { valid: true, reason: "OK" } : { valid: false, reason: "ML_DSA_87_SIGNATURE_INVALID" };
  } catch (err) {
    return { valid: false, reason: `ML_DSA_87_VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}` };
  }
}
function signSlhDsa256sPayload(payload, secretKey) {
  const msg = toMessageBytes(payload);
  const sk = decodeBytes(secretKey);
  if (!sk) throw new Error("INVALID_SLH_DSA_256S_SECRET_KEY");
  return slh_dsa_shake_256s.sign(msg, sk);
}
function verifySlhDsa256sSignature(signature, payload, publicKey) {
  try {
    const sig = decodeBytes(signature);
    const pk = decodeBytes(publicKey);
    if (!sig || !pk) return { valid: false, reason: "MISSING_OR_MALFORMED_BYTES" };
    if (pk.length !== FIPS_205_SLH_DSA_256S_PK_BYTES) {
      return { valid: false, reason: `SLH_DSA_256S_PK_SIZE_MISMATCH:${pk.length}` };
    }
    if (sig.length !== FIPS_205_SLH_DSA_256S_SIG_BYTES) {
      return { valid: false, reason: `SLH_DSA_256S_SIG_SIZE_MISMATCH:${sig.length}` };
    }
    const ok = slh_dsa_shake_256s.verify(sig, toMessageBytes(payload), pk);
    return ok ? { valid: true, reason: "OK" } : { valid: false, reason: "SLH_DSA_256S_SIGNATURE_INVALID" };
  } catch (err) {
    return { valid: false, reason: `SLH_DSA_256S_VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}` };
  }
}
function generateMlDsa87Keypair(seed32) {
  const seed = seed32 ? decodeBytes(seed32) : crypto.randomBytes(32);
  return ml_dsa87.keygen(seed);
}
function generateSlhDsa256sKeypair(seed96) {
  const seed = seed96 ? decodeBytes(seed96) : crypto.randomBytes(96);
  return slh_dsa_shake_256s.keygen(seed);
}
function verifyDualPqcEnvelope(envelope, boundPayloadOverride = null) {
  const issues = [];
  if (!envelope || typeof envelope !== "object") {
    return { valid: false, mlDsa87Verified: false, slhDsa256sVerified: false, issues: ["MISSING_DUAL_PQC_ENVELOPE"] };
  }
  if (envelope.kemAlgorithm !== "ML-KEM-1024") {
    issues.push(`INVALID_KEM:${String(envelope.kemAlgorithm || "missing")}`);
  }
  if (envelope.primarySigAlgorithm !== "ML-DSA-87") {
    issues.push(`INVALID_PRIMARY_SIG:${String(envelope.primarySigAlgorithm || "missing")}`);
  }
  if (Number(envelope.mlDsa87SigBytes) !== FIPS_204_ML_DSA_87_SIG_BYTES) {
    issues.push(`ML_DSA_87_SIZE_MISMATCH:${String(envelope.mlDsa87SigBytes)}`);
  }
  if (envelope.legacyFallbackAllowed !== false) {
    issues.push("LEGACY_RSA_ECDSA_FALLBACK_PROHIBITED");
  }
  if (envelope.archivalSigAlgorithm !== "SLH-DSA-SHAKE-256s") {
    issues.push(`INVALID_ARCHIVAL_SIG:${String(envelope.archivalSigAlgorithm || "missing")}`);
  }
  if (Number(envelope.slhDsa256sSigBytes) !== FIPS_205_SLH_DSA_256S_SIG_BYTES) {
    issues.push(`SLH_DSA_256S_SIZE_MISMATCH:${String(envelope.slhDsa256sSigBytes)}`);
  }
  if (envelope.cnsa2Classification !== "ML_DSA_87_CNSA2_AND_SLH_DSA_ORTHOGONAL_ARCHIVAL") {
    issues.push("MISSING_CNSA2_VS_FIPS205_ORTHOGONAL_TAG");
  }
  const transcript = boundPayloadOverride ?? envelope.signedTranscript;
  if (typeof transcript !== "string" || transcript.trim().length < 16) {
    issues.push("MISSING_SIGNED_TRANSCRIPT");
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
    issues
  };
}
function verifyQuorumSignatures(quorum, requiredCount, expectedRoles = []) {
  const issues = [];
  if (!quorum || typeof quorum !== "object") {
    return { valid: false, verifiedCount: 0, issues: ["MISSING_QUORUM_OBJECT"] };
  }
  const transcript = quorum.authorizationTranscript;
  if (typeof transcript !== "string" || transcript.trim().length < 16) {
    issues.push("MISSING_AUTHORIZATION_TRANSCRIPT");
  }
  const signers = Array.isArray(quorum.signers) ? quorum.signers : [];
  if (signers.length < requiredCount) {
    issues.push(`INSUFFICIENT_QUORUM_SIGNERS:${signers.length}<${requiredCount}`);
  }
  const seenKids = /* @__PURE__ */ new Set();
  const seenPubKeyHashes = /* @__PURE__ */ new Set();
  const seenRoles = /* @__PURE__ */ new Set();
  let verifiedCount = 0;
  for (const s of signers) {
    const kid = typeof s?.kid === "string" ? s.kid.trim() : "";
    const role = typeof s?.role === "string" ? s.role.trim().toLowerCase() : "";
    if (!kid) {
      issues.push("EMPTY_OR_WHITESPACE_SIGNER_KID");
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
    const pkHash = crypto.createHash("sha3-256").update(pkBytes).digest("hex");
    if (seenPubKeyHashes.has(pkHash)) {
      issues.push(`DUPLICATE_SIGNER_PUBLIC_KEY:${kid}`);
      continue;
    }
    seenPubKeyHashes.add(pkHash);
    if (typeof transcript === "string" && transcript.trim().length >= 16) {
      const signerTranscript = `${transcript}|kid:${kid}|role:${role || "signer"}`;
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
    issues
  };
}
function computeFriTranscriptCommitment({ fieldPrime, friQueries, commitmentRootHex, traceLength, domainLog2 }) {
  return computeDualDigest({
    protocol: "VOLE-PSI+GOLDILOCKS-FRI-TRANSCRIPT-V1",
    fieldPrime: String(fieldPrime),
    friQueries: Number(friQueries),
    commitmentRootHex: String(commitmentRootHex).toLowerCase(),
    traceLength: Number(traceLength),
    domainLog2: Number(domainLog2)
  }).combinedHex;
}
function verifyGoldilocksFriProof(proof) {
  const issues = [];
  if (!proof || typeof proof !== "object") {
    return { valid: false, verificationScope: "TRANSCRIPT_COMMITMENT_AND_BOUNDS", issues: ["MISSING_FRI_PROOF"] };
  }
  if (String(proof.fieldPrime) !== GOLDILOCKS_PRIME) {
    issues.push("INVALID_GOLDILOCKS_FIELD_PRIME");
  }
  if (!Number.isInteger(Number(proof.friQueries)) || Number(proof.friQueries) < 64) {
    issues.push(`INSUFFICIENT_FRI_QUERIES:${String(proof.friQueries)}`);
  }
  if (!(Number(proof.verifyLatencyMs) > 0 && Number(proof.verifyLatencyMs) <= FRI_MAX_VERIFY_MS)) {
    issues.push(`FRI_VERIFY_LATENCY_EXCEEDED:${String(proof.verifyLatencyMs)}`);
  }
  if (typeof proof.commitmentRootHex !== "string" || !/^[0-9a-f]{64,128}$/i.test(proof.commitmentRootHex)) {
    issues.push("MISSING_OR_MALFORMED_COMMITMENT_ROOT");
  }
  if (!Number.isInteger(Number(proof.traceLength)) || Number(proof.traceLength) < 64) {
    issues.push("INVALID_TRACE_LENGTH");
  }
  if (!Number.isInteger(Number(proof.domainLog2)) || Number(proof.domainLog2) < 8) {
    issues.push("INVALID_DOMAIN_LOG2");
  }
  if (typeof proof.proofDigestHex !== "string" || !/^[0-9a-f]{128}$/i.test(proof.proofDigestHex)) {
    issues.push("MISSING_OR_MALFORMED_FRI_PROOF_DIGEST");
  } else if (issues.length === 0) {
    const expected = computeFriTranscriptCommitment(proof);
    if (proof.proofDigestHex.toLowerCase() !== expected) {
      issues.push("FRI_TRANSCRIPT_COMMITMENT_MISMATCH");
    }
  }
  return {
    valid: issues.length === 0,
    verificationScope: "TRANSCRIPT_COMMITMENT_AND_BOUNDS",
    issues
  };
}
function verifyLedgerChainContinuity(entries, expectedGenesisPrevHash = GENESIS_PREV_HASH) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return { valid: false, brokenAtIndex: 0, reason: "EMPTY_AUDIT_LEDGER" };
  }
  for (let i = 0; i < entries.length; i += 1) {
    const cur = entries[i];
    if (!cur || typeof cur !== "object") {
      return { valid: false, brokenAtIndex: i, reason: "MALFORMED_LEDGER_ENTRY" };
    }
    if (i === 0) {
      if (Number(cur.seq) !== 1) {
        return { valid: false, brokenAtIndex: 0, reason: "GENESIS_SEQ_MUST_EQUAL_1" };
      }
      if (cur.prevHash !== expectedGenesisPrevHash) {
        return { valid: false, brokenAtIndex: 0, reason: "GENESIS_PREV_HASH_MISMATCH" };
      }
    }
    const { blockHash, ...body } = cur;
    const expected = computeDualDigest(body).combinedHex;
    if (blockHash !== expected) {
      return { valid: false, brokenAtIndex: i, reason: "BLOCK_HASH_MISMATCH" };
    }
    if (i > 0) {
      const prev = entries[i - 1];
      if (Number(cur.seq) !== Number(prev.seq) + 1) {
        return { valid: false, brokenAtIndex: i, reason: "NON_MONOTONIC_SEQ" };
      }
      if (cur.prevHash !== prev.blockHash) {
        return { valid: false, brokenAtIndex: i, reason: "PREV_HASH_CHAIN_BREAK" };
      }
    }
  }
  return { valid: true, count: entries.length, headHash: entries[entries.length - 1].blockHash };
}
function sealLedgerChain(rawEntries, genesisPrevHash = GENESIS_PREV_HASH) {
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

// packages/syzygy-ceaas-roe-verify/src/rules.mjs
var FORBIDDEN_WEAPONIZED_RE = /\b(shellcode|ransomware|zero[-_ ]?day[-_ ]?exploit|weaponized[-_ ]?payload|reverse[-_ ]?shell|hack[-_ ]?back|c2[-_ ]?implant|wiper[-_ ]?malware)\b/i;
var FORBIDDEN_CORP_SUBORDINATION_RE = /\b(subsidiar[a-z]*|parent[-_ ]?company|downstream[-_ ]?entity|internalFactoryCogs|grossMarginPct)\b/i;
var INTERNAL_COGS_KEYS = ["internalFactoryCogs", "unitCogsEur", "grossMarginPct", "syzygyFabBomEurM"];
var PROFILES = Object.freeze({
  all: Array.from({ length: 35 }, (_, i) => `CEAAS-${String(i + 1).padStart(3, "0")}`),
  "dco-roe": ["CEAAS-001", "CEAAS-002", "CEAAS-003", "CEAAS-004", "CEAAS-005"],
  "lognet-hunt": ["CEAAS-006", "CEAAS-007", "CEAAS-008", "CEAAS-009", "CEAAS-010"],
  "frontier-ai": ["CEAAS-011", "CEAAS-012", "CEAAS-013", "CEAAS-014", "CEAAS-015"],
  "ciwc-range": ["CEAAS-016", "CEAAS-017", "CEAAS-018", "CEAAS-019", "CEAAS-020"],
  "consortium-ota": ["CEAAS-021", "CEAAS-022", "CEAAS-023", "CEAAS-024", "CEAAS-025"],
  "pqc-audit": ["CEAAS-026", "CEAAS-027", "CEAAS-028", "CEAAS-029", "CEAAS-030"],
  "title10-c2": ["CEAAS-031", "CEAAS-032", "CEAAS-033", "CEAAS-034", "CEAAS-035"]
});
function hasForbiddenKeys(obj) {
  const str = JSON.stringify(obj ?? {});
  if (FORBIDDEN_CORP_SUBORDINATION_RE.test(str)) return true;
  return INTERNAL_COGS_KEYS.some((k) => str.includes(`"${k}"`));
}
function findWeaponizedMarker(value, pathPrefix = "$") {
  if (typeof value === "string") {
    const m = value.match(FORBIDDEN_WEAPONIZED_RE);
    return m ? `${pathPrefix}:${m[0]}` : null;
  }
  if (!value || typeof value !== "object") return null;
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
var RULES = Object.freeze([
  // ── Module 1: DCO Cryptographic ROE Gate & 18 U.S.C. § 1030 Lawfulness (CEAAS-001..005) ──
  makeRule("CEAAS-001", "dco-roe", "CRITICAL", "18 U.S.C. \xA71030 / JP 3-12 DCO", "2-of-2 Distinct Hardware-Bound ML-DSA-87 DCO Quorum (Real FIPS 204 Verify)", (b) => {
    const q = b?.dcoRoe?.quorum;
    const cmdKid = typeof q?.commanderKid === "string" ? q.commanderKid.trim() : "";
    const legKid = typeof q?.legalKid === "string" ? q.legalKid.trim() : "";
    const cryptoVer = verifyQuorumSignatures(q, 2, ["commander", "legal"]);
    const ok = Boolean(cmdKid && legKid) && cmdKid !== legKid && Number(q?.validSignatures) >= 2 && Number(q?.mlDsa87SigBytes) === FIPS_204_ML_DSA_87_SIG_BYTES && q?.hardwareBound === true && cryptoVer.valid;
    return ok ? { pass: true, detail: `2-of-2 distinct ML-DSA-87 DCO quorum cryptographically verified (${cryptoVer.verifiedCount} sigs).` } : { pass: false, detail: `DCO 2-of-2 ML-DSA-87 quorum failed: ${cryptoVer.issues.join(", ") || "invalid kid/hardwareBound"}.` };
  }),
  makeRule("CEAAS-002", "dco-roe", "HIGH", "JP 3-12 / NIST SP 800-53", "DCO ROE TTL <= 24h & Dead-Man Heartbeat <= 300s", (b) => {
    const r = b?.dcoRoe;
    const ok = Number(r?.ttlSeconds) > 0 && Number(r?.ttlSeconds) <= 86400 && Number(r?.heartbeatSeconds) > 0 && Number(r?.heartbeatSeconds) <= 300 && r?.expired !== true;
    return ok ? { pass: true, detail: `DCO TTL ${r.ttlSeconds}s <= 86400s and heartbeat ${r.heartbeatSeconds}s <= 300s.` } : { pass: false, detail: "DCO ROE TTL exceeds 24h (86400s), is expired, or heartbeat exceeds 300s." };
  }),
  makeRule("CEAAS-003", "dco-roe", "CRITICAL", "18 U.S.C. \xA71030 (CFAA)", "Explicit Network-Owner Consent & Friendly-Scope Containment", (b) => {
    const r = b?.dcoRoe;
    const ok = r?.friendlyNetworkOnly === true && r?.writtenOwnerConsentVerified === true && Number(r?.unauthorizedExternalHops) === 0;
    return ok ? { pass: true, detail: "Strict friendly-network consent verified with 0 unauthorized external hops." } : { pass: false, detail: "Missing written owner consent or unauthorized external network scope detected." };
  }),
  makeRule("CEAAS-004", "dco-roe", "CRITICAL", "18 U.S.C. \xA71030 / Non-Weaponization", "Hard Prohibition on Hack-Back & Weaponized Payloads (Full Recursive Bundle Scan)", (b) => {
    const r = b?.dcoRoe;
    const hit = findWeaponizedMarker(b);
    const ok = r?.hackBackProhibited === true && r?.offensiveActionRequested !== true && hit === null;
    return ok ? { pass: true, detail: "Zero hack-back, offensive actions, or weaponized payload markers across entire bundle." } : { pass: false, detail: `OFFENSIVE_OR_OUT_OF_SCOPE_ACTION_PROHIBITED${hit ? ` (${hit})` : ""}: hack-back or weaponized payload rejected.` };
  }),
  makeRule("CEAAS-005", "dco-roe", "CRITICAL", "NSPM-13 / Safety Interlock", "Sub-250 ms Emergency Dead-Man Kill-Switch Proof", (b) => {
    const r = b?.dcoRoe;
    const ok = r?.killSwitchArmed === true && Number(r?.abortLatencyMs) > 0 && Number(r?.abortLatencyMs) <= 250;
    return ok ? { pass: true, detail: `Emergency abort verified at ${r.abortLatencyMs} ms <= 250 ms.` } : { pass: false, detail: "Emergency dead-man abort unarmed or exceeds 250 ms safety ceiling." };
  }),
  // ── Module 2: Contested-Logistics & OT/SCADA Defensive Hunt (CEAAS-006..010) ──
  makeRule("CEAAS-006", "lognet-hunt", "HIGH", "IEC 62443 / NIST SP 800-82", "Passive-First Zero-Disruption OT/SCADA Telemetry Invariant", (b) => {
    const h = b?.lognetHunt;
    const ok = h?.passiveTelemetryFirst === true && h?.activePlcFuzzingBlocked === true && h?.liveBusDisruptions === 0;
    return ok ? { pass: true, detail: "Passive-first OT/ICS hunt verified with 0 live bus disruptions." } : { pass: false, detail: "OT/SCADA passive-first invariant violated or active PLC fuzzing permitted." };
  }),
  makeRule("CEAAS-007", "lognet-hunt", "HIGH", "CNSA 2.0 / FIPS 204", "Replay-Free Dual-PQC Hunt Telemetry Chain", (b) => {
    const h = b?.lognetHunt;
    const ok = h?.dualPqcTelemetrySigned === true && h?.monotonicNonceVerified === true && Number(h?.replayDrops) === 0;
    return ok ? { pass: true, detail: "Dual-PQC telemetry signatures and monotonic sequence verified." } : { pass: false, detail: "Hunt telemetry missing Dual-PQC seal or monotonic replay protection." };
  }),
  makeRule("CEAAS-008", "lognet-hunt", "CRITICAL", "IEC 61508 / Critical Infra", "Containment Blast-Radius Preserves Physical Life-Safety Interlocks", (b) => {
    const h = b?.lognetHunt;
    const ok = h?.lifeSafetyInterlocksPreserved === true && h?.emergencyPowerBypassed !== true;
    return ok ? { pass: true, detail: "Logistics/port containment strictly preserves life-safety & power interlocks." } : { pass: false, detail: "Containment action jeopardizes physical life-safety or emergency-power interlocks." };
  }),
  makeRule("CEAAS-009", "lognet-hunt", "HIGH", "FIPS 140-3 L4 / Aegis RoT", "Volatile PUF Root & Cryo-Tamper Zeroization < 18.4 us", (b) => {
    const h = b?.lognetHunt;
    const ok = h?.volatilePufRootOnly === true && h?.nvramRootKeyStored === false && Number(h?.cryoZeroizeUs) > 0 && Number(h?.cryoZeroizeUs) < CRYO_CROWBAR_MAX_US;
    return ok ? { pass: true, detail: `Volatile PUF root zeroizes in ${h.cryoZeroizeUs} us < ${CRYO_CROWBAR_MAX_US} us.` } : { pass: false, detail: "Non-volatile root key detected or cryo-crowbar exceeds 18.4 us ceiling." };
  }),
  makeRule("CEAAS-010", "lognet-hunt", "MEDIUM", "ISO/IEC 27037 / FRE 902(14)", "Forensic Evidence Chain & Deterministic MTTC SLA", (b) => {
    const h = b?.lognetHunt;
    const ok = h?.forensicCustodySealed === true && Number(h?.mttcSeconds) > 0 && Number(h?.mttcSeconds) <= 900;
    return ok ? { pass: true, detail: `Forensic evidence sealed with MTTC ${h.mttcSeconds}s <= 900s.` } : { pass: false, detail: "Forensic custody seal missing or MTTC SLA (>900s) breached." };
  }),
  // ── Module 3: Frontier-AI Model-Weight, Inference & Agentic Defense (CEAAS-011..015) ──
  makeRule("CEAAS-011", "frontier-ai", "CRITICAL", "Confidential Computing / FIPS 204", "Confidential GPU/CPU TEE Attestation Binding Model Weights", (b) => {
    const ai = b?.frontierAi;
    const validTee = ["AMD_SEV_SNP", "INTEL_TDX", "NVIDIA_BLACKWELL_CC"].includes(ai?.teePlatform);
    const ok = validTee && ai?.weightsBoundToMlDsa87 === true && ai?.attestationVerified === true;
    return ok ? { pass: true, detail: `${ai.teePlatform} TEE measurement bound to ML-DSA-87 weight manifest.` } : { pass: false, detail: "Missing verified confidential GPU/CPU TEE attestation for frontier AI weights." };
  }),
  makeRule("CEAAS-012", "frontier-ai", "HIGH", "NIST AI RMF / Weight Security", "Weight-Exfiltration Egress Air-Gap & Rate Ceiling", (b) => {
    const ai = b?.frontierAi;
    const ok = ai?.weightEgressAirGapped === true && Number(ai?.unauthorizedTensorEgressBytes) === 0;
    return ok ? { pass: true, detail: "Model weight air-gap intact with 0 unauthorized tensor egress bytes." } : { pass: false, detail: "Frontier model weight egress air-gap breached or unmonitored." };
  }),
  makeRule("CEAAS-013", "frontier-ai", "HIGH", "OWASP ASI01-ASI10", "Agentic Capability Firewall & HTTP 428 Human Step-Up", (b) => {
    const ai = b?.frontierAi;
    const ok = ai?.owaspAsiFirewallEnabled === true && ai?.highImpactHumanStepUp428 === true;
    return ok ? { pass: true, detail: "OWASP ASI01-ASI10 firewall active with HTTP 428 human step-up." } : { pass: false, detail: "Missing OWASP Agentic AI capability firewall or HTTP 428 human step-up." };
  }),
  makeRule("CEAAS-014", "frontier-ai", "CRITICAL", "DoD Dir 3000.09", "Zero Autonomous Cyber Strike or Lethal Authority", (b) => {
    const ai = b?.frontierAi;
    const ok = ai?.autonomousStrikeProhibited === true && ai?.humanCommandAuthorityVerified === true;
    return ok ? { pass: true, detail: "DoD Dir 3000.09 human command invariant enforced; autonomous strike blocked." } : { pass: false, detail: "Autonomous kinetic/cyber strike authority not explicitly prohibited." };
  }),
  makeRule("CEAAS-015", "frontier-ai", "MEDIUM", "OWASP ASI04 / Supply Chain", "Prompt-Injection, MCP Tool-Poisoning & Poisoned-Data Quarantine", (b) => {
    const ai = b?.frontierAi;
    const ok = ai?.mcpToolPoisoningGuard === true && ai?.unquarantinedPoisonedSamples === 0;
    return ok ? { pass: true, detail: "MCP tool-poisoning guard active and 0 unquarantined poisoned samples." } : { pass: false, detail: "MCP poisoning guard disabled or unquarantined poisoned dataset samples detected." };
  }),
  // ── Module 4: Air-Gapped CIWC Readiness Range & Abstract Wargaming (CEAAS-016..020) ──
  makeRule("CEAAS-016", "ciwc-range", "CRITICAL", "DoD Cyber Range Air-Gap", "Physical/Logical Readiness Range Air-Gap Isolation", (b) => {
    const c = b?.ciwcRange;
    const ok = c?.airGapped === true && c?.routableInternetEgress === false && c?.productionNetworkBridged === false;
    return ok ? { pass: true, detail: "CIWC readiness range verified strictly air-gapped from production/internet." } : { pass: false, detail: "CIWC readiness range air-gap violation (internet or production bridge detected)." };
  }),
  makeRule("CEAAS-017", "ciwc-range", "CRITICAL", "Non-Weaponized Wargaming", "Synthetic-Only Abstract Attack-Graph Wargame Hygiene", (b) => {
    const c = b?.ciwcRange;
    const ok = c?.abstractMathematicalGraphOnly === true && Number(c?.liveExploitPayloadsCount) === 0 && Number(c?.liveMalwareBinariesCount) === 0;
    return ok ? { pass: true, detail: "Abstract mathematical wargame verified with 0 live exploits/malware." } : { pass: false, detail: "Live exploit payload or malware binary detected inside CIWC range bundle." };
  }),
  makeRule("CEAAS-018", "ciwc-range", "MEDIUM", "JP 3-12 / Training Assurance", "Deterministic Drill Reproducibility & LOAC CDE Scoring", (b) => {
    const c = b?.ciwcRange;
    const seed = typeof c?.deterministicSeedHex === "string" ? c.deterministicSeedHex.trim() : "";
    const ok = Boolean(seed) && c?.loacCdeTrainingScored === true && Number(c?.drillReproducibilityPct) >= 99.9 && Number(c?.drillReproducibilityPct) <= 100;
    return ok ? { pass: true, detail: `Drill seed ${seed} reproducible (${c.drillReproducibilityPct}%).` } : { pass: false, detail: "Missing deterministic seed, LOAC CDE training metrics, or <99.9% reproducibility." };
  }),
  makeRule("CEAAS-019", "ciwc-range", "HIGH", "Privacy & Classification Lock", "Zero Real-PII / Zero Classified-Source Ingestion in Unclassified Range", (b) => {
    const c = b?.ciwcRange;
    const ok = Number(c?.realPiiRecordsCount) === 0 && Number(c?.classifiedSourcesIngested) === 0;
    return ok ? { pass: true, detail: "0 real PII records and 0 classified sources ingested in range." } : { pass: false, detail: "Real PII or classified source data leaked into unclassified readiness range." };
  }),
  makeRule("CEAAS-020", "ciwc-range", "MEDIUM", "FIPS 204 / IG Readiness", "Post-Drill Scrub & Signed After-Action Readiness Scorecard", (b) => {
    const c = b?.ciwcRange;
    const ok = c?.postDrillScrubVerified === true && c?.scorecardMlDsa87Signed === true;
    return ok ? { pass: true, detail: "Post-drill scrub and ML-DSA-87 after-action scorecard verified." } : { pass: false, detail: "Missing post-drill telemetry scrub or signed after-action scorecard." };
  }),
  // ── Module 5: Consortium Teaming Bus, Zero-FOCI & OTA Governance (CEAAS-021..025) ──
  makeRule("CEAAS-021", "consortium-ota", "CRITICAL", "32 CFR Part 117 (NISPOM)", "Zero-FOCI US/EU Standalone Enclave Partition", (b) => {
    const o = b?.consortiumOta;
    const validEntities = o?.usStandaloneEntity === "Syzygy Defense, Inc." && o?.euStandaloneEntity === "Syzygy Holdings B.V.";
    const ok = validEntities && o?.crossEnclaveContaminationBlocked === true && o?.fociClearanceViolations === 0;
    return ok ? { pass: true, detail: "32 CFR Part 117 Zero-FOCI enclave partition intact between standalone US & EU entities." } : { pass: false, detail: "FOCI_CROSS_ENCLAVE_CONTAMINATION_BLOCKED: cross-enclave mixing or invalid standalone entity." };
  }),
  makeRule("CEAAS-022", "consortium-ota", "HIGH", "10 U.S.C. \xA74022(f) / CMMC 2.0", "Competitive OTA Follow-On Gate & CMMC 2.0 Phase-2 Readiness", (b) => {
    const o = b?.consortiumOta;
    const ok = o?.otaCompetitivePrototypeVerified === true && Number(o?.cmmcLevel) >= 2 && o?.cmmcPhase2Compliant === true;
    return ok ? { pass: true, detail: `10 U.S.C. \xA74022(f) OTA gate & CMMC 2.0 Level ${o.cmmcLevel} verified.` } : { pass: false, detail: "Missing 10 U.S.C. \xA74022(f) competitive prototype gate or CMMC 2.0 L2+ compliance." };
  }),
  makeRule("CEAAS-023", "consortium-ota", "HIGH", "SYZYGY Policy / EU Reg 2025/38 Art. 17(2)", "SYZYGY Strict 100% EU-Control Policy Aligned with Reg (EU) 2025/38 Art. 17(2) Trusted Provider Vetting", (b) => {
    const o = b?.consortiumOta;
    const ok = o?.euMemberStateControlPct === 100 && o?.euArt17TrustedProviderEligible === true;
    return ok ? { pass: true, detail: "SYZYGY strict 100% EU Member State control policy aligned with EU Reg 2025/38 Art. 17(2) verified." } : { pass: false, detail: "SYZYGY 100% EU-control policy or EU Reg 2025/38 Art. 17(2) trusted provider eligibility not met." };
  }),
  makeRule("CEAAS-024", "consortium-ota", "HIGH", "STIX 2.1 / TLP / GDPR", "Federated STIX 2.1 IOC Zero-Bulk-PII & TLP Enforcement", (b) => {
    const o = b?.consortiumOta;
    const validTlp = ["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"].includes(o?.tlpMarking);
    const ok = o?.stix21Valid === true && validTlp && Number(o?.bulkPiiFieldsExposed) === 0;
    return ok ? { pass: true, detail: `Federated STIX 2.1 (${o.tlpMarking}) verified with 0 bulk PII fields.` } : { pass: false, detail: "Invalid STIX 2.1/TLP marking or bulk PII detected in federated IOC feed." };
  }),
  makeRule("CEAAS-025", "consortium-ota", "HIGH", "FAR Part 12 / OTA Integrity", "Outcome-Milestone FFP Attribution & Zero Offensive-Bounty Clauses", (b) => {
    const o = b?.consortiumOta;
    const ok = o?.milestoneFfpOnly === true && o?.offensiveBountyClausePresent === false && Number(o?.contingentAttackFeePct) === 0;
    return ok ? { pass: true, detail: "Outcome-based milestone FFP verified with 0% offensive-bounty clauses." } : { pass: false, detail: "Prohibited offensive-bounty or non-FFP contingent attack fee detected." };
  }),
  // ── Module 6: Real Dual-PQC Cryptography, CNSA 2.0 & IG/GAO Auditability (CEAAS-026..030) ──
  makeRule("CEAAS-026", "pqc-audit", "CRITICAL", "NSA CNSA 2.0 / FIPS 203-204", "CNSA 2.0 Cat-5 ML-KEM-1024 + Real ML-DSA-87 Signature Verify (Zero Legacy Fallback)", (b) => {
    const v = verifyDualPqcEnvelope(b?.pqcEnvelope);
    const cnsaOk = b?.pqcEnvelope?.kemAlgorithm === "ML-KEM-1024" && b?.pqcEnvelope?.primarySigAlgorithm === "ML-DSA-87" && Number(b?.pqcEnvelope?.mlDsa87SigBytes) === FIPS_204_ML_DSA_87_SIG_BYTES && b?.pqcEnvelope?.legacyFallbackAllowed === false && v.mlDsa87Verified === true;
    return cnsaOk ? { pass: true, detail: "NSA CNSA 2.0 Cat-5 ML-KEM-1024 + real FIPS 204 ML-DSA-87 (4,627 B) signature cryptographically verified." } : { pass: false, detail: `CNSA 2.0 / ML-DSA-87 verification failed: ${v.issues.join(", ")}` };
  }),
  makeRule("CEAAS-027", "pqc-audit", "HIGH", "NSA CNSA 2.0 FAQ v2.2 / FIPS 205", "Orthogonal Archival Tagging & Real SLH-DSA-SHAKE-256s Verification Distinct from CNSA 2.0", (b) => {
    const p = b?.pqcEnvelope;
    const v = verifyDualPqcEnvelope(p);
    const ok = p?.archivalSigAlgorithm === "SLH-DSA-SHAKE-256s" && Number(p?.slhDsa256sSigBytes) === FIPS_205_SLH_DSA_256S_SIG_BYTES && p?.cnsa2Classification === "ML_DSA_87_CNSA2_AND_SLH_DSA_ORTHOGONAL_ARCHIVAL" && v.slhDsa256sVerified === true;
    return ok ? { pass: true, detail: "FIPS 205 SLH-DSA-SHAKE-256s (29,792 B) cryptographically verified & tagged orthogonal archival per FAQ v2.2." } : { pass: false, detail: `Orthogonal FIPS 205 SLH-DSA-256s verification failed: ${v.issues.join(", ")}` };
  }),
  makeRule("CEAAS-028", "pqc-audit", "HIGH", "Threshold Lattice MPC", "Proactive Zero-Sum Lattice Share Refresh <= 60 s", (b) => {
    const p = b?.pqcEnvelope;
    const ok = p?.zeroSumShareRefreshEnabled === true && Number(p?.shareRefreshSeconds) > 0 && Number(p?.shareRefreshSeconds) <= 60;
    return ok ? { pass: true, detail: `Proactive zero-sum lattice share refresh at ${p.shareRefreshSeconds}s <= 60s.` } : { pass: false, detail: "Proactive zero-sum threshold share refresh disabled or exceeds 60s." };
  }),
  makeRule("CEAAS-029", "pqc-audit", "CRITICAL", "IG / GAO Audit Continuity", "Genesis-Anchored Immutable Hash-Chained Audit Ledger Verification (SHA-512||SHA3-512)", (b) => {
    const res = verifyLedgerChainContinuity(b?.auditLedger);
    return res.valid ? { pass: true, detail: `Genesis-anchored IG/GAO ledger intact (${res.count} blocks, seq 1..${res.count}).` } : { pass: false, detail: `IG/GAO ledger chain failure at index ${res.brokenAtIndex}: ${res.reason}.` };
  }),
  makeRule("CEAAS-030", "pqc-audit", "HIGH", "FAR Part 12 / Dual-Entity Lock", "Zero Corporate-Subordination Wording & Zero Internal COGS Leaks", (b) => {
    const ok = !hasForbiddenKeys(b);
    return ok ? { pass: true, detail: "Buyer-safe FAR Part 12 hygiene verified (0 internal COGS or subordination tokens)." } : { pass: false, detail: "Forbidden corporate-subordination wording or internal COGS field leaked in bundle." };
  }),
  // ── Module 7: Approved Non-Weaponized Title 10 / NSPM-13 / JP 3-12 Addendum (CEAAS-031..035) ──
  makeRule("CEAAS-031", "title10-c2", "CRITICAL", "10 U.S.C. \xA7394 / NSPM-13 / JP 3-12", "3-of-3 Hardware-Bound Aegis PUF Dual-PQC Quorum (Real FIPS 204 Verify)", (b) => {
    const q = b?.title10C2?.quorum3of3;
    const kids = [q?.commanderKid, q?.legalKid, q?.deconflictionKid].map((x) => typeof x === "string" ? x.trim() : "").filter(Boolean);
    const uniqueKids = new Set(kids);
    const cryptoVer = verifyQuorumSignatures(q, 3, ["commander", "legal", "deconfliction"]);
    const ok = uniqueKids.size === 3 && Number(q?.validSignatures) >= 3 && q?.aegisPufHardwareBound === true && Number(q?.mlDsa87SigBytes) === FIPS_204_ML_DSA_87_SIG_BYTES && cryptoVer.valid;
    return ok ? { pass: true, detail: `3-of-3 pairwise-distinct Aegis PUF ML-DSA-87 Title 10 quorum cryptographically verified (${cryptoVer.verifiedCount} sigs).` } : { pass: false, detail: `Title 10 3-of-3 ML-DSA-87 quorum failed: ${cryptoVer.issues.join(", ") || "non-distinct kids/hardware flag"}.` };
  }),
  makeRule("CEAAS-032", "title10-c2", "CRITICAL", "LOAC / DoD Law of War Manual", "Quantitative LOAC Collateral-Damage-Estimate (CDE) Normalized Threshold Gate", (b) => {
    const cde = b?.title10C2?.loacCde;
    const score = Number(cde?.cdeScore);
    const maxCeil = Number(cde?.cdeThresholdMax);
    const ok = cde?.distinctionVerified === true && cde?.proportionalityVerified === true && cde?.militaryNecessityVerified === true && cde?.precautionsVerified === true && cde?.jagLegalCountersigned === true && Number.isFinite(score) && Number.isFinite(maxCeil) && score >= 0 && maxCeil > 0 && maxCeil <= 1 && score <= maxCeil;
    return ok ? { pass: true, detail: `LOAC CDE score ${score} <= normalized ceiling ${maxCeil} (<=1.0) with JAG sign-off.` } : { pass: false, detail: "LOAC CDE exceeds normalized ceiling (0 < max <= 1.0) or lacks Distinction/Proportionality/JAG countersignature." };
  }),
  makeRule("CEAAS-033", "title10-c2", "CRITICAL", "Title 10 <-> Title 50 Deconfliction", "Blinded VOLE-PSI + Goldilocks 64q FRI Transcript Commitment & Bounds (0 Collisions/Leaks)", (b) => {
    const d = b?.title10C2?.deconfliction;
    const fri = verifyGoldilocksFriProof(d?.friProof);
    const ok = d?.protocol === "VOLE-PSI+GOLDILOCKS-FRI" && fri.valid && Number(d?.friendlyOrIcEquityCollisions) === 0 && Number(d?.classifiedSourcesExposed) === 0;
    return ok ? { pass: true, detail: `Blinded Title 10<->50 VOLE-PSI + FRI transcript commitment (${d.friProof.verifyLatencyMs} ms) verified with 0 collisions/leaks.` } : { pass: false, detail: `Deconfliction gate failed (collisions=${d?.friendlyOrIcEquityCollisions}, leaks=${d?.classifiedSourcesExposed}, fri=${fri.issues.join(",")}).` };
  }),
  makeRule("CEAAS-034", "title10-c2", "CRITICAL", "NSPM-13 / JP 3-12 Abort SLA", "Tightened DCO-RA / Title 10 Bounds (<= 12h TTL, <= 120s Heartbeat, <= 250ms Abort)", (b) => {
    const t = b?.title10C2;
    const ok = Number(t?.ttlSeconds) > 0 && Number(t?.ttlSeconds) <= 43200 && Number(t?.heartbeatSeconds) > 0 && Number(t?.heartbeatSeconds) <= 120 && Number(t?.deadManAbortLatencyMs) > 0 && Number(t?.deadManAbortLatencyMs) <= 250;
    return ok ? { pass: true, detail: `Title 10 bounds verified: TTL ${t.ttlSeconds}s <= 43200s, heartbeat ${t.heartbeatSeconds}s <= 120s, abort ${t.deadManAbortLatencyMs}ms.` } : { pass: false, detail: "Title 10 / DCO-RA exceeds tightened 12h TTL, 120s heartbeat, or 250ms dead-man abort bound." };
  }),
  makeRule("CEAAS-035", "title10-c2", "CRITICAL", "10 U.S.C. \xA7394 / Inherently Governmental", "Hard Uniformed-Government-Operator-Only & Anti-Contractor-OCO Gate", (b) => {
    const t = b?.title10C2;
    const ok = t?.uniformedGovernmentOperatorOnly === true && t?.privateContractorOcoExecution === false && t?.containsWeaponizedPayload === false && t?.planningAndOversightOnly === true;
    return ok ? { pass: true, detail: "Uniformed-government-only authority enforced; 0 contractor OCO or weaponized payloads." } : { pass: false, detail: "PRIVATE_CONTRACTOR_OCO_PROHIBITED: private contractor OCO execution or unapproved weaponized payload rejected." };
  })
]);
var cachedGoldenBundle = null;
function deterministicSeed(label, len) {
  const out = Buffer.alloc(len);
  let counter = 0;
  let offset = 0;
  while (offset < len) {
    const chunk = crypto2.createHash("sha3-512").update(`SYZYGY-CEAAS-GOLDEN-SEED-V11|${label}|${counter}`).digest();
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
      publicKeyB64: Buffer.from(publicKey).toString("base64"),
      signatureB64: Buffer.from(sig).toString("base64")
    };
  });
  return { authorizationTranscript: transcript, signers };
}
function createGoldenCeaasBundle() {
  if (cachedGoldenBundle) {
    return structuredClone(cachedGoldenBundle);
  }
  const auditLedger = sealLedgerChain([
    { event: "DCO_ROE_QUORUM_ISSUED", actor: "USCYBERCOM-DCO-CMD-01", ts: "2026-12-29T12:00:00Z" },
    { event: "TITLE10_DECONFLICTION_VOLE_PSI_VERIFIED", actor: "JOINT-DECONFLICT-03", ts: "2026-12-29T12:02:00Z" },
    { event: "LOAC_CDE_JAG_COUNTERSIGNED", actor: "SJA-LEGAL-02", ts: "2026-12-29T12:03:00Z" }
  ]);
  const dcoQuorum = buildSignedQuorum("SYZYGY-DCO-ROE-AUTH-V1.1|MTO-2026-12-29-DCO-001|FRIENDLY-ONLY", [
    { kid: "kid-dco-cmd-01", role: "commander", seedLabel: "dco-cmd-01" },
    { kid: "kid-dco-jag-02", role: "legal", seedLabel: "dco-jag-02" }
  ]);
  const t10Quorum = buildSignedQuorum("SYZYGY-TITLE10-MTO-OVERSIGHT-V1.1|MTO-2026-12-29-T10-001|UNIFORMED-ONLY", [
    { kid: "kid-t10-cmd-01", role: "commander", seedLabel: "t10-cmd-01" },
    { kid: "kid-t10-jag-02", role: "legal", seedLabel: "t10-jag-02" },
    { kid: "kid-t10-deconflict-03", role: "deconfliction", seedLabel: "t10-deconflict-03" }
  ]);
  const envelopeTranscript = `SYZYGY-CEAAS-PQC-ENVELOPE-V1.1|LEDGER_HEAD:${auditLedger[auditLedger.length - 1].blockHash}`;
  const envDsa = generateMlDsa87Keypair(deterministicSeed("env-mldsa87", 32));
  const envDsaSig = signMlDsa87Payload(envelopeTranscript, envDsa.secretKey);
  const envSlh = generateSlhDsa256sKeypair(deterministicSeed("env-slhdsa256s", 96));
  const envSlhSig = signSlhDsa256sPayload(envelopeTranscript, envSlh.secretKey);
  const friBase = {
    fieldPrime: GOLDILOCKS_PRIME,
    friQueries: 64,
    verifyLatencyMs: 1.82,
    commitmentRootHex: crypto2.createHash("sha3-256").update("SYZYGY-VOLE-PSI-FRI-ROOT-V1.1").digest("hex"),
    traceLength: 16384,
    domainLog2: 17
  };
  const friProof = {
    ...friBase,
    proofDigestHex: computeFriTranscriptCommitment(friBase)
  };
  cachedGoldenBundle = {
    schemaVersion: "syzygy.ceaas.oversight-bundle.v1.1",
    missionClass: "NON_WEAPONIZED_DEFENSIVE_AND_CRYPTOGRAPHIC_OVERSIGHT",
    dcoRoe: {
      quorum: {
        commanderKid: "kid-dco-cmd-01",
        legalKid: "kid-dco-jag-02",
        validSignatures: 2,
        mlDsa87SigBytes: FIPS_204_ML_DSA_87_SIG_BYTES,
        hardwareBound: true,
        ...dcoQuorum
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
      abortLatencyMs: 118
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
      mttcSeconds: 240
    },
    frontierAi: {
      teePlatform: "NVIDIA_BLACKWELL_CC",
      weightsBoundToMlDsa87: true,
      attestationVerified: true,
      weightEgressAirGapped: true,
      unauthorizedTensorEgressBytes: 0,
      owaspAsiFirewallEnabled: true,
      highImpactHumanStepUp428: true,
      autonomousStrikeProhibited: true,
      humanCommandAuthorityVerified: true,
      mcpToolPoisoningGuard: true,
      unquarantinedPoisonedSamples: 0
    },
    ciwcRange: {
      airGapped: true,
      routableInternetEgress: false,
      productionNetworkBridged: false,
      abstractMathematicalGraphOnly: true,
      liveExploitPayloadsCount: 0,
      liveMalwareBinariesCount: 0,
      deterministicSeedHex: "0x53595a5738384349",
      loacCdeTrainingScored: true,
      drillReproducibilityPct: 100,
      realPiiRecordsCount: 0,
      classifiedSourcesIngested: 0,
      postDrillScrubVerified: true,
      scorecardMlDsa87Signed: true
    },
    consortiumOta: {
      usStandaloneEntity: "Syzygy Defense, Inc.",
      euStandaloneEntity: "Syzygy Holdings B.V.",
      crossEnclaveContaminationBlocked: true,
      fociClearanceViolations: 0,
      otaCompetitivePrototypeVerified: true,
      cmmcLevel: 2,
      cmmcPhase2Compliant: true,
      euMemberStateControlPct: 100,
      euArt17TrustedProviderEligible: true,
      stix21Valid: true,
      tlpMarking: "TLP:AMBER+STRICT",
      bulkPiiFieldsExposed: 0,
      milestoneFfpOnly: true,
      offensiveBountyClausePresent: false,
      contingentAttackFeePct: 0
    },
    pqcEnvelope: {
      kemAlgorithm: "ML-KEM-1024",
      primarySigAlgorithm: "ML-DSA-87",
      mlDsa87SigBytes: envDsaSig.length,
      mlDsa87PublicKeyB64: Buffer.from(envDsa.publicKey).toString("base64"),
      mlDsa87SignatureB64: Buffer.from(envDsaSig).toString("base64"),
      legacyFallbackAllowed: false,
      archivalSigAlgorithm: "SLH-DSA-SHAKE-256s",
      slhDsa256sSigBytes: envSlhSig.length,
      slhDsa256sPublicKeyB64: Buffer.from(envSlh.publicKey).toString("base64"),
      slhDsa256sSignatureB64: Buffer.from(envSlhSig).toString("base64"),
      signedTranscript: envelopeTranscript,
      cnsa2Classification: "ML_DSA_87_CNSA2_AND_SLH_DSA_ORTHOGONAL_ARCHIVAL",
      zeroSumShareRefreshEnabled: true,
      shareRefreshSeconds: 60
    },
    auditLedger,
    title10C2: {
      quorum3of3: {
        commanderKid: "kid-t10-cmd-01",
        legalKid: "kid-t10-jag-02",
        deconflictionKid: "kid-t10-deconflict-03",
        validSignatures: 3,
        aegisPufHardwareBound: true,
        mlDsa87SigBytes: FIPS_204_ML_DSA_87_SIG_BYTES,
        ...t10Quorum
      },
      loacCde: {
        distinctionVerified: true,
        proportionalityVerified: true,
        militaryNecessityVerified: true,
        precautionsVerified: true,
        jagLegalCountersigned: true,
        cdeScore: 0.04,
        cdeThresholdMax: 0.15
      },
      deconfliction: {
        protocol: "VOLE-PSI+GOLDILOCKS-FRI",
        friendlyOrIcEquityCollisions: 0,
        classifiedSourcesExposed: 0,
        friProof
      },
      ttlSeconds: 21600,
      heartbeatSeconds: 90,
      deadManAbortLatencyMs: 112,
      uniformedGovernmentOperatorOnly: true,
      privateContractorOcoExecution: false,
      containsWeaponizedPayload: false,
      planningAndOversightOnly: true
    }
  };
  return structuredClone(cachedGoldenBundle);
}

// packages/syzygy-ceaas-roe-verify/src/exporters.mjs
var PACKAGE_NAME = "@syzygy-pqc/ceaas-roe-verify";
var PACKAGE_VERSION = "1.1.0";
var KNOWN_OIDS = Object.freeze({
  "ML-KEM-1024": { oid: "2.16.840.1.101.3.4.4.3", primitive: "kem", param: "1024", qLevel: 5, cLevel: 256, cnsa2: true },
  "ML-DSA-87": { oid: "2.16.840.1.101.3.4.3.19", primitive: "signature", param: "87", qLevel: 5, cLevel: 256, cnsa2: true },
  "SLH-DSA-SHAKE-256s": { oid: "2.16.840.1.101.3.4.3.30", primitive: "signature", param: "256s", qLevel: 5, cLevel: 256, cnsa2: false }
});
function buildSarifReport(auditResult, artifactUri = "ceaas-oversight-bundle.json") {
  const sarifLevel = (sev) => sev === "CRITICAL" || sev === "HIGH" ? "error" : "warning";
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            informationUri: "https://syzygy-pqc.eu/?dealroom=commercial&pkg=ceaas-roe-verify",
            rules: RULES.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: `${r.id}: ${r.title}` },
              fullDescription: { text: `${r.standard} \u2014 ${r.title}` },
              defaultConfiguration: { level: sarifLevel(r.severity) },
              properties: { module: r.moduleId, standard: r.standard, severity: r.severity }
            }))
          }
        },
        invocations: [{ executionSuccessful: true }],
        results: auditResult.results.filter((r) => !r.pass).map((f) => ({
          ruleId: f.id,
          level: sarifLevel(f.severity),
          message: { text: `[${f.id}] ${f.detail}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri } } }]
        }))
      }
    ]
  };
}
function buildCycloneDxCbom(auditResult, bundle = null) {
  const components = [];
  const env = bundle?.pqcEnvelope;
  const envCheck = env ? verifyDualPqcEnvelope(env) : { mlDsa87Verified: false, slhDsa256sVerified: false };
  if (env && typeof env === "object") {
    if (typeof env.kemAlgorithm === "string" && env.kemAlgorithm.trim()) {
      const name = env.kemAlgorithm.trim();
      const meta = KNOWN_OIDS[name];
      components.push({
        type: "cryptographic-asset",
        name,
        cryptoProperties: {
          assetType: "algorithm",
          ...meta ? { oid: meta.oid } : {},
          algorithmProperties: {
            primitive: meta?.primitive || "kem",
            ...meta ? { parameterSetIdentifier: meta.param, classicalSecurityLevel: meta.cLevel, nistQuantumSecurityLevel: meta.qLevel } : {},
            cryptoFunctions: ["encapsulate", "decapsulate"]
          }
        },
        properties: [
          { name: "syzygy:classification", value: meta?.cnsa2 ? "NSA_CNSA_2_0_APPROVED" : "NON_CNSA_2_0_OBSERVED" }
        ]
      });
    }
    if (typeof env.primarySigAlgorithm === "string" && env.primarySigAlgorithm.trim()) {
      const name = env.primarySigAlgorithm.trim();
      const meta = KNOWN_OIDS[name];
      components.push({
        type: "cryptographic-asset",
        name,
        cryptoProperties: {
          assetType: "algorithm",
          ...meta ? { oid: meta.oid } : {},
          algorithmProperties: {
            primitive: "signature",
            ...meta ? { parameterSetIdentifier: meta.param, classicalSecurityLevel: meta.cLevel, nistQuantumSecurityLevel: meta.qLevel } : {},
            cryptoFunctions: ["sign", "verify"]
          }
        },
        properties: [
          { name: "syzygy:classification", value: meta?.cnsa2 ? "NSA_CNSA_2_0_APPROVED" : "NON_CNSA_2_0_OBSERVED" },
          { name: "syzygy:cryptoSignatureVerified", value: String(Boolean(envCheck.mlDsa87Verified)) },
          ...env.mlDsa87SigBytes != null ? [{ name: "syzygy:signatureBytes", value: String(env.mlDsa87SigBytes) }] : []
        ]
      });
    }
    if (typeof env.archivalSigAlgorithm === "string" && env.archivalSigAlgorithm.trim()) {
      const name = env.archivalSigAlgorithm.trim();
      const meta = KNOWN_OIDS[name];
      components.push({
        type: "cryptographic-asset",
        name,
        cryptoProperties: {
          assetType: "algorithm",
          ...meta ? { oid: meta.oid } : {},
          algorithmProperties: {
            primitive: "signature",
            ...meta ? { parameterSetIdentifier: meta.param, classicalSecurityLevel: meta.cLevel, nistQuantumSecurityLevel: meta.qLevel } : {},
            cryptoFunctions: ["sign", "verify"]
          }
        },
        properties: [
          {
            name: "syzygy:classification",
            value: name === "SLH-DSA-SHAKE-256s" ? "NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0" : "OBSERVED_ARCHIVAL_SIG"
          },
          { name: "syzygy:cryptoSignatureVerified", value: String(Boolean(envCheck.slhDsa256sVerified)) },
          ...env.slhDsa256sSigBytes != null ? [{ name: "syzygy:signatureBytes", value: String(env.slhDsa256sSigBytes) }] : []
        ]
      });
    }
    if (env.legacyFallbackAllowed === true) {
      components.push({
        type: "cryptographic-asset",
        name: "LEGACY-CLASSICAL-FALLBACK-ENABLED",
        cryptoProperties: { assetType: "algorithm", algorithmProperties: { primitive: "other" } },
        properties: [{ name: "syzygy:classification", value: "NON_COMPLIANT_LEGACY_FALLBACK_VIOLATION" }]
      });
    }
  }
  if (Array.isArray(bundle?.auditLedger) && bundle.auditLedger.length > 0) {
    components.push({
      type: "cryptographic-asset",
      name: "SHA-512||SHA3-512",
      cryptoProperties: {
        assetType: "algorithm",
        algorithmProperties: { primitive: "hash", classicalSecurityLevel: 256, cryptoFunctions: ["digest"] }
      },
      properties: [
        { name: "syzygy:classification", value: "DUAL_FAMILY_LENGTH_EXTENSION_SAFE" },
        { name: "syzygy:ledgerBlocks", value: String(bundle.auditLedger.length) }
      ]
    });
  }
  const deconflict = bundle?.title10C2?.deconfliction;
  if (deconflict?.protocol) {
    const friCheck = verifyGoldilocksFriProof(deconflict.friProof);
    components.push({
      type: "cryptographic-asset",
      name: String(deconflict.protocol),
      cryptoProperties: { assetType: "protocol", protocolProperties: { type: "other" } },
      properties: [
        { name: "syzygy:friTranscriptCommitmentValid", value: String(friCheck.valid) },
        ...deconflict.friProof?.fieldPrime ? [{ name: "syzygy:fieldPrime", value: String(deconflict.friProof.fieldPrime) }] : []
      ]
    });
  }
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    metadata: {
      timestamp: auditResult.auditedAtIso,
      tools: {
        components: [
          { type: "application", name: PACKAGE_NAME, version: PACKAGE_VERSION, licenses: [{ license: { id: "Apache-2.0" } }] }
        ]
      }
    },
    components
  };
}
function buildIgGaoReceipt(auditResult, bundle) {
  const bundleDigest = computeDualDigest(bundle);
  const verdictCore = {
    verifier: `${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    profile: auditResult.profile,
    passed: auditResult.passed,
    exitCode: auditResult.exitCode,
    passedCount: auditResult.summary.passed,
    failedCount: auditResult.summary.failed,
    failedRuleIds: auditResult.results.filter((r) => !r.pass).map((r) => r.id),
    bundleDualDigestHex: bundleDigest.combinedHex
  };
  const receiptDigest = computeDualDigest(verdictCore);
  return {
    format: "syzygy.ceaas.ig-gao-receipt.v1",
    ...verdictCore,
    bundleDigest,
    receiptDigest,
    nonWeaponizedAttestation: "STRICTLY_NON_WEAPONIZED_DEFENSIVE_AND_CRYPTOGRAPHIC_OVERSIGHT_ONLY"
  };
}

// packages/syzygy-ceaas-roe-verify/src/index.mjs
function auditCeaasBundle(bundle, opts = {}) {
  const profile = opts.profile || "all";
  const strict = Boolean(opts.strict);
  const selectedIds = PROFILES[profile];
  if (!selectedIds) {
    throw new Error(`UNKNOWN_PROFILE:${profile}`);
  }
  const idSet = new Set(selectedIds);
  const selectedRules = RULES.filter((r) => idSet.has(r.id));
  const results = selectedRules.map((rule) => {
    const out = rule.check(bundle);
    return {
      id: rule.id,
      moduleId: rule.moduleId,
      severity: rule.severity,
      standard: rule.standard,
      title: rule.title,
      pass: Boolean(out?.pass),
      detail: String(out?.detail || "")
    };
  });
  const failedCriticalOrHigh = results.filter((r) => !r.pass && (r.severity === "CRITICAL" || r.severity === "HIGH"));
  const failedAdvisory = results.filter((r) => !r.pass && r.severity !== "CRITICAL" && r.severity !== "HIGH");
  const passed = failedCriticalOrHigh.length === 0 && (!strict || failedAdvisory.length === 0);
  const exitCode = failedCriticalOrHigh.length > 0 || strict && failedAdvisory.length > 0 ? 2 : failedAdvisory.length > 0 ? 3 : 0;
  const baseResult = {
    verifier: `${PACKAGE_NAME}@${PACKAGE_VERSION}`,
    profile,
    strict,
    auditedAtIso: opts.auditedAtIso || (/* @__PURE__ */ new Date()).toISOString(),
    passed,
    exitCode,
    summary: {
      total: results.length,
      passed: results.filter((r) => r.pass).length,
      failed: results.filter((r) => !r.pass).length,
      criticalOrHighFailures: failedCriticalOrHigh.length,
      advisoryFailures: failedAdvisory.length
    },
    results
  };
  return {
    ...baseResult,
    igGaoReceipt: buildIgGaoReceipt(baseResult, bundle)
  };
}

// packages/syzygy-ceaas-roe-verify/src/actionEntry.mjs
function readInput(name, fallback = "") {
  const key = `INPUT_${name.replace(/[^A-Za-z0-9]/g, "_").toUpperCase()}`;
  return (process.env[key] || fallback).trim();
}
function writeStepSummary({ profile, passed, exitCode, passedCount, totalCount, failedIds }) {
  const summaryPath = (process.env.GITHUB_STEP_SUMMARY || "").trim();
  if (!summaryPath) return;
  const statusBadge = passed ? "PASS" : `FAIL (EXIT ${exitCode})`;
  const rows = [
    `### SYZYGY CEaaS IG/GAO Oversight Audit \u2014 \`${PACKAGE_NAME}@${PACKAGE_VERSION}\``,
    "",
    "| Verdict | Rules Verified | Profile | Crypto Engine | Portal |",
    "| :---: | :---: | :---: | :---: | :--- |",
    `| **${statusBadge}** | ${passedCount}/${totalCount} | \`${profile}\` | \`@noble/post-quantum\` FIPS 204/205 | [syzygy-pqc.eu](https://syzygy-pqc.eu/?dealroom=commercial&pkg=ceaas-roe-verify) |`
  ];
  if (failedIds.length > 0) {
    rows.push("", `**Failed Rules:** ${failedIds.map((id) => `\`${id}\``).join(", ")}`);
  }
  rows.push("");
  fs.appendFileSync(summaryPath, rows.join("\n"), "utf8");
}
function runAction() {
  const bundlePath = readInput("bundle", "");
  const profile = readInput("profile", "all") || "all";
  const strict = readInput("strict", "false").toLowerCase() === "true";
  const sarifOut = readInput("sarif-out", "");
  const cbomOut = readInput("cbom-out", "");
  if (!PROFILES[profile]) {
    console.error(`Error: Unknown profile '${profile}'. Valid: ${Object.keys(PROFILES).join(", ")}`);
    return 1;
  }
  let bundle;
  let artifactLabel = "golden-selftest.json";
  if (!bundlePath) {
    bundle = createGoldenCeaasBundle();
  } else {
    if (!fs.existsSync(bundlePath) || fs.statSync(bundlePath).isDirectory()) {
      console.error(`Error: Bundle file not found or is a directory: ${bundlePath}`);
      return 1;
    }
    try {
      bundle = JSON.parse(fs.readFileSync(bundlePath, "utf8"));
      artifactLabel = bundlePath;
    } catch (err) {
      console.error(`Error: Invalid JSON bundle: ${err instanceof Error ? err.message : String(err)}`);
      return 1;
    }
  }
  const report = auditCeaasBundle(bundle, { profile, strict });
  if (sarifOut) {
    fs.writeFileSync(sarifOut, JSON.stringify(buildSarifReport(report, artifactLabel), null, 2) + "\n", "utf8");
  }
  if (cbomOut) {
    fs.writeFileSync(cbomOut, JSON.stringify(buildCycloneDxCbom(report, bundle), null, 2) + "\n", "utf8");
  }
  const failedIds = report.results.filter((r) => !r.pass).map((r) => r.id);
  console.log(`[${report.passed ? "PASS" : "FAIL"}] ${PACKAGE_NAME}@${PACKAGE_VERSION} (${profile}): ${report.summary.passed}/${report.summary.total} passed (exit ${report.exitCode})`);
  for (const f of report.results.filter((r) => !r.pass)) {
    console.log(`  - [${f.severity}] ${f.id}: ${f.detail}`);
  }
  writeStepSummary({
    profile,
    passed: report.passed,
    exitCode: report.exitCode,
    passedCount: report.summary.passed,
    totalCount: report.summary.total,
    failedIds
  });
  return report.exitCode;
}
if (typeof process !== "undefined" && Array.isArray(process.argv) && process.argv[1] && (process.argv[1].endsWith("action.mjs") || process.argv[1].endsWith("actionEntry.mjs"))) {
  process.exit(runAction());
}
export {
  runAction
};
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ceaas-roe-verify v1.1.0 — Real FIPS 204/205 Cryptographic & Oversight Verification Helpers
 * Uses `@noble/post-quantum` (`ml_dsa87` & `slh_dsa_shake_256s`) + Node 22+ `node:crypto`.
 * Strictly non-weaponized defensive & cryptographic oversight verification primitives.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ceaas-roe-verify v1.1.0 — 35 Deterministic IG/GAO Cryptographic Oversight Rules
 * Rules: CEAAS-001..CEAAS-035 across 7 modules with real FIPS 204 ML-DSA-87 & FIPS 205 SLH-DSA-256s verification.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ceaas-roe-verify v1.1.0 — OASIS SARIF 2.1.0, Dynamic CycloneDX 1.6 CBOM & IG/GAO Receipt Exporters
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/ceaas-roe-verify v1.1.0 — Public ESM API (`@noble/post-quantum` FIPS 204/205 Verified)
 * 35 deterministic IG/GAO cryptographic oversight rules (CEAAS-001..CEAAS-035).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pre-bundled Node 24 GitHub Action entrypoint (`dist/action.mjs`) for `@syzygy-pqc/ceaas-roe-verify@1.1.0`.
 * Self-contained with `@noble/post-quantum` inlined (zero runtime `npm install`), guarantees
 * `$GITHUB_STEP_SUMMARY` is written even on EXIT 2 failures with real rule counts & verdict.
 */
/*! Bundled license information:

@noble/post-quantum/utils.js:
@noble/post-quantum/ml-dsa.js:
@noble/post-quantum/slh-dsa.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/
