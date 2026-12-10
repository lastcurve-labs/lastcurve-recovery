// site/crypto.js — dependency-free note-crypto for the recovery page.
// MiMCSponge (BN254, 220 rounds), Pedersen hash (baby Jub Edwards), and the
// Tornado merkle path — pure BigInt, constants from site/constants.js.
// Byte-for-byte compatible with circomlib (KAT: tools/honeypot_crypto_kat.cjs).
(function (root, factory) {
  if (typeof module !== "undefined" && module.exports) module.exports = factory();
  else root.HPCrypto = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";
  const C = (typeof window !== "undefined" && window.HP_CONSTANTS) || require("./constants_node.js");
  const Fq = BigInt(C.Fq);
  const SUBORDER = BigInt(C.subOrder); // babyjub order >> 3 — NOT Fq>>3

  // ---------- field helpers (mod Fq) ----------
  const mod = (a) => { const r = a % Fq; return r < 0n ? r + Fq : r; };
  const add = (a, b) => mod(a + b);
  const sub = (a, b) => mod(a - b);
  const mul = (a, b) => mod(a * b);
  const pow5 = (a) => { const x = mod(a); const x2 = mul(x, x); return mul(mul(x2, x2), x); };
  function modInv(a, m) {
    let [old_r, r] = [mod(a), m];
    let [old_s, s] = [1n, 0n];
    while (r !== 0n) {
      const q = old_r / r;
      [old_r, r] = [r, old_r - q * r];
      [old_s, s] = [s, old_s - q * s];
    }
    if (old_r !== 1n) throw new Error("not invertible");
    return mod(old_s);
  }
  // Tonelli-Shanks square root mod p (p % 4 == 1 for BN254 scalar field)
  function sqrtMod(a, p) {
    a = ((a % p) + p) % p;
    if (a === 0n) return 0n;
    // p - 1 = s * 2^e, s odd
    let e = 0n, s = p - 1n;
    while (s % 2n === 0n) { s /= 2n; e++; }
    // find a quadratic non-residue
    let z = 2n;
    while (powMod(z, (p - 1n) / 2n, p) !== p - 1n) z++;
    let m = e, g = powMod(z, s, p), x = powMod(a, s, p), b = powMod(a, (s - 1n) / 2n, p), t = powMod(a, s, p), r = x;
    while (t !== 1n) {
      let i = 0n, tt = t;
      while (tt !== 1n) { tt = mul(tt, tt); i++; }
      // b^(2^(m-i-1))
      let bexp = 1n; for (let k = 0n; k < m - i - 1n; k++) bexp = mul(bexp, b);
      const b2 = mul(b, bexp);
      r = mul(x, b2); g = mul(b2, b2); m = i; x = r; b = b2; t = mul(t, g);
    }
    return r;
  }
  function powMod(base, ex, m) {
    let r = 1n, b = ((base % m) + m) % m, e = ex;
    while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n; }
    return r;
  }

  // ---------- MiMCSponge (circomlib semantics) ----------
  const cts = C.mimcCts.map(BigInt);
  const NROUNDS = cts.length; // 220
  // Feistel per circomlib mimcsponge.js hash(): xL/xR swap with t^5 rounds.
  function mimcFeistel(xL, xR, k) {
    xL = mod(xL); xR = mod(xR); k = mod(k);
    for (let i = 0; i < NROUNDS; i++) {
      const c = cts[i];
      const t = i === 0 ? add(xL, k) : add(add(xL, k), c);
      const xRtmp = xR;
      if (i < NROUNDS - 1) { xR = xL; xL = add(xRtmp, pow5(t)); }
      else { xR = add(xRtmp, pow5(t)); }
    }
    return { xL, xR };
  }
  // MiMCSponge(nInputs=2, k): S0 = Feistel(in0, 0, k); S1 = Feistel(S0.xL + in1, S0.xR, k); out = S1.xL.
  // This is exactly HashLeftRight used by the Tornado merkle tree (k = 0).
  function mimcHash(left, right, k) {
    k = k === undefined ? 0n : BigInt(k);
    const s0 = mimcFeistel(BigInt(left), 0n, k);
    const s1 = mimcFeistel(add(s0.xL, BigInt(right)), s0.xR, k);
    return s1.xL;
  }

  // ---------- baby Jub Edwards curve ----------
  const A = 168700n, D = 168696n;
  function edAdd(P, Q) {
    const t0 = mul(mul(D, P[0]), mul(mul(Q[0], P[1]), Q[1]));
    const t1 = sub(mul(P[1], Q[1]), mul(mul(A, P[0]), Q[0]));
    const t2 = add(1n, t0), t3 = sub(1n, t0);
    return [
      mod(mul(add(mul(P[0], Q[1]), mul(Q[0], P[1])), modInv(t2, Fq))),
      mod(mul(t1, modInv(t3, Fq))),
    ];
  }
  function edMul(P, e) {
    let R = [0n, 1n];
    let rem = e;
    let Q = P;
    while (rem > 0n) {
      if (rem & 1n) R = edAdd(R, Q);
      Q = edAdd(Q, Q);
      rem >>= 1n;
    }
    return R;
  }
  function packPoint(P) {
    // little-endian 32 bytes of P[1], sign bit from P[0] > p/2
    let y = mod(P[1]);
    const buf = new Uint8Array(32);
    for (let i = 0; i < 32; i++) { buf[i] = Number(y & 0xffn); y >>= 8n; }
    if (P[0] > Fq / 2n) buf[31] |= 0x80;
    return buf;
  }

  // ---------- Pedersen hash ----------
  const BASES = C.pedersenBases.map(([x, y]) => [BigInt(x), BigInt(y)]);
  const WINDOW = 4, WINDOWS_PER_SEGMENT = 50;
  function buffer2bits(bytes) {
    const res = new Array(bytes.length * 8);
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      res[i * 8] = b & 1; res[i * 8 + 1] = b & 2; res[i * 8 + 2] = b & 4; res[i * 8 + 3] = b & 8;
      res[i * 8 + 4] = b & 16; res[i * 8 + 5] = b & 32; res[i * 8 + 6] = b & 64; res[i * 8 + 7] = b & 128;
    }
    return res;
  }
  function pedersenHash(bytes) {
    return packPoint(pedersenPoint(bytes));
  }
  // Edwards point result of the Pedersen hash — the circuit's CommitmentHasher
  // outputs out[0] = the X coordinate (see tools/note_kat.mjs:
  // nullifierHash = unpackPoint(pedersenHash.hash(buf))[0], commitment likewise).
  function pedersenPoint(bytes) {
    const bits = buffer2bits(bytes);
    const bitsPerSegment = WINDOW * WINDOWS_PER_SEGMENT;
    const nSegments = Math.floor((bits.length - 1) / bitsPerSegment) + 1;
    let accP = [0n, 1n];
    for (let s = 0; s < nSegments; s++) {
      let nWindows;
      if (s === nSegments - 1) nWindows = Math.floor((bits.length - (nSegments - 1) * bitsPerSegment - 1) / WINDOW) + 1;
      else nWindows = WINDOWS_PER_SEGMENT;
      let escalar = 0n, exp = 1n;
      for (let w = 0; w < nWindows; w++) {
        let o = s * bitsPerSegment + w * WINDOW;
        let acc = 1n;
        for (let b = 0; b < WINDOW - 1 && o < bits.length; b++) {
          if (bits[o]) acc += 1n << BigInt(b);
          o++;
        }
        if (o < bits.length) {
          if (bits[o]) acc = -acc;
          o++;
        }
        escalar += acc * exp;
        exp <<= BigInt(WINDOW + 1);
      }
      if (escalar < 0n) escalar += SUBORDER;
      accP = edAdd(accP, edMul(BASES[s], escalar));
    }
    return accP;
  }
  function bytesToBigIntLE(bytes) {
    let r = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) r = (r << 8n) | BigInt(bytes[i]);
    return r;
  }
  function bytesToBigIntBE(bytes) {
    let r = 0n;
    for (let i = 0; i < bytes.length; i++) r = (r << 8n) | BigInt(bytes[i]);
    return r;
  }

  // ---------- merkle tree (fixed-merkle-tree v0.7 semantics, verified against its source) ----------
  // zeros[0] = zeroElement; zeros[i] = hash(zeros[i-1], zeros[i-1])  (_buildZeros)
  // layers: compact ceil(n/2); trailing odd node pairs with zeros[level-1]  (_processNodes)
  // path: sibling = layers[level][idx^1] if present else zeros[level]  (BaseTree.path)
  const HEIGHT = 20;
  const ZERO = 21663839004416932945382355908790599225266501822907911457504978515578255421292n; // keccak("tornado") % p
  function buildZeros(levels) {
    const z = [ZERO];
    for (let i = 1; i <= levels; i++) z.push(mimcHash(z[i - 1], z[i - 1], 0n));
    return z;
  }
  function buildLayers(leaves) {
    const zeros = buildZeros(HEIGHT);
    const layers = [leaves.map(BigInt)];
    for (let l = 1; l <= HEIGHT; l++) {
      const nodes = layers[l - 1];
      const n = nodes.length;
      const next = new Array(Math.ceil(n / 2));
      for (let i = 0; i + 1 < n; i += 2) next[i >> 1] = mimcHash(nodes[i], nodes[i + 1], 0n);
      if (n % 2 === 1) next[(n - 1) >> 1] = mimcHash(nodes[n - 1], zeros[l - 1], 0n);
      layers.push(next);
    }
    return { layers, zeros };
  }
  function merkleRoot(leaves) {
    return buildLayers(leaves).layers[HEIGHT][0];
  }
  function merklePath(leaves, leafIndex) {
    const { layers, zeros } = buildLayers(leaves);
    return pathFromLayers(layers, zeros, leafIndex);
  }
  function pathFromLayers(layers, zeros, leafIndex) {
    const pathElements = [], pathIndices = [];
    let elIndex = leafIndex;
    for (let level = 0; level < HEIGHT; level++) {
      pathIndices.push(elIndex % 2);
      const sib = elIndex ^ 1;
      pathElements.push(sib < layers[level].length ? layers[level][sib] : zeros[level]);
      elIndex >>= 1;
    }
    return { pathElements, pathIndices, pathRoot: layers[HEIGHT][0] };
  }

  // ---------- note helpers ----------
  // commitment = Pedersen(496)(nullifier ‖ secret) with each half little-endian (31 bytes),
  // exactly the circuit's Num2Bits(248)+Pedersen wiring (withdraw.circom CommitmentHasher).
  function le31(v) {
    const buf = new Uint8Array(31);
    let x = v;
    for (let i = 0; i < 31; i++) { buf[i] = Number(x & 0xffn); x >>= 8n; }
    return buf;
  }
  function pedersenCommitment(nullifier, secret) {
    const buf = new Uint8Array(62);
    buf.set(le31(nullifier), 0);
    buf.set(le31(secret), 31);
    return pedersenPoint(buf)[0]; // Edwards X — the circuit's commitment output
  }
  function nullifierHash(nullifier) {
    return pedersenPoint(le31(nullifier))[0]; // Edwards X — the circuit's nullifierHash
  }

  return {
    Fq, mod, add, sub, mul, pow5, modInv, sqrtMod, powMod,
    mimcFeistel, mimcHash,
    edAdd, edMul, packPoint,
    pedersenHash, pedersenPoint, bytesToBigIntLE, bytesToBigIntBE,
    buildZeros, buildLayers, merkleRoot, merklePath, pathFromLayers, HEIGHT, ZERO,
    le31, pedersenCommitment, nullifierHash,
  };
});