/**
 * nonrev.js — independent JavaScript implementation of the non-revocation proof (S4, spec v0.3)
 * and its BBS composition (S5), on @noble/curves. Written separately from eval/reference/*.py;
 * the two must agree on every vector (QC Q5).
 *
 * Unlike the Python reference, KZG commitments and witnesses are computed here directly as
 * MSMs over the Lagrange section of src/trusted_setup.txt (no c-kzg), so it also cross-checks
 * the blob/evaluation-form handling.
 */
const fs = require("fs");
const path = require("path");
const { bls12_381: bls } = require("@noble/curves/bls12-381");
const { keccak_256 } = require("@noble/hashes/sha3");
const { randomBytes } = require("@noble/hashes/utils");

const REPO = path.join(__dirname, "..", "..");
const G1 = bls.G1.ProjectivePoint;
const G2 = bls.G2.ProjectivePoint;
const { Fp12 } = bls.fields;
const P = bls.fields.Fr.ORDER;
const N = 4096;
const CAPACITY = 4094;
const enc = new TextEncoder();

// ------------------------------------------------------------ helpers

const mod = (a) => ((a % P) + P) % P;
const inv = (a) => bls.fields.Fr.inv(mod(a));
const mul = (pt, k) => {
  k = mod(k);
  return k === 0n ? pt.constructor.ZERO : pt.multiply(k);
};
const hexToBytes = (h) => Uint8Array.from(Buffer.from(h.replace(/^0x/, ""), "hex"));
const bytesToHex = (b) => "0x" + Buffer.from(b).toString("hex");
const concat = (...xs) => Buffer.concat(xs.map((x) => Buffer.from(x)));
const kec = (...xs) => keccak_256(concat(...xs));
const be = (v, len = 32) => {
  const out = Buffer.alloc(len);
  let x = BigInt(v);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(x & 0xffn);
    x >>= 8n;
  }
  return out;
};
const toBig = (b) => BigInt("0x" + (Buffer.from(b).toString("hex") || "0"));

function randScalar(rng, nonzero = false) {
  for (;;) {
    const v = mod(toBig(rng ? rng() : randomBytes(32)));
    if (v !== 0n || !nonzero) return v;
  }
}

/** Deterministic byte source for reproducible vectors (keccak counter mode); never for real proofs. */
function seededRng(seed) {
  let ctr = 0n;
  return () => keccak_256(concat(be(seed), be(ctr++)));
}

// ------------------------------------------------------------ encodings (EIP-2537)

function encG1(pt) {
  if (pt.is0()) return Buffer.alloc(128);
  const { x, y } = pt.toAffine();
  return concat(be(x, 64), be(y, 64));
}

function encG2(pt) {
  if (pt.is0()) return Buffer.alloc(256);
  const { x, y } = pt.toAffine();
  return concat(be(x.c0, 64), be(x.c1, 64), be(y.c0, 64), be(y.c1, 64));
}

function decG1(b) {
  b = Buffer.from(b);
  if (b.length !== 128) throw new Error("G1 length");
  if (b.every((v) => v === 0)) return G1.ZERO;
  if (!b.subarray(0, 16).every((v) => v === 0) || !b.subarray(64, 80).every((v) => v === 0)) throw new Error("G1 padding");
  const pt = G1.fromAffine({ x: toBig(b.subarray(0, 64)), y: toBig(b.subarray(64)) });
  pt.assertValidity(); // on curve and in the prime-order subgroup
  return pt;
}

function decG2(b) {
  b = Buffer.from(b);
  if (b.length !== 256) throw new Error("G2 length");
  const Fp2 = bls.fields.Fp2;
  const pt = G2.fromAffine({
    x: Fp2.create({ c0: toBig(b.subarray(0, 64)), c1: toBig(b.subarray(64, 128)) }),
    y: Fp2.create({ c0: toBig(b.subarray(128, 192)), c1: toBig(b.subarray(192)) }),
  });
  pt.assertValidity();
  return pt;
}

// ------------------------------------------------------------ parameters

let _srs = null;
function srs() {
  if (_srs) return _srs;
  const t = fs.readFileSync(path.join(REPO, "src", "trusted_setup.txt"), "utf8").split(/\s+/).filter(Boolean);
  const n1 = Number(t[0]);
  const n2 = Number(t[1]);
  const lagrangeHex = t.slice(2, 2 + n1); // bit-reversed order, matches blob order
  const g2 = t.slice(2 + n1, 2 + n1 + n2);
  const mono1 = t[2 + n1 + n2 + 1];
  _srs = {
    lagrangeHex,
    lagrange: null,
    tau1: G1.fromHex(mono1),
    tau2: G2.fromHex(g2[1]),
  };
  if (!G2.fromHex(g2[0]).equals(G2.BASE)) throw new Error("setup layout");
  return _srs;
}

/**
 * Lagrange points in blob order. The setup file lists them in natural order; c-kzg applies a
 * bit-reversal permutation on load, so blob[i] = f(domain[i]) pairs with lagrange[bitrev(i)].
 */
function lagrange() {
  const s = srs();
  if (!s.lagrange) {
    const natural = s.lagrangeHex.map((h) => G1.fromHex(h));
    s.lagrange = natural.map((_, i) => natural[bitrev(i)]);
  }
  return s.lagrange;
}

const bitrev = (i) => parseInt(i.toString(2).padStart(12, "0").split("").reverse().join(""), 2);

const VERSION = "KZG-NONREV-V0.3";
const DST = "KZG-NONREV-V0.3-GEN_BLS12381G1_XMD:SHA-256_SSWU_RO_";
const BBS_DST = "KZG-NONREV-V0.3-BBS-GEN_BLS12381G1_XMD:SHA-256_SSWU_RO_";
const MAX_MESSAGES = 10;

const h2c = (msg, dst) => {
  const a = bls.G1.hashToCurve(enc.encode(msg), { DST: dst }).toAffine();
  return G1.fromAffine(a);
};

let _params = null;
function params() {
  if (_params) return _params;
  const s = srs();
  const H = h2c(`${VERSION} generator H`, DST);
  const K = h2c(`${VERSION} generator K`, DST);
  const paramsHash = kec(kec(enc.encode(`${VERSION} params`)), encG1(G1.BASE), encG2(G2.BASE), encG2(s.tau2), encG1(H), encG1(K));
  const bbsGens = [h2c(`${VERSION} BBS P1`, BBS_DST)];
  for (let i = 1; i <= MAX_MESSAGES; i++) bbsGens.push(h2c(`${VERSION} BBS H_${i}`, BBS_DST));
  _params = {
    H, K, tau1: s.tau1, tau2: s.tau2, negG2: G2.BASE.negate(),
    paramsHash, fsTag: kec(enc.encode(`${VERSION} Fiat-Shamir`)),
    bbsGens, bbsTag: kec(enc.encode(`${VERSION} BBS presentation`)), batchTag: kec(enc.encode(`${VERSION} pairing batch`)),
  };
  return _params;
}

// ------------------------------------------------------------ evaluation domain and KZG

let _domain = null;
function domain() {
  if (_domain) return _domain;
  const w = bls.fields.Fr.pow(7n, (P - 1n) / BigInt(N));
  const bits = 12;
  const rev = (i) => parseInt(i.toString(2).padStart(bits, "0").split("").reverse().join(""), 2);
  _domain = Array.from({ length: N }, (_, i) => bls.fields.Fr.pow(w, BigInt(rev(i))));
  return _domain;
}

/** Evaluations of f(X) = X * prod(X - a_i) over the blob domain. */
function evalsOf(revoked) {
  return domain().map((d) => revoked.reduce((acc, a) => mod(acc * (d - BigInt(a))), d));
}

const evalsTimes = (evals, a) => evals.map((e, i) => mod(e * (domain()[i] - BigInt(a))));

function commitEvals(evals) {
  return G1.msm(lagrange(), evals.map(mod));
}

function fAt(revoked, x) {
  return revoked.reduce((acc, a) => mod(acc * (BigInt(x) - BigInt(a))), mod(BigInt(x)));
}

/** Witness in evaluation form: q(w_i) = (f(w_i) - y) / (w_i - r); requires r outside the domain. */
function witnessFromEvals(evals, revokedOrY, r) {
  r = mod(BigInt(r));
  const y = typeof revokedOrY === "bigint" ? revokedOrY : fAt(revokedOrY, r);
  const dom = domain();
  const diffs = dom.map((d) => mod(d - r));
  if (diffs.some((v) => v === 0n)) throw new Error("handle in evaluation domain");
  const invs = bls.fields.Fr.invertBatch(diffs);
  const q = evals.map((e, i) => mod((e - y) * invs[i]));
  return { w: G1.msm(lagrange(), q), y };
}

function updateWitness(cOld, r, w, y, a) {
  const d = mod(BigInt(r) - BigInt(a));
  return { w: cOld.add(mul(w, d)), y: mod(y * d) };
}

// ------------------------------------------------------------ S4 prove / verify

function ctxWords(cx) {
  return concat(be(cx.chainId), be(cx.verifier), be(cx.registry));
}

function challenge(cx, C, A, B, D, T1, T2, T3, extra = Buffer.alloc(0)) {
  const pp = params();
  const pre = concat(pp.fsTag, pp.paramsHash, ctxWords(cx), ...[C, A, B, D, T1, T2, T3].map(encG1), hexToBytes(cx.ctx));
  if (pre.length !== 1088) throw new Error("preimage length");
  return mod(toBig(kec(pre, extra)));
}

function firstRound(C, r, w, y, rng, kR) {
  if (mod(y) === 0n || w.is0()) throw new Error("revoked handle or w = O");
  const pp = params();
  r = mod(BigInt(r));
  const rho = randScalar(rng, true);
  const A = mul(w, rho);
  const delta = mod(rho * y);
  const B = mul(C, rho).subtract(mul(G1.BASE, delta)).add(mul(A, r));
  const s = randScalar(rng);
  const D = mul(pp.H, delta).add(mul(pp.K, s));
  const u = inv(delta);
  const t = mod(-u * s);
  const k = Array.from({ length: 6 }, () => randScalar(rng));
  if (kR !== undefined) k[2] = mod(kR);
  const T1 = mul(C, k[0]).subtract(mul(G1.BASE, k[1])).add(mul(A, k[2]));
  const T2 = mul(pp.H, k[1]).add(mul(pp.K, k[3]));
  const T3 = mul(D, k[4]).add(mul(pp.K, k[5]));
  return { A, B, D, T: [T1, T2, T3], x: [rho, delta, r, s, u, t], k };
}

function finish(st, c) {
  return { A: st.A, B: st.B, D: st.D, c, z: st.k.map((k, i) => mod(k + c * st.x[i])) };
}

function encodeProof(pf) {
  return concat(encG1(pf.A), encG1(pf.B), encG1(pf.D), be(pf.c), ...pf.z.map((v) => be(v)));
}

function decodeProof(b) {
  b = Buffer.from(b);
  if (b.length !== 608) throw new Error("proof length");
  const nums = Array.from({ length: 7 }, (_, i) => toBig(b.subarray(384 + 32 * i, 416 + 32 * i)));
  if (nums.some((v) => v >= P)) throw new Error("non-canonical scalar");
  return { A: decG1(b.subarray(0, 128)), B: decG1(b.subarray(128, 256)), D: decG1(b.subarray(256, 384)), c: nums[0], z: nums.slice(1) };
}

function prove(C, r, w, y, cx, rng) {
  const st = firstRound(C, r, w, y, rng);
  return encodeProof(finish(st, challenge(cx, C, st.A, st.B, st.D, ...st.T)));
}

function recomputeT(C, pf) {
  const pp = params();
  const [zr, zd, zrr, zs, zu, zt] = pf.z;
  const mc = mod(-pf.c);
  return [
    G1.msm([C, G1.BASE, pf.A, pf.B].filter(() => true), [zr, mod(-zd), zrr, mc].map(mod)),
    G1.msm([pp.H, pp.K, pf.D], [zd, zs, mc]),
    G1.msm([pf.D, pp.K, pp.H], [zu, zt, mc]),
  ];
}

function pairingIsOne(pairs) {
  const live = pairs.filter(({ g1, g2 }) => !g1.is0() && !g2.is0());
  return Fp12.eql(bls.pairingBatch(live), Fp12.ONE);
}

function verify(C, cx, proofBytes, extra) {
  let pf;
  try {
    pf = decodeProof(proofBytes);
  } catch (e) {
    return { ok: false, reason: `decode: ${e.message}` };
  }
  if (C.is0()) return { ok: false, reason: "C = O" };
  if (pf.A.is0()) return { ok: false, reason: "A = O" };
  const T = recomputeT(C, pf);
  if (challenge(cx, C, pf.A, pf.B, pf.D, ...T, extra) !== pf.c) return { ok: false, reason: "challenge mismatch" };
  const pp = params();
  if (!pairingIsOne([{ g1: pf.A, g2: pp.tau2 }, { g1: pf.B, g2: pp.negG2 }])) return { ok: false, reason: "pairing" };
  return { ok: true, reason: "ok" };
}

function updateCheck(C, a, Cnew, n) {
  a = BigInt(a);
  if (a < 0n || a >= P) return { ok: false, reason: "a out of range" };
  if (Cnew.is0()) return { ok: false, reason: "C' = O" };
  if (n >= CAPACITY) return { ok: false, reason: "registry full" };
  const pp = params();
  const ok = pairingIsOne([{ g1: Cnew.add(mul(C, a)), g2: pp.negG2 }, { g1: C, g2: pp.tau2 }]);
  return { ok, reason: ok ? "ok" : "pairing" };
}

// ------------------------------------------------------------ S5: BBS presentation, joint challenge

function bbsKeygen(rng) {
  const x = randScalar(rng, true);
  return { x, W: mul(G2.BASE, x) };
}

function msgPoint(msgs) {
  const g = params().bbsGens;
  return msgs.reduce((acc, m, i) => acc.add(mul(g[i + 1], BigInt(m))), g[0]);
}

function bbsSign(x, msgs, rng) {
  for (;;) {
    const e = randScalar(rng, true);
    if (mod(x + e) !== 0n) return { A: mul(msgPoint(msgs), inv(x + e)), e };
  }
}

function bbsExtra(L, W, Abar, Bbar, Db, T1b, T2b) {
  return concat(params().bbsTag, be(L), encG2(W), ...[Abar, Bbar, Db, T1b, T2b].map(encG1));
}

function bbsProve(C, r, w, y, msgs, sig, W, cx, rng) {
  const L = msgs.length;
  if (mod(BigInt(msgs[0])) !== mod(BigInt(r))) throw new Error("message 1 must be the handle");
  const g = params().bbsGens;
  const r1 = randScalar(rng, true);
  const r2 = randScalar(rng, true);
  const r3 = inv(r2);
  const Db = mul(msgPoint(msgs), r2);
  const Abar = mul(sig.A, mod(r1 * r2));
  const Bbar = mul(Db, r1).subtract(mul(Abar, sig.e));
  const [et, r1t, r3t] = [randScalar(rng), randScalar(rng), randScalar(rng)];
  const mt = msgs.map(() => randScalar(rng));
  const T1b = mul(Abar, et).add(mul(Db, r1t));
  const T2b = mt.reduce((acc, m, i) => acc.add(mul(g[i + 1], m)), mul(Db, r3t));
  const st = firstRound(C, r, w, y, rng, mt[0]);
  const c = challenge(cx, C, st.A, st.B, st.D, ...st.T, bbsExtra(L, W, Abar, Bbar, Db, T1b, T2b));
  const s4 = finish(st, c);
  const tail = [mod(et + sig.e * c), mod(r1t - r1 * c), mod(r3t - r3 * c), ...msgs.slice(1).map((m, i) => mod(mt[i + 1] + BigInt(m) * c))];
  return concat(encodeProof(s4), encG1(Abar), encG1(Bbar), encG1(Db), ...tail.map((v) => be(v)));
}

const bbsProofLength = (L) => 608 + 384 + 96 + 32 * (L - 1);

function bbsVerify(C, cx, W, L, bytes) {
  bytes = Buffer.from(bytes);
  if (L < 1 || L > MAX_MESSAGES || bytes.length !== bbsProofLength(L)) return { ok: false, reason: "length" };
  let s4;
  let Abar;
  let Bbar;
  let Db;
  try {
    s4 = decodeProof(bytes.subarray(0, 608));
    [Abar, Bbar, Db] = [0, 1, 2].map((i) => decG1(bytes.subarray(608 + 128 * i, 736 + 128 * i)));
  } catch (e) {
    return { ok: false, reason: `decode: ${e.message}` };
  }
  const nums = Array.from({ length: 3 + L - 1 }, (_, i) => toBig(bytes.subarray(992 + 32 * i, 1024 + 32 * i)));
  if (nums.some((v) => v >= P)) return { ok: false, reason: "decode: non-canonical scalar" };
  const [eh, r1h, r3h, ...mh] = nums;
  if (C.is0()) return { ok: false, reason: "C = O" };
  if (s4.A.is0()) return { ok: false, reason: "A = O" };
  if (Abar.is0()) return { ok: false, reason: "Abar = O" };
  const g = params().bbsGens;
  const c = s4.c;
  const T = recomputeT(C, s4);
  const T1b = G1.msm([Bbar, Abar, Db], [c, eh, r1h]);
  const T2b = G1.msm([g[0], Db, g[1], ...g.slice(2, L + 1)], [c, r3h, s4.z[2], ...mh]);
  if (challenge(cx, C, s4.A, s4.B, s4.D, ...T, bbsExtra(L, W, Abar, Bbar, Db, T1b, T2b)) !== c) return { ok: false, reason: "challenge mismatch" };
  const gamma = mod(toBig(kec(params().batchTag, be(c))));
  const pp = params();
  const ok = pairingIsOne([
    { g1: s4.A, g2: pp.tau2 },
    { g1: mul(Abar, gamma), g2: W },
    { g1: s4.B.add(mul(Bbar, gamma)), g2: pp.negG2 },
  ]);
  return ok ? { ok: true, reason: "ok" } : { ok: false, reason: "pairing" };
}

module.exports = {
  P, N, CAPACITY, MAX_MESSAGES, G1, G2, mod, be, toBig, hexToBytes, bytesToHex, encG1, encG2, decG1, decG2,
  seededRng, randScalar, params, srs, lagrange, domain, evalsOf, evalsTimes, commitEvals, fAt, witnessFromEvals,
  updateWitness, challenge, prove, verify, decodeProof, updateCheck, bbsKeygen, bbsSign, bbsProve, bbsVerify, bbsProofLength, msgPoint,
};
