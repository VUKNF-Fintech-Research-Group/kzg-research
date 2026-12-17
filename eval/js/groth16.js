/**
 * groth16.js — off-chain side of S3 (Merkle + Groth16) and S6 (Groth16 full presentation).
 *
 * Handles live in the BN254 scalar field. The S1/S2/S4/S5 handles (BLS12-381 scalars) are mapped
 * to it by reduction mod p_bn, so every design sees the same revocation sequence.
 * Tree: fixed depth, leaves = Poseidon(lo, hi) over consecutive bounds of [0, sorted handles, p - 1],
 * padded with 0. Path direction = bit i of the leaf index (0: current node is the left child).
 */
const path = require("path");
const fs = require("fs");
const snarkjs = require("snarkjs");
const { buildPoseidon, buildEddsa } = require("circomlibjs");

const REPO = path.join(__dirname, "..", "..");
const BUILD = path.join(REPO, "eval", "circuits", "build");
const PBN = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

let poseidon;
let eddsa;
async function init() {
  if (!poseidon) {
    poseidon = await buildPoseidon();
    eddsa = await buildEddsa();
  }
}
const F = () => poseidon.F;
const H = (xs) => F().toObject(poseidon(xs.map((x) => BigInt(x))));

const toBn = (h) => {
  const v = BigInt(h) % PBN;
  if (v === 0n || v === PBN - 1n) throw new Error("handle maps to a sentinel");
  return v;
};

/** Sorted gap tree of the given depth. levels[0] = leaves (2^depth), levels[depth] = [root]. */
function buildTree(handles, depth) {
  const sorted = [...new Set(handles.map(toBn))].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (sorted.length !== handles.length) throw new Error("duplicate handle after reduction");
  const bounds = [0n, ...sorted, PBN - 1n];
  const size = 2 ** depth;
  if (bounds.length - 1 > size) throw new Error(`${bounds.length - 1} gaps do not fit depth ${depth}`);
  const leaves = [];
  for (let i = 0; i + 1 < bounds.length; i++) leaves.push(H([bounds[i], bounds[i + 1]]));
  while (leaves.length < size) leaves.push(0n);
  const levels = [leaves];
  for (let d = 0; d < depth; d++) {
    const prev = levels[d];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) next.push(H([prev[i], prev[i + 1]]));
    levels.push(next);
  }
  return { depth, bounds, levels, root: levels[depth][0] };
}

function gapProof(tree, h) {
  h = toBn(h);
  const { bounds } = tree;
  let i = 0;
  while (i + 1 < bounds.length && !(bounds[i] < h && h < bounds[i + 1])) i++;
  if (i + 1 >= bounds.length) throw new Error("handle is revoked: no gap contains it");
  const pathElements = [];
  const pathIndices = [];
  let idx = i;
  for (let d = 0; d < tree.depth; d++) {
    pathElements.push(tree.levels[d][idx ^ 1].toString());
    pathIndices.push((idx & 1).toString());
    idx >>= 1;
  }
  return { lo: bounds[i].toString(), hi: bounds[i + 1].toString(), pathElements, pathIndices, leafIndex: i };
}

/** Same as gapProof but for a gap that does NOT contain h (used to build cheating witnesses). */
function gapAt(tree, i) {
  const pathElements = [];
  const pathIndices = [];
  let idx = i;
  for (let d = 0; d < tree.depth; d++) {
    pathElements.push(tree.levels[d][idx ^ 1].toString());
    pathIndices.push((idx & 1).toString());
    idx >>= 1;
  }
  return { lo: tree.bounds[i].toString(), hi: tree.bounds[i + 1].toString(), pathElements, pathIndices };
}

function artifacts(name) {
  return {
    wasm: path.join(BUILD, `${name}_js`, `${name}.wasm`),
    zkey: path.join(BUILD, `${name}.zkey`),
    vkey: JSON.parse(fs.readFileSync(path.join(BUILD, `${name}.vkey.json`), "utf8")),
  };
}

function toCalldata(proof) {
  return {
    a: [proof.pi_a[0], proof.pi_a[1]],
    b: [[proof.pi_b[0][1], proof.pi_b[0][0]], [proof.pi_b[1][1], proof.pi_b[1][0]]],
    c: [proof.pi_c[0], proof.pi_c[1]],
  };
}

/** S3: proof that the handle behind cm = Poseidon(h, salt) is not revoked. */
async function proveS3(name, tree, h, salt, ctx) {
  const g = gapProof(tree, h);
  const cm = H([toBn(h), salt]);
  const input = { root: tree.root.toString(), cm: cm.toString(), ctx: ctx.toString(), h: toBn(h).toString(), salt: salt.toString(),
    lo: g.lo, hi: g.hi, pathElements: g.pathElements, pathIndices: g.pathIndices };
  const { wasm, zkey } = artifacts(name);
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, wasm, zkey);
  return { proof, publicSignals, cm, calldata: toCalldata(proof), input };
}

/** Raw prove from an explicit witness (negative tests). Throws if the witness does not satisfy the circuit. */
async function proveRaw(name, input) {
  const { wasm, zkey } = artifacts(name);
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, wasm, zkey);
  return { proof, publicSignals, calldata: toCalldata(proof) };
}

function issuerKeygen(seedBytes) {
  const prv = Buffer.from(seedBytes);
  const pub = eddsa.prv2pub(prv);
  return { prv, Ax: F().toObject(pub[0]), Ay: F().toObject(pub[1]) };
}

function signCredential(issuer, msgs) {
  const m = F().e(H(msgs.map(BigInt)));
  const sig = eddsa.signPoseidon(issuer.prv, m);
  return { R8x: F().toObject(sig.R8[0]), R8y: F().toObject(sig.R8[1]), S: sig.S };
}

/** S6: full presentation of a credential (m_1 = handle) signed by `issuer`. */
async function proveS6(name, tree, issuer, msgs, sig, ctx) {
  const g = gapProof(tree, msgs[0]);
  const input = { root: tree.root.toString(), Ax: issuer.Ax.toString(), Ay: issuer.Ay.toString(), ctx: ctx.toString(),
    m: msgs.map((v) => BigInt(v).toString()), R8x: sig.R8x.toString(), R8y: sig.R8y.toString(), S: sig.S.toString(),
    lo: g.lo, hi: g.hi, pathElements: g.pathElements, pathIndices: g.pathIndices };
  const { wasm, zkey } = artifacts(name);
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, wasm, zkey);
  return { proof, publicSignals, calldata: toCalldata(proof), input };
}

async function verifyOffchain(name, publicSignals, proof) {
  return snarkjs.groth16.verify(artifacts(name).vkey, publicSignals, proof);
}

async function shutdown() {
  if (globalThis.curve_bn128) await globalThis.curve_bn128.terminate();
}

module.exports = {
  PBN, init, H, toBn, buildTree, gapProof, gapAt, proveS3, proveS6, proveRaw, issuerKeygen, signCredential,
  verifyOffchain, toCalldata, artifacts, shutdown,
};
