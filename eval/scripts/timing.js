/**
 * timing.js — EXP-001 off-chain timing, laptop JS (Node): E5 prover time (M7), E6 holder update (M8),
 * M9 registry off-chain update. 30 measured runs after 2 warm-ups per cell (QC Q13).
 *
 * Run: node eval/scripts/timing.js        (after build_circuits.js and the input generators; ~15 min)
 * Output: eval/data/raw/timing-js-<time>.jsonl (one line per sample, header with hardware)
 * Run on an idle machine. Native timings: eval/reference/timing_native.py.
 */
const fs = require("fs");
const os = require("os");
const path = require("path");
const { performance } = require("perf_hooks");
const { ethers } = require("ethers");
const nr = require("../js/nonrev");
const g = require("../js/groth16");
const { buildRevocationTree, getNonRevocationProof } = require("../../scripts/merkleHelper");
const { gitCommit } = require("../../scripts/lib/benchUtils");

const REPO = path.join(__dirname, "..", "..");
const INPUTS = path.join(REPO, "eval", "data", "inputs");
const read = (f) => JSON.parse(fs.readFileSync(path.join(INPUTS, f), "utf8"));
const SIZES = JSON.parse(fs.readFileSync(path.join(REPO, "eval", "config", "sizes.json"), "utf8"));
const HANDLES = read("handles.json").handles;
const RUNS = 30;
const WARM = 2;
const depthFor = (n) => Math.ceil(Math.log2(n + 1));

const rows = [];
const header = {
  type: "run", script: "timing", platform: "laptop JS (Node)", node: process.version, cpu: os.cpus()[0].model, cores: os.cpus().length,
  ram_gb: Math.round(os.totalmem() / 2 ** 30), os: `${os.type()} ${os.release()}`, commit: gitCommit(), started_utc: new Date().toISOString(),
  libraries: Object.fromEntries(["@noble/curves", "snarkjs", "circomlibjs"].map((p) => [p, JSON.parse(fs.readFileSync(path.join(REPO, "node_modules", p, "package.json"), "utf8")).version])),
  runs: RUNS, warmups: WARM, min_sample_ms: 20, method: "batched samples (operation repeated until a sample lasts >= 20 ms)",
};

/**
 * One cell: 2 warm-ups, then 30 samples. Each sample repeats the operation `reps` times so that it
 * lasts at least MIN_SAMPLE_MS (calibrated from the warm-ups); the recorded value is per operation.
 * Batching keeps timer resolution and scheduler noise out of sub-millisecond operations.
 */
const MIN_SAMPLE_MS = 20;
async function cell(meta, fn) {
  let warm = Infinity;
  for (let i = 0; i < WARM; i++) {
    const t = performance.now();
    await fn(i);
    warm = Math.min(warm, performance.now() - t);
  }
  const reps = Math.max(1, Math.ceil(MIN_SAMPLE_MS / Math.max(warm, 1e-3)));
  for (let i = 0; i < RUNS; i++) {
    const t = performance.now();
    for (let k = 0; k < reps; k++) await fn(WARM + i);
    rows.push({ ...meta, run: i, reps_per_sample: reps, ms: (performance.now() - t) / reps });
  }
  const v = rows.filter((r) => Object.entries(meta).every(([k, x]) => r[k] === x)).map((r) => r.ms).sort((a, b) => a - b);
  console.log(`${JSON.stringify(meta)}: median ${v[Math.floor(v.length / 2)].toFixed(3)} ms (x${reps} per sample)`);
}

async function main() {
  await g.init();
  const rng = nr.seededRng(77n);
  const cx = { chainId: 31337n, verifier: 0x1234n, registry: 0x1234n, ctx: "0x" + "07".repeat(32) };

  // ---------------- E5 prover time (M7): from a ready witness and credential
  const s4in = read("s4_N1024.json");
  const C = nr.decG1(nr.hexToBytes(s4in.C));
  const H0 = s4in.holders[0];
  const h = { r: BigInt(H0.r), w: nr.decG1(nr.hexToBytes(H0.w)), y: BigInt(H0.y) };
  await cell({ metric: "M7_prover", sut: "S4", N: 1024, L: null }, () => nr.prove(C, h.r, h.w, h.y, cx, rng));
  const { x, W } = nr.bbsKeygen(rng);
  for (const L of [2, 5, 10]) {
    const msgs = [h.r, ...Array.from({ length: L - 1 }, () => nr.randScalar(rng))];
    const sig = nr.bbsSign(x, msgs, rng);
    await cell({ metric: "M7_prover", sut: "S5", N: 1024, L }, () => nr.bbsProve(C, h.r, h.w, h.y, msgs, sig, W, cx, rng));
  }
  for (const N of SIZES.hardhat_sizes) {
    const d = depthFor(N);
    const tree = g.buildTree(HANDLES.slice(0, N), d);
    const z = read(`s2_N${N}.json`).valid[0].z;
    await cell({ metric: "M7_prover", sut: "S3", N, L: null, depth: d }, () => g.proveS3(`s3_d${d}`, tree, z, 12345n, 7n));
  }
  const issuer = g.issuerKeygen(Buffer.alloc(32, 3));
  const tree12 = g.buildTree(HANDLES.slice(0, 1024), 12);
  const z0 = g.toBn(read("s2_N1024.json").valid[0].z);
  for (const L of [2, 5, 10]) {
    const msgs = [z0, ...Array.from({ length: L - 1 }, (_, i) => BigInt(i + 11))];
    const sig = g.signCredential(issuer, msgs);
    await cell({ metric: "M7_prover", sut: "S6", N: 1024, L, depth: 12 }, () => g.proveS6(`s6_L${L}`, tree12, issuer, msgs, sig, 7n));
  }

  // ---------------- E6 holder update (M8) and M9 registry update, at each N
  for (const N of SIZES.hardhat_sizes) {
    const revoked = HANDLES.slice(0, N).map(BigInt);
    const next = BigInt(HANDLES[N]);
    const z = BigInt(read(`s2_N${N}.json`).valid[0].z);
    // S1: the holder rebuilds the keccak tree from the revocation list and takes its path (no incremental form)
    await cell({ metric: "M8_holder_update", sut: "S1", N, L: null, mode: "after_one_revocation" },
      () => getNonRevocationProof(buildRevocationTree([...revoked, next]), z));
    await cell({ metric: "M9_registry_update", sut: "S1", N, L: null }, () => buildRevocationTree([...revoked, next]).root);
    // S3: Poseidon tree rebuild and path
    const d = depthFor(N + 1);
    await cell({ metric: "M8_holder_update", sut: "S3", N, L: null, mode: "after_one_revocation" },
      () => g.gapProof(g.buildTree([...HANDLES.slice(0, N), HANDLES[N]], d), z));
    await cell({ metric: "M9_registry_update", sut: "S3", N, L: null }, () => g.buildTree([...HANDLES.slice(0, N), HANDLES[N]], d).root);
    // S4: O(1) witness update vs full recompute from the list (evaluations over the domain + 4096-point MSM)
    const inp = read(`s4_N${N}.json`);
    const Cn = nr.decG1(nr.hexToBytes(inp.C));
    const hh = inp.holders[0];
    const w = nr.decG1(nr.hexToBytes(hh.w));
    await cell({ metric: "M8_holder_update", sut: "S4", N, L: null, mode: "after_one_revocation" }, () => nr.updateWitness(Cn, BigInt(hh.r), w, BigInt(hh.y), next));
    await cell({ metric: "M8_holder_update", sut: "S4", N, L: null, mode: "full_recompute" }, () => {
      const ev = nr.evalsOf(revoked);
      return nr.witnessFromEvals(ev, revoked, BigInt(hh.r));
    });
    // S2/S4 registry: new commitment after one revocation, from the maintained evaluations (pointwise update + MSM)
    const ev = nr.evalsOf(revoked);
    await cell({ metric: "M9_registry_update", sut: "S4", N, L: null }, () => nr.commitEvals(nr.evalsTimes(ev, next)));
  }
  header.finished_utc = new Date().toISOString();
  const out = path.join(REPO, "eval", "data", "raw", `timing-js-${new Date().toISOString().replace(/[:.]/g, "-")}.jsonl`);
  fs.writeFileSync(out, [JSON.stringify(header), ...rows.map((r) => JSON.stringify(r))].join("\n") + "\n");
  console.log(`wrote ${out}`);
  await g.shutdown();
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
