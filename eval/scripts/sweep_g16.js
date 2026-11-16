/**
 * sweep_g16.js — EXP-001 E1, E3, E7, Q7, Q11 for S3 (Merkle + Groth16, committed handle) and
 * S6 (Groth16 full presentation, L = 2, 5, 10), both on BN254 with the EIP-196/197 precompiles.
 *
 * Run: npx hardhat run eval/scripts/sweep_g16.js --network hardhat   (needs eval/scripts/build_circuits.js first)
 * Output: eval/data/raw/sweep_g16-*.jsonl
 *
 * S3 uses one circuit per tree depth, depth = ceil(log2(N + 1)). S6 uses a fixed depth-12 tree,
 * because Groth16 verification gas does not depend on the circuit, only on the public inputs.
 * Handles are the S1/S2/S4/S5 handles reduced mod the BN254 scalar order; query handles likewise.
 */
const path = require("path");
const hre = require("hardhat");
const { ethers } = hre;
const g = require("../js/groth16");
const { INPUTS, readJson, RawLog, send, tracePrecompiles, tryCall, runtimeHash, check } = require("./lib/evalUtils");
const { findEvent } = require("../../scripts/lib/benchUtils");
const crypto = require("crypto");

const SIZES = readJson(path.join(__dirname, "..", "config", "sizes.json"));
const HANDLES = readJson(INPUTS, "handles.json").handles;
const GAS = { deploy: 6_000_000, update: 200_000, verify: 800_000 };
const LS = [2, 5, 10];
const depthFor = (n) => Math.ceil(Math.log2(n + 1));
// EIP-1108: ecAdd 150, ecMul 6,000, pairing 45,000 + 34,000 k. Groth16 = n (ecMul + ecAdd) + 4-pair check.
const formula = (nPub) => nPub * 6150 + 45000 + 4 * 34000;

let signer;
let log;
const rand = () => BigInt("0x" + crypto.randomBytes(31).toString("hex"));

async function measured({ sut, L, N, state, kind, rep, contract, tx, nPub, expectedOk = true, extra = {} }) {
  const { receipt, record } = await send(signer, tx, GAS.verify);
  const ok = findEvent(contract, receipt, "Verified").args.ok;
  check(ok === expectedOk, `${sut} L=${L} N=${N} ${kind} rep ${rep}: logged ok=${ok} (tx ${receipt.hash})`);
  const t = await tracePrecompiles(ethers.provider, receipt.hash);
  const row = {
    sut, L: L || null, N, state, kind, rep, ok, expected: "ok=true", ...record,
    precompile_gas_traced: t.precompile_gas, precompile_calls: t.calls, exec_gas_traced: t.exec_gas,
    standard_gas: 21_000 + record.calldata_gas + t.exec_gas, precompile_gas_formula: formula(nPub),
    pairing_backend: "eip196/197 (BN254)", scope: sut === "S3" ? "revocation only" : "full presentation", public_inputs: nPub, ...extra,
  };
  row.floor_binds = row.floor_gas > row.standard_gas;
  check(row.gas_used === Math.max(row.standard_gas, row.floor_gas), `${sut}: gas reconciliation failed (tx ${receipt.hash})`);
  return log.add(row);
}

async function negative({ sut, L, N, name, call, populate, contract }) {
  const sim = await tryCall(call);
  if (sim.reverted) return log.add({ sut, L: L || null, N, kind: "verify_reject", case: name, outcome: "revert", revert_reason: sim.reason, pass: true });
  check(sim.value === false, `${sut} L=${L} N=${N} ${name}: accepted`);
  const { receipt, record } = await send(signer, await populate(), GAS.verify);
  const ok = findEvent(contract, receipt, "Verified").args.ok;
  check(ok === false, `${sut} N=${N} ${name}: logged ok=${ok}`);
  return log.add({ sut, L: L || null, N, kind: "verify_reject", case: name, outcome: "ok=false", ok, pass: true, ...record });
}

async function unprovable({ sut, L, N, name, attempt }) {
  let produced = false;
  let reason = "";
  try {
    await attempt();
    produced = true;
  } catch (e) {
    reason = (e.message || String(e)).split("\n")[0].slice(0, 160);
  }
  check(!produced, `${sut} N=${N} ${name}: a proof was produced for an unsatisfiable statement`);
  return log.add({ sut, L: L || null, N, kind: "verify_reject", case: name, outcome: "unprovable", revert_reason: reason, pass: true });
}

const tamperA = (cd) => ({ ...cd, a: [cd.a[0], ((BigInt(cd.a[1]) + 1n)).toString()] });

// ------------------------------------------------------------------ S3

async function s3() {
  const Reg = await ethers.getContractFactory("MerkleGroth16Registry");
  for (const N of SIZES.hardhat_sizes) {
    const d = depthFor(N);
    const name = `s3_d${d}`;
    const V = await ethers.getContractFactory(`Groth16Verifier_${name}`);
    const { receipt: vr } = await send(signer, await V.getDeployTransaction(), GAS.deploy);
    const tree = g.buildTree(HANDLES.slice(0, N), d);
    const { receipt } = await send(signer, await Reg.getDeployTransaction(vr.contractAddress, tree.root), GAS.deploy);
    const reg = Reg.attach(receipt.contractAddress);
    log.add({ sut: "S3", N, kind: "deploy", address: receipt.contractAddress, verifier: vr.contractAddress, circuit: name,
      runtime_sha256: await runtimeHash(ethers.provider, receipt.contractAddress), verifier_runtime_sha256: await runtimeHash(ethers.provider, vr.contractAddress) });
    const queries = readJson(INPUTS, `s2_N${N}.json`).valid.map((v) => v.z);
    for (const [rep, z] of queries.entries()) {
      const salt = rand();
      const ctx = rand();
      const p = await g.proveS3(name, tree, z, salt, ctx);
      check(await g.verifyOffchain(name, p.publicSignals, p.proof), "S3 off-chain verify");
      const cd = p.calldata;
      await measured({ sut: "S3", N, state: "seeded", kind: "verify_accept", rep, contract: reg, nPub: 3,
        tx: await reg.verifyNonRevocation.populateTransaction(cd.a, cd.b, cd.c, p.cm, ctx), extra: { proof_bytes: 256, tree_depth: d } });
      if (rep === 0) {
        await measured({ sut: "S3", N, state: "seeded", kind: "determinism_rerun", rep: 0, contract: reg, nPub: 3,
          tx: await reg.verifyNonRevocation.populateTransaction(cd.a, cd.b, cd.c, p.cm, ctx) });
        const cases = [
          ["tampered_proof", [tamperA(cd), p.cm, ctx]],
          ["wrong_commitment", [cd, p.cm + 1n, ctx]],
          ["wrong_ctx", [cd, p.cm, ctx + 1n]],
          ["noncanonical_public_input", [cd, p.cm + g.PBN, ctx]],
        ];
        for (const [cname, [c2, cm, cx]] of cases) {
          await negative({ sut: "S3", N, name: cname, contract: reg, call: () => reg.checkNonRevocation(c2.a, c2.b, c2.c, cm, cx),
            populate: () => reg.verifyNonRevocation.populateTransaction(c2.a, c2.b, c2.c, cm, cx) });
        }
        const rv = HANDLES[Math.floor(N / 2)];
        await unprovable({ sut: "S3", N, name: "revoked_handle_honest", attempt: () => g.proveS3(name, tree, rv, 1n, 1n) });
        // cheating witness: the revoked handle placed in a neighbouring gap that does not contain it
        const gap = g.gapAt(tree, 0);
        const cheat = { root: tree.root.toString(), cm: g.H([g.toBn(rv), 1n]).toString(), ctx: "1", h: g.toBn(rv).toString(), salt: "1", ...gap };
        await unprovable({ sut: "S3", N, name: "revoked_handle_wrong_gap", attempt: () => g.proveRaw(name, cheat) });
      }
    }
    // stale root: proof for R_N after one more revocation
    const salt = rand();
    const ctx = rand();
    const p = await g.proveS3(name, tree, queries[queries.length - 1], salt, ctx);
    const nextTree = g.buildTree(HANDLES.slice(0, N + 1), Math.max(d, depthFor(N + 1)));
    await send(signer, await reg.updateRoot.populateTransaction(nextTree.root), GAS.update);
    await negative({ sut: "S3", N, name: "stale_root", contract: reg, call: () => reg.checkNonRevocation(p.calldata.a, p.calldata.b, p.calldata.c, p.cm, ctx),
      populate: () => reg.verifyNonRevocation.populateTransaction(p.calldata.a, p.calldata.b, p.calldata.c, p.cm, ctx) });
    // E3: root updates
    const t1 = g.buildTree(HANDLES.slice(0, N + 1), d < depthFor(N + 1) ? depthFor(N + 1) : d);
    const t2 = g.buildTree(HANDLES.slice(0, N + 2), d < depthFor(N + 2) ? depthFor(N + 2) : d);
    for (let rep = 0; rep < SIZES.update_repetitions; rep++) {
      await send(signer, await reg.updateRoot.populateTransaction(tree.root), GAS.update);
      for (const [kind, t] of [["update_first", t1], ["update_later", t2]]) {
        const { record } = await send(signer, await reg.updateRoot.populateTransaction(t.root), GAS.update);
        log.add({ sut: "S3", N, kind, rep, state: "seeded", scope: "revocation only", ...record });
      }
    }
    // Q11 real path (N in real_path_sizes): fresh registry, one root update per revocation
    if (SIZES.real_path_sizes.includes(N)) {
      const empty = g.buildTree([], d);
      const { receipt: rr } = await send(signer, await Reg.getDeployTransaction(vr.contractAddress, empty.root), GAS.deploy);
      const real = Reg.attach(rr.contractAddress);
      for (let i = 1; i <= N; i++) await send(signer, await real.updateRoot.populateTransaction(g.buildTree(HANDLES.slice(0, i), d).root), GAS.update);
      const equal = (await real.root()) === tree.root;
      log.add({ sut: "S3", N, kind: "q11_cross_check", real_path_updates: N, equal });
      check(equal, `Q11 S3 N=${N}`);
      for (const [rep, z] of queries.entries()) {
        const ctx2 = rand();
        const q = await g.proveS3(name, tree, z, rand(), ctx2);
        await measured({ sut: "S3", N, state: "real", kind: "verify_accept", rep, contract: real, nPub: 3,
          tx: await real.verifyNonRevocation.populateTransaction(q.calldata.a, q.calldata.b, q.calldata.c, q.cm, ctx2), extra: { proof_bytes: 256, tree_depth: d } });
      }
    }
    console.log(`S3 N=${N} (depth ${d}): done`);
  }
}

// ------------------------------------------------------------------ S6

async function s6() {
  const Reg = await ethers.getContractFactory("Groth16PresentationRegistry");
  const issuer = g.issuerKeygen(crypto.randomBytes(32));
  const other = g.issuerKeygen(crypto.randomBytes(32));
  const depth = 12;
  for (const L of LS) {
    const name = `s6_L${L}`;
    const V = await ethers.getContractFactory(`Groth16Verifier_${name}`);
    const { receipt: vr } = await send(signer, await V.getDeployTransaction(), GAS.deploy);
    const first = g.buildTree(HANDLES.slice(0, SIZES.hardhat_sizes[0]), depth);
    const { receipt } = await send(signer, await Reg.getDeployTransaction(vr.contractAddress, issuer.Ax, issuer.Ay, first.root), GAS.deploy);
    const reg = Reg.attach(receipt.contractAddress);
    const { receipt: or } = await send(signer, await Reg.getDeployTransaction(vr.contractAddress, other.Ax, other.Ay, first.root), GAS.deploy);
    const otherReg = Reg.attach(or.contractAddress);
    log.add({ sut: "S6", L, kind: "deploy", address: receipt.contractAddress, verifier: vr.contractAddress, circuit: name,
      runtime_sha256: await runtimeHash(ethers.provider, receipt.contractAddress), verifier_runtime_sha256: await runtimeHash(ethers.provider, vr.contractAddress) });
    for (const N of SIZES.hardhat_sizes) {
      const tree = g.buildTree(HANDLES.slice(0, N), depth);
      await send(signer, await reg.updateRoot.populateTransaction(tree.root), GAS.update);
      await send(signer, await otherReg.updateRoot.populateTransaction(tree.root), GAS.update);
      const queries = readJson(INPUTS, `s2_N${N}.json`).valid.map((v) => v.z);
      for (const [rep, z] of queries.entries()) {
        const msgs = [g.toBn(z), ...Array.from({ length: L - 1 }, rand)];
        const sig = g.signCredential(issuer, msgs);
        const ctx = rand();
        const p = await g.proveS6(name, tree, issuer, msgs, sig, ctx);
        check(await g.verifyOffchain(name, p.publicSignals, p.proof), "S6 off-chain verify");
        const cd = p.calldata;
        await measured({ sut: "S6", L, N, state: "seeded", kind: "verify_accept", rep, contract: reg, nPub: 4,
          tx: await reg.verifyPresentation.populateTransaction(cd.a, cd.b, cd.c, ctx), extra: { proof_bytes: 256, tree_depth: depth } });
        if (rep === 0) {
          await measured({ sut: "S6", L, N, state: "seeded", kind: "determinism_rerun", rep: 0, contract: reg, nPub: 4,
            tx: await reg.verifyPresentation.populateTransaction(cd.a, cd.b, cd.c, ctx) });
          for (const [cname, X, c2, cx] of [["tampered_proof", reg, tamperA(cd), ctx], ["wrong_ctx", reg, cd, ctx + 1n], ["other_issuer_registry", otherReg, cd, ctx]]) {
            await negative({ sut: "S6", L, N, name: cname, contract: X, call: () => X.checkPresentation(c2.a, c2.b, c2.c, cx),
              populate: () => X.verifyPresentation.populateTransaction(c2.a, c2.b, c2.c, cx) });
          }
          const forged = g.signCredential(other, msgs);
          await unprovable({ sut: "S6", L, N, name: "credential_from_other_issuer", attempt: () => g.proveS6(name, tree, issuer, msgs, forged, ctx) });
          const rv = g.toBn(HANDLES[Math.floor(N / 2)]);
          const rmsgs = [rv, ...msgs.slice(1)];
          await unprovable({ sut: "S6", L, N, name: "revoked_handle_honest", attempt: () => g.proveS6(name, tree, issuer, rmsgs, g.signCredential(issuer, rmsgs), ctx) });
        }
      }
      if (L === 2) {
        // update targets: one level deeper when N + 2 handles no longer fit depth 12 (only the root value matters for gas)
        const t1 = g.buildTree(HANDLES.slice(0, N + 1), Math.max(depth, depthFor(N + 1)));
        const t2 = g.buildTree(HANDLES.slice(0, N + 2), Math.max(depth, depthFor(N + 2)));
        const z = queries[queries.length - 1];
        const msgs = [g.toBn(z), rand()];
        const ctx = rand();
        const p = await g.proveS6(name, tree, issuer, msgs, g.signCredential(issuer, msgs), ctx);
        await send(signer, await reg.updateRoot.populateTransaction(t1.root), GAS.update);
        await negative({ sut: "S6", L, N, name: "stale_root", contract: reg, call: () => reg.checkPresentation(p.calldata.a, p.calldata.b, p.calldata.c, ctx),
          populate: () => reg.verifyPresentation.populateTransaction(p.calldata.a, p.calldata.b, p.calldata.c, ctx) });
        for (let rep = 0; rep < SIZES.update_repetitions; rep++) {
          await send(signer, await reg.updateRoot.populateTransaction(tree.root), GAS.update);
          for (const [kind, t] of [["update_first", t1], ["update_later", t2]]) {
            const { record } = await send(signer, await reg.updateRoot.populateTransaction(t.root), GAS.update);
            log.add({ sut: "S6", L, N, kind, rep, state: "seeded", scope: "full presentation", ...record });
          }
        }
      }
      console.log(`S6 L=${L} N=${N}: done`);
    }
  }
}

async function main() {
  await g.init();
  [signer] = await ethers.getSigners();
  log = new RawLog("sweep_g16", hre.network.name, Number((await ethers.provider.getNetwork()).chainId));
  try {
    await s3();
    await s6();
  } finally {
    console.log(`wrote ${log.close({ sizes: SIZES.hardhat_sizes })}`);
    await g.shutdown();
  }
}

main().then(() => process.exit(process.exitCode || 0)).catch((e) => { console.error(e); process.exit(1); });
