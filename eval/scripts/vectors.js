/**
 * vectors.js — EXP-001 Hardhat step 4 / QC Q5: cross-implementation agreement for S4 and S5.
 *
 * Run on a FRESH Hardhat network: npx hardhat run eval/scripts/vectors.js --network hardhat
 *
 * 1. Deploys S4 and S5 (L = 2, 5, 10) in the order eval/reference/gen_vectors.py assumed and
 *    checks the addresses.
 * 2. Applies the registry-update vectors through `revoke` (accepted ones must succeed and
 *    rejected ones must revert) and checks the final commitment.
 * 3. Runs every proof vector through Solidity (view call: false or revert = reject) and the
 *    independent JS implementation; both must match the Python expectation.
 * 4. Produces fresh proofs with the JS prover and has the Python reference verify them.
 * Output: eval/data/raw/vectors-<network>-<time>.jsonl. Exits non-zero on any disagreement.
 */
const path = require("path");
const fs = require("fs");
const { execFileSync } = require("child_process");
const hre = require("hardhat");
const { ethers } = hre;
const nr = require("../js/nonrev");
const { INPUTS, readJson, RawLog, tryCall, check } = require("./lib/evalUtils");
const { REPO_ROOT } = require("../../scripts/lib/benchUtils");

async function main() {
  const V = readJson(INPUTS, "vectors_s4s5.json");
  const log = new RawLog("vectors", hre.network.name, Number((await ethers.provider.getNetwork()).chainId));
  const S4 = await (await ethers.getContractFactory("NonRevRegistry")).deploy();
  const S5f = await ethers.getContractFactory("NonRevBBSRegistry");
  const s5 = {};
  for (const L of [2, 5, 10]) s5[L] = await S5f.deploy(V.s5.issuer_key, L);
  check((await S4.getAddress()).toLowerCase() === V.addresses.S4, `S4 deployed at ${await S4.getAddress()}, vectors expect ${V.addresses.S4}: run on a fresh network`);
  for (const L of [2, 5, 10]) check((await s5[L].getAddress()).toLowerCase() === V.addresses[L], `S5 L=${L} address mismatch`);
  check((await S4.commitment()) === V.registry.initial, "initial commitment != [tau]_1");

  let failures = 0;
  const record = (row) => {
    if (!row.agree) failures += 1;
    log.add(row);
  };

  // registry updates (applied to all four registries; vectors are checked on S4)
  const jsC = () => nr.decG1(nr.hexToBytes(V.registry.initial));
  let C = jsC();
  let n = 0;
  for (const u of [...V.registry.updates, ...V.registry.rejected_updates]) {
    const sim = await tryCall(() => S4.revoke.staticCall(u.a, u.C_new));
    const sol = !sim.reverted;
    let js;
    try {
      js = nr.updateCheck(C, BigInt(u.a), nr.decG1(nr.hexToBytes(u.C_new)), n).ok;
    } catch {
      js = false;
    }
    record({ suite: "registry", name: u.name, expected: u.expected, solidity: sol, js, revert_reason: sim.reason || null, agree: sol === u.expected && js === u.expected });
    if (u.expected) {
      for (const X of [S4, ...Object.values(s5)]) await (await X.revoke(u.a, u.C_new)).wait();
      C = nr.decG1(nr.hexToBytes(u.C_new));
      n += 1;
    }
  }
  check((await S4.commitment()) === V.registry.final, "final commitment mismatch");

  const cxFor = (addr, ctx) => ({ chainId: BigInt(V.chain_id), verifier: BigInt(addr), registry: BigInt(addr), ctx });
  for (const v of V.s4) {
    const sim = await tryCall(() => S4.checkNonRevocation(v.proof, v.ctx));
    const sol = !sim.reverted && sim.value === true;
    const js = nr.verify(C, cxFor(V.addresses.S4, v.ctx), nr.hexToBytes(v.proof));
    record({ suite: "s4", name: v.name, expected: v.expected, python: v.reason_py, solidity: sol, solidity_revert: sim.reason || null,
      js: js.ok, js_reason: js.reason, agree: sol === v.expected && js.ok === v.expected });
  }
  const W = nr.decG2(nr.hexToBytes(V.s5.issuer_key));
  for (const v of V.s5.vectors) {
    const sim = await tryCall(() => s5[v.L].checkPresentation(v.proof, v.ctx));
    const sol = !sim.reverted && sim.value === true;
    const js = nr.bbsVerify(C, cxFor(V.addresses[v.L], v.ctx), W, v.L, nr.hexToBytes(v.proof));
    record({ suite: "s5", L: v.L, name: v.name, expected: v.expected, python: v.reason_py, solidity: sol, solidity_revert: sim.reason || null,
      js: js.ok, js_reason: js.reason, agree: sol === v.expected && js.ok === v.expected });
  }

  // JS-produced proofs -> Python and Solidity
  const rng = nr.seededRng(99n);
  const revoked = V.registry.revoked.map(BigInt);
  const evals = nr.evalsOf(revoked);
  const items = [];
  const ctx = "0x" + "0a".repeat(32);
  for (let i = 0; i < 2; i++) {
    const r = nr.randScalar(rng, true);
    const { w, y } = nr.witnessFromEvals(evals, revoked, r);
    items.push({ kind: "s4", address: V.addresses.S4, L: 0, ctx, proof: nr.bytesToHex(nr.prove(C, r, w, y, cxFor(V.addresses.S4, ctx), rng)) });
  }
  const { x, W: W2 } = nr.bbsKeygen(rng);
  const s5js = {};
  for (const L of [2, 5, 10]) s5js[L] = await S5f.deploy(nr.bytesToHex(nr.encG2(W2)), L);
  for (const L of [2, 5, 10]) {
    for (const u of V.registry.updates) await (await s5js[L].revoke(u.a, u.C_new)).wait();
    const r = nr.randScalar(rng, true);
    const { w, y } = nr.witnessFromEvals(evals, revoked, r);
    const msgs = [r, ...Array.from({ length: L - 1 }, () => nr.randScalar(rng))];
    const sig = nr.bbsSign(x, msgs, rng);
    const addr = (await s5js[L].getAddress()).toLowerCase();
    items.push({ kind: "s5", address: addr, L, ctx, proof: nr.bytesToHex(nr.bbsProve(C, r, w, y, msgs, sig, W2, cxFor(addr, ctx), rng)) });
  }
  const tmpIn = path.join(REPO_ROOT, "eval", "data", "raw", "_js_proofs.json");
  const tmpOut = path.join(REPO_ROOT, "eval", "data", "raw", "_js_proofs_checked.json");
  fs.writeFileSync(tmpIn, JSON.stringify({ C: V.registry.final, chain_id: V.chain_id, issuer_key: nr.bytesToHex(nr.encG2(W2)), items }));
  execFileSync(path.join(REPO_ROOT, ".venv", "bin", "python"), [path.join(REPO_ROOT, "eval", "reference", "verify_external.py"), tmpIn, tmpOut]);
  const checked = JSON.parse(fs.readFileSync(tmpOut, "utf8")).items;
  fs.unlinkSync(tmpIn);
  fs.unlinkSync(tmpOut);
  for (const it of checked) {
    const X = it.kind === "s4" ? S4 : s5js[it.L];
    const sim = await tryCall(() => (it.kind === "s4" ? X.checkNonRevocation(it.proof, it.ctx) : X.checkPresentation(it.proof, it.ctx)));
    const sol = !sim.reverted && sim.value === true;
    record({ suite: "js_to_python", kind: it.kind, L: it.L, expected: true, python: it.ok_py, python_reason: it.reason_py, solidity: sol, agree: it.ok_py && sol });
  }

  const total = log.rows.length;
  console.log(`${total - failures}/${total} vectors agree across Python, JS and Solidity`);
  console.log(`wrote ${log.close({ failures, total })}`);
  check(failures === 0, `${failures} disagreement(s)`);
}

main().catch((e) => { console.error(e); process.exitCode = 1; });
