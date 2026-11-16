/**
 * sweep_s4s5.js — EXP-001 E1, E3, E4, E7, Q7, Q11 for S4 (accumulator proof) and S5 (S4 + BBS, L = 2, 5, 10).
 *
 * Run: npx hardhat run eval/scripts/sweep_s4s5.js --network hardhat      (~10 minutes)
 * Inputs: eval/data/inputs/s4_*.json (eval/reference/gen_inputs_zk.py). Output: eval/data/raw/sweep_s4s5-*.jsonl
 *
 * Proofs are produced by the JS prover (eval/js/nonrev.js) for the deployed address, a fresh
 * proof per repetition. Seeded states use the test-only *Bench contracts; real-path states use the
 * production contracts and go through `revoke` (UpdateCheck) one revocation at a time, up to the
 * capacity of 4,094, after which one more revocation must revert (E4).
 */
const path = require("path");
const hre = require("hardhat");
const { ethers } = hre;
const nr = require("../js/nonrev");
const { INPUTS, readJson, RawLog, send, tracePrecompiles, tryCall, assertNoMocks, runtimeHash, check } = require("./lib/evalUtils");
const { findEvent } = require("../../scripts/lib/benchUtils");

const SIZES = readJson(path.join(__dirname, "..", "config", "sizes.json"));
const PATH = readJson(INPUTS, "s4_path.json");
const GAS = { deploy: 6_000_000, update: 400_000, verify: 1_000_000 };
const LS = [2, 5, 10];

const DISC = [0, 1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698];
const msm = (k) => Math.floor((k * 12000 * DISC[k]) / 1000);
const pairingGas = (k) => 32600 * k + 37700;
const FORMULA = { S4: msm(4) + 2 * msm(3) + pairingGas(2) };
for (const L of LS) FORMULA[`S5_L${L}`] = msm(4) + 2 * msm(3) + msm(3) + msm(L + 2) + msm(1) + msm(2) + pairingGas(3);

let signer;
let log;
let chainId;
const rng = nr.seededRng(BigInt(SIZES.seed) + 5n);
const ctxOf = () => nr.bytesToHex(nr.be(nr.randScalar(rng)));
const cxFor = (addr, ctx) => ({ chainId: BigInt(chainId), verifier: BigInt(addr), registry: BigInt(addr), ctx });

async function measured({ sut, L, N, state, kind, rep, contract, tx, expectedOk = true, extra = {} }) {
  const { receipt, record } = await send(signer, tx, GAS.verify);
  const ok = findEvent(contract, receipt, "Verified").args.ok;
  check(ok === expectedOk, `${sut} L=${L} N=${N} ${kind} rep ${rep}: expected ok=${expectedOk}, logged ${ok} (tx ${receipt.hash})`);
  const t = await tracePrecompiles(ethers.provider, receipt.hash);
  const row = {
    sut, L: L || null, N, state, kind, rep, ok, expected: expectedOk ? "ok=true" : "ok=false", ...record,
    precompile_gas_traced: t.precompile_gas, precompile_calls: t.calls, exec_gas_traced: t.exec_gas,
    standard_gas: 21_000 + record.calldata_gas + t.exec_gas, precompile_gas_formula: FORMULA[L ? `S5_L${L}` : "S4"], implementation: sut.endsWith("-plain") ? "plain Solidity" : "scratch buffer (assembly)",
    pairing_backend: "eip2537", scope: sut.startsWith("S4") ? "revocation only" : "full presentation", ...extra,
  };
  row.floor_binds = row.floor_gas > row.standard_gas;
  check(row.gas_used === Math.max(row.standard_gas, row.floor_gas), `${sut} N=${N}: gas reconciliation failed (tx ${receipt.hash})`);
  return log.add(row);
}

async function negative({ sut, L, N, name, call, populate, contract }) {
  const sim = await tryCall(call);
  if (sim.reverted) return log.add({ sut, L: L || null, N, kind: "verify_reject", case: name, outcome: "revert", revert_reason: sim.reason, pass: true });
  check(sim.value === false, `${sut} L=${L} N=${N} ${name}: accepted`);
  const { receipt, record } = await send(signer, await populate(), GAS.verify);
  const ok = findEvent(contract, receipt, "Verified").args.ok;
  check(ok === false, `${sut} L=${L} N=${N} ${name}: logged ok=${ok}`);
  return log.add({ sut, L: L || null, N, kind: "verify_reject", case: name, outcome: "ok=false", ok, pass: true, ...record });
}

const flip = (hex, byteFromEnd) => {
  const b = Buffer.from(hex.slice(2), "hex");
  b[b.length - 1 - byteFromEnd] ^= 1;
  return "0x" + b.toString("hex");
};
const flipAt = (hex, off) => {
  const b = Buffer.from(hex.slice(2), "hex");
  b[off] ^= 1;
  return "0x" + b.toString("hex");
};

function holderState(inp) {
  return inp.holders.map((h) => ({ r: BigInt(h.r), w: nr.decG1(nr.hexToBytes(h.w)), y: BigInt(h.y) }));
}

// ------------------------------------------------------------------ S4

async function s4(variant = "") {
  const SUT = variant ? `S4-${variant}` : "S4";
  const Bench = await ethers.getContractFactory(variant ? "NonRevRegistryPlainBench" : "NonRevRegistryBench");
  const { receipt } = await send(signer, await Bench.getDeployTransaction(), GAS.deploy);
  const bench = Bench.attach(receipt.contractAddress);
  const addr = receipt.contractAddress;
  log.add({ sut: SUT, kind: "deploy", address: addr, runtime_sha256: await runtimeHash(ethers.provider, addr), contract: variant ? "NonRevRegistryPlainBench" : "NonRevRegistryBench" });

  for (const N of SIZES.hardhat_sizes) {
    const inp = readJson(INPUTS, `s4_N${N}.json`);
    const C = nr.decG1(nr.hexToBytes(inp.C));
    await send(signer, await bench.seed.populateTransaction(inp.C, N), GAS.update);
    const holders = holderState(inp);
    for (const [rep, h] of holders.entries()) {
      const ctx = ctxOf();
      const proof = nr.bytesToHex(nr.prove(C, h.r, h.w, h.y, cxFor(addr, ctx), rng));
      await measured({ sut: SUT, N, state: "seeded", kind: "verify_accept", rep, contract: bench,
        tx: await bench.verifyNonRevocation.populateTransaction(proof, ctx), extra: { proof_bytes: 608, calldata_payload_bytes: 640 } });
      if (rep === 0) {
        await measured({ sut: SUT, N, state: "seeded", kind: "determinism_rerun", rep: 0, contract: bench,
          tx: await bench.verifyNonRevocation.populateTransaction(proof, ctx) });
        // negatives built on this honest proof
        const cases = [
          ["tampered_A", flipAt(proof, 127)], ["tampered_B", flipAt(proof, 255)], ["tampered_D", flipAt(proof, 383)],
          ["tampered_c", flipAt(proof, 415)], ["tampered_z_r", flipAt(proof, 511)], ["tampered_z_t", flip(proof, 0)],
          ["identity_A", "0x" + "00".repeat(128) + proof.slice(2 + 256)],
          ["noncanonical_z_rho", "0x" + proof.slice(2, 2 + 832) + nr.be(nr.toBig(nr.hexToBytes(proof).subarray(416, 448)) + nr.P).toString("hex") + proof.slice(2 + 896)],
        ];
        for (const [name, pf] of cases) {
          await negative({ sut: SUT, N, name, contract: bench, call: () => bench.checkNonRevocation(pf, ctx),
            populate: () => bench.verifyNonRevocation.populateTransaction(pf, ctx) });
        }
        const otherCtx = ctxOf();
        await negative({ sut: SUT, N, name: "wrong_ctx", contract: bench, call: () => bench.checkNonRevocation(proof, otherCtx),
          populate: () => bench.verifyNonRevocation.populateTransaction(proof, otherCtx) });
        const wrongAddr = nr.bytesToHex(nr.prove(C, h.r, h.w, h.y, cxFor("0x000000000000000000000000000000000000dEaD", ctx), rng));
        await negative({ sut: SUT, N, name: "wrong_registry", contract: bench, call: () => bench.checkNonRevocation(wrongAddr, ctx),
          populate: () => bench.verifyNonRevocation.populateTransaction(wrongAddr, ctx) });
        const rv = inp.revoked_holder;
        const fake = nr.bytesToHex(nr.prove(C, BigInt(rv.r), nr.decG1(nr.hexToBytes(rv.w)), 1n, cxFor(addr, ctx), rng));
        await negative({ sut: SUT, N, name: "revoked_handle_fake_y", contract: bench, call: () => bench.checkNonRevocation(fake, ctx),
          populate: () => bench.verifyNonRevocation.populateTransaction(fake, ctx) });
      }
    }
    // stale: proof for C_N after the registry moved to the next state
    const h = holders[holders.length - 1];
    const ctx = ctxOf();
    const stale = nr.bytesToHex(nr.prove(C, h.r, h.w, h.y, cxFor(addr, ctx), rng));
    await send(signer, await bench.seed.populateTransaction(inp.next.C, N + 1), GAS.update);
    await negative({ sut: SUT, N, name: "stale_commitment", contract: bench, call: () => bench.checkNonRevocation(stale, ctx),
      populate: () => bench.verifyNonRevocation.populateTransaction(stale, ctx) });

    // E3: first and later revocation from the seeded state (UpdateCheck), 5 repetitions.
    // Not possible within 2 of capacity: the registry is full (E4); real-path rows cover every step.
    if (N + 2 > PATH.capacity) {
      log.add({ sut: SUT, N, kind: "update_unavailable_at_capacity", note: "registry holds the maximum number of revocations; see update_real_path rows and capacity_check" });
    }
    for (let rep = 0; N + 2 <= PATH.capacity && rep < SIZES.update_repetitions; rep++) {
      await send(signer, await bench.seed.populateTransaction(inp.C, N), GAS.update);
      for (const [kind, u] of [["update_first", inp.next], ["update_later", inp.next2]]) {
        const { record } = await send(signer, await bench.revoke.populateTransaction(u.a, u.C), GAS.update);
        log.add({ sut: SUT, N, kind, rep, state: "seeded", scope: "revocation only", ...record });
      }
    }
    if (N + 2 <= PATH.capacity) check((await bench.commitment()) === inp.next2.C, `${SUT} N=${N}: commitment after updates`);
    console.log(`${SUT} N=${N}: done`);
  }
}

// ------------------------------------------------------------------ S4 real path + E4 capacity

async function s4RealPath() {
  const Reg = await ethers.getContractFactory("NonRevRegistry");
  const { receipt } = await send(signer, await Reg.getDeployTransaction(), GAS.deploy);
  const reg = Reg.attach(receipt.contractAddress);
  const addr = receipt.contractAddress;
  log.add({ sut: "S4", kind: "deploy", address: addr, runtime_sha256: await runtimeHash(ethers.provider, addr), contract: "NonRevRegistry" });
  check((await reg.commitment()) === PATH.initial, "S4 initial state != [tau]_1");
  const handles = readJson(INPUTS, "handles.json").handles;
  const checkpoints = new Set(SIZES.hardhat_sizes);
  for (let i = 0; i < PATH.capacity; i++) {
    const { record } = await send(signer, await reg.revoke.populateTransaction(handles[i], PATH.commitments[i]), GAS.update);
    log.add({ sut: "S4", N: i, kind: i === 0 ? "update_first_ever" : "update_real_path", step: i + 1, state: "real", scope: "revocation only", ...record });
    const N = i + 1;
    if (checkpoints.has(N)) {
      const inp = readJson(INPUTS, `s4_N${N}.json`);
      const stored = await reg.commitment();
      log.add({ sut: "S4", N, kind: "q11_cross_check", real_path_updates: N, equal: stored === inp.C });
      check(stored === inp.C, `Q11 S4 N=${N}: real-path C != seeded C`);
      if (SIZES.real_path_sizes.includes(N) || N === PATH.capacity) {
        const C = nr.decG1(nr.hexToBytes(inp.C));
        for (const [rep, h] of holderState(inp).entries()) {
          const ctx = ctxOf();
          const proof = nr.bytesToHex(nr.prove(C, h.r, h.w, h.y, cxFor(addr, ctx), rng));
          await measured({ sut: "S4", N, state: "real", kind: "verify_accept", rep, contract: reg,
            tx: await reg.verifyNonRevocation.populateTransaction(proof, ctx), extra: { proof_bytes: 608 } });
        }
      }
      console.log(`S4 real path: ${N} revocations, C matches seeded state`);
    }
  }
  check(Number(await reg.revocations()) === PATH.capacity, "revocation counter");
  const over = await tryCall(() => reg.revoke.staticCall(PATH.beyond_capacity[0] ? handles[PATH.capacity] : "1", PATH.beyond_capacity[0]));
  log.add({ sut: "S4", N: PATH.capacity, kind: "capacity_check", revocation: PATH.capacity + 1, reverted: over.reverted, revert_reason: over.reason || null });
  check(over.reverted && /RegistryFull/.test(over.reason || ""), `E4: revocation ${PATH.capacity + 1} did not revert with RegistryFull (${over.reason})`);
  console.log(`E4: revocation ${PATH.capacity + 1} reverts (${over.reason})`);
}

// ------------------------------------------------------------------ S5

async function s5(variant = "") {
  const SUT = variant ? `S5-${variant}` : "S5";
  const { x, W } = nr.bbsKeygen(rng);
  const Wh = nr.bytesToHex(nr.encG2(W));
  const { x: x2 } = nr.bbsKeygen(rng);
  const Bench = await ethers.getContractFactory(variant ? "NonRevBBSRegistryPlainBench" : "NonRevBBSRegistryBench");
  for (const L of LS) {
    const { receipt } = await send(signer, await Bench.getDeployTransaction(Wh, L), GAS.deploy);
    const bench = Bench.attach(receipt.contractAddress);
    const addr = receipt.contractAddress;
    log.add({ sut: SUT, L, kind: "deploy", address: addr, runtime_sha256: await runtimeHash(ethers.provider, addr), contract: variant ? "NonRevBBSRegistryPlainBench" : "NonRevBBSRegistryBench" });
    for (const N of SIZES.hardhat_sizes) {
      const inp = readJson(INPUTS, `s4_N${N}.json`);
      const C = nr.decG1(nr.hexToBytes(inp.C));
      await send(signer, await bench.seed.populateTransaction(inp.C, N), GAS.update);
      const holders = holderState(inp);
      for (const [rep, h] of holders.entries()) {
        const msgs = [h.r, ...Array.from({ length: L - 1 }, () => nr.randScalar(rng))];
        const sig = nr.bbsSign(x, msgs, rng);
        const ctx = ctxOf();
        const proof = nr.bytesToHex(nr.bbsProve(C, h.r, h.w, h.y, msgs, sig, W, cxFor(addr, ctx), rng));
        await measured({ sut: SUT, L, N, state: "seeded", kind: "verify_accept", rep, contract: bench,
          tx: await bench.verifyPresentation.populateTransaction(proof, ctx), extra: { proof_bytes: nr.bbsProofLength(L) } });
        if (rep === 0) {
          await measured({ sut: SUT, L, N, state: "seeded", kind: "determinism_rerun", rep: 0, contract: bench,
            tx: await bench.verifyPresentation.populateTransaction(proof, ctx) });
          const h2 = holders[1];
          const msgs2 = [h2.r, ...msgs.slice(1)];
          const other = nr.bytesToHex(nr.bbsProve(C, h2.r, h2.w, h2.y, msgs2, nr.bbsSign(x, msgs2, rng), W, cxFor(addr, ctx), rng));
          const s4alone = nr.bytesToHex(nr.prove(C, h.r, h.w, h.y, cxFor(addr, ctx), rng));
          const cases = [
            ["tampered_last_message", flip(proof, 0)],
            ["tampered_Abar", flipAt(proof, 608 + 127)],
            ["handle_swap", "0x" + proof.slice(2, 2 + 1216) + other.slice(2 + 1216)],
            ["two_challenges", s4alone + proof.slice(2 + 1216)],
            ["wrong_issuer", nr.bytesToHex(nr.bbsProve(C, h.r, h.w, h.y, msgs, nr.bbsSign(x2, msgs, rng), W, cxFor(addr, ctx), rng))],
          ];
          for (const [name, pf] of cases) {
            await negative({ sut: SUT, L, N, name, contract: bench, call: () => bench.checkPresentation(pf, ctx),
              populate: () => bench.verifyPresentation.populateTransaction(pf, ctx) });
          }
        }
      }
      const h = holders[holders.length - 1];
      const msgs = [h.r, ...Array.from({ length: L - 1 }, () => nr.randScalar(rng))];
      const ctx = ctxOf();
      const stale = nr.bytesToHex(nr.bbsProve(C, h.r, h.w, h.y, msgs, nr.bbsSign(x, msgs, rng), W, cxFor(addr, ctx), rng));
      await send(signer, await bench.seed.populateTransaction(inp.next.C, N + 1), GAS.update);
      await negative({ sut: SUT, L, N, name: "stale_commitment", contract: bench, call: () => bench.checkPresentation(stale, ctx),
        populate: () => bench.verifyPresentation.populateTransaction(stale, ctx) });
      if (L === 2) {
        for (let rep = 0; N + 2 <= PATH.capacity && rep < SIZES.update_repetitions; rep++) {
          await send(signer, await bench.seed.populateTransaction(inp.C, N), GAS.update);
          for (const [kind, u] of [["update_first", inp.next], ["update_later", inp.next2]]) {
            const { record } = await send(signer, await bench.revoke.populateTransaction(u.a, u.C), GAS.update);
            log.add({ sut: SUT, L, N, kind, rep, state: "seeded", scope: "full presentation", ...record });
          }
        }
      }
      console.log(`${SUT} L=${L} N=${N}: done`);
    }
  }
  if (variant) return;
  // real path for S5 (L = 2): production contract, revocations through UpdateCheck
  const Reg = await ethers.getContractFactory("NonRevBBSRegistry");
  const { receipt } = await send(signer, await Reg.getDeployTransaction(Wh, 2), GAS.deploy);
  const reg = Reg.attach(receipt.contractAddress);
  const addr = receipt.contractAddress;
  log.add({ sut: "S5", L: 2, kind: "deploy", address: addr, runtime_sha256: await runtimeHash(ethers.provider, addr), contract: "NonRevBBSRegistry" });
  const handles = readJson(INPUTS, "handles.json").handles;
  const top = Math.max(...SIZES.real_path_sizes);
  for (let i = 0; i < top; i++) {
    await send(signer, await reg.revoke.populateTransaction(handles[i], PATH.commitments[i]), GAS.update);
    const N = i + 1;
    if (SIZES.real_path_sizes.includes(N)) {
      const inp = readJson(INPUTS, `s4_N${N}.json`);
      const equal = (await reg.commitment()) === inp.C;
      log.add({ sut: "S5", L: 2, N, kind: "q11_cross_check", real_path_updates: N, equal });
      check(equal, `Q11 S5 N=${N}`);
      const C = nr.decG1(nr.hexToBytes(inp.C));
      for (const [rep, h] of holderState(inp).entries()) {
        const msgs = [h.r, nr.randScalar(rng)];
        const ctx = ctxOf();
        const proof = nr.bytesToHex(nr.bbsProve(C, h.r, h.w, h.y, msgs, nr.bbsSign(x, msgs, rng), W, cxFor(addr, ctx), rng));
        await measured({ sut: "S5", L: 2, N, state: "real", kind: "verify_accept", rep, contract: reg,
          tx: await reg.verifyPresentation.populateTransaction(proof, ctx), extra: { proof_bytes: nr.bbsProofLength(2) } });
      }
      console.log(`S5 real path N=${N}: C matches seeded state`);
    }
  }
}

async function main() {
  [signer] = await ethers.getSigners();
  chainId = Number((await ethers.provider.getNetwork()).chainId);
  log = new RawLog("sweep_s4s5", hre.network.name, chainId);
  await assertNoMocks(ethers.provider);
  try {
    await s4();
    await s5();
    await s4RealPath();
    await s4("plain");
    await s5("plain");
  } finally {
    console.log(`wrote ${log.close({ sizes: SIZES.hardhat_sizes, formula: FORMULA })}`);
  }
}

main().catch((e) => { console.error(e); process.exitCode = 1; });
