/**
 * build_circuits.js — compile the S3/S6 circuits and run their Groth16 setup.
 *
 * Run: node eval/scripts/build_circuits.js        (several minutes; outputs are not committed)
 *
 * Phase 1 is a LOCAL single-party powers-of-tau (bn128, 2^15) with fresh random entropy that is
 * discarded. That is fine for measuring gas and prover time, and insecure for anything else: whoever
 * kept the entropy could forge proofs. Phase 2 (per circuit) likewise. Records the SHA-256 of every
 * artifact in eval/circuits/build/manifest.json.
 *
 * Outputs:
 *   eval/circuits/build/<name>.r1cs, <name>_js/<name>.wasm, <name>.zkey, <name>.vkey.json
 *   contracts/eval/groth16/Groth16Verifier_<name>.sol  (snarkjs export, contract renamed)
 */
const { execFileSync } = require("child_process");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const REPO = path.join(__dirname, "..", "..");
const BUILD = path.join(REPO, "eval", "circuits", "build");
const MAIN = path.join(REPO, "eval", "circuits", "main");
const SOL = path.join(REPO, "contracts", "eval", "groth16");
const POWER = 15;
const CIRCUITS = ["s3_d1", "s3_d5", "s3_d9", "s3_d11", "s3_d12", "s6_L2", "s6_L5", "s6_L10"];

const npx = (args) => execFileSync("npx", args, { cwd: REPO, stdio: ["ignore", "pipe", "pipe"] }).toString();
const sha = (f) => crypto.createHash("sha256").update(fs.readFileSync(f)).digest("hex");
const entropy = () => crypto.randomBytes(32).toString("hex");

function main() {
  fs.mkdirSync(BUILD, { recursive: true });
  fs.mkdirSync(SOL, { recursive: true });
  const ptau0 = path.join(BUILD, "pot_0000.ptau");
  const ptau1 = path.join(BUILD, "pot_0001.ptau");
  const ptau = path.join(BUILD, `pot${POWER}_final.ptau`);
  const t0 = Date.now();
  if (!fs.existsSync(ptau)) {
    npx(["snarkjs", "powersoftau", "new", "bn128", String(POWER), ptau0]);
    npx(["snarkjs", "powersoftau", "contribute", ptau0, ptau1, "--name=local", `-e=${entropy()}`]);
    npx(["snarkjs", "powersoftau", "prepare", "phase2", ptau1, ptau]);
    fs.unlinkSync(ptau0);
    fs.unlinkSync(ptau1);
    console.log(`phase 1 done in ${((Date.now() - t0) / 1000).toFixed(0)} s`);
  }
  const manifest = { ceremony: "local single-party, entropy discarded; benchmark only", power: POWER, ptau_sha256: sha(ptau), circuits: {} };
  for (const name of CIRCUITS) {
    const t = Date.now();
    const out = npx(["circom2", path.join(MAIN, `${name}.circom`), "--r1cs", "--wasm", "-o", BUILD]);
    const nl = Number((out.match(/non-linear constraints: (\d+)/) || [])[1]);
    const lin = Number((out.match(/linear constraints: (\d+)/g) || []).pop().split(": ")[1]);
    const r1cs = path.join(BUILD, `${name}.r1cs`);
    const z0 = path.join(BUILD, `${name}_0.zkey`);
    const zkey = path.join(BUILD, `${name}.zkey`);
    npx(["snarkjs", "groth16", "setup", r1cs, ptau, z0]);
    npx(["snarkjs", "zkey", "contribute", z0, zkey, "--name=local", `-e=${entropy()}`]);
    fs.unlinkSync(z0);
    npx(["snarkjs", "zkey", "export", "verificationkey", zkey, path.join(BUILD, `${name}.vkey.json`)]);
    const solFile = path.join(SOL, `Groth16Verifier_${name}.sol`);
    npx(["snarkjs", "zkey", "export", "solidityverifier", zkey, solFile]);
    fs.writeFileSync(solFile, fs.readFileSync(solFile, "utf8").replace(/contract Groth16Verifier\b/, `contract Groth16Verifier_${name}`));
    manifest.circuits[name] = {
      nonlinear_constraints: nl, linear_constraints: lin, r1cs_sha256: sha(r1cs), zkey_sha256: sha(zkey),
      wasm_sha256: sha(path.join(BUILD, `${name}_js`, `${name}.wasm`)), setup_seconds: (Date.now() - t) / 1000,
    };
    console.log(`${name}: ${nl} non-linear + ${lin} linear constraints, setup ${((Date.now() - t) / 1000).toFixed(0)} s`);
  }
  fs.writeFileSync(path.join(BUILD, "manifest.json"), JSON.stringify(manifest, null, 1));
  // small, reviewable copies that are committed
  fs.writeFileSync(path.join(REPO, "eval", "circuits", "setup_manifest.json"), JSON.stringify(manifest, null, 1));
}

main();
