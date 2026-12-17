# eval/ — EXP-001 same-harness benchmark

Same-harness benchmark of six credential-revocation verifiers on Hardhat (Prague; EIP-2537 and EIP-196/197 precompiles), following the evaluation plan of 13 Nov 2026. Hoodi runs are not part of this version.

| ID | Design | Scope | Code |
|---|---|---|---|
| S1 | Merkle, revealed ID | revocation only | `contracts/MerkleRevocation.sol` |
| S2 | KZG opening, revealed ID | revocation only | `contracts/KZGRevocation.sol` |
| S3 | Merkle + Groth16, committed handle | revocation only | `eval/circuits/nonrev.circom` (NonRevMerkle), `contracts/eval/Groth16Registries.sol` |
| S4 | Pairing-accumulator non-membership proof (spec v0.3) | revocation only | `eval/reference/nonrev.py`, `eval/js/nonrev.js`, `contracts/eval/NonRevRegistry.sol` |
| S5 | S4 + BBS presentation, one challenge (L = 2, 5, 10) | full presentation | `eval/reference/bbs.py`, `eval/js/nonrev.js`, `contracts/eval/NonRevBBSRegistry.sol` |
| S6 | Groth16 full presentation: EdDSA-Poseidon credential + Merkle non-membership | full presentation | `eval/circuits/nonrev.circom` (FullPresentation) |

S4/S5 also exist as plain-Solidity variants (`NonRevRegistryPlain.sol`, `NonRevBBSRegistryPlain.sol`), measured as an implementation-sensitivity row.

## Run (repo root)

```bash
.venv/bin/pip install -r eval/requirements.txt && npm install
npm run eval:constants        # contracts/eval/NonRevConstants.sol from the reference
npm run eval:build-circuits   # circom + local Groth16 setup (~4 min); writes eval/circuits/build/ and contracts/eval/groth16/ (both gitignored)
npm run eval:inputs           # S1/S2 inputs (~1 min)
npm run eval:inputs-zk        # S4/S5 states, capacity path, cross-implementation vectors (~2.5 min)
npm run test:reference        # pytest for the Python reference
npm run eval:smoke            # EIP-2537 precompile smoke test
npm run eval:vectors          # Q5: Python vs JS vs Solidity (fresh Hardhat network)
npm run eval:verify && npm run eval:revoke   # S1, S2
npm run eval:s4s5             # S4, S5 (+ plain variants), real path to capacity (~10 min)
npm run eval:g16              # S3, S6 (~3 min)
npm run eval:timing           # off-chain timing on an idle machine (~15 min)
npm run eval:report           # aggregate -> qc -> plot -> results.md
```

## Layout

| Path | Contents |
|---|---|
| `config/` | `sizes.json` (N, seed, repetitions), `sut.json`, `networks.json`, `cost.json` |
| `reference/` | Python reference for S4/S5, constants/vector/input generators, native timing, pytest |
| `js/` | Independent JS implementation of S4/S5 (`nonrev.js`, @noble/curves) and S3/S6 helpers (`groth16.js`) |
| `circuits/` | circom sources and `setup_manifest.json` (constraint counts, artifact hashes) |
| `scripts/` | sweeps, vectors, timing, aggregate, qc, plot, report |
| `data/inputs/` | generated inputs; `data/raw/` one JSONL per run; `data/processed/` tidy CSVs |
| `figures/` | V1-V5, V7, V8 (PNG 300 dpi, SVG, CSV) |
| `reports/` | `results.md`, `qc-report.md`, `manifest.json` |

## Notes

- Every reported transaction is real, its logged result is asserted, and gasUsed is reconciled as max(21,000 + calldata + traced execution, EIP-7623 floor). Traced precompile gas must equal the EIP-2537 / EIP-1108 formula exactly.
- S4/S5 contracts build the challenge preimage and precompile inputs in a scratch buffer with inline assembly (as the snarkjs verifiers do). The plan's fair-baseline rule asked for no custom assembly; the plain variants show the cost of keeping that rule for S4/S5 alone.
- Groth16 keys come from a local single-party ceremony: valid for gas and timing, not for security. The exported verifiers carry snarkjs's GPL-3.0 header and are regenerated, not committed.
- S3/S6 run on BN254; their handles are the same handles reduced mod the BN254 order.
