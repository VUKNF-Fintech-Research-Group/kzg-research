#!/usr/bin/env python3
"""aggregate.py — raw JSONL -> tidy CSVs and the environment manifest (EXP-001, S1-S6).

Usage (repo root): .venv/bin/python eval/scripts/aggregate.py [--network hardhat]

Reads the newest run of each script in eval/data/raw/: smoke, sweep_verify (S1, S2), sweep_revoke
(S1, S2), sweep_s4s5 (S4, S5 and their plain-Solidity variants), sweep_g16 (S3, S6), vectors
(cross-implementation), timing-js, timing-native. Writes to eval/data/processed/:
  tidy.csv, verify_summary.csv, update_summary.csv, batch.csv, negatives.csv, capacity.csv,
  timing_summary.csv, cost_usd.csv, ratios.csv, designs.csv, vectors_summary.csv
plus eval/data/raw/bytecode.json and eval/reports/manifest.json. No number is typed by hand.
"""
import argparse
import csv
import hashlib
import json
import os
import platform
import statistics as st
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
EVAL = REPO / "eval"
RAW = EVAL / "data" / "raw"
PROC = EVAL / "data" / "processed"
CONFIG = EVAL / "config"

DESIGNS = {
    "S1": ("Merkle, revealed ID", "revocation only", False, "none (keccak only)", "trusted issuer"),
    "S2": ("KZG, revealed ID", "revocation only", False, "eip2537", "universal ceremony (EIP-4844)"),
    "S3": ("Merkle + Groth16, committed handle", "revocation only", True, "eip196/197 (BN254)", "per-circuit ceremony"),
    "S4": ("Accumulator non-membership proof", "revocation only", True, "eip2537", "universal ceremony (EIP-4844)"),
    "S5": ("Accumulator proof + BBS presentation", "full presentation", True, "eip2537", "universal ceremony (EIP-4844)"),
    "S6": ("Groth16 full presentation (EdDSA + Merkle)", "full presentation", True, "eip196/197 (BN254)", "per-circuit ceremony"),
}
CAPACITY = {"S1": "unbounded (tree depth)", "S2": "4,095 per polynomial (off-chain bound)", "S3": "2^depth - 1 (circuit depth; 4,095 at depth 12)",
            "S4": "4,094 (enforced on-chain)", "S5": "4,094 (enforced on-chain)", "S6": "4,095 at depth 12 (circuit)"}


def latest(script, network=None):
    pat = f"{script}-{network}-*.jsonl" if network else f"{script}-*.jsonl"
    files = sorted(RAW.glob(pat))
    if not files:
        return None, []
    lines = [json.loads(l) for l in files[-1].read_text().splitlines() if l.strip()]
    return lines[0], lines[1:]


def quartiles(v):
    if len(v) < 2:
        return v[0], v[0]
    q = st.quantiles(v, n=4, method="inclusive")
    return q[0], q[2]


def sh(cmd):
    try:
        return subprocess.check_output(cmd, cwd=REPO, stderr=subprocess.DEVNULL, text=True).strip()
    except Exception:
        return "unknown"


def write_csv(path, rows, fields=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("")
        return
    fields = fields or list(dict.fromkeys(k for r in rows for k in r))
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in fields})


def design(sut, L):
    return f"{sut} (L={L})" if L else sut


def manifest(headers, network):
    build_info = sorted((REPO / "artifacts" / "build-info").glob("*.json"), key=os.path.getmtime)
    settings = {}
    if build_info:
        bi = json.loads(build_info[-1].read_text())
        s = bi["input"]["settings"]
        settings = {"solc": bi.get("solcVersion"), "optimizer": s.get("optimizer"), "evmVersion": s.get("evmVersion", "compiler default")}
    from importlib.metadata import version
    pkgs = {p: version(p) for p in ("ckzg", "py_ecc", "matplotlib", "pycryptodome")}
    pkg = json.loads((REPO / "package.json").read_text())
    ram = sh(["sysctl", "-n", "hw.memsize"])
    srs = REPO / "src" / "trusted_setup.txt"
    circ = EVAL / "circuits" / "setup_manifest.json"
    return {
        "experiment": "EXP-001 (evaluation plan rev 25, 2026-11-13), S1-S6 on Hardhat",
        "git_commit": sh(["git", "rev-parse", "HEAD"]),
        "git_branch": sh(["git", "branch", "--show-current"]),
        "dirty": sh(["git", "status", "--porcelain", "--untracked-files=no"]) != "",
        "spec_version": "v0.3 (S4); S5 composition per eval/reference/bbs.py",
        "srs_sha256": hashlib.sha256(srs.read_bytes()).hexdigest(),
        "node": sh(["node", "--version"]),
        "hardhat": sh(["npx", "hardhat", "--version"]).splitlines()[-1],
        "compiler": settings,
        "js_packages": {k: v for k, v in pkg.get("devDependencies", {}).items() if k in ("@noble/curves", "snarkjs", "circomlib", "circomlibjs", "circom2", "hardhat")},
        "circom": "2.2.3 (circom2 npm, WebAssembly)",
        "groth16_setup": json.loads(circ.read_text()) if circ.exists() else None,
        "python": sys.version.split()[0],
        "python_packages": pkgs,
        "cpu": sh(["sysctl", "-n", "machdep.cpu.brand_string"]),
        "cores": os.cpu_count(),
        "ram_gb": round(int(ram) / 2**30, 1) if ram.isdigit() else ram,
        "os": f"{platform.system()} {platform.mac_ver()[0] or platform.release()}",
        "cpu_governor": "not settable on macOS",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "network": network,
        "runs": [{k: h.get(k) for k in ("run_id", "script", "commit", "chain_id", "started_utc", "finished_utc", "first_block", "last_block", "rows")} for h in headers if h],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--network", default="hardhat")
    net = ap.parse_args().network
    cost = json.loads((CONFIG / "cost.json").read_text())

    runs = {s: latest(s, net) for s in ("smoke", "sweep_verify", "sweep_revoke", "sweep_s4s5", "sweep_g16", "vectors")}
    runs["timing_js"] = latest("timing-js")
    runs["timing_native"] = latest("timing-native")
    rows = [r for key in ("sweep_verify", "sweep_revoke", "sweep_s4s5", "sweep_g16") for r in runs[key][1]]
    if not rows:
        sys.exit("no sweep runs found")

    tidy, groups = [], defaultdict(list)
    for r in rows:
        if r.get("kind") != "verify_accept":
            continue
        L = r.get("L")
        groups[(r["sut"], L, r["N"], r["state"])].append(r)
        exec_rem = r["exec_gas_traced"] - r["precompile_gas_traced"]
        floor_topup = r["gas_used"] - r["standard_gas"] if r["floor_binds"] else 0
        for metric, unit, value in [
            ("M1_verify_tx_gas", "gas", r["gas_used"]), ("M2_precompile_gas", "gas", r["precompile_gas_traced"]),
            ("M3_calldata_gas", "gas", r["calldata_gas"]), ("M4_execution_remainder_gas", "gas", exec_rem),
            ("floor_topup_gas", "gas", floor_topup), ("M5_proof_bytes", "bytes", r.get("proof_bytes")),
        ]:
            tidy.append({"run_id": r["run_id"], "sut": r["sut"], "L": L or "", "network": net, "N": r["N"], "state": r["state"], "scope": r["scope"],
                         "metric": metric, "unit": unit, "value": value, "rep": r["rep"], "tx_hash": r["tx_hash"]})

    vsum = []
    for (sut, L, n, state), rs in sorted(groups.items(), key=lambda k: (k[0][0], k[0][1] or 0, k[0][2], k[0][3])):
        g = [r["gas_used"] for r in rs]
        q1, q3 = quartiles(g)
        exec_rem = [r["exec_gas_traced"] - r["precompile_gas_traced"] for r in rs]
        vsum.append({
            "sut": sut, "L": L or "", "design": design(sut, L), "network": net, "N": n, "state": state, "scope": rs[0]["scope"],
            "implementation": rs[0].get("implementation", ""), "reps": len(rs),
            "M1_median_gas": st.median(g), "M1_min_gas": min(g), "M1_max_gas": max(g), "M1_q1_gas": q1, "M1_q3_gas": q3,
            "M1_spread_gas": max(g) - min(g),
            "M2_precompile_gas": st.median(r["precompile_gas_traced"] for r in rs), "M2_formula_gas": rs[0]["precompile_gas_formula"],
            "M3_calldata_median_gas": st.median(r["calldata_gas"] for r in rs),
            "M4_exec_remainder_median_gas": st.median(exec_rem),
            "floor_gas_median": st.median(r["floor_gas"] for r in rs),
            "floor_binds_share": sum(r["floor_binds"] for r in rs) / len(rs),
            "calldata_bytes_median": st.median(r["calldata_bytes"] for r in rs),
            "zero_bytes_median": st.median(r["zero_bytes"] for r in rs),
            "M5_proof_bytes_median": st.median(r["proof_bytes"] for r in rs if r.get("proof_bytes") is not None),
            "proof_len_values": "|".join(str(x) for x in sorted({r.get("proof_len") for r in rs if r.get("proof_len") is not None})),
            "tree_depth": rs[0].get("tree_depth", ""),
        })
    write_csv(PROC / "verify_summary.csv", vsum)

    usum, batch, ug = [], [], defaultdict(list)
    real_path = [r for r in rows if r.get("kind") in ("update_first_ever", "update_real_path")]
    for r in rows:
        if r.get("kind") in ("update_first", "update_later"):
            ug[(r["sut"], r.get("L"), r["N"], r["kind"])].append(r)
            tidy.append({"run_id": r["run_id"], "sut": r["sut"], "L": r.get("L") or "", "network": net, "N": r["N"], "state": r["state"], "scope": r["scope"],
                         "metric": "M6_update_gas_" + r["kind"].split("_")[1], "unit": "gas", "value": r["gas_used"], "rep": r["rep"], "tx_hash": r["tx_hash"]})
        elif r.get("kind") == "batch_summary":
            batch.append({k: r[k] for k in ("sut", "k", "base_N", "incremental_total_gas", "single_update_gas_median", "batch_gas_median", "gain_formula", "gain_pct", "label")})
        elif r.get("kind") == "update_unavailable_at_capacity":
            usum.append({"sut": r["sut"], "network": net, "N": r["N"], "kind": "update_first/later", "reps": 0, "note": r["note"]})
    for (sut, L, n, kind), rs in sorted(ug.items(), key=lambda k: (k[0][0], k[0][1] or 0, k[0][2], k[0][3])):
        g = [r["gas_used"] for r in rs]
        usum.append({"sut": sut, "L": L or "", "network": net, "N": n, "kind": kind, "reps": len(g), "M6_median_gas": st.median(g),
                     "M6_min_gas": min(g), "M6_max_gas": max(g), "tx_hashes": "|".join(r["tx_hash"] for r in rs)})
    if real_path:
        g = [r["gas_used"] for r in real_path if r["kind"] == "update_real_path"]
        first = next(r for r in real_path if r["kind"] == "update_first_ever")
        usum.append({"sut": "S4", "network": net, "N": "0", "kind": "update_first_ever (n: 0 -> 1)", "reps": 1, "M6_median_gas": first["gas_used"],
                     "M6_min_gas": first["gas_used"], "M6_max_gas": first["gas_used"], "tx_hashes": first["tx_hash"]})
        usum.append({"sut": "S4", "network": net, "N": "1..4093", "kind": "update_real_path (every later revocation)", "reps": len(g),
                     "M6_median_gas": st.median(g), "M6_min_gas": min(g), "M6_max_gas": max(g)})
    write_csv(PROC / "update_summary.csv", usum)
    write_csv(PROC / "batch.csv", batch)

    negs = [{"sut": r["sut"], "L": r.get("L") or "", "N": r["N"], "case": r["case"], "expected": r.get("expected", "reject"), "outcome": r["outcome"],
             "revert_reason": (r.get("revert_reason") or "")[:120], "gas_used": r.get("gas_used", ""), "tx_hash": r.get("tx_hash", ""), "pass": r["pass"]}
            for r in rows if r.get("kind") == "verify_reject"]
    write_csv(PROC / "negatives.csv", negs)

    cap = [{"sut": r["sut"], "N": r.get("N"), "kind": r["kind"], "equal": r.get("equal", ""), "real_path_updates": r.get("real_path_updates", ""),
            "revocation": r.get("revocation", ""), "reverted": r.get("reverted", ""), "revert_reason": (r.get("revert_reason") or "")[:120]}
           for r in rows if r.get("kind") in ("capacity_check", "q11_cross_check")]
    write_csv(PROC / "capacity.csv", cap)

    vec = runs["vectors"][1]
    vsumm = defaultdict(lambda: {"total": 0, "agree": 0})
    for r in vec:
        vsumm[r["suite"]]["total"] += 1
        vsumm[r["suite"]]["agree"] += bool(r["agree"])
    write_csv(PROC / "vectors_summary.csv", [{"suite": k, **v} for k, v in vsumm.items()])

    tsum = []
    for key in ("timing_js", "timing_native"):
        head, trows = runs[key]
        if not head:
            continue
        cells = defaultdict(list)
        for r in trows:
            cells[(r["metric"], r["sut"], r.get("N"), r.get("L"), r.get("mode", ""), r.get("depth", ""))].append(r["ms"])
        for (metric, sut, n, L, mode, depth), v in sorted(cells.items(), key=lambda k: tuple(str(x) for x in k[0])):
            q1, q3 = quartiles(v)
            mean = st.mean(v)
            tsum.append({"metric": metric, "sut": sut, "design": design(sut, L), "N": n, "L": L or "", "mode": mode, "depth": depth,
                         "platform": head.get("platform"), "runs": len(v), "median_ms": round(st.median(v), 4), "q1_ms": round(q1, 4), "q3_ms": round(q3, 4),
                         "cv": round(st.stdev(v) / mean, 4) if len(v) > 1 and mean else 0, "cpu": head.get("cpu"), "run": head.get("script")})
    write_csv(PROC / "timing_summary.csv", tsum)

    costs = []
    for v in vsum:
        if v["state"] != "seeded":
            continue
        for gwei in cost["gas_price_gwei"]:
            costs.append({"design": v["design"], "sut": v["sut"], "L": v["L"], "N": v["N"], "scope": v["scope"], "gas": v["M1_median_gas"], "gas_price_gwei": gwei,
                          "eth_price_usd": cost["eth_price_usd"], "usd_per_verification": round(v["M1_median_gas"] * gwei * 1e-9 * cost["eth_price_usd"], 6)})
    write_csv(PROC / "cost_usd.csv", costs)

    # ---------------- derived ratios, base named (plan: "Derived ratios to recompute by script")
    by = {(v["sut"], v["L"], v["N"]): v["M1_median_gas"] for v in vsum if v["state"] == "seeded"}
    tm = {(t["metric"], t["sut"], str(t["N"]), str(t["L"]), t["mode"], t["platform"]): t["median_ms"] for t in tsum}
    ratios = []
    ns = sorted({k[2] for k in by})
    for n in ns:
        g = lambda s, L="": by.get((s, L, n))  # noqa: E731
        if g("S4") and g("S3"):
            ratios.append({"ratio": "(S4 - S3) / S3 verify gas", "N": n, "base": "S3", "value": round((g("S4") - g("S3")) / g("S3"), 4), "reference": 0.0466})
        if g("S4") and g("S1"):
            ratios.append({"ratio": "S4 / S1 verify gas", "N": n, "base": "S1", "value": round(g("S4") / g("S1"), 3), "reference": "6.46-8.63"})
        if g("S2") and g("S1"):
            ratios.append({"ratio": "S2 / S1 verify gas", "N": n, "base": "S1", "value": round(g("S2") / g("S1"), 3), "reference": ""})
        for L in (2, 5, 10):
            if g("S5", L) and g("S4"):
                ratios.append({"ratio": f"S5(L={L}) / S4 verify gas", "N": n, "base": "S4", "value": round(g("S5", L) / g("S4"), 3), "reference": "1.57-1.85"})
            if g("S5", L) and g("S6", L):
                ratios.append({"ratio": f"(S5 - S6) / S6 verify gas, L={L}", "N": n, "base": "S6", "value": round((g("S5", L) - g("S6", L)) / g("S6", L), 4), "reference": ""})
        if g("S4-plain") and g("S4"):
            ratios.append({"ratio": "S4-plain / S4 verify gas (implementation sensitivity)", "N": n, "base": "S4", "value": round(g("S4-plain") / g("S4"), 4), "reference": ""})
    p4 = tm.get(("M7_prover", "S4", "1024", "None", "", "laptop JS (Node)"))
    for n in ns:
        p3 = tm.get(("M7_prover", "S3", str(n), "None", "", "laptop JS (Node)"))
        if p3 and p4:
            ratios.append({"ratio": "S3 prover / S4 prover (JS)", "N": n, "base": "S4 prover", "value": round(p3 / p4, 2), "reference": "13.9-38.0"})
    for L in (2, 5, 10):
        p5 = tm.get(("M7_prover", "S5", "1024", str(L), "", "laptop JS (Node)"))
        p6 = tm.get(("M7_prover", "S6", "1024", str(L), "", "laptop JS (Node)"))
        if p5 and p6:
            ratios.append({"ratio": f"S6 prover / S5 prover (JS), L={L}", "N": 1024, "base": "S5 prover", "value": round(p6 / p5, 2), "reference": ""})
    for n in ns:
        h3 = tm.get(("M8_holder_update", "S3", str(n), "None", "after_one_revocation", "laptop JS (Node)"))
        h4 = tm.get(("M8_holder_update", "S4", str(n), "None", "after_one_revocation", "laptop JS (Node)"))
        if h3 and h4:
            ratios.append({"ratio": "S3 / S4 holder update after one revocation (JS)", "N": n, "base": "S4", "value": round(h3 / h4, 1), "reference": "~255 at 4,095"})
    write_csv(PROC / "ratios.csv", ratios)

    sizes = {}
    for v in vsum:
        sizes.setdefault(v["design"], v["M5_proof_bytes_median"])
    write_csv(PROC / "designs.csv", [{"sut": k, "design": d[0], "scope": d[1], "hides_id": d[2], "verifier_backend": d[3], "M10_setup_trust": d[4],
                                       "M11_capacity": CAPACITY[k]} for k, d in DESIGNS.items()])

    write_csv(PROC / "tidy.csv", tidy, ["run_id", "sut", "L", "network", "N", "state", "scope", "metric", "unit", "value", "rep", "tx_hash"])
    bytecode = {}
    for r in rows:
        if r.get("kind") == "deploy":
            bytecode[f"{r['sut']}{'/L' + str(r['L']) if r.get('L') else ''}@{r['address']}"] = {k: r.get(k) for k in ("contract", "circuit", "runtime_sha256", "verifier_runtime_sha256") if r.get(k)}
    (RAW / "bytecode.json").write_text(json.dumps(bytecode, indent=1))
    (EVAL / "reports").mkdir(parents=True, exist_ok=True)
    (EVAL / "reports" / "manifest.json").write_text(json.dumps(manifest([h for h, _ in runs.values()], net), indent=1))
    print(f"processed {len(rows)} sweep rows, {len(vec)} vectors, {sum(len(runs[k][1]) for k in ('timing_js', 'timing_native'))} timing samples")


if __name__ == "__main__":
    main()
