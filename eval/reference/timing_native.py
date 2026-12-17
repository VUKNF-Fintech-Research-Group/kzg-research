#!/usr/bin/env python3
"""timing_native.py — native (C, c-kzg-4844) registry update time for S2/S4 (M9), and the
holder's full witness recompute through c-kzg (M8, full recompute, native).

Usage (repo root): .venv/bin/python eval/reference/timing_native.py
30 measured runs after 2 warm-ups. Output: eval/data/raw/timing-native-<time>.jsonl
The pointwise evaluation update itself is Python; c-kzg does the 4096-point MSM / opening in C.
"""
import json
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import nonrev as nr  # noqa: E402
import ckzg  # noqa: E402

REPO = HERE.parents[1]
INP = REPO / "eval" / "data" / "inputs"
SIZES = json.loads((REPO / "eval" / "config" / "sizes.json").read_text())["hardhat_sizes"]
RUNS, WARM = 30, 2


def cell(meta, fn, rows):
    warm = float("inf")
    for _ in range(WARM):
        t = time.perf_counter()
        fn()
        warm = min(warm, (time.perf_counter() - t) * 1000)
    reps = max(1, -(-20 // max(int(warm), 1)) if warm < 20 else 1)
    vals = []
    for i in range(RUNS):
        t = time.perf_counter()
        for _ in range(reps):
            fn()
        ms = (time.perf_counter() - t) * 1000 / reps
        vals.append(ms)
        rows.append({**meta, "run": i, "reps_per_sample": reps, "ms": ms})
    vals.sort()
    print(f"{meta}: median {vals[RUNS // 2]:.2f} ms", flush=True)


def main():
    handles = [int(h) for h in json.loads((INP / "handles.json").read_text())["handles"]]
    ts = nr.trusted_setup()
    rows = []
    for n in SIZES:
        revoked = handles[:n]
        ev = nr.evals_of(revoked)
        nxt = handles[n]
        r = int(json.loads((INP / f"s2_N{n}.json").read_text())["valid"][0]["z"])
        cell({"metric": "M9_registry_update", "sut": "S4", "N": n, "platform": "native (c-kzg)"},
             lambda: ckzg.blob_to_kzg_commitment(nr.blob(nr.evals_times(ev, nxt)), ts), rows)
        cell({"metric": "M9_commit_only", "sut": "S4", "N": n, "platform": "native (c-kzg)"},
             lambda b=nr.blob(ev): ckzg.blob_to_kzg_commitment(b, ts), rows)
        cell({"metric": "M8_holder_update", "sut": "S4", "N": n, "mode": "full_recompute_from_evals", "platform": "native (c-kzg)"},
             lambda b=nr.blob(ev): ckzg.compute_kzg_proof(b, r.to_bytes(32, "big"), ts), rows)
    header = {"type": "run", "script": "timing_native", "platform": "native (c-kzg via Python binding)", "python": sys.version.split()[0],
              "ckzg": __import__("importlib.metadata").metadata.version("ckzg"),
              "cpu": subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True).stdout.strip(),
              "cores": os.cpu_count(), "os": f"{platform.system()} {platform.mac_ver()[0]}",
              "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True).stdout.strip(),
              "finished_utc": datetime.now(timezone.utc).isoformat(), "runs": RUNS, "warmups": WARM}
    out = REPO / "eval" / "data" / "raw" / f"timing-native-{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H-%M-%S')}.jsonl"
    out.write_text("\n".join(json.dumps(x) for x in [header, *rows]) + "\n")
    print(f"wrote {out.relative_to(REPO)}")


if __name__ == "__main__":
    main()
