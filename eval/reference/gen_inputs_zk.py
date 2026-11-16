#!/usr/bin/env python3
"""gen_inputs_zk.py — registry states and holder witnesses for the S4/S5 sweeps.

Usage (repo root): .venv/bin/python eval/reference/gen_inputs_zk.py   (~2 minutes)

Same revoked handles (handles.json, R_N = first N) and the same query handles (s2_N*.json
"valid" z values) as S1/S2, so every design is measured on identical N and identical holders.
f(X) = X * prod(X - a_i) (dummy root, spec v0.3). Writes eval/data/inputs/:
  s4_path.json   C after each of the first 4,094 revocations, built one at a time by pointwise
                 evaluation updates (the real path; E4 capacity and Q11)
  s4_N<N>.json   per size: seeded C_N computed from scratch, next/next2 updates, holder witnesses
"""
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import nonrev as nr  # noqa: E402

REPO = HERE.parents[1]
INP = REPO / "eval" / "data" / "inputs"
CFG = json.loads((REPO / "eval" / "config" / "sizes.json").read_text())


def hx(b):
    return "0x" + b.hex()


def main():
    t0 = time.time()
    handles = [int(h) for h in json.loads((INP / "handles.json").read_text())["handles"]]
    n_cap = nr.CAPACITY
    ev = nr.evals_of([])
    path = []
    snap = {}
    for i in range(n_cap + 2):
        ev = nr.evals_times(ev, handles[i])
        path.append(hx(nr.enc_g1(nr.commit_evals(ev))))
        if i + 1 in CFG["hardhat_sizes"]:
            snap[i + 1] = list(ev)
    (INP / "s4_path.json").write_text(json.dumps({
        "note": "commitments[i] = C after revoking handles[0..i] (dummy root included); initial state C_0 = [tau]_1",
        "initial": hx(nr.enc_g1(nr.params()["tau1"])), "commitments": path[:n_cap],
        "beyond_capacity": path[n_cap:], "capacity": n_cap}))
    print(f"path of {n_cap} commitments in {time.time() - t0:.0f}s", flush=True)

    for n in CFG["hardhat_sizes"]:
        revoked = handles[:n]
        ev_s = nr.evals_of(revoked)  # from scratch, independent of the path
        assert ev_s == snap[n], f"N={n}: from-scratch evaluations != incremental"
        C = nr.commit_evals(ev_s)
        assert hx(nr.enc_g1(C)) == path[n - 1], f"N={n}: seeded C != path C"
        queries = [int(v["z"]) for v in json.loads((INP / f"s2_N{n}.json").read_text())["valid"]]
        holders = []
        for z in queries:
            w, y = nr.witness_from_evals(ev_s, z)
            assert y == nr.f_at(revoked, z) and y != 0
            holders.append({"r": str(z), "w": hx(nr.enc_g1(w)), "y": str(y)})
        rv = revoked[len(revoked) // 2]
        wr, yr = nr.witness_from_evals(ev_s, rv)
        assert yr == 0
        doc = {"N": n, "C": hx(nr.enc_g1(C)), "next": {"a": str(handles[n]), "C": path[n]},
               "next2": {"a": str(handles[n + 1]), "C": path[n + 1]}, "holders": holders,
               "revoked_holder": {"r": str(rv), "w": hx(nr.enc_g1(wr)), "y": "0"}}
        (INP / f"s4_N{n}.json").write_text(json.dumps(doc, indent=1))
        print(f"N={n}: done ({time.time() - t0:.0f}s)", flush=True)


if __name__ == "__main__":
    main()
