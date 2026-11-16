#!/usr/bin/env python3
"""verify_external.py — verify proofs produced by another implementation with the Python reference.

Usage: .venv/bin/python eval/reference/verify_external.py <in.json> <out.json>
Input: {"C": hex, "chain_id": int, "issuer_key": hex, "items": [{"kind": "s4"|"s5", "address": hex, "L": int,
        "ctx": hex, "proof": hex}]}. Output: the items with "ok_py" and "reason_py" added.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bbs  # noqa: E402
import nonrev as nr  # noqa: E402
from py_ecc.optimized_bls12_381 import FQ, FQ2  # noqa: E402


def dec_g2(h: str):
    b = bytes.fromhex(h[2:])
    v = [int.from_bytes(b[64 * i: 64 * i + 64], "big") for i in range(4)]
    return (FQ2([v[0], v[1]]), FQ2([v[2], v[3]]), FQ2([1, 0]))


def main():
    doc = json.loads(Path(sys.argv[1]).read_text())
    C = nr.dec_g1(bytes.fromhex(doc["C"][2:]))
    W = dec_g2(doc["issuer_key"]) if doc.get("issuer_key") else None
    for it in doc["items"]:
        addr = int(it["address"], 16)
        cx = nr.Context(doc["chain_id"], addr, addr, bytes.fromhex(it["ctx"][2:]))
        proof = bytes.fromhex(it["proof"][2:])
        ok, why = nr.verify(C, cx, proof) if it["kind"] == "s4" else bbs.verify(C, cx, W, it["L"], proof)
        it["ok_py"], it["reason_py"] = ok, why
    Path(sys.argv[2]).write_text(json.dumps(doc, indent=1))


if __name__ == "__main__":
    main()
