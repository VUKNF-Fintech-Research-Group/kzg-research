#!/usr/bin/env python3
"""gen_vectors.py — cross-implementation test vectors for S4 (spec v0.3) and S5 (BBS composition).

Usage (repo root): .venv/bin/python eval/reference/gen_vectors.py
Writes eval/data/inputs/vectors_s4s5.json. Deterministic (seeded PRNG: fine for vectors,
never for real proofs). Addresses are the first four Hardhat deployments from the default
account (nonces 0..3): S4 registry, S5 with L = 2, 5, 10. eval/scripts/vectors.js deploys in
that order and asserts the addresses.
"""
import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bbs  # noqa: E402
import nonrev as nr  # noqa: E402
from py_ecc.optimized_bls12_381 import G1, Z1, add, multiply  # noqa: E402

OUT = HERE.parents[1] / "eval" / "data" / "inputs" / "vectors_s4s5.json"
CHAIN = 31337
ADDR = {"S4": 0x5FbDB2315678afecb367f032d93F642f64180aa3, 2: 0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512,
        5: 0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0, 10: 0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9}


def hx(b: bytes) -> str:
    return "0x" + b.hex()


def flip(data: bytes, offset: int) -> bytes:
    b = bytearray(data)
    b[offset] ^= 0x01
    return bytes(b)


def main():
    rng = random.Random(20261113)
    # ---------------- registry: 3 accepted revocations, 3 rejected updates
    ev = nr.evals_of([])
    C = nr.commit_evals(ev)
    revoked, updates, states = [], [], [C]
    for _ in range(3):
        a = rng.randrange(1, nr.P)
        ev = nr.evals_times(ev, a)
        Cn = nr.commit_evals(ev)
        ok, why = nr.update_check(C, a, Cn, len(revoked))
        assert ok, why
        updates.append({"name": f"accept_revoke_{len(revoked) + 1}", "a": str(a), "C_new": hx(nr.enc_g1(Cn)), "expected": True})
        revoked.append(a)
        C = Cn
        states.append(C)
    bad_a = (revoked[-1] + 1) % nr.P
    ev_bad = nr.evals_times(ev, bad_a)
    C_bad_next = nr.commit_evals(ev_bad)
    rej_updates = [
        {"name": "reject_wrong_a", "a": str((bad_a + 1) % nr.P), "C_new": hx(nr.enc_g1(C_bad_next)), "expected": False},
        {"name": "reject_identity", "a": str(bad_a), "C_new": hx(bytes(128)), "expected": False},
        {"name": "reject_noncanonical_a", "a": str(bad_a + nr.P), "C_new": hx(nr.enc_g1(C_bad_next)), "expected": False},
    ]
    for u in rej_updates:
        a = int(u["a"])
        ok = (a < nr.P) and nr.update_check(C, a, nr.dec_g1(bytes.fromhex(u["C_new"][2:])), 3)[0]
        assert not ok, u["name"]
    C_prev = states[-2]

    def cx_for(addr, ctx=b"\x05" * 32, chain=CHAIN):
        return nr.Context(chain, addr, addr, ctx)

    # ---------------- S4 proof vectors against the final state
    holders = [rng.randrange(1, nr.P) for _ in range(2)]
    proofs = []

    def add_vec(name, proof: bytes, expected: bool, reason: str, ctx=b"\x05" * 32):
        got = nr.verify(C, cx_for(ADDR["S4"], ctx), proof)
        assert got[0] == expected, (name, got)
        proofs.append({"name": name, "proof": hx(proof), "ctx": hx(ctx), "expected": expected, "reason_py": got[1], "why": reason})

    good = []
    for i, r in enumerate(holders):
        w, y = nr.witness_from_evals(ev, r)
        for ctx in (b"\x05" * 32, bytes(range(32))):
            pf = nr.prove(C, r, w, y, cx_for(ADDR["S4"], ctx), rng).encode()
            add_vec(f"accept_holder{i}_ctx{ctx[1]}", pf, True, "honest", ctx)
            good.append((pf, ctx, r, w, y))
    pf0, ctx0, r0, w0, y0 = good[0]
    # tampering: every field once
    for name, off in [("A", 0), ("B", 128), ("D", 256), ("c", 415), ("z_rho", 447), ("z_delta", 479), ("z_r", 511),
                      ("z_s", 543), ("z_u", 575), ("z_t", 607)]:
        b = flip(pf0, off if name in ("c",) or name.startswith("z_") else off + 127)
        exp = False
        add_vec(f"reject_tampered_{name}", b, exp, "tampered field")
    # revoked handle: membership witness, claimed y = 1 (honest prover aborts on y = 0)
    a_rev = revoked[1]
    w_m, y_m = nr.witness_from_evals(ev, a_rev)
    assert y_m == 0
    st = nr.first_round(C, a_rev, w_m if not nr.is_inf(w_m) else G1, 1, rng)
    pf_rev = nr.finish(st, nr.challenge(cx_for(ADDR["S4"]), C, st["A"], st["B"], st["D"], *st["T"])).encode()
    add_vec("reject_revoked_handle_fake_y", pf_rev, False, "revoked handle, membership witness, y := 1")
    # context and binding
    add_vec("reject_wrong_ctx", pf0, False, "proof for ctx 0x05.., verified under another ctx", ctx=b"\x06" * 32)
    pf_other_chain = nr.prove(C, r0, w0, y0, cx_for(ADDR["S4"], ctx0, chain=1), rng).encode()
    add_vec("reject_wrong_chain", pf_other_chain, False, "challenge for chain id 1")
    pf_other_reg = nr.prove(C, r0, w0, y0, cx_for(ADDR[2], ctx0), rng).encode()
    add_vec("reject_wrong_registry", pf_other_reg, False, "challenge for another verifier address")
    # stale commitment: proof against the previous state
    ev_prev = nr.evals_of(revoked[:-1])
    wp, yp = nr.witness_from_evals(ev_prev, r0)
    pf_stale = nr.prove(C_prev, r0, wp, yp, cx_for(ADDR["S4"]), rng).encode()
    add_vec("reject_stale_commitment", pf_stale, False, "proof made before the last revocation")
    # A = O, non-canonical scalar, invalid point, wrong length
    zero_a = bytes(128) + pf0[128:]
    add_vec("reject_identity_A", zero_a, False, "A = O")
    nc = bytearray(pf0)
    z = int.from_bytes(pf0[416:448], "big") + nr.P
    nc[416:448] = z.to_bytes(32, "big")
    add_vec("reject_noncanonical_scalar", bytes(nc), False, "z_rho + p")
    off_curve = bytes(63) + b"\x01" + bytes(63) + b"\x02"
    add_vec("reject_point_not_on_curve", off_curve + pf0[128:], False, "A not on the curve")
    # pairing-only failure: swap B for 2*B... recompute challenge consistently is impossible without
    # changing T1; instead use the honest transcript with B replaced and challenge recomputed by a
    # prover who ignores R1 consistency.
    st = nr.first_round(C, r0, w0, y0, rng)
    st["B"] = add(st["B"], G1)
    st["T"] = (add(st["T"][0], multiply(G1, 0)), st["T"][1], st["T"][2])
    zc = nr.challenge(cx_for(ADDR["S4"]), C, st["A"], st["B"], st["D"], *st["T"])
    bad = nr.finish(st, zc)
    add_vec("reject_B_not_tau_A", bad.encode(), False, "B shifted by G1; Sigma part inconsistent")
    # pairing-only failure: another holder's witness with this holder's (r, y). R1-R3 hold by
    # construction (B is computed from them), so only step 6 fails.
    w_other, _ = nr.witness_from_evals(ev, holders[1])
    pf_po = nr.prove(C, r0, w_other, y0, cx_for(ADDR["S4"]), rng).encode()
    assert nr.verify(C, cx_for(ADDR["S4"]), pf_po)[1] == "pairing"
    add_vec("reject_pairing_only", pf_po, False, "wrong witness; only the pairing check fails")

    # ---------------- S5 vectors
    x, W = bbs.keygen(rng)
    s5 = []
    for L in (2, 5, 10):
        r = holders[0]
        w, y = nr.witness_from_evals(ev, r)
        msgs = [r] + [rng.randrange(nr.P) for _ in range(L - 1)]
        sig = bbs.sign(x, msgs, rng)
        assert bbs.verify_signature(W, msgs, sig)
        cx = cx_for(ADDR[L])
        pf = bbs.prove(C, r, w, y, msgs, sig, W, cx, rng)

        def addv(name, proof, expected, why, LL=L):
            got = bbs.verify(C, cx, W, LL, proof)
            assert got[0] == expected, (name, got)
            s5.append({"L": L, "name": name, "proof": hx(proof), "ctx": hx(cx.ctx), "expected": expected, "reason_py": got[1], "why": why})

        addv("accept", pf, True, "honest joint presentation")
        addv("reject_tampered_m_last", flip(pf, len(pf) - 1), False, "last message response")
        addv("reject_tampered_Abar", flip(pf, 608 + 127), False, "Abar")
        addv("reject_tampered_z_r", flip(pf, 511), False, "shared handle response")
        # two independent challenges (the unsafe composition) must fail
        st = nr.first_round(C, r, w, y, rng)
        s4_alone = nr.finish(st, nr.challenge(cx, C, st["A"], st["B"], st["D"], *st["T"])).encode()
        addv("reject_two_challenges", s4_alone + pf[608:], False, "S4 part with its own challenge")
        # handle swap: credential for another handle, S4 part for r
        r_other = holders[1]
        msgs_o = [r_other] + msgs[1:]
        sig_o = bbs.sign(x, msgs_o, rng)
        pf_o = bbs.prove(C, r_other, *nr.witness_from_evals(ev, r_other), msgs_o, sig_o, W, cx, rng)
        addv("reject_handle_swap", pf[:608] + pf_o[608:], False, "S4 proof of r with BBS proof of r'")
        # forged credential: signature by another key
        x2, _ = bbs.keygen(rng)
        sig_f = bbs.sign(x2, msgs, rng)
        addv("reject_wrong_issuer", bbs.prove(C, r, w, y, msgs, sig_f, W, cx, rng), False, "signature from another issuer key")

    doc = {
        "description": "Generated by eval/reference/gen_vectors.py. Do not edit by hand.",
        "chain_id": CHAIN, "addresses": {str(k): hex(v) for k, v in ADDR.items()},
        "registry": {"initial": hx(nr.enc_g1(states[0])), "updates": updates, "rejected_updates": rej_updates,
                     "final": hx(nr.enc_g1(C)), "revoked": [str(a) for a in revoked]},
        "s4": proofs, "s5": {"issuer_key": hx(nr.enc_g2(W)), "vectors": s5},
    }
    OUT.write_text(json.dumps(doc, indent=1))
    print(f"wrote {OUT.relative_to(HERE.parents[1])}: {len(updates) + len(rej_updates)} updates, {len(proofs)} S4, {len(s5)} S5 vectors")


if __name__ == "__main__":
    main()
