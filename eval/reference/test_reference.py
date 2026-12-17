"""Unit tests for the S4/S5 reference (spec v0.3 + BBS composition). Run: npm run test:reference"""
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bbs  # noqa: E402
import nonrev as nr  # noqa: E402
from py_ecc.optimized_bls12_381 import G1, normalize  # noqa: E402

CX = nr.Context(31337, 0xABC, 0xABC, b"\x01" * 32)


@pytest.fixture(scope="module")
def state():
    rng = random.Random(11)
    revoked = [rng.randrange(1, nr.P) for _ in range(5)]
    ev = nr.evals_of(revoked)
    return rng, revoked, ev, nr.commit_evals(ev)


def test_initial_state_is_tau1():
    assert normalize(nr.commit(([]))) == normalize(nr.params()["tau1"])


def test_completeness_and_revoked(state):
    rng, revoked, ev, C = state
    r = rng.randrange(1, nr.P)
    w, y = nr.witness_from_evals(ev, r)
    assert y == nr.f_at(revoked, r) != 0
    assert nr.verify(C, CX, nr.prove(C, r, w, y, CX, rng).encode()) == (True, "ok")
    wr, yr = nr.witness_from_evals(ev, revoked[0])
    assert yr == 0
    with pytest.raises(ValueError):
        nr.prove(C, revoked[0], wr, yr, CX, rng)
    # cheating: membership witness with a claimed y = 1 fails
    st = nr.first_round(C, revoked[0], wr, 1, rng)
    pf = nr.finish(st, nr.challenge(CX, C, st["A"], st["B"], st["D"], *st["T"]))
    assert not nr.verify(C, CX, pf.encode())[0]


def test_tampering_and_context(state):
    rng, revoked, ev, C = state
    r = rng.randrange(1, nr.P)
    w, y = nr.witness_from_evals(ev, r)
    pf = nr.prove(C, r, w, y, CX, rng).encode()
    for off in (127, 255, 383, 415, 447, 511, 607):
        b = bytearray(pf)
        b[off] ^= 1
        assert not nr.verify(C, CX, bytes(b))[0]
    assert not nr.verify(C, nr.Context(1, 0xABC, 0xABC, CX.ctx), pf)[0]
    assert not nr.verify(C, nr.Context(31337, 0xABD, 0xABD, CX.ctx), pf)[0]
    assert not nr.verify(C, nr.Context(31337, 0xABC, 0xABC, b"\x02" * 32), pf)[0]


def test_update_check_and_witness_update(state):
    rng, revoked, ev, C = state
    a = rng.randrange(1, nr.P)
    ev2 = nr.evals_times(ev, a)
    C2 = nr.commit_evals(ev2)
    assert nr.update_check(C, a, C2, 5)[0]
    assert not nr.update_check(C, a + 1, C2, 5)[0]
    assert not nr.update_check(C, a, C2, nr.CAPACITY)[0]
    r = rng.randrange(1, nr.P)
    w, y = nr.witness_from_evals(ev, r)
    w2, y2 = nr.update_witness(C, r, w, y, a)
    wd, yd = nr.witness_from_evals(ev2, r)
    assert normalize(w2) == normalize(wd) and y2 == yd
    # stale proof fails against the new commitment
    assert not nr.verify(C2, CX, nr.prove(C, r, w, y, CX, rng).encode())[0]


def test_empty_set_with_dummy_root():
    rng = random.Random(3)
    ev = nr.evals_of([])
    C = nr.commit_evals(ev)
    r = rng.randrange(1, nr.P)
    w, y = nr.witness_from_evals(ev, r)
    assert normalize(w) == normalize(G1) and y == r
    assert nr.verify(C, CX, nr.prove(C, r, w, y, CX, rng).encode())[0]


def test_bbs_composition(state):
    rng, revoked, ev, C = state
    x, W = bbs.keygen(rng)
    r = rng.randrange(1, nr.P)
    w, y = nr.witness_from_evals(ev, r)
    msgs = [r, 5, 6]
    sig = bbs.sign(x, msgs, rng)
    assert bbs.verify_signature(W, msgs, sig)
    pf = bbs.prove(C, r, w, y, msgs, sig, W, CX, rng)
    assert bbs.verify(C, CX, W, 3, pf) == (True, "ok")
    assert not bbs.verify(C, CX, W, 4, pf + bytes(32))[0]  # message count is bound
    with pytest.raises(ValueError):
        bbs.prove(C, r, w, y, [r + 1, 5, 6], sig, W, CX, rng)  # message 1 must be the handle
    st = nr.first_round(C, r, w, y, rng)
    alone = nr.finish(st, nr.challenge(CX, C, st["A"], st["B"], st["D"], *st["T"])).encode()
    assert not bbs.verify(C, CX, W, 3, alone + pf[608:])[0]  # two challenges do not compose
