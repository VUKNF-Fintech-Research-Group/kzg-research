"""bbs.py — BBS presentation composed with the non-revocation proof (S5).

Composition (this repository's profile, written for the benchmark; NOT a reviewed design):

* Signature: BBS over BLS12-381 (Tessaro-Zhu short form, as in draft-irtf-cfrg-bbs-signatures).
  sk x, PK W = x*G2. Messages m_1..m_L in Z_p, m_1 = the revocation handle r.
  B = P1 + sum H_i*m_i ; signature (A, e) with A = (1/(x+e))*B.
* Presentation: the IETF ProofGen form with every message hidden:
    D = r2*B, Abar = (r1*r2)*A, Bbar = r1*D - e*Abar,  r3 = 1/r2
    T1b = e~*Abar + r1~*D,   T2b = r3~*D + sum H_i*m~_i
    e^ = e~ + e*c, r1^ = r1~ - r1*c, r3^ = r3~ - r3*c, m^_i = m~_i + m_i*c
* Binding to the revocation proof (spec v0.3, gap G1): ONE challenge and ONE nonce for the
  handle. m~_1 = k_r of the non-revocation proof, and c = keccak256(S4 preimage || BBS_TAG ||
  L || W || Abar || Bbar || D || T1b || T2b) mod p. Then m^_1 = z_r, sent once.
  L and W are in the challenge, so the message count and issuer key are bound.
* Pairing: the two checks  e(A,[tau]_2) e(B,-G2) = 1  and  e(Abar,W) e(Bbar,-G2) = 1  are
  merged with gamma = keccak256(BATCH_TAG || c) mod p into
      e(A,[tau]_2) * e(gamma*Abar, W) * e(B + gamma*Bbar, -G2) = 1
  (3 pairs). All four points are in the challenge preimage, so gamma is fixed after them;
  a false pair of equations passes with probability at most 1/p over gamma.

Open, not handled here (as in the earlier review): no written joint extractor, issuer-side
malleability of responses, zero-knowledge of the composition only argued informally.
"""
from __future__ import annotations

import hashlib
from functools import lru_cache
from typing import List, Sequence, Tuple

from py_ecc.bls.hash_to_curve import hash_to_G1
from py_ecc.optimized_bls12_381 import G1, G2, Z1, add, is_inf, multiply, neg, normalize

import nonrev as nr
from nonrev import P, enc_g1, enc_g2, kec, scalar

MAX_MESSAGES = 10
DST = b"KZG-NONREV-V0.3-BBS-GEN_BLS12381G1_XMD:SHA-256_SSWU_RO_"


@lru_cache(maxsize=1)
def params():
    P1 = hash_to_G1(b"KZG-NONREV-V0.3 BBS P1", DST, hashlib.sha256)
    H = [P1] + [hash_to_G1(b"KZG-NONREV-V0.3 BBS H_%d" % i, DST, hashlib.sha256) for i in range(1, MAX_MESSAGES + 1)]
    return {"P1": P1, "H": H, "tag": kec(b"KZG-NONREV-V0.3 BBS presentation"), "batch_tag": kec(b"KZG-NONREV-V0.3 pairing batch")}


def keygen(rng) -> Tuple[int, object]:
    x = nr.rand_scalar(rng, nonzero=True)
    return x, multiply(G2, x)


def msg_point(msgs: Sequence[int]):
    pp = params()
    Bp = pp["P1"]
    for i, m in enumerate(msgs, start=1):
        Bp = add(Bp, multiply(pp["H"][i], m % P))
    return Bp


def sign(x: int, msgs: Sequence[int], rng) -> Tuple[object, int]:
    if not 1 <= len(msgs) <= MAX_MESSAGES:
        raise ValueError("message count")
    while True:
        e = nr.rand_scalar(rng, nonzero=True)
        if (x + e) % P:
            break
    return multiply(msg_point(msgs), pow(x + e, -1, P)), e


def verify_signature(W, msgs, sig) -> bool:
    A, e = sig
    return nr.pairing_product_is_one([(A, add(W, multiply(G2, e))), (msg_point(msgs), neg(G2))])


def bbs_extra(L: int, W, Abar, Bbar, Db, T1b, T2b) -> bytes:
    return params()["tag"] + scalar(L) + enc_g2(W) + b"".join(enc_g1(X) for X in (Abar, Bbar, Db, T1b, T2b))


def prove(C, r: int, w, y: int, msgs: Sequence[int], sig, W, cx: nr.Context, rng) -> bytes:
    """Joint presentation. msgs[0] must equal r."""
    L = len(msgs)
    if msgs[0] % P != r % P:
        raise ValueError("message 1 must be the handle")
    pp = params()
    A, e = sig
    # BBS first round
    r1, r2 = nr.rand_scalar(rng, True), nr.rand_scalar(rng, True)
    r3 = pow(r2, -1, P)
    Bm = msg_point(msgs)
    Db = multiply(Bm, r2)
    Abar = multiply(A, r1 * r2 % P)
    Bbar = add(multiply(Db, r1), neg(multiply(Abar, e)))
    et, r1t, r3t = (nr.rand_scalar(rng) for _ in range(3))
    mt = [nr.rand_scalar(rng) for _ in range(L)]
    T1b = add(multiply(Abar, et), multiply(Db, r1t))
    T2b = multiply(Db, r3t)
    for i in range(L):
        T2b = add(T2b, multiply(pp["H"][i + 1], mt[i]))
    # Non-revocation first round with the shared handle nonce
    st = nr.first_round(C, r, w, y, rng, k_r=mt[0])
    c = nr.challenge(cx, C, st["A"], st["B"], st["D"], *st["T"], extra=bbs_extra(L, W, Abar, Bbar, Db, T1b, T2b))
    s4 = nr.finish(st, c)
    assert s4.z[2] == (mt[0] + c * r) % P
    eh = (et + e * c) % P
    r1h = (r1t - r1 * c) % P
    r3h = (r3t - r3 * c) % P
    mh = [(mt[i] + msgs[i] * c) % P for i in range(1, L)]
    return s4.encode() + enc_g1(Abar) + enc_g1(Bbar) + enc_g1(Db) + scalar(eh) + scalar(r1h) + scalar(r3h) + b"".join(scalar(v) for v in mh)


def proof_length(L: int) -> int:
    return 608 + 3 * 128 + 3 * 32 + 32 * (L - 1)


def verify(C, cx: nr.Context, W, L: int, data: bytes) -> Tuple[bool, str]:
    if not 1 <= L <= MAX_MESSAGES or len(data) != proof_length(L):
        return False, "length"
    try:
        s4 = nr.decode_proof(data[:608])
        Abar, Bbar, Db = (nr.dec_g1(data[608 + 128 * i: 736 + 128 * i]) for i in range(3))
    except ValueError as ex:
        return False, f"decode: {ex}"
    off = 608 + 384
    nums = [int.from_bytes(data[off + 32 * i: off + 32 * i + 32], "big") for i in range(3 + L - 1)]
    if any(v >= P for v in nums):
        return False, "decode: non-canonical scalar"
    eh, r1h, r3h, mh = nums[0], nums[1], nums[2], nums[3:]
    if is_inf(C):
        return False, "C = O"
    if is_inf(s4.A):
        return False, "A = O"
    if is_inf(Abar):
        return False, "Abar = O"
    pp = params()
    c = s4.c
    T = nr.recompute_T(C, s4)
    T1b = add(add(multiply(Bbar, c), multiply(Abar, eh)), multiply(Db, r1h))
    T2b = add(add(multiply(pp["P1"], c), multiply(Db, r3h)), multiply(pp["H"][1], s4.z[2]))
    for i in range(1, L):
        T2b = add(T2b, multiply(pp["H"][i + 1], mh[i - 1]))
    if nr.challenge(cx, C, s4.A, s4.B, s4.D, *T, extra=bbs_extra(L, W, Abar, Bbar, Db, T1b, T2b)) != c:
        return False, "challenge mismatch"
    gamma = int.from_bytes(kec(pp["batch_tag"] + scalar(c)), "big") % P
    ok = nr.pairing_product_is_one([
        (s4.A, nr.params()["tau2"]),
        (multiply(Abar, gamma), W),
        (add(s4.B, multiply(Bbar, gamma)), nr.params()["negG2"]),
    ])
    return (True, "ok") if ok else (False, "pairing")
