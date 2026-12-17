"""nonrev.py — reference implementation of the zero-knowledge non-revocation proof (S4).

Follows the protocol specification v0.3 (KZG-committed revocation polynomial with a
dummy root, single pairing-product check, Fiat-Shamir with keccak256). Variable-time,
unaudited, for test vectors and gas measurements only.

Group arithmetic: py_ecc (optimized_bls12_381). KZG commitments and witnesses: c-kzg
over the EIP-4844 setup (Lagrange form), which equals the monomial-form MSM of the
spec (checked in test_nonrev.py).
"""
from __future__ import annotations

import secrets
import sys
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from Crypto.Hash import keccak
from py_ecc.bls.hash_to_curve import hash_to_G1
from py_ecc.bls.point_compression import decompress_G1, decompress_G2
from py_ecc.bls.typing import G1Compressed, G2Compressed
from py_ecc.optimized_bls12_381 import (FQ, FQ12, G1, G2, Z1, add, b, curve_order, final_exponentiate, is_inf,
                                        is_on_curve, multiply, neg, normalize, pairing)
from py_ecc.optimized_bls12_381.optimized_pairing import miller_loop
import hashlib

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "bindings" / "python"))
import ckzg  # noqa: E402
import oneProofOffChain_KZG as kzgoff  # noqa: E402
from kzg_constants import BLS_MODULUS  # noqa: E402

P = curve_order
assert P == BLS_MODULUS
TS_PATH = REPO / "src" / "trusted_setup.txt"
CAPACITY = 4094  # real revocations; the dummy root a_0 = 0 takes one degree
VERSION = b"KZG-NONREV-V0.3"
DST = b"KZG-NONREV-V0.3-GEN_BLS12381G1_XMD:SHA-256_SSWU_RO_"


# ------------------------------------------------------------------ encodings

def kec(data: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=data).digest()


def fp(v) -> bytes:
    return int(v).to_bytes(64, "big")


def enc_g1(pt) -> bytes:
    if is_inf(pt):
        return bytes(128)
    x, y = normalize(pt)
    return fp(x) + fp(y)


def enc_g2(pt) -> bytes:
    if is_inf(pt):
        return bytes(256)
    x, y = normalize(pt)
    return fp(x.coeffs[0]) + fp(x.coeffs[1]) + fp(y.coeffs[0]) + fp(y.coeffs[1])


def dec_g1(data: bytes):
    """EIP-2537 G1 decoding with on-curve and subgroup checks. Raises ValueError."""
    if len(data) != 128:
        raise ValueError("G1 length")
    if data == bytes(128):
        return Z1
    for half in (data[:64], data[64:]):
        if half[:16] != bytes(16):
            raise ValueError("G1 padding")
    x, y = int.from_bytes(data[:64], "big"), int.from_bytes(data[64:], "big")
    from py_ecc.optimized_bls12_381 import field_modulus
    if x >= field_modulus or y >= field_modulus:
        raise ValueError("G1 coordinate")
    pt = (FQ(x), FQ(y), FQ(1))
    if not is_on_curve(pt, b):
        raise ValueError("G1 not on curve")
    if not is_inf(multiply(pt, P)):
        raise ValueError("G1 not in subgroup")
    return pt


def scalar(v: int) -> bytes:
    return int(v).to_bytes(32, "big")


# ------------------------------------------------------------------ parameters

@lru_cache(maxsize=1)
def srs():
    tokens = TS_PATH.read_text().split()
    n1, n2 = int(tokens[0]), int(tokens[1])
    g2 = tokens[2 + n1: 2 + n1 + n2]
    mono = tokens[2 + n1 + n2: 2 + 2 * n1 + n2]

    def g1c(h):
        return decompress_G1(G1Compressed(int(h, 16)))

    def g2c(h):
        raw = bytes.fromhex(h)
        return decompress_G2(G2Compressed((int.from_bytes(raw[:48], "big"), int.from_bytes(raw[48:], "big"))))

    tau2 = g2c(g2[1])
    tau1 = g1c(mono[1])
    assert normalize(g2c(g2[0])) == normalize(G2) and normalize(g1c(mono[0])) == normalize(G1)
    return {"tau1": tau1, "tau2": tau2, "mono_hex": mono}


@lru_cache(maxsize=1)
def params():
    H = hash_to_G1(VERSION + b" generator H", DST, hashlib.sha256)
    K = hash_to_G1(VERSION + b" generator K", DST, hashlib.sha256)
    s = srs()
    pre = kec(VERSION + b" params") + enc_g1(G1) + enc_g2(G2) + enc_g2(s["tau2"]) + enc_g1(H) + enc_g1(K)
    assert len(pre) == 32 + 128 + 256 + 256 + 128 + 128
    return {
        "H": H, "K": K, "tau1": s["tau1"], "tau2": s["tau2"], "negG2": neg(G2),
        "params_hash": kec(pre), "fs_tag": kec(VERSION + b" Fiat-Shamir"),
    }


@lru_cache(maxsize=1)
def trusted_setup():
    return ckzg.load_trusted_setup(str(TS_PATH), 0)


# ------------------------------------------------------------------ registry (off-chain)

DOMAIN = kzgoff.evaluation_domain()


def evals_of(revoked: Sequence[int]) -> List[int]:
    """f(X) = X * prod(X - a_i) on the blob domain."""
    out = []
    for d in DOMAIN:
        acc = d
        for a in revoked:
            acc = acc * (d - a) % P
        out.append(acc)
    return out


def evals_times(evals: List[int], a: int) -> List[int]:
    return [e * (d - a) % P for e, d in zip(evals, DOMAIN)]


def blob(evals: List[int]) -> bytes:
    return b"".join(v.to_bytes(32, "big") for v in evals)


def commit_evals(evals: List[int]):
    if len([1 for _ in evals]) != 4096:
        raise ValueError("domain size")
    return decompress_G1(G1Compressed(int.from_bytes(bytes(ckzg.blob_to_kzg_commitment(blob(evals), trusted_setup())), "big")))


def commit(revoked: Sequence[int]):
    if len(revoked) > CAPACITY:
        raise ValueError("more than 4094 revocations")
    return commit_evals(evals_of(revoked))


def f_at(revoked: Sequence[int], x: int) -> int:
    acc = x % P
    for a in revoked:
        acc = acc * (x - a) % P
    return acc


# ------------------------------------------------------------------ holder

def witness_from_evals(evals: List[int], r: int) -> Tuple[object, int]:
    proof, y = ckzg.compute_kzg_proof(blob(evals), scalar(r % P), trusted_setup())
    w = decompress_G1(G1Compressed(int.from_bytes(bytes(proof), "big")))
    return w, int.from_bytes(bytes(y), "big")


def update_witness(c_old, r: int, w, y: int, a: int):
    return add(c_old, multiply(w, (r - a) % P)), y * (r - a) % P


@dataclass
class Context:
    chain_id: int
    verifier: int  # address as int
    registry: int
    ctx: bytes  # 32 bytes

    def words(self) -> bytes:
        return scalar(self.chain_id) + scalar(self.verifier) + scalar(self.registry)


def challenge(cx: Context, C, A, B, D, T1, T2, T3, extra: bytes = b"") -> int:
    pp = params()
    pre = pp["fs_tag"] + pp["params_hash"] + cx.words() + b"".join(enc_g1(X) for X in (C, A, B, D, T1, T2, T3)) + cx.ctx
    assert len(pre) == 1088
    return int.from_bytes(kec(pre + extra), "big") % P


def rand_scalar(rng=None, nonzero=False) -> int:
    while True:
        v = (rng.getrandbits(256) if rng else secrets.randbits(256)) % P
        if v or not nonzero:
            return v


@dataclass
class Proof:
    A: object
    B: object
    D: object
    c: int
    z: Tuple[int, int, int, int, int, int]  # rho, delta, r, s, u, t

    def encode(self) -> bytes:
        return enc_g1(self.A) + enc_g1(self.B) + enc_g1(self.D) + scalar(self.c) + b"".join(scalar(v) for v in self.z)


def decode_proof(data: bytes) -> Proof:
    if len(data) != 608:
        raise ValueError("proof length")
    A, B, D = dec_g1(data[0:128]), dec_g1(data[128:256]), dec_g1(data[256:384])
    nums = [int.from_bytes(data[384 + 32 * i: 416 + 32 * i], "big") for i in range(7)]
    if any(v >= P for v in nums):
        raise ValueError("non-canonical scalar")
    return Proof(A, B, D, nums[0], tuple(nums[1:]))


def first_round(C, r: int, w, y: int, rng=None, k_r: Optional[int] = None):
    """Commitments and nonces of Prove (3.4) before the challenge. Used alone (S4) or
    jointly with a BBS presentation (S5) that supplies k_r and adds to the challenge."""
    if y % P == 0 or is_inf(w):
        raise ValueError("revoked handle or w = O: cannot prove")
    pp = params()
    rho = rand_scalar(rng, nonzero=True)
    A = multiply(w, rho)
    delta = rho * y % P
    B = add(add(multiply(C, rho), neg(multiply(G1, delta))), multiply(A, r))
    s = rand_scalar(rng)
    D = add(multiply(pp["H"], delta), multiply(pp["K"], s))
    u = pow(delta, -1, P)
    t = (-u * s) % P
    k = [rand_scalar(rng) for _ in range(6)]
    if k_r is not None:
        k[2] = k_r
    k_rho, k_delta, kr, k_s, k_u, k_t = k
    T1 = add(add(multiply(C, k_rho), neg(multiply(G1, k_delta))), multiply(A, kr))
    T2 = add(multiply(pp["H"], k_delta), multiply(pp["K"], k_s))
    T3 = add(multiply(D, k_u), multiply(pp["K"], k_t))
    return {"A": A, "B": B, "D": D, "T": (T1, T2, T3), "x": (rho, delta, r % P, s, u, t), "k": tuple(k)}


def finish(st, c: int) -> Proof:
    z = tuple((k + c * x) % P for k, x in zip(st["k"], st["x"]))
    return Proof(st["A"], st["B"], st["D"], c, z)


def prove(C, r: int, w, y: int, cx: Context, rng=None) -> Proof:
    st = first_round(C, r, w, y, rng)
    c = challenge(cx, C, st["A"], st["B"], st["D"], *st["T"])
    return finish(st, c)


def recompute_T(C, pf: Proof):
    pp = params()
    zr, zd, zrr, zs, zu, zt = pf.z
    mc = (P - pf.c) % P
    T1 = add(add(add(multiply(C, zr), multiply(G1, (P - zd) % P)), multiply(pf.A, zrr)), multiply(pf.B, mc))
    T2 = add(add(multiply(pp["H"], zd), multiply(pp["K"], zs)), multiply(pf.D, mc))
    T3 = add(add(multiply(pf.D, zu), multiply(pp["K"], zt)), multiply(pp["H"], mc))
    return T1, T2, T3


def pairing_product_is_one(pairs) -> bool:
    acc = FQ12.one()
    for g1p, g2p in pairs:
        if is_inf(g1p) or is_inf(g2p):
            continue
        acc = acc * miller_loop(g2p, g1p)
    return final_exponentiate(acc) == FQ12.one()


def verify(C, cx: Context, proof_bytes: bytes, extra_challenge: bytes = b"") -> Tuple[bool, str]:
    try:
        pf = decode_proof(proof_bytes)
    except ValueError as e:
        return False, f"decode: {e}"
    if is_inf(C):
        return False, "C = O"
    if is_inf(pf.A):
        return False, "A = O"
    T = recompute_T(C, pf)
    if challenge(cx, C, pf.A, pf.B, pf.D, *T, extra=extra_challenge) != pf.c:
        return False, "challenge mismatch"
    if not pairing_product_is_one([(pf.A, params()["tau2"]), (pf.B, params()["negG2"])]):
        return False, "pairing"
    return True, "ok"


# ------------------------------------------------------------------ registry contract model

def update_check(C, a: int, C_new, n: int) -> Tuple[bool, str]:
    if not 0 <= a < P:
        return False, "a out of range"
    if is_inf(C_new):
        return False, "C' = O"
    if n >= CAPACITY:
        return False, "registry full"
    lhs = add(C_new, multiply(C, a))
    ok = pairing_product_is_one([(lhs, params()["negG2"]), (C, params()["tau2"])])
    return ok, "ok" if ok else "pairing"
