pragma circom 2.1.6;

// Groth16 baselines for the EXP-001 benchmark (BN254, circomlib Poseidon / EdDSA-Poseidon).
//
// S3  NonRevMerkle(depth):          the holder knows a handle h, committed as cm = Poseidon(h, salt),
//                                   that lies strictly inside a gap (lo, hi) of the sorted revocation
//                                   list; the gap leaf Poseidon(lo, hi) is in the tree with root `root`.
// S6  FullPresentation(depth, L):   the holder knows a credential (m_1..m_L), m_1 = h, signed by the
//                                   issuer key (Ax, Ay) with EdDSA-Poseidon over Poseidon(m_1..m_L),
//                                   and h is not revoked as in S3. All messages are hidden.
//
// Handles live in the BN254 scalar field (the EVM's pairing-friendly precompile curve); sentinels are
// 0 and p - 1. Tree: fixed depth, leaf index bits as path directions, empty leaves = 0.
// `ctx` is a public input bound by a dummy constraint, the Groth16 analogue of the context in S4/S5.

include "../../node_modules/circomlib/circuits/poseidon.circom";
include "../../node_modules/circomlib/circuits/bitify.circom";
include "../../node_modules/circomlib/circuits/comparators.circom";
include "../../node_modules/circomlib/circuits/eddsaposeidon.circom";

// out = 1 iff a < b, for any two field elements (canonical 254-bit decompositions, two 127-bit limbs).
template FieldLessThan() {
    signal input a;
    signal input b;
    signal output out;
    component ab = Num2Bits_strict();
    component bb = Num2Bits_strict();
    ab.in <== a;
    bb.in <== b;
    var aLo = 0; var aHi = 0; var bLo = 0; var bHi = 0;
    var e = 1;
    for (var i = 0; i < 127; i++) {
        aLo += ab.out[i] * e;
        bLo += bb.out[i] * e;
        aHi += ab.out[127 + i] * e;
        bHi += bb.out[127 + i] * e;
        e += e;
    }
    component ltHi = LessThan(127);
    ltHi.in[0] <== aHi;
    ltHi.in[1] <== bHi;
    component eqHi = IsEqual();
    eqHi.in[0] <== aHi;
    eqHi.in[1] <== bHi;
    component ltLo = LessThan(127);
    ltLo.in[0] <== aLo;
    ltLo.in[1] <== bLo;
    signal loBranch <== eqHi.out * ltLo.out;
    out <== ltHi.out + loBranch; // at most one term is 1
}

// Root of a fixed-depth Poseidon tree from a leaf and its path.
template MerkleRoot(depth) {
    signal input leaf;
    signal input pathElements[depth];
    signal input pathIndices[depth];
    signal output root;
    component h[depth];
    signal cur[depth + 1];
    signal left[depth];
    signal right[depth];
    cur[0] <== leaf;
    for (var i = 0; i < depth; i++) {
        pathIndices[i] * (1 - pathIndices[i]) === 0;
        // index bit 0: current node on the left
        left[i] <== cur[i] + pathIndices[i] * (pathElements[i] - cur[i]);
        right[i] <== pathElements[i] + pathIndices[i] * (cur[i] - pathElements[i]);
        h[i] = Poseidon(2);
        h[i].inputs[0] <== left[i];
        h[i].inputs[1] <== right[i];
        cur[i + 1] <== h[i].out;
    }
    root <== cur[depth];
}

template GapMembership(depth) {
    signal input h;
    signal input lo;
    signal input hi;
    signal input pathElements[depth];
    signal input pathIndices[depth];
    signal input root;
    component lt1 = FieldLessThan();
    lt1.a <== lo;
    lt1.b <== h;
    lt1.out === 1;
    component lt2 = FieldLessThan();
    lt2.a <== h;
    lt2.b <== hi;
    lt2.out === 1;
    component leaf = Poseidon(2);
    leaf.inputs[0] <== lo;
    leaf.inputs[1] <== hi;
    component mr = MerkleRoot(depth);
    mr.leaf <== leaf.out;
    for (var i = 0; i < depth; i++) {
        mr.pathElements[i] <== pathElements[i];
        mr.pathIndices[i] <== pathIndices[i];
    }
    mr.root === root;
}

template NonRevMerkle(depth) {
    signal input root;   // public
    signal input cm;     // public
    signal input ctx;    // public
    signal input h;
    signal input salt;
    signal input lo;
    signal input hi;
    signal input pathElements[depth];
    signal input pathIndices[depth];

    component c = Poseidon(2);
    c.inputs[0] <== h;
    c.inputs[1] <== salt;
    c.out === cm;
    component g = GapMembership(depth);
    g.h <== h;
    g.lo <== lo;
    g.hi <== hi;
    g.root <== root;
    for (var i = 0; i < depth; i++) {
        g.pathElements[i] <== pathElements[i];
        g.pathIndices[i] <== pathIndices[i];
    }
    signal ctxSq <== ctx * ctx;
}

template FullPresentation(depth, L) {
    signal input root;   // public
    signal input Ax;     // public: issuer key
    signal input Ay;     // public
    signal input ctx;    // public
    signal input m[L];   // m[0] = handle
    signal input R8x;
    signal input R8y;
    signal input S;
    signal input lo;
    signal input hi;
    signal input pathElements[depth];
    signal input pathIndices[depth];

    component mh = Poseidon(L);
    for (var i = 0; i < L; i++) mh.inputs[i] <== m[i];
    component sig = EdDSAPoseidonVerifier();
    sig.enabled <== 1;
    sig.Ax <== Ax;
    sig.Ay <== Ay;
    sig.S <== S;
    sig.R8x <== R8x;
    sig.R8y <== R8y;
    sig.M <== mh.out;
    component g = GapMembership(depth);
    g.h <== m[0];
    g.lo <== lo;
    g.hi <== hi;
    g.root <== root;
    for (var i = 0; i < depth; i++) {
        g.pathElements[i] <== pathElements[i];
        g.pathIndices[i] <== pathIndices[i];
    }
    signal ctxSq <== ctx * ctx;
}
