// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Bls} from "./Bls.sol";
import "./NonRevConstants.sol";

/**
 * @title NonRevRegistry (S4)
 * @notice Revocation registry with a zero-knowledge non-revocation proof (spec v0.3).
 *
 * State: C = [tau * prod(tau - a_i)]_1 (dummy root a_0 = 0), initially [tau]_1, stored as four
 * 32-byte words, and the revocation count n. `revoke` accepts a new commitment only if it passes
 * UpdateCheck (spec 3.3, G1 form). `verifyNonRevocation` checks a 608-byte proof against the
 * stored C (spec 3.5). The challenge binds chain id, this contract (verifier and registry are the
 * same address), C, the proof's first-round messages and a 32-byte context.
 *
 * Implementation: the challenge preimage and every precompile input are written once into a
 * scratch buffer (inline assembly), as the snarkjs Groth16 verifiers used for S3/S6 do. The same
 * protocol in plain Solidity is NonRevRegistryPlain (implementation-sensitivity variant).
 * Owner-only updates, as in the baselines. Research prototype; not audited.
 *
 * Scratch layout from the free-memory pointer `b`:
 *   b + 0      challenge preimage (1088 bytes for S4; S5 extends it to 2048)
 *   b + 2048   precompile input buffer (up to 1920 bytes)
 *   b + 3968   two 128-byte outputs (S5) and a 32-byte pairing result
 */
contract NonRevRegistry {
    uint256 internal constant SCRATCH = 4352;
    uint256 internal constant M_OFF = 2048;

    address public immutable owner;
    uint256 internal c0;
    uint256 internal c1;
    uint256 internal c2;
    uint256 internal c3;
    uint256 public revocations;

    event Revoked(uint256 indexed a, bytes oldCommitment, bytes newCommitment);
    event Verified(address indexed caller, bool ok, bytes32 ctx);

    error OnlyOwner();
    error BadLength();
    error NonCanonicalScalar();
    error IdentityCommitment();
    error RegistryFull();
    error BadUpdate();
    error PrecompileFailed();

    constructor() {
        owner = msg.sender;
        (c0, c1, c2, c3) = (TAU1W0, TAU1W1, TAU1W2, TAU1W3);
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert OnlyOwner();
        _;
    }

    function commitment() public view returns (bytes memory) {
        return abi.encodePacked(c0, c1, c2, c3);
    }

    /// @notice UpdateCheck: accept C' iff C' = (tau - a) * C, i.e. e(C' + a*C, -G2) * e(C, [tau]_2) = 1.
    /// @dev G1ADD does no subgroup check, but a*C is a checked MSM output, so C' + a*C is in the
    ///      subgroup iff C' is, and the pairing precompile rejects anything outside it.
    function revoke(uint256 a, bytes calldata newC) external virtual onlyOwner {
        if (a >= NonRevConstants.P) revert NonCanonicalScalar();
        if (newC.length != 128) revert BadLength();
        if (Bls.isZero(newC)) revert IdentityCommitment();
        if (revocations >= NonRevConstants.CAPACITY) revert RegistryFull();
        bytes memory c = commitment();
        bytes memory lhs = Bls.g1add(abi.encodePacked(newC, Bls.g1msm(abi.encodePacked(c, a))));
        if (!Bls.pairing(abi.encodePacked(lhs, NonRevConstants.NEG_G2, c, NonRevConstants.TAU_G2))) revert BadUpdate();
        _store(newC);
        revocations += 1;
        emit Revoked(a, c, newC);
    }

    function verifyNonRevocation(bytes calldata proof, bytes32 ctx) external returns (bool ok) {
        ok = checkNonRevocation(proof, ctx);
        emit Verified(msg.sender, ok, ctx);
    }

    function checkNonRevocation(bytes calldata proof, bytes32 ctx) public view returns (bool) {
        if (proof.length != 608) revert BadLength();
        (uint256 b, bool aZero) = _prepare(proof, ctx);
        if (aZero) return false;
        uint256 h;
        assembly {
            h := keccak256(b, 1088)
        }
        if (h % NonRevConstants.P != uint256(bytes32(proof[384:416]))) return false;
        return _pairing2(b, proof);
    }

    function _store(bytes calldata newC) internal {
        c0 = uint256(bytes32(newC[0:32]));
        c1 = uint256(bytes32(newC[32:64]));
        c2 = uint256(bytes32(newC[64:96]));
        c3 = uint256(bytes32(newC[96:128]));
    }

    /**
     * @dev Steps 1-4 of Verify for the S4 part (first 608 bytes of `proof`): scalar range checks,
     *      C != O, A = O detection, T1..T3, and the 1088-byte challenge preimage at the returned b.
     */
    function _prepare(bytes calldata proof, bytes32 ctx) internal view returns (uint256 b, bool aZero) {
        for (uint256 off = 384; off < 608; off += 32) {
            if (uint256(bytes32(proof[off:off + 32])) >= NonRevConstants.P) revert NonCanonicalScalar();
        }
        uint256 w0 = c0;
        uint256 w1 = c1;
        uint256 w2 = c2;
        uint256 w3 = c3;
        if (w0 | w1 | w2 | w3 == 0) revert IdentityCommitment();
        bool ok;
        assembly {
            let p := proof.offset
            b := mload(0x40)
            mstore(0x40, add(b, SCRATCH))
            // Touch the end of the scratch area now, so memory expansion is paid here and not
            // inside a precompile call (keeps traced precompile gas equal to the EIP-2537 price).
            mstore(add(b, sub(SCRATCH, 32)), 0)
            aZero := iszero(or(or(calldataload(p), calldataload(add(p, 32))), or(calldataload(add(p, 64)), calldataload(add(p, 96)))))
            // preimage: tag | params | chain | verifier | registry | C | A B D | T1 T2 T3 | ctx
            mstore(b, FS_TAG_W)
            mstore(add(b, 32), PARAMS_HASH_W)
            mstore(add(b, 64), chainid())
            mstore(add(b, 96), address())
            mstore(add(b, 128), address())
            mstore(add(b, 160), w0)
            mstore(add(b, 192), w1)
            mstore(add(b, 224), w2)
            mstore(add(b, 256), w3)
            calldatacopy(add(b, 288), p, 384)
            mstore(add(b, 1056), ctx)
            let m := add(b, M_OFF)
            let mc := sub(P_W, calldataload(add(p, 384)))
            // T1 = z_rho*C + (p - z_delta)*G1 + z_r*A + (p - c)*B
            mstore(m, w0)
            mstore(add(m, 32), w1)
            mstore(add(m, 64), w2)
            mstore(add(m, 96), w3)
            mstore(add(m, 128), calldataload(add(p, 416)))
            mstore(add(m, 160), G1W0)
            mstore(add(m, 192), G1W1)
            mstore(add(m, 224), G1W2)
            mstore(add(m, 256), G1W3)
            mstore(add(m, 288), sub(P_W, calldataload(add(p, 448))))
            calldatacopy(add(m, 320), p, 128)
            mstore(add(m, 448), calldataload(add(p, 480)))
            calldatacopy(add(m, 480), add(p, 128), 128)
            mstore(add(m, 608), mc)
            ok := staticcall(gas(), 0x0c, m, 640, add(b, 672), 128)
            // T2 = z_delta*H + z_s*K + (p - c)*D
            mstore(m, HW0)
            mstore(add(m, 32), HW1)
            mstore(add(m, 64), HW2)
            mstore(add(m, 96), HW3)
            mstore(add(m, 128), calldataload(add(p, 448)))
            mstore(add(m, 160), KW0)
            mstore(add(m, 192), KW1)
            mstore(add(m, 224), KW2)
            mstore(add(m, 256), KW3)
            mstore(add(m, 288), calldataload(add(p, 512)))
            calldatacopy(add(m, 320), add(p, 256), 128)
            mstore(add(m, 448), mc)
            ok := and(ok, staticcall(gas(), 0x0c, m, 480, add(b, 800), 128))
            // T3 = z_u*D + z_t*K + (p - c)*H
            calldatacopy(m, add(p, 256), 128)
            mstore(add(m, 128), calldataload(add(p, 544)))
            mstore(add(m, 160), KW0)
            mstore(add(m, 192), KW1)
            mstore(add(m, 224), KW2)
            mstore(add(m, 256), KW3)
            mstore(add(m, 288), calldataload(add(p, 576)))
            mstore(add(m, 320), HW0)
            mstore(add(m, 352), HW1)
            mstore(add(m, 384), HW2)
            mstore(add(m, 416), HW3)
            mstore(add(m, 448), mc)
            ok := and(ok, staticcall(gas(), 0x0c, m, 480, add(b, 928), 128))
        }
        if (!ok) revert PrecompileFailed();
    }

    /// @dev e(A, [tau]_2) * e(B, -G2) == 1
    function _pairing2(uint256 b, bytes calldata proof) internal view returns (bool res) {
        bool ok;
        assembly {
            let p := proof.offset
            let m := add(b, M_OFF)
            calldatacopy(m, p, 128)
            mstore(add(m, 128), TAU2W0)
            mstore(add(m, 160), TAU2W1)
            mstore(add(m, 192), TAU2W2)
            mstore(add(m, 224), TAU2W3)
            mstore(add(m, 256), TAU2W4)
            mstore(add(m, 288), TAU2W5)
            mstore(add(m, 320), TAU2W6)
            mstore(add(m, 352), TAU2W7)
            calldatacopy(add(m, 384), add(p, 128), 128)
            mstore(add(m, 512), NEGG2W0)
            mstore(add(m, 544), NEGG2W1)
            mstore(add(m, 576), NEGG2W2)
            mstore(add(m, 608), NEGG2W3)
            mstore(add(m, 640), NEGG2W4)
            mstore(add(m, 672), NEGG2W5)
            mstore(add(m, 704), NEGG2W6)
            mstore(add(m, 736), NEGG2W7)
            let out := add(b, 4320)
            ok := staticcall(gas(), 0x0f, m, 768, out, 32)
            res := eq(mload(out), 1)
        }
        if (!ok) revert PrecompileFailed();
    }
}

/// @notice Test-only registry for benchmarks: the owner can load a commitment computed
///         off-chain ("seeded" state). Never used for reported real-path rows.
contract NonRevRegistryBench is NonRevRegistry {
    function seed(bytes calldata newC, uint256 n) external onlyOwner {
        if (newC.length != 128) revert BadLength();
        _store(newC);
        revocations = n;
    }
}
