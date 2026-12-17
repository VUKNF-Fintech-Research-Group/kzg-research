// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Bls} from "./Bls.sol";
import {NonRevConstants as K} from "./NonRevConstants.sol";

/**
 * @title NonRevRegistryPlain (S4, plain-Solidity variant; implementation-sensitivity row)
 * @notice Revocation registry with a zero-knowledge non-revocation proof (spec v0.3).
 *
 * State: C = [tau * prod(tau - a_i)]_1 (dummy root a_0 = 0), initially [tau]_1, and the
 * revocation count n. `revoke` accepts a new commitment only if it passes UpdateCheck
 * (spec 3.3, G1 form), so C stays well formed without trusting the caller's arithmetic.
 * `verifyNonRevocation` checks a 608-byte proof against the stored C (spec 3.5).
 * The challenge binds chain id, this contract (verifier and registry are the same
 * address), C, the proof's first-round messages and a 32-byte context.
 *
 * Owner-only updates, as in the baselines. Research prototype; not audited.
 */
contract NonRevRegistryPlain {
    address public immutable owner;
    bytes public commitment;
    uint256 public revocations;

    event Revoked(uint256 indexed a, bytes oldCommitment, bytes newCommitment);
    event Verified(address indexed caller, bool ok, bytes32 ctx);

    error OnlyOwner();
    error BadLength();
    error NonCanonicalScalar();
    error IdentityCommitment();
    error RegistryFull();
    error BadUpdate();

    constructor() {
        owner = msg.sender;
        commitment = K.TAU_G1;
    }

    modifier onlyOwner() {
        if (msg.sender != owner) revert OnlyOwner();
        _;
    }

    /// @notice UpdateCheck: accept C' iff C' = (tau - a) * C, i.e. e(C' + a*C, -G2) * e(C, [tau]_2) = 1.
    /// @dev G1ADD does no subgroup check, but a*C is a checked MSM output, so C' + a*C is in the
    ///      subgroup iff C' is, and the pairing precompile rejects anything outside it.
    function revoke(uint256 a, bytes calldata newC) external virtual onlyOwner {
        if (a >= K.P) revert NonCanonicalScalar();
        if (newC.length != 128) revert BadLength();
        if (Bls.isZero(newC)) revert IdentityCommitment();
        if (revocations >= K.CAPACITY) revert RegistryFull();
        bytes memory c = commitment;
        bytes memory lhs = Bls.g1add(abi.encodePacked(newC, Bls.g1msm(abi.encodePacked(c, a))));
        if (!Bls.pairing(abi.encodePacked(lhs, K.NEG_G2, c, K.TAU_G2))) revert BadUpdate();
        commitment = newC;
        revocations += 1;
        emit Revoked(a, c, newC);
    }

    function verifyNonRevocation(bytes calldata proof, bytes32 ctx) external returns (bool ok) {
        ok = checkNonRevocation(proof, ctx);
        emit Verified(msg.sender, ok, ctx);
    }

    function checkNonRevocation(bytes calldata proof, bytes32 ctx) public view returns (bool) {
        if (proof.length != 608) revert BadLength();
        bytes memory c = commitment;
        (bool ok, bytes memory pre) = _firstPart(c, proof, ctx);
        if (!ok) return false;
        if (uint256(keccak256(pre)) % K.P != uint256(bytes32(proof[384:416]))) return false;
        return Bls.pairing(abi.encodePacked(proof[0:128], K.TAU_G2, proof[128:256], K.NEG_G2));
    }

    /**
     * @dev Steps 1-4 of Verify: scalar range checks, C != O, A != O, recompute T1..T3.
     *      Returns the 1088-byte challenge preimage. ok = false only for A = O.
     *      Proof layout: A | B | D | c | z_rho | z_delta | z_r | z_s | z_u | z_t.
     */
    function _firstPart(bytes memory c, bytes calldata proof, bytes32 ctx) internal view returns (bool, bytes memory) {
        if (Bls.isZero(c)) revert IdentityCommitment();
        uint256[7] memory s; // c, z_rho, z_delta, z_r, z_s, z_u, z_t
        for (uint256 i = 0; i < 7; i++) {
            s[i] = uint256(bytes32(proof[384 + 32 * i:416 + 32 * i]));
            if (s[i] >= K.P) revert NonCanonicalScalar();
        }
        if (Bls.isZero(proof[0:128])) return (false, "");
        uint256 self = uint256(uint160(address(this)));
        bytes memory pre = abi.encodePacked(K.FS_TAG, K.PARAMS_HASH, block.chainid, self, self, c, proof[0:384]);
        pre = abi.encodePacked(pre, _t1(c, proof, s), _t2(proof, s), _t3(proof, s), ctx);
        return (true, pre);
    }

    /// @dev T1 = z_rho*C + (p - z_delta)*G1 + z_r*A + (p - c)*B
    function _t1(bytes memory c, bytes calldata proof, uint256[7] memory s) private view returns (bytes memory) {
        bytes memory a = _pt(proof, 0);
        bytes memory b = _pt(proof, 128);
        return Bls.g1msm(abi.encodePacked(c, s[1], K.G1_GEN, K.P - s[2], a, s[3], b, K.P - s[0]));
    }

    /// @dev T2 = z_delta*H + z_s*K + (p - c)*D
    function _t2(bytes calldata proof, uint256[7] memory s) private view returns (bytes memory) {
        return Bls.g1msm(abi.encodePacked(K.H, s[2], K.K, s[4], _pt(proof, 256), K.P - s[0]));
    }

    /// @dev T3 = z_u*D + z_t*K + (p - c)*H
    function _t3(bytes calldata proof, uint256[7] memory s) private view returns (bytes memory) {
        return Bls.g1msm(abi.encodePacked(_pt(proof, 256), s[5], K.K, s[6], K.H, K.P - s[0]));
    }

    /// @dev Copy the 128-byte G1 point at proof[off:off+128] to memory.
    function _pt(bytes calldata proof, uint256 off) internal pure returns (bytes memory out) {
        out = new bytes(128);
        assembly {
            calldatacopy(add(out, 32), add(proof.offset, off), 128)
        }
    }

    function _sc(bytes calldata proof, uint256 off) internal pure returns (uint256 v) {
        assembly {
            v := calldataload(add(proof.offset, off))
        }
    }
}

/// @notice Test-only registry for benchmarks: the owner can load a commitment computed
///         off-chain ("seeded" state). Never used for reported real-path rows.
contract NonRevRegistryPlainBench is NonRevRegistryPlain {
    function seed(bytes calldata newC, uint256 n) external onlyOwner {
        if (newC.length != 128) revert BadLength();
        commitment = newC;
        revocations = n;
    }
}
