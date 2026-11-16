// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Bls} from "./Bls.sol";
import {NonRevConstants as K} from "./NonRevConstants.sol";
import {NonRevRegistryPlain} from "./NonRevRegistryPlain.sol";

/**
 * @title NonRevBBSRegistryPlain (S5, plain-Solidity variant)
 * @notice Full presentation: a BBS proof of knowledge of a credential (L hidden messages,
 *         message 1 = revocation handle) composed with the non-revocation proof under ONE
 *         Fiat-Shamir challenge and ONE response z_r for the handle (eval/reference/bbs.py).
 *         Issuer key W and message count L are fixed per deployment and bound into the challenge.
 *
 * Proof: [S4 proof, 608 B] | Abar | Bbar | D | e^ | r1^ | r3^ | m^_2..m^_L  (1088 + 32(L-1) bytes).
 * Pairing: e(A,[tau]_2) * e(g*Abar, W) * e(B + g*Bbar, -G2) = 1 with g = H(BATCH_TAG, c).
 */
contract NonRevBBSRegistryPlain is NonRevRegistryPlain {
    uint256 public immutable messageCount;
    bytes32 private immutable w0;
    bytes32 private immutable w1;
    bytes32 private immutable w2;
    bytes32 private immutable w3;
    bytes32 private immutable w4;
    bytes32 private immutable w5;
    bytes32 private immutable w6;
    bytes32 private immutable w7;

    error BadMessageCount();

    constructor(bytes memory issuerKey_, uint256 messages) {
        if (issuerKey_.length != 256) revert BadLength();
        if (messages == 0 || messages > K.BBS_MAX_MESSAGES) revert BadMessageCount();
        messageCount = messages;
        bytes32[8] memory w;
        for (uint256 i = 0; i < 8; i++) {
            bytes32 word;
            assembly {
                word := mload(add(add(issuerKey_, 32), mul(i, 32)))
            }
            w[i] = word;
        }
        w0 = w[0];
        w1 = w[1];
        w2 = w[2];
        w3 = w[3];
        w4 = w[4];
        w5 = w[5];
        w6 = w[6];
        w7 = w[7];
    }

    function issuerKey() public view returns (bytes memory) {
        return abi.encodePacked(w0, w1, w2, w3, w4, w5, w6, w7);
    }

    function proofLength() public view returns (uint256) {
        return 1088 + 32 * (messageCount - 1);
    }

    function verifyPresentation(bytes calldata proof, bytes32 ctx) external returns (bool ok) {
        ok = checkPresentation(proof, ctx);
        emit Verified(msg.sender, ok, ctx);
    }

    function checkPresentation(bytes calldata proof, bytes32 ctx) public view returns (bool) {
        uint256 L = messageCount;
        if (proof.length != 1088 + 32 * (L - 1)) revert BadLength();
        bytes memory c = commitment;
        (bool ok, bytes memory pre) = _firstPart(c, proof[0:608], ctx);
        if (!ok) return false;
        uint256 ch = uint256(bytes32(proof[384:416]));
        // BBS scalars e^, r1^, r3^, m^_2..m^_L
        for (uint256 off = 992; off < proof.length; off += 32) {
            if (uint256(bytes32(proof[off:off + 32])) >= K.P) revert NonCanonicalScalar();
        }
        if (Bls.isZero(proof[608:736])) return false; // Abar = O
        bytes memory wkey = issuerKey();
        pre = abi.encodePacked(pre, K.BBS_TAG, L, wkey, proof[608:992]);
        pre = abi.encodePacked(pre, _t1b(proof, ch), Bls.g1msm(_t2Input(proof, ch, L)));
        if (uint256(keccak256(pre)) % K.P != ch) return false;
        return _pairing(proof, ch, wkey);
    }

    /// @dev T1b = c*Bbar + e^*Abar + r1^*D
    function _t1b(bytes calldata proof, uint256 ch) private view returns (bytes memory) {
        return Bls.g1msm(abi.encodePacked(_pt(proof, 736), ch, _pt(proof, 608), _sc(proof, 992), _pt(proof, 864), _sc(proof, 1024)));
    }

    /// @dev e(A,[tau]_2) * e(g*Abar, W) * e(B + g*Bbar, -G2) == 1, g = H(BATCH_TAG, c) mod p
    function _pairing(bytes calldata proof, uint256 ch, bytes memory wkey) private view returns (bool) {
        uint256 g = uint256(keccak256(abi.encodePacked(K.BATCH_TAG, ch))) % K.P;
        bytes memory gAbar = Bls.g1msm(abi.encodePacked(_pt(proof, 608), g));
        bytes memory bSum = Bls.g1msm(abi.encodePacked(_pt(proof, 128), uint256(1), _pt(proof, 736), g));
        return Bls.pairing(abi.encodePacked(_pt(proof, 0), K.TAU_G2, gAbar, wkey, bSum, K.NEG_G2));
    }

    /// @dev MSM input for T2b = c*P1 + r3^*D + z_r*H_1 + sum_{i>=2} m^_i*H_i  (L + 2 points).
    function _t2Input(bytes calldata proof, uint256 ch, uint256 L) private pure returns (bytes memory out) {
        bytes memory gens = K.BBS_GENERATORS; // P1, H_1, ..., H_MAX (128 bytes each)
        out = new bytes(160 * (L + 2));
        _put(out, 0, gens, 0, ch);
        _putCalldata(out, 1, proof[864:992], uint256(bytes32(proof[1056:1088])));
        _put(out, 2, gens, 1, uint256(bytes32(proof[480:512]))); // z_r, shared with the S4 proof
        for (uint256 i = 2; i <= L; i++) {
            uint256 off = 1088 + 32 * (i - 2);
            _put(out, i + 1, gens, i, uint256(bytes32(proof[off:off + 32])));
        }
    }

    function _put(bytes memory out, uint256 slot, bytes memory gens, uint256 gi, uint256 sc) private pure {
        assembly {
            let dst := add(add(out, 32), mul(slot, 160))
            let src := add(add(gens, 32), mul(gi, 128))
            mstore(dst, mload(src))
            mstore(add(dst, 32), mload(add(src, 32)))
            mstore(add(dst, 64), mload(add(src, 64)))
            mstore(add(dst, 96), mload(add(src, 96)))
            mstore(add(dst, 128), sc)
        }
    }

    function _putCalldata(bytes memory out, uint256 slot, bytes calldata pt, uint256 sc) private pure {
        assembly {
            let dst := add(add(out, 32), mul(slot, 160))
            calldatacopy(dst, pt.offset, 128)
            mstore(add(dst, 128), sc)
        }
    }
}

/// @notice Test-only seeded variant of NonRevBBSRegistry (see NonRevRegistryBench).
contract NonRevBBSRegistryPlainBench is NonRevBBSRegistryPlain {
    constructor(bytes memory issuerKey_, uint256 messages) NonRevBBSRegistryPlain(issuerKey_, messages) {}

    function seed(bytes calldata newC, uint256 n) external onlyOwner {
        if (newC.length != 128) revert BadLength();
        commitment = newC;
        revocations = n;
    }
}
