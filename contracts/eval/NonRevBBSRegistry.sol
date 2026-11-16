// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import "./NonRevConstants.sol";
import {NonRevRegistry} from "./NonRevRegistry.sol";

/**
 * @title NonRevBBSRegistry (S5)
 * @notice Full presentation: a BBS proof of knowledge of a credential (L hidden messages,
 *         message 1 = revocation handle) composed with the non-revocation proof under ONE
 *         Fiat-Shamir challenge and ONE response z_r for the handle (eval/reference/bbs.py).
 *         Issuer key W and message count L are fixed per deployment and bound into the challenge.
 *
 * Proof: [S4 proof, 608 B] | Abar | Bbar | D | e^ | r1^ | r3^ | m^_2..m^_L  (1088 + 32(L-1) bytes).
 * Challenge preimage: S4 preimage (1088 B) | BBS_TAG | L | W | Abar Bbar D | T1b | T2b  (2048 B).
 * Pairing: e(A,[tau]_2) * e(g*Abar, W) * e(B + g*Bbar, -G2) = 1 with g = H(BATCH_TAG, c) mod p.
 * Same scratch-buffer implementation as NonRevRegistry; plain-Solidity variant: NonRevBBSRegistryPlain.
 */
contract NonRevBBSRegistry is NonRevRegistry {
    uint256 public immutable messageCount;
    uint256 private immutable w0;
    uint256 private immutable w1;
    uint256 private immutable w2;
    uint256 private immutable w3;
    uint256 private immutable w4;
    uint256 private immutable w5;
    uint256 private immutable w6;
    uint256 private immutable w7;

    error BadMessageCount();

    constructor(bytes memory issuerKey_, uint256 messages) {
        if (issuerKey_.length != 256) revert BadLength();
        if (messages == 0 || messages > NonRevConstants.BBS_MAX_MESSAGES) revert BadMessageCount();
        messageCount = messages;
        uint256[8] memory w;
        for (uint256 i = 0; i < 8; i++) {
            uint256 word;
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
        for (uint256 off = 992; off < proof.length; off += 32) {
            if (uint256(bytes32(proof[off:off + 32])) >= NonRevConstants.P) revert NonCanonicalScalar();
        }
        bytes memory gens = NonRevConstants.BBS_GENERATORS; // P1, H_1..H_10, 128 bytes each
        (uint256 b, bool aZero) = _prepare(proof, ctx);
        if (aZero) return false;
        if (_abarZero(proof)) return false;
        if (!_bbsFirstRound(b, proof, gens, L)) revert PrecompileFailed();
        uint256 h;
        assembly {
            h := keccak256(b, 2048)
        }
        if (h % NonRevConstants.P != uint256(bytes32(proof[384:416]))) return false;
        return _pairing3(b, proof);
    }

    function _abarZero(bytes calldata proof) private pure returns (bool z) {
        assembly {
            let p := add(proof.offset, 608)
            z := iszero(or(or(calldataload(p), calldataload(add(p, 32))), or(calldataload(add(p, 64)), calldataload(add(p, 96)))))
        }
    }

    /// @dev Writes BBS_TAG | L | W | Abar Bbar D | T1b | T2b at b + 1088.
    function _bbsFirstRound(uint256 b, bytes calldata proof, bytes memory gens, uint256 L) private view returns (bool ok) {
        _writeKey(b + 1088 + 64);
        assembly {
            let p := proof.offset
            let x := add(b, 1088)
            mstore(x, BBS_TAG_W)
            mstore(add(x, 32), L)
            calldatacopy(add(x, 320), add(p, 608), 384) // W (x + 64) is written by _writeKey
            let c := calldataload(add(p, 384))
            let m := add(b, 2048)
            // T1b = c*Bbar + e^*Abar + r1^*D   -> b + 1792
            calldatacopy(m, add(p, 736), 128)
            mstore(add(m, 128), c)
            calldatacopy(add(m, 160), add(p, 608), 128)
            mstore(add(m, 288), calldataload(add(p, 992)))
            calldatacopy(add(m, 320), add(p, 864), 128)
            mstore(add(m, 448), calldataload(add(p, 1024)))
            ok := staticcall(gas(), 0x0c, m, 480, add(b, 1792), 128)
            // T2b = c*P1 + r3^*D + z_r*H_1 + sum_{i=2..L} m^_i*H_i   -> b + 1920
            let g := add(gens, 32)
            mstore(m, mload(g))
            mstore(add(m, 32), mload(add(g, 32)))
            mstore(add(m, 64), mload(add(g, 64)))
            mstore(add(m, 96), mload(add(g, 96)))
            mstore(add(m, 128), c)
            calldatacopy(add(m, 160), add(p, 864), 128)
            mstore(add(m, 288), calldataload(add(p, 1056)))
            for { let i := 1 } lt(i, add(L, 1)) { i := add(i, 1) } {
                let dst := add(m, mul(add(i, 1), 160))
                let src := add(g, mul(i, 128))
                mstore(dst, mload(src))
                mstore(add(dst, 32), mload(add(src, 32)))
                mstore(add(dst, 64), mload(add(src, 64)))
                mstore(add(dst, 96), mload(add(src, 96)))
                switch i
                case 1 { mstore(add(dst, 128), calldataload(add(p, 480))) } // z_r, shared with the S4 part
                default { mstore(add(dst, 128), calldataload(add(p, add(1088, mul(sub(i, 2), 32))))) }
            }
            ok := and(ok, staticcall(gas(), 0x0c, m, mul(add(L, 2), 160), add(b, 1920), 128))
        }
    }

    /// @dev Write the 256-byte issuer key W at dst.
    function _writeKey(uint256 dst) private view {
        (uint256 k0, uint256 k1, uint256 k2, uint256 k3) = (w0, w1, w2, w3);
        (uint256 k4, uint256 k5, uint256 k6, uint256 k7) = (w4, w5, w6, w7);
        assembly {
            mstore(dst, k0)
            mstore(add(dst, 32), k1)
            mstore(add(dst, 64), k2)
            mstore(add(dst, 96), k3)
            mstore(add(dst, 128), k4)
            mstore(add(dst, 160), k5)
            mstore(add(dst, 192), k6)
            mstore(add(dst, 224), k7)
        }
    }

    /// @dev e(A,[tau]_2) * e(g*Abar, W) * e(B + g*Bbar, -G2) == 1
    function _pairing3(uint256 b, bytes calldata proof) private view returns (bool res) {
        bool ok;
        assembly {
            let p := proof.offset
            let m := add(b, 2048)
            let o := add(b, 3968) // two 128-byte outputs
            mstore(m, BATCH_TAG_W)
            mstore(add(m, 32), calldataload(add(p, 384)))
            let g := mod(keccak256(m, 64), P_W)
            // g * Abar -> o
            calldatacopy(m, add(p, 608), 128)
            mstore(add(m, 128), g)
            ok := staticcall(gas(), 0x0c, m, 160, o, 128)
            // B + g * Bbar -> o + 128
            calldatacopy(m, add(p, 128), 128)
            mstore(add(m, 128), 1)
            calldatacopy(add(m, 160), add(p, 736), 128)
            mstore(add(m, 288), g)
            ok := and(ok, staticcall(gas(), 0x0c, m, 320, add(o, 128), 128))
            // pairing input: A | TAU2 | gAbar | W | B+gBbar | -G2
            calldatacopy(m, p, 128)
            mstore(add(m, 128), TAU2W0)
            mstore(add(m, 160), TAU2W1)
            mstore(add(m, 192), TAU2W2)
            mstore(add(m, 224), TAU2W3)
            mstore(add(m, 256), TAU2W4)
            mstore(add(m, 288), TAU2W5)
            mstore(add(m, 320), TAU2W6)
            mstore(add(m, 352), TAU2W7)
            mstore(add(m, 384), mload(o))
            mstore(add(m, 416), mload(add(o, 32)))
            mstore(add(m, 448), mload(add(o, 64)))
            mstore(add(m, 480), mload(add(o, 96)))
            mstore(add(m, 768), mload(add(o, 128)))
            mstore(add(m, 800), mload(add(o, 160)))
            mstore(add(m, 832), mload(add(o, 192)))
            mstore(add(m, 864), mload(add(o, 224)))
            mstore(add(m, 896), NEGG2W0)
            mstore(add(m, 928), NEGG2W1)
            mstore(add(m, 960), NEGG2W2)
            mstore(add(m, 992), NEGG2W3)
            mstore(add(m, 1024), NEGG2W4)
            mstore(add(m, 1056), NEGG2W5)
            mstore(add(m, 1088), NEGG2W6)
            mstore(add(m, 1120), NEGG2W7)
        }
        _writeKey(b + 2048 + 512);
        assembly {
            let m := add(b, 2048)
            let out := add(b, 4320)
            ok := and(ok, staticcall(gas(), 0x0f, m, 1152, out, 32))
            res := eq(mload(out), 1)
        }
        if (!ok) revert PrecompileFailed();
    }
}

/// @notice Test-only seeded variant of NonRevBBSRegistry (see NonRevRegistryBench).
contract NonRevBBSRegistryBench is NonRevBBSRegistry {
    constructor(bytes memory issuerKey_, uint256 messages) NonRevBBSRegistry(issuerKey_, messages) {}

    function seed(bytes calldata newC, uint256 n) external onlyOwner {
        if (newC.length != 128) revert BadLength();
        _store(newC);
        revocations = n;
    }
}
