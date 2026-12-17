// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/**
 * @title Bls
 * @notice Thin wrappers around the EIP-2537 precompiles (Prague). Each call reverts unless
 *         the precompile succeeds and returns exactly the expected length.
 *         G1MSM and PAIRING_CHECK perform subgroup checks on their inputs; G1ADD does not.
 */
library Bls {
    address internal constant G1ADD = address(0x0b);
    address internal constant G1MSM = address(0x0c);
    address internal constant PAIRING_CHECK = address(0x0f);

    error PrecompileFailed(address precompile);

    function g1msm(bytes memory input) internal view returns (bytes memory) {
        return _call(G1MSM, input, 128);
    }

    function g1add(bytes memory input) internal view returns (bytes memory) {
        return _call(G1ADD, input, 128);
    }

    function pairing(bytes memory input) internal view returns (bool) {
        return abi.decode(_call(PAIRING_CHECK, input, 32), (uint256)) == 1;
    }

    function isZero(bytes memory p) internal pure returns (bool z) {
        z = true;
        for (uint256 i = 0; i < p.length; i += 32) {
            bytes32 word;
            assembly {
                word := mload(add(add(p, 32), i))
            }
            if (word != 0) return false;
        }
    }

    function _call(address precompile, bytes memory input, uint256 outLen) private view returns (bytes memory out) {
        bool ok;
        (ok, out) = precompile.staticcall(input);
        if (!ok || out.length != outLen) revert PrecompileFailed(precompile);
    }
}
