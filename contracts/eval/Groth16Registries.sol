// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

/// @dev Interfaces of the snarkjs-exported verifiers (eval/scripts/build_circuits.js).
interface IGroth16Verifier3 {
    function verifyProof(uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c, uint256[3] calldata pub)
        external view returns (bool);
}

interface IGroth16Verifier4 {
    function verifyProof(uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c, uint256[4] calldata pub)
        external view returns (bool);
}

/**
 * @title MerkleGroth16Registry (S3)
 * @notice Revocation registry whose holders prove, in zero knowledge, that the handle behind a
 *         public commitment cm lies in a gap of the sorted revocation list (eval/circuits/nonrev.circom,
 *         NonRevMerkle). The root is a BN254 field element computed off-chain (Poseidon tree).
 *         The circuit-specific verifier is a separate contract, one per tree depth.
 */
contract MerkleGroth16Registry {
    address public immutable owner;
    IGroth16Verifier3 public immutable verifier;
    uint256 public root;

    event RootUpdated(uint256 indexed newRoot);
    event Verified(address indexed caller, bool ok, uint256 cm, uint256 ctx);

    error OnlyOwner();

    constructor(IGroth16Verifier3 verifier_, uint256 initialRoot) {
        owner = msg.sender;
        verifier = verifier_;
        root = initialRoot;
        emit RootUpdated(initialRoot);
    }

    function updateRoot(uint256 newRoot) external {
        if (msg.sender != owner) revert OnlyOwner();
        root = newRoot;
        emit RootUpdated(newRoot);
    }

    function checkNonRevocation(uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c, uint256 cm, uint256 ctx)
        public view returns (bool)
    {
        return verifier.verifyProof(a, b, c, [root, cm, ctx]);
    }

    function verifyNonRevocation(uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c, uint256 cm, uint256 ctx)
        external returns (bool ok)
    {
        ok = checkNonRevocation(a, b, c, cm, ctx);
        emit Verified(msg.sender, ok, cm, ctx);
    }
}

/**
 * @title Groth16PresentationRegistry (S6)
 * @notice Full presentation in one Groth16 proof: an EdDSA-Poseidon credential signature by the
 *         issuer key (Ax, Ay) over L hidden messages, and non-revocation of message 1 as in S3
 *         (FullPresentation in eval/circuits/nonrev.circom). One verifier contract per L.
 */
contract Groth16PresentationRegistry {
    address public immutable owner;
    IGroth16Verifier4 public immutable verifier;
    uint256 public immutable issuerAx;
    uint256 public immutable issuerAy;
    uint256 public root;

    event RootUpdated(uint256 indexed newRoot);
    event Verified(address indexed caller, bool ok, uint256 ctx);

    error OnlyOwner();

    constructor(IGroth16Verifier4 verifier_, uint256 ax, uint256 ay, uint256 initialRoot) {
        owner = msg.sender;
        verifier = verifier_;
        issuerAx = ax;
        issuerAy = ay;
        root = initialRoot;
        emit RootUpdated(initialRoot);
    }

    function updateRoot(uint256 newRoot) external {
        if (msg.sender != owner) revert OnlyOwner();
        root = newRoot;
        emit RootUpdated(newRoot);
    }

    function checkPresentation(uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c, uint256 ctx)
        public view returns (bool)
    {
        return verifier.verifyProof(a, b, c, [root, issuerAx, issuerAy, ctx]);
    }

    function verifyPresentation(uint256[2] calldata a, uint256[2][2] calldata b, uint256[2] calldata c, uint256 ctx)
        external returns (bool ok)
    {
        ok = checkPresentation(a, b, c, ctx);
        emit Verified(msg.sender, ok, ctx);
    }
}
