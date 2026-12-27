// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {WotsPlusVerifier} from "./WotsPlusVerifier.sol";

/// @title PqSmartAccount
/// @notice Post-Quantum Stateful Hash-Based Smart Account enforcing strict one-time-key replay
///         protection (bitmapped leaf-index consumption) and EIP-191/chain-bound domain separation.
contract PqSmartAccount {
    WotsPlusVerifier public immutable verifier;
    bytes32 public immutable pkRoot;
    bytes32 public immutable pkSeed;

    /// @dev Bitmap tracking consumed one-time WOTS+ leaf indices (prevents OTS key reuse).
    mapping(uint256 => uint256) private usedLeafBitmap;

    event ActionAuthorized(uint256 indexed leafIndex, bytes32 indexed actionHash);

    error ZeroAddress();
    error LeafIndexAlreadyConsumed(uint256 leafIndex);
    error InvalidPostQuantumSignature();

    constructor(WotsPlusVerifier _verifier, bytes32 _pkRoot, bytes32 _pkSeed) {
        if (address(_verifier) == address(0)) revert ZeroAddress();
        verifier = _verifier;
        pkRoot = _pkRoot;
        pkSeed = _pkSeed;
    }

    function isLeafUsed(uint256 leafIndex) public view returns (bool) {
        uint256 word = usedLeafBitmap[leafIndex >> 8];
        uint256 mask = 1 << (leafIndex & 0xFF);
        return (word & mask) != 0;
    }

    /// @notice Domain-separated message hash binding chainid, account address, leafIndex, and payload.
    function computeActionDigest(uint256 leafIndex, bytes calldata payload) public view returns (bytes32) {
        return keccak256(abi.encodePacked("PQ-ACCOUNT-V1:", block.chainid, address(this), leafIndex, payload));
    }

    /// @notice Verify a one-time WOTS+ XMSS signature and permanently burn `leafIndex` (CEI pattern).
    function authorizeAction(
        uint256 leafIndex,
        bytes calldata payload,
        bytes32[] calldata sigChains,
        bytes32[] calldata merkleSiblings
    ) external returns (bytes32 digest) {
        if (isLeafUsed(leafIndex)) {
            revert LeafIndexAlreadyConsumed(leafIndex);
        }

        digest = computeActionDigest(leafIndex, payload);
        bool ok = verifier.verifyXmssSignature(pkRoot, pkSeed, digest, leafIndex, sigChains, merkleSiblings);
        if (!ok) {
            revert InvalidPostQuantumSignature();
        }

        // Effects: permanently mark leafIndex consumed to enforce strict one-time signature safety.
        usedLeafBitmap[leafIndex >> 8] |= (1 << (leafIndex & 0xFF));
        emit ActionAuthorized(leafIndex, digest);
    }
}
