// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title WotsPlusVerifier
/// @notice Gas-optimized on-chain Winternitz One-Time Signature Plus (WOTS+) & Merkle-root
///         post-quantum signature verifier for Ethereum Account Abstraction (ERC-4337 / EIP-7702).
/// @dev Uses W=16 (4-bit nibbles), 32-byte keccak256 message digest (64 chains) + 3 checksum chains
///      = 67 chains total, preventing forward-chain forgery attacks. Domain-separated hashing prevents
///      cross-chain, cross-slot, and second-preimage attacks.
contract WotsPlusVerifier {
    uint256 public constant W = 16;
    uint256 public constant MAX_STEPS = W - 1; // 15
    uint256 public constant MSG_CHAINS = 64; // 32 bytes * 2 nibbles
    uint256 public constant CSUM_CHAINS = 3; // max checksum = 64 * 15 = 960 < 16^3 = 4096
    uint256 public constant TOTAL_CHAINS = MSG_CHAINS + CSUM_CHAINS; // 67

    bytes1 private constant DOMAIN_CHAIN = 0x01;
    bytes1 private constant DOMAIN_LEAF = 0x00;
    bytes1 private constant DOMAIN_NODE = 0x02;

    error InvalidSignatureLength(uint256 got, uint256 expected);
    error InvalidMerkleRoot();
    error NonceAlreadyUsed(uint256 leafIndex);
    error InvalidWotsSignature();

    /// @notice Compute a single domain-separated WOTS+ chain step: keccak256(0x01 || pkSeed || chainIdx || step || val).
    function chainStep(
        bytes32 pkSeed,
        uint8 chainIdx,
        uint8 step,
        bytes32 val
    ) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(DOMAIN_CHAIN, pkSeed, chainIdx, step, val));
    }

    /// @notice Advance `val` forward by `steps` rounds starting at `startStep`.
    function advanceChain(
        bytes32 pkSeed,
        uint8 chainIdx,
        uint8 startStep,
        uint8 steps,
        bytes32 val
    ) public pure returns (bytes32 cur) {
        cur = val;
        uint256 end = uint256(startStep) + uint256(steps);
        for (uint256 s = startStep; s < end; ) {
            cur = keccak256(abi.encodePacked(DOMAIN_CHAIN, pkSeed, chainIdx, uint8(s), cur));
            unchecked {
                ++s;
            }
        }
    }

    /// @notice Encode a 32-byte message hash into 64 base-16 digits + 3 Winternitz checksum digits.
    function encodeDigestWithChecksum(bytes32 msgHash) public pure returns (uint8[TOTAL_CHAINS] memory digits) {
        uint256 checksum = 0;
        for (uint256 i = 0; i < 32; ) {
            uint8 b = uint8(msgHash[i]);
            uint8 hi = b >> 4;
            uint8 lo = b & 0x0F;
            digits[2 * i] = hi;
            digits[2 * i + 1] = lo;
            checksum += (MAX_STEPS - hi) + (MAX_STEPS - lo);
            unchecked {
                ++i;
            }
        }
        // Checksum <= 960 < 4096; pack into 3 base-16 digits (MSB first).
        digits[64] = uint8((checksum >> 8) & 0x0F);
        digits[65] = uint8((checksum >> 4) & 0x0F);
        digits[66] = uint8(checksum & 0x0F);
    }

    /// @notice Recover the WOTS+ public key leaf hash from a signature and message hash.
    function recoverWotsLeaf(
        bytes32 pkSeed,
        bytes32 msgHash,
        bytes32[] calldata sigChains
    ) public pure returns (bytes32) {
        if (sigChains.length != TOTAL_CHAINS) {
            revert InvalidSignatureLength(sigChains.length, TOTAL_CHAINS);
        }

        uint8[TOTAL_CHAINS] memory digits = encodeDigestWithChecksum(msgHash);
        bytes32[] memory endpoints = new bytes32[](TOTAL_CHAINS);

        for (uint256 j = 0; j < TOTAL_CHAINS; ) {
            uint8 d = digits[j];
            uint8 remaining = uint8(MAX_STEPS - d);
            endpoints[j] = advanceChain(pkSeed, uint8(j), d, remaining, sigChains[j]);
            unchecked {
                ++j;
            }
        }

        return keccak256(abi.encodePacked(DOMAIN_LEAF, pkSeed, endpoints));
    }

    /// @notice Verify a Merkle authentication path for a WOTS+ leaf against a fixed XMSS-style root.
    function verifyMerkleProof(
        bytes32 root,
        bytes32 leaf,
        uint256 leafIndex,
        bytes32[] calldata siblings
    ) public pure returns (bool) {
        bytes32 cur = leaf;
        uint256 idx = leafIndex;
        uint256 len = siblings.length;
        for (uint256 i = 0; i < len; ) {
            if ((idx & 1) == 0) {
                cur = keccak256(abi.encodePacked(DOMAIN_NODE, cur, siblings[i]));
            } else {
                cur = keccak256(abi.encodePacked(DOMAIN_NODE, siblings[i], cur));
            }
            idx >>= 1;
            unchecked {
                ++i;
            }
        }
        return cur == root;
    }

    /// @notice Full stateless verification of an XMSS-style WOTS+ signature against `pkRoot`.
    function verifyXmssSignature(
        bytes32 pkRoot,
        bytes32 pkSeed,
        bytes32 msgHash,
        uint256 leafIndex,
        bytes32[] calldata sigChains,
        bytes32[] calldata merkleSiblings
    ) public pure returns (bool) {
        bytes32 leaf = recoverWotsLeaf(pkSeed, msgHash, sigChains);
        return verifyMerkleProof(pkRoot, leaf, leafIndex, merkleSiblings);
    }
}
