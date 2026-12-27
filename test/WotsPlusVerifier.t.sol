// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {WotsPlusVerifier} from "../src/WotsPlusVerifier.sol";
import {PqSmartAccount} from "../src/PqSmartAccount.sol";

/// @notice Zero-dependency Foundry test suite (no external forge-std submodule required for offline CI)
///         covering positive WOTS+/XMSS verification, replay protection, checksum forgery, and gas profiling.
contract WotsPlusVerifierTest {
    WotsPlusVerifier internal verifier;

    bytes32 internal constant PK_SEED = keccak256("pq-account-seed-v1");
    bytes32 internal constant SK_MASTER = keccak256("pq-account-master-secret-v1");

    function setUp() public {
        verifier = new WotsPlusVerifier();
    }

    function _deriveWotsKeypair(uint256 leafIndex)
        internal
        view
        returns (bytes32[] memory sks, bytes32 leafHash)
    {
        uint256 n = verifier.TOTAL_CHAINS();
        sks = new bytes32[](n);
        bytes32[] memory endpoints = new bytes32[](n);
        for (uint256 j = 0; j < n; ++j) {
            bytes32 sk = keccak256(abi.encodePacked(SK_MASTER, leafIndex, j));
            sks[j] = sk;
            endpoints[j] = verifier.advanceChain(PK_SEED, uint8(j), 0, uint8(verifier.MAX_STEPS()), sk);
        }
        leafHash = keccak256(abi.encodePacked(bytes1(0x00), PK_SEED, endpoints));
    }

    function _signWots(bytes32[] memory sks, bytes32 msgHash) internal view returns (bytes32[] memory sig) {
        uint8[67] memory digits = verifier.encodeDigestWithChecksum(msgHash);
        sig = new bytes32[](67);
        for (uint256 j = 0; j < 67; ++j) {
            sig[j] = verifier.advanceChain(PK_SEED, uint8(j), 0, digits[j], sks[j]);
        }
    }

    function testValidXmssSignatureAndReplayProtection() public {
        // Build a 2-leaf XMSS Merkle tree (leaves 0 and 1).
        (bytes32[] memory sk0, bytes32 leaf0) = _deriveWotsKeypair(0);
        (, bytes32 leaf1) = _deriveWotsKeypair(1);
        bytes32 root = keccak256(abi.encodePacked(bytes1(0x02), leaf0, leaf1));

        PqSmartAccount account = new PqSmartAccount(verifier, root, PK_SEED);
        bytes memory payload = abi.encodePacked("transfer:100:0xBEEF");
        bytes32 digest = account.computeActionDigest(0, payload);
        bytes32[] memory sig = _signWots(sk0, digest);

        bytes32[] memory siblings = new bytes32[](1);
        siblings[0] = leaf1;

        // 1. Honest authorization must succeed and consume leaf 0.
        bytes32 outDigest = account.authorizeAction(0, payload, sig, siblings);
        require(outDigest == digest, "digest mismatch");
        require(account.isLeafUsed(0), "leaf 0 must be marked consumed");
        require(!account.isLeafUsed(1), "leaf 1 must remain unused");

        // 2. Negative: Replaying the exact same signature on leaf 0 must revert!
        (bool replayOk, ) = address(account).call(
            abi.encodeWithSelector(account.authorizeAction.selector, 0, payload, sig, siblings)
        );
        require(!replayOk, "replay of consumed OTS leaf must fail");
    }

    function testNegativeForgedMessageRejectedByChecksum() public {
        (bytes32[] memory sk0, bytes32 leaf0) = _deriveWotsKeypair(0);
        (, bytes32 leaf1) = _deriveWotsKeypair(1);
        bytes32 root = keccak256(abi.encodePacked(bytes1(0x02), leaf0, leaf1));

        bytes32 msgHash = keccak256("authentic-tx");
        bytes32 forgedHash = keccak256("forged-tx");
        bytes32[] memory sig = _signWots(sk0, msgHash);
        bytes32[] memory siblings = new bytes32[](1);
        siblings[0] = leaf1;

        require(verifier.verifyXmssSignature(root, PK_SEED, msgHash, 0, sig, siblings), "valid sig failed");
        require(!verifier.verifyXmssSignature(root, PK_SEED, forgedHash, 0, sig, siblings), "forged msg must fail");
    }

    function testNegativeCorruptedSiblingRejected() public {
        (bytes32[] memory sk0, bytes32 leaf0) = _deriveWotsKeypair(0);
        (, bytes32 leaf1) = _deriveWotsKeypair(1);
        bytes32 root = keccak256(abi.encodePacked(bytes1(0x02), leaf0, leaf1));

        bytes32 msgHash = keccak256("merkle-check");
        bytes32[] memory sig = _signWots(sk0, msgHash);
        bytes32[] memory badSiblings = new bytes32[](1);
        badSiblings[0] = bytes32(uint256(leaf1) ^ 1);

        require(!verifier.verifyXmssSignature(root, PK_SEED, msgHash, 0, sig, badSiblings), "bad sibling must fail");
    }
}
