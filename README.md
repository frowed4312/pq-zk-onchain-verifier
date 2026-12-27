# `pq-zk-onchain-verifier` — Post-Quantum WOTS+ / XMSS On-Chain Verifier & Smart Account

[![CI](https://github.com/frowed4312/pq-zk-onchain-verifier/actions/workflows/ci.yml/badge.svg)](https://github.com/frowed4312/pq-zk-onchain-verifier/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)

A gas-optimized Solidity (`0.8.24`) implementation of an **on-chain Post-Quantum WOTS+ / XMSS Signature Verifier** and **Stateful Post-Quantum Smart Account** (aligned with Ethereum's ERC-4337 / EIP-7702 PQ account migration roadmap), verified with **Foundry** gas profiling and **Slither** static security analysis in CI.

## Security Design
- **Genuine WOTS+ ($W = 16$, 64 message chains + 3 checksum chains):** Enforces Winternitz checksums to prevent forward-chain forgery attacks.
- **Domain Separation:** Distinct prefix bytes for hash chains (`0x01`), leaf hashes (`0x00`), internal Merkle nodes (`0x02`), and chain/account-bound action digests (`block.chainid`, `address(this)`, `leafIndex`).
- **Strict One-Time Replay Protection:** Bitmapped `usedLeafBitmap` permanently burns each consumed WOTS+ leaf index following the Checks-Effects-Interactions (CEI) pattern.

## Verification & Static Analysis
```bash
forge test -vvv --gas-report
slither src/ --fail-high
```
