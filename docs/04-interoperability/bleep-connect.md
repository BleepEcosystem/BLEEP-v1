---
title: BLEEP Connect Overview
document_id: BLEEP_CONNECT-001
version: 0.1.0
status: Draft
category: Interoperability
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Connect Overview

## Scope

BLEEP Connect is the repository's interoperability workspace under `crates/bleep-interop/`. This Draft overview does not claim that every bridge tier is live or secure.

## Component map

| Area | Source |
|---|---|
| Types and state machines | `bleep-connect-types/` |
| Chain adapters and EVM verification/execution | `bleep-connect-adapters/` |
| Messaging, assets, relayers, and governance | `bleep-connect-core/` |
| Verification and proof layers | `bleep-connect-layer2-fullnode/`, `bleep-connect-layer3-zkproof/` |
| Instant intents and executor | `bleep-connect-layer4-instant/`, `bleep-connect-executor/` |
| Commitment chain | `bleep-connect-commitment-chain/` |
| Solidity fulfilment rail | `crates/bleep-interop/contracts/src/BleepFulfill.sol` |

## Security boundaries

Source-chain evidence must be verified per chain. Chains without an implemented native verifier fail closed. Layer 3 post-quantum attestations are not general validity proofs. The fulfilment contract is a payment rail, not a source-chain verifier.

## Deployment status

No deployed contract address, successful compilation, or production deployment is verified by this documentation audit. Existing claims of live Sepolia deployment must be checked against transaction records and contract verification before publication.

## Detailed material

- [Cross-chain architecture](cross-chain-architecture.md)
- [Security architecture](../06-security/security-architecture.md)
- [Messaging protocol](messaging-protocol.md)
- [Developer SDK](developer-sdk.md)
