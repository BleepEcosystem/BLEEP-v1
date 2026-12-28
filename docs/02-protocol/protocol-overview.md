---
title: BLEEP Protocol Overview
document_id: BLEEP-PROTOCOL-001
version: 0.1.0
status: Draft
category: Protocol Overview
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Protocol Overview

## Purpose

This document provides a Draft map of BLEEP protocol subsystems. It is not an accepted specification and does not replace source-level review.

## Subsystem map

| Subsystem | Representative source | Current documentation |
|---|---|---|
| Protocol types and validation | `crates/bleep-core/` | [Architecture](architecture.md) |
| Consensus and finality | `crates/bleep-consensus/` | [Consensus](consensus.md) |
| Execution and intents | `crates/bleep-vm/`, `crates/bleep-pat/` | [Execution engine](execution-engine.md) |
| State and recovery | `crates/bleep-state/` | [State management](state-management.md) |
| Networking and authentication | `crates/bleep-p2p/`, `crates/bleep-auth/` | [Networking](networking.md) |
| Cryptography and proofs | `crates/bleep-crypto/`, `crates/bleep-zkp/` | [Cryptographic overview](../03-cryptography/cryptographic-overview.md) |
| Interoperability | `crates/bleep-interop/` | [BLEEP Connect](../04-interoperability/bleep-connect.md) |
| Economics and governance | `crates/bleep-economics/`, `crates/bleep-governance/` | [Tokenomics](../05-economics-governance/tokenomics.md), [Governance](../05-economics-governance/governance.md) |

## Boundaries

The extended Winterfell AIR proves only its documented bounded metadata constraints. It does not prove transaction signatures, Merkle or signature-commitment root derivation, or state-transition execution. Conventional validation and execution paths must be assessed separately.

BLEEP Connect verification is chain-specific. Chains without an implemented verifier fail closed; a relayer assertion is not a substitute for source-chain evidence.

## Specification status

A future accepted specification should use [the specification template](../templates/specification-template.md), identify its source commit, and link test and review evidence. Until then, this overview is Draft.
