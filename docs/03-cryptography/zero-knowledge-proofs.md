---
title: BLEEP Zero-Knowledge Proof Overview
document_id: BLEEP_CRYPTO-004
version: 0.1.0
status: Draft
category: Cryptographic Specification
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Zero-Knowledge Proof Overview

## Active proof boundary

The repository contains Winterfell STARK machinery in `crates/bleep-zkp/`. Existing crate documentation describes an extended AIR for bounded metadata relationships, including selected epoch, count, and sequence constraints.

The proof does **not** establish:

- transaction signature validity;
- Merkle-root or signature-commitment-root derivation;
- state-transition execution validity;
- public-network consensus or security.

Conventional validation and execution code must perform those checks separately.

## Legacy and related constructions

The crate README describes a disabled legacy block-validity API and separate post-quantum proof constructions. BLEEP Connect Layer 3 documentation distinguishes post-quantum attestations from validity proofs. These distinctions must be preserved in specifications and investor materials.

## Required evidence

A future proof specification should identify:

- exact AIR constraints and public inputs;
- proof format and serialization;
- prover/verifier source paths;
- test vectors and negative tests;
- parameter and dependency versions;
- security assumptions and non-goals;
- reproducible performance measurements.

## Related documents

- [Execution engine](../02-protocol/execution-engine.md)
- [Post-quantum cryptography](post-quantum-cryptography.md)
- [Existing ZKP crate README](../../crates/bleep-zkp/README.md)
- [BLEEP Connect security boundaries](../04-interoperability/bleep-connect.md)
