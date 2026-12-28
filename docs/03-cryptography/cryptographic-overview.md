---
title: BLEEP Cryptographic Overview
document_id: BLEEP_CRYPTO-001
version: 0.1.0
status: Draft
category: Cryptographic Overview
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Cryptographic Overview

## Scope

This Draft overview maps cryptographic implementation areas. It does not certify algorithm conformance, implementation security, or production readiness.

## Source map

| Area | Representative paths |
|---|---|
| Post-quantum algorithms | `crates/bleep-crypto/src/pq_crypto.rs`, `quantum_resistance.rs`, `quantum_secure.rs` |
| Signing and transaction cryptography | `crates/bleep-crypto/src/tx_signer.rs`, `crates/bleep-wallet-core/src/` |
| Hashing and commitments | `crates/bleep-crypto/src/merkle_commitment.rs`, `merkletree.rs` |
| Zero-knowledge proofs | `crates/bleep-zkp/src/` |
| Authentication and identity | `crates/bleep-auth/src/` |
| Interoperability cryptography | `crates/bleep-interop/bleep-connect-crypto/src/` |

## Claims requiring review

Existing documentation names SPHINCS+-SHAKE-256f-simple and ML-KEM-1024 APIs. FIPS implementation conformance or validation is not established by this overview. The ML-KEM dependency lifecycle and any legacy algorithm variants must be reviewed against the current dependency manifest and crate documentation.

The extended Winterfell AIR has a separate, bounded scope; see [zero-knowledge proofs](zero-knowledge-proofs.md).

## Required cryptographic inventory

A future accepted specification should record exact algorithms, parameter sets, dependency versions, implementation paths, test vectors, security assumptions, and known lifecycle risks. See [post-quantum cryptography](post-quantum-cryptography.md) and [security assumptions](security-assumptions.md).
