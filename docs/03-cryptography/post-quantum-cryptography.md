---
title: BLEEP Post-Quantum Cryptography Architecture
document_id: BLEEP_CRYPTO-002
version: 0.1.0
status: Draft
category: Cryptographic Specification
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Post-Quantum Cryptography Architecture

## Status

This is a Draft architecture overview, not BIP-0003 and not an approved cryptographic standard. The proposed BIP-0003 topic remains unassigned and unapproved.

## Implementation areas

The repository contains post-quantum algorithm APIs in `crates/bleep-crypto/` and key-management code in `crates/bleep-wallet-core/`. Existing project narratives identify SPHINCS+-SHAKE-256f-simple and ML-KEM-1024 APIs.

No FIPS implementation conformance or validation is claimed here. Exact algorithm variants, parameter sets, dependency versions, and sensitive-path coverage must be verified from `Cargo.toml`, lockfiles, source, and test vectors.

## Lifecycle and dependency risk

Existing crate documentation discusses PQClean maintenance status. That lifecycle risk must be assessed before describing the implementation as production-ready or quantum-proof. A maintained replacement or a documented risk acceptance requires explicit review.

## Required review

1. Inventory every sensitive signature and key-encapsulation path.
2. Record exact algorithms, parameters, and dependency versions.
3. Map test vectors and negative tests.
4. Review key custody, zeroization, and fallback behavior.
5. Record independent cryptographic review scope and findings.
6. Distinguish algorithm standardization from implementation conformance.

## Related documents

- [Cryptographic overview](cryptographic-overview.md)
- [Key management](key-management.md)
- [Security assumptions](security-assumptions.md)
- [Existing crypto crate README](../../crates/bleep-crypto/README.md)
