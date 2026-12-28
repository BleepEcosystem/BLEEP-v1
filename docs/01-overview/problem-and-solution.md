---
title: BLEEP Problem and Solution Overview
document_id: BLEEP-OVERVIEW-002
version: 0.1.0
status: Draft
category: Overview
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# Problem and Solution Overview

## Problem areas under investigation

The repository explores several technical problems rather than asserting a validated market solution:

1. **Cryptographic migration:** how post-quantum algorithm APIs can be integrated without claiming unverified standards conformance.
2. **Verifiable execution:** how selected metadata relationships can be proven without treating that proof as full execution validity.
3. **Intent-oriented execution:** how callers can express higher-level outcomes while execution remains deterministic and auditable.
4. **Interoperability:** how external-chain evidence can be verified with explicit trust assumptions and fail-closed behavior where verification is unavailable.

## Proposed solution areas

| Area | Repository approach | Evidence required before a stronger claim |
|---|---|---|
| Post-quantum cryptography | SPHINCS+ and ML-KEM API integration in `crates/bleep-crypto/` | Algorithm/parameter review, dependency lifecycle review, test vectors, and independent assessment |
| Metadata proofs | Winterfell extended AIR in `crates/bleep-zkp/` | Source-mapped constraints, proof tests, and clear exclusion of execution validity |
| Intent runtime | VM and PAT crates | Interface specification, deterministic execution tests, and compatibility review |
| BLEEP Connect | Connect sub-crates and EVM adapters | Verifier implementation, deployment evidence, integration tests, and security review |

## What is not claimed

This document does not claim adoption, market size, partnerships, superior performance, quantum-proof security, or production readiness. Those claims require separate evidence and review.

See [capability status](../CAPABILITY_STATUS.md) and [known limitations](../06-security/known-limitations.md).
