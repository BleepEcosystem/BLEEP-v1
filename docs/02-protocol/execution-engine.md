---
title: BLEEP Execution Engine Overview
document_id: BLEEP-PROTOCOL-004
version: 0.1.0
status: Draft
category: Protocol Specification
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Execution Engine Overview

## Source map

Execution-related code is located in `crates/bleep-vm/` and `crates/bleep-pat/`, with protocol types in `crates/bleep-core/` and state integration in `crates/bleep-state/`.

The crate READMEs describe intent routing, execution engines, gas handling, and state-diff concepts. Those descriptions must be checked against the current source before being treated as a specification.

## Proof boundary

A Winterfell STARK in `crates/bleep-zkp/` proves bounded metadata relationships only. It does not prove transaction signatures, Merkle or signature-commitment root derivation, or state-transition execution. Execution correctness requires separate conventional validation and tests.

## Required specification content

A future execution specification should cover:

- intent and transaction data formats;
- engine selection and isolation;
- gas and resource limits;
- state-diff and commitment behavior;
- error and failure handling;
- deterministic execution requirements;
- compatibility and migration;
- reproducible execution tests.

## Related documents

- [Protocol overview](protocol-overview.md)
- [Zero-knowledge proofs](../03-cryptography/zero-knowledge-proofs.md)
- [State management](state-management.md)
