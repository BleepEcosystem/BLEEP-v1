---
title: BLEEP Protocol Architecture Overview
document_id: BLEEP-PROTOCOL-002
version: 0.1.0
status: Draft
category: Architecture
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Protocol Architecture Overview

## Scope

This is a Draft architectural index. The repository contains overlapping architecture documents, and their claims must be reconciled before one is designated canonical.

## Existing architecture material

- [General architecture narrative](../codebase-architecture.md)
- [BLEEP Connect overview](../04-interoperability/bleep-connect.md)
- [Crate-level READMEs](../../crates/)

## High-level boundaries

The implementation separates concerns across core types, consensus, state, execution, networking, cryptography, economics, governance, and interoperability. These are source organization boundaries, not proof that every cross-crate security invariant is enforced.

Important boundaries to verify include:

- AI outputs are advisory and do not directly execute state changes;
- VM execution produces state changes through the intended state-commitment path;
- cryptographic verification is distinct from proof verification;
- BLEEP Connect source evidence is verified per chain and fails closed when no verifier exists;
- repository BIP review is distinct from on-chain governance.

## Duplicate-document finding

The documentation audit identified overlapping general and Connect architecture material. The documents require owner review before one is designated canonical; see [documentation audit](../DOCUMENTATION_AUDIT.md). No silent merge or deletion has been performed.

## Next specification work

A canonical architecture specification should identify source paths, trust boundaries, interfaces, failure behavior, tests, and known limitations using the [specification template](../templates/specification-template.md).
