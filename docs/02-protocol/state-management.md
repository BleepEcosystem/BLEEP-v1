---
title: BLEEP State Management Overview
document_id: BLEEP-PROTOCOL-005
version: 0.1.0
status: Draft
category: Protocol Specification
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP State Management Overview

## Source map

State-related implementation is concentrated in `crates/bleep-state/`, including Merkle state, RocksDB persistence, shard management, cross-shard 2PC, snapshots, rollback, and recovery modules.

The crate README and `docs/shard_recovery.md` provide additional implementation narrative. They remain subject to source and test reconciliation.

## Verification status

Source modules are present, but this documentation audit did not rerun state tests or validate recovery on independent hosts. Local recovery descriptions are not evidence of sustained operational resilience.

## Required specification content

A future state specification should define:

- account and transaction state formats;
- Merkle proof semantics;
- persistence and atomicity boundaries;
- shard assignment and cross-shard atomicity;
- snapshot, rollback, and recovery behavior;
- failure handling and migration;
- reproducible tests and known limitations.

## Related documents

- [Consensus](consensus.md)
- [Execution engine](execution-engine.md)
- [Existing shard recovery guide](../shard_recovery.md)
- [Known limitations](../06-security/known-limitations.md)
