---
title: BLEEP Consensus Overview
document_id: BLEEP-PROTOCOL-003
version: 0.1.0
status: Draft
category: Protocol Specification
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Consensus Overview

## Source map

Consensus-related implementation is concentrated in `crates/bleep-consensus/`, including:

- `pbft_engine.rs` and `finality.rs` for PBFT/finality-related behavior;
- `pos_engine.rs` for PoS-related behavior;
- `orchestrator.rs` and `block_producer.rs` for orchestration and production;
- `slashing_engine.rs`, `validator_identity.rs`, and recovery-related modules.

The crate README and `benchmark.md` contain additional historical descriptions and local-run evidence.

## Verification status

This overview is Draft. Source modules have been mapped, but this documentation change did not rerun consensus tests or validate a public network. Local transaction, failover, and restart scenarios in `benchmark.md` have limited scope and do not establish sustained multi-host resilience or public-network performance.

## Required specification content

An accepted consensus specification should define, with source references:

- validator admission and registry assumptions;
- proposer selection and quorum rules;
- finality and fork-choice behavior;
- view changes and recovery;
- slashing evidence and failure handling;
- wire-format and protocol-version compatibility;
- reproducible tests and their limitations.

## Related documents

- [State management](state-management.md)
- [Benchmark methodology](../09-research/benchmark-methodology.md)
- [Known limitations](../06-security/known-limitations.md)
- [Existing validator guide](../VALIDATOR_GUIDE.md)
