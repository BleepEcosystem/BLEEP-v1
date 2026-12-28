---
title: BLEEP Governance Overview
document_id: BLEEP_ECON-003
version: 0.1.0
status: Draft
category: Governance Specification
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Governance Overview

## Two distinct processes

BLEEP has source code for on-chain governance and a separate Draft BIP process for repository documentation and engineering proposals. They must not be conflated.

- **On-chain governance:** implementation is located in `crates/bleep-governance/`; activation, voting, and execution require separate verification.
- **BIP review:** the repository process in [improvement proposals](../10-protocol-governance/improvement-proposals.md) is off-chain and does not imply a governance vote.

## Source map

Governance-related implementation includes proposal, voting, constitution, deterministic execution, and upgrade modules in `crates/bleep-governance/`.

## Required specification content

A future governance specification should identify:

- proposal and voting states;
- quorum and eligibility rules;
- timelock and execution behavior;
- emergency powers and revocation;
- compatibility and migration requirements;
- tests and decision records.

## Status

This overview is Draft. It does not claim that governance is active from genesis, that a BIP has been approved on-chain, or that a public governance process is operating.
