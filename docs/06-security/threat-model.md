---
title: BLEEP Threat Model Index
document_id: BLEEP_SEC-001
version: 0.1.0
status: Draft
category: Security Documentation
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Threat Model Index

## Detailed material

The existing [threat model](../THREAT_MODEL.md) contains trust-boundary and threat-catalog material. It is retained as a detailed engineering document, but its Sprint labels and claims require reconciliation with the current source before it is treated as a current accepted specification.

## Trust boundaries to review

- untrusted RPC and P2P inputs;
- validator and operator trust assumptions;
- node-local keys, state, and authentication secrets;
- cross-chain source and destination evidence;
- economic and governance trust assumptions.

## Required security documentation

A current threat model should map each material threat to source controls, tests, residual risk, and remediation status. It should distinguish implemented controls from design objectives and should identify independent review scope separately from internal review.

See [security architecture](security-architecture.md), [audit status](audit-status.md), and [known limitations](known-limitations.md).
