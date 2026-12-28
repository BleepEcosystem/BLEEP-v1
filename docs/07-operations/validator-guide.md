---
title: BLEEP Validator Guide Index
document_id: BLEEP_OPS-002
version: 0.1.0
status: Draft
category: Validator Operations
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Validator Guide

## Detailed runbook

Use the existing [validator guide](../VALIDATOR_GUIDE.md) for launcher commands, key paths, restart behavior, preflight checks, and configuration.

## Operator safeguards

- Protect validator keys and recovery material; losing a signing key can lose validator identity and stake.
- Use a unique JWT secret and protect the generated operator credentials.
- Keep the embedded plain-HTTP RPC listener private; use authenticated TLS termination and firewall/rate-limit controls for public access.
- Use the same protocol version and trusted validator registry across validators.
- Do not treat the proposed preregistration procedure as an active public admission service.

## Readiness gates

Public validator operation requires the registry/genesis ceremony, operator-managed admission, independent audit, funded bug-bounty program, and sustained independent-host testing described in [ROADMAP.md](../../ROADMAP.md). Those gates are not marked complete by this guide.

## Related documents

- [Node deployment](node-deployment.md)
- [Network configuration](network-configuration.md)
- [Monitoring](monitoring.md)
- [Incident response](../06-security/incident-response.md)
