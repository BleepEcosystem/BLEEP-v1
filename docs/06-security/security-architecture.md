---
title: BLEEP Security Architecture Index
document_id: BLEEP_SEC-002
version: 0.1.0
status: Draft
category: Security Architecture
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Security Architecture Index

## Purpose

This Draft index organizes security documentation. It is not a security certification or an independent audit.

## Security documents

- [Vulnerability disclosure policy](../../SECURITY.md)
- [Detailed threat model](../THREAT_MODEL.md)
- [BLEEP Connect security boundaries](../04-interoperability/bleep-connect.md)
- [Chaos testing](../CHAOS_TESTING.md)
- [Audit status](audit-status.md)
- [Incident response](incident-response.md)
- [Known limitations](known-limitations.md)

## Security architecture review areas

Review should cover cryptographic boundaries, key custody, authentication and authorization, consensus and state invariants, network exposure, interoperability verification, dependency risk, and incident handling.

Automated scans and internal engineering reviews are distinct from independent third-party assessment. No external security attestation is claimed by this index.

## Required next step

Assign a verified security reviewer and reconcile the threat model, security policy, source paths, tests, and outstanding findings before marking this document Accepted or Implemented.
