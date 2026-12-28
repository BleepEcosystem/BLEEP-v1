---
title: BLEEP Networking and Authentication Overview
document_id: BLEEP-PROTOCOL-006
version: 0.1.0
status: Draft
category: Protocol Specification
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Networking and Authentication Overview

## Source map

Networking and authentication implementation is located in `crates/bleep-p2p/` and `crates/bleep-auth/`, with RPC surface area in `crates/bleep-rpc/`.

The crate READMEs describe peer discovery, gossip, onion routing, JWT sessions, RBAC, validator binding, audit logging, and rate limiting. These descriptions require security and source review before being treated as verified guarantees.

## Trust boundaries

A future networking specification should distinguish:

- untrusted RPC and P2P inputs;
- validator-only trust assumptions;
- node-local key and state protection;
- authentication and authorization boundaries;
- RPC exposure and transport security requirements.

## Verification status

This overview is Draft. It does not claim resistance to eclipse attacks, denial of service, key compromise, or other network threats. The existing [threat model](../THREAT_MODEL.md) contains detailed claims and open gaps that need reconciliation.

## Related documents

- [Security architecture](../06-security/security-architecture.md)
- [Threat model](../THREAT_MODEL.md)
- [API reference](../08-developers/api-reference.md)
