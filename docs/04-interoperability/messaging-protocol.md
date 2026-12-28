---
title: BLEEP Connect Messaging Protocol Overview
document_id: BLEEP_CONNECT-003
version: 0.1.0
status: Draft
category: Interoperability Specification
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Connect Messaging Protocol Overview

## Source map

Messaging and lifecycle code is located in `crates/bleep-interop/bleep-connect-core/src/messaging.rs` and related Connect state/type crates.

The lifecycle to verify is submit, authenticate, verify, queue, claim, execute, and acknowledge, with failure and expiry paths. See the [BLEEP Connect overview](bleep-connect.md). This description remains Draft until checked against source and tests.

## Required protocol content

A future messaging specification should define:

- canonical message encoding and domain separation;
- signer registration and signature verification;
- source evidence and finality requirements;
- nonce/replay handling and reorg behavior;
- state transitions and terminal states;
- persistence and storage-error behavior;
- acknowledgement and failure semantics;
- compatibility and migration requirements.

## Security boundary

A message state transition must not be treated as proof of destination execution without the required execution evidence. See [security architecture](../06-security/security-architecture.md).
