---
title: BLEEP RPC API Reference Overview
document_id: BLEEP_DEV-003
version: 0.1.0
status: Draft
category: API Reference
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP RPC API Reference Overview

## Authoritative source

The endpoint summary and implementation notes are maintained in [crates/bleep-rpc/README.md](../../crates/bleep-rpc/README.md). The Warp route definitions in `crates/bleep-rpc/src/` are authoritative for exact methods, paths, schemas, and errors.

## Endpoint groups

The crate README summarizes explorer, health, state, proof, transaction, validator, economics, oracle, Connect, and PAT routes. It also documents authentication and several operational limitations.

This page is an index, not a complete schema. A future accepted API specification should include:

- exact HTTP methods and paths;
- request and response schemas;
- authentication and authorization requirements;
- error codes and failure behavior;
- rate limits and capacity behavior;
- compatibility and deprecation policy;
- tested examples against an identified commit.

## Related documents

- [RPC crate README](../../crates/bleep-rpc/README.md)
- [Getting started](getting-started.md)
- [BLEEP Connect developer SDK](../04-interoperability/developer-sdk.md)
- [Troubleshooting](troubleshooting.md)
