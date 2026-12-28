---
title: BLEEP Connect Developer SDK Overview
document_id: BLEEP_CONNECT-004
version: 0.1.0
status: Draft
category: Developer Documentation
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Connect Developer SDK Overview

## Available source surfaces

- Rust Connect crates under `crates/bleep-interop/`, including examples in `bleep-connect-core/examples/`.
- TypeScript SDK source under `sdks/typescript/`.
- RPC routes documented by `crates/bleep-rpc/README.md`; see the [BLEEP Connect overview](bleep-connect.md) for the component map.

## Verification requirement

Examples must be tested against an identified source commit and supported toolchain before publication. The existing examples are not executed by this documentation audit.

Do not include real private keys, seed phrases, API secrets, or secret-bearing RPC endpoints in SDK documentation. Use environment variables or a secret manager and disposable test accounts only.

## Related documents

- [BLEEP Connect overview](bleep-connect.md)
- [API reference](../08-developers/api-reference.md)
- TypeScript SDK source: `sdks/typescript/` (examples require testing).
- [RPC crate README](../../crates/bleep-rpc/README.md)
