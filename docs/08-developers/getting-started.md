---
title: BLEEP Getting Started
document_id: BLEEP_DEV-001
version: 0.1.0
status: Draft
category: Developer Guide
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Getting Started

## Prerequisites

- Linux, macOS, or Windows through WSL2 as described in [BUILDING.md](../../BUILDING.md).
- The Rust toolchain pinned by `rust-toolchain.toml`.
- CMake, Clang/libclang, OpenSSL, RocksDB development libraries, protobuf, Perl, and NASM as required by the build guide.

## Build

From the repository root:

```bash
cargo build --workspace
```

For an optimized node build:

```bash
cargo build --workspace --release
```

See [build from source](build-from-source.md) for platform-specific dependencies and configuration.

## Test and lint

```bash
cargo test --workspace --all-features
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

These commands require the pinned toolchain and system dependencies. They are documented commands, not results claimed by this documentation audit.

## Run an isolated development node

Use the explicit development settings and a newly generated JWT secret as described in [deployment](../DEPLOYMENT.md#isolated-single-node-development). Do not use development mode for a shared validator network.

## Next steps

- [Validator operations](../07-operations/validator-guide.md)
- [RPC API reference](api-reference.md)
- [Tutorials](tutorials/README.md)
- [Troubleshooting](troubleshooting.md)
