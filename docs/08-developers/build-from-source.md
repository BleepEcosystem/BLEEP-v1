---
title: BLEEP Build from Source
document_id: BLEEP_DEV-002
version: 0.1.0
status: Draft
category: Developer Guide
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Build from Source

## Canonical build instructions

The detailed platform instructions are in [BUILDING.md](../../BUILDING.md). This page provides a concise entry point and does not replace that runbook.

## Toolchain

`rust-toolchain.toml` pins Rust `1.98.1` with `rustfmt` and `clippy`. Use the pinned toolchain rather than an unrelated system default.

## Build and test

```bash
cargo build --workspace
cargo test --workspace --all-features
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

Install the system libraries listed in [BUILDING.md](../../BUILDING.md) before building. Windows users should use WSL2 with the Ubuntu/Debian instructions.

## Configuration

Default and feature-flag behavior is documented in [BUILDING.md](../../BUILDING.md#feature-flags). Runtime network selection and validator configuration are documented in [network configuration](../07-operations/network-configuration.md).

## Verification status

These are Draft instructions. The documentation audit did not execute the build or test commands; run them against the intended commit and record the result before marking them tested.
