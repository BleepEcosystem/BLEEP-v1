---
title: BLEEP Developer Troubleshooting
document_id: BLEEP_DEV-005
version: 0.1.0
status: Draft
category: Developer Guide
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Developer Troubleshooting

## Build environment

- Confirm the pinned toolchain with `rustup show` and install the components in `rust-toolchain.toml`.
- Install the system packages listed in [BUILDING.md](../../BUILDING.md).
- Check Clang/libclang, CMake, OpenSSL, RocksDB, protobuf, Perl, and NASM availability.
- Use the documented linker and native-library configuration for your platform; do not commit machine-specific secrets or paths.

## Common checks

| Symptom | First checks |
|---|---|
| Missing native library | Review the system dependency list in [BUILDING.md](../../BUILDING.md). |
| Toolchain mismatch | Verify `rust-toolchain.toml` and run `rustup show`. |
| RPC connection failure | Confirm the node is running, the address is correct, and development RPC is not exposed publicly. |
| Validator startup failure | Review registry, JWT, key, NTP, and port requirements in [validator guide](../VALIDATOR_GUIDE.md). |
| Benchmark discrepancy | Review workload, observer, finality definition, and limitations in [benchmark methodology](../09-research/benchmark-methodology.md). |

## Getting help

Use the repository's issue and discussion channels for non-security problems. Report security vulnerabilities privately through [SECURITY.md](../../SECURITY.md).

## Status

This is a Draft troubleshooting index. Add exact error messages and tested resolutions as they are verified; do not invent fixes for unverified errors.
