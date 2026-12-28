---
title: BLEEP Node Deployment Guide
document_id: BLEEP_OPS-001
version: 0.1.0
status: Draft
category: Operations
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Node Deployment Guide

## Readiness

BLEEP is documented as pre-testnet. Do not invite public validators or expose a production node until the roadmap gates are satisfied. The detailed operational runbook is [docs/DEPLOYMENT.md](../DEPLOYMENT.md).

## Prerequisites

- A supported Rust toolchain from `rust-toolchain.toml`.
- The system dependencies listed in [BUILDING.md](../../BUILDING.md).
- A private JWT secret generated outside the repository.
- For shared networks, a verified validator registry snapshot and SHA-256 pin.
- Linux NTP synchronization for shared nodes; the node enforces its clock gate.

## Build and local development

Use the [build guide](../08-developers/build-from-source.md) for the supported build process. For an isolated development node, follow the explicit single-node settings in [docs/DEPLOYMENT.md](../DEPLOYMENT.md#isolated-single-node-development). Bind development RPC to loopback and never expose its plain-HTTP listener directly to the public internet.

## Shared-network deployment

Follow the private multi-validator setup, registry pinning, key custody, and release-gate requirements in [docs/DEPLOYMENT.md](../DEPLOYMENT.md#private-multi-validator-setup). Do not treat a local registry generator as a public genesis ceremony.

## Secrets and configuration

Never commit private keys, seed phrases, JWT secrets, admin tokens, or secret-bearing RPC URLs. Use a deployment secret manager. See [network configuration](network-configuration.md) and [validator guide](validator-guide.md).

## Verification

Documented commands must be tested against an identified release or commit before being marked tested. This Draft index does not claim a successful deployment.
