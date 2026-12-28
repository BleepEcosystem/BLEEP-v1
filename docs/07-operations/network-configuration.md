---
title: BLEEP Network Configuration Guide
document_id: BLEEP_OPS-003
version: 0.1.0
status: Draft
category: Operations
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP Network Configuration Guide

## Configuration sources

The generated validator TOML, command-line options, and environment variables are described in [docs/VALIDATOR_GUIDE.md](../VALIDATOR_GUIDE.md) and [docs/DEPLOYMENT.md](../DEPLOYMENT.md). The node and launcher source remain authoritative for accepted values.

## Common settings to review

| Setting | Purpose |
|---|---|
| `BLEEP_NETWORK_MODE` | Selects the intended network mode; use only reviewed values for the deployment. |
| `BLEEP_SINGLE_NODE_DEV_MODE` | Explicitly enables isolated development behavior; not for shared validators. |
| `BLEEP_JWT_SECRET` | Node authentication secret; generate and store privately. |
| `BLEEP_P2P_LISTEN_ADDR` | P2P listener address. |
| `BLEEP_RPC_LISTEN_ADDR` | RPC listener address; keep development RPC on loopback. |
| `BLEEP_STATE_DIR` | Persistent node state location. |
| `BLEEP_VALIDATOR_REGISTRY_SNAPSHOT` | Trusted validator registry snapshot path for shared networks. |
| `BLEEP_VALIDATOR_REGISTRY_SHA256` | SHA-256 pin for the trusted registry snapshot. |
| `BLEEP_TX_REPLAY_WINDOW_SECS` | Transaction timestamp replay window; coordinate across benchmark nodes. |
| `BLEEP_ENABLE_VIEW_CHANGE` | PBFT view-change behavior; keep consistent across validators. |

## Secret handling

Do not write real secrets into this document, a `.env` file intended for commit, shell history, logs, or issue reports. RPC URLs containing API keys should be treated as secrets as well.

## Verification

This is a Draft configuration index. Validate every setting against the current source and test it in the intended network mode before marking it tested.
