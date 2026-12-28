---
title: BLEEP Environment Variable Reference
document_id: BLEEP_OPS-005
version: 0.1.0
status: Draft
category: Operations
owner: unassigned
reviewers: []
created: 2026-12-27
last_updated: 2026-12-27
implementation_status: Implemented
---

# BLEEP Environment Variable Reference

Every variable the node reads at startup, what it does, and what happens when it
is wrong. The enforcing code is in `src/node/mod.rs` — the `bleep_node` library
that `src/bin/main.rs` calls — (`apply_runtime_configuration_defaults`,
`enforce_rpc_bind_policy`, `jwt_token_binding_from_env`) and
`crates/bleep-rpc/src/lib.rs` (`parse_cors_policy`,
`public_native_mint_enabled`, `faucet_enabled`).

A variable that is documented here but not enforced anywhere would be a bug;
each row names the effect a wrong value actually produces.

## Identity and authentication

| Variable | Default | Validation | Effect of a bad value |
|---|---|---|---|
| `BLEEP_JWT_SECRET` | none — **required** | Standard Base64 decoding to ≥ 32 bytes | Startup fails with a message naming the variable. There is no implicit development secret. |
| `BLEEP_JWT_TOKEN_BINDING` | `issuer-bound` | Must be exactly `issuer-bound` or `portable` (case-insensitive, trimmed) | Startup fails. An unrecognised value is never silently treated as `portable`, because that would widen which nodes accept a token. |
| `BLEEP_ALLOW_EPHEMERAL_JWT_SECRET` | unset | `1`/`true`/`yes`/`on`, and only honoured on a development network mode | When set, a missing `BLEEP_JWT_SECRET` is replaced by a freshly generated secret, which invalidates every previously issued token. The node logs a warning. On a non-development mode the flag is ignored and startup still fails. |
| `BLEEP_SINGLE_NODE_DEV_MODE` | unset | `1`/`true`/`yes`/`on` | Single-node development mode; it also permits an ephemeral JWT secret on a development network. Never set it on a network with more than one validator. |

`issuer-bound` tokens carry a binding to the node that issued them, so stealing
a token does not grant access on a different node that shares the same secret.
`portable` restores the old behaviour and should only be used behind a shared
gateway that terminates authentication itself.

## RPC exposure

| Variable | Default | Validation | Effect of a bad value |
|---|---|---|---|
| `BLEEP_RPC_LISTEN_ADDR` | `127.0.0.1:8545` | Parsed as a socket address | Startup fails on an unparsable value. |
| `BLEEP_RPC_ALLOW_PUBLIC_BIND` | unset | `1` required to allow a non-loopback bind | A non-loopback address without it aborts startup. The JSON-RPC server has no TLS and no built-in authentication proxy. |
| `BLEEP_RPC_ALLOWED_ORIGINS` | unset — no cross-origin access | Comma-separated `scheme://host[:port]` entries, or `*` | Invalid entries are logged and dropped; a fully invalid list leaves CORS off. `allow_origins` is never handed an unvalidated string, because it panics. |

Notes on CORS:

- Unset means **no** `Access-Control-Allow-Origin` header, so browsers refuse
  cross-origin calls. Same-origin dashboards keep working.
- `*` allows any origin and is only appropriate for a node that is already
  reachable by anyone and holds no privileged credentials.
- Allowed methods are `GET`, `POST`, `OPTIONS`; allowed headers are
  `authorization` and `content-type`. A preflight for any other header or
  method is rejected.

## Network and chain identity

| Variable | Default | Validation | Effect of a bad value |
|---|---|---|---|
| `BLEEP_NETWORK_MODE` | from the build feature (`pretestnet` for plain builds) | Lower-cased and trimmed. The *development* modes are `dev`, `development`, `devnet`, `test`, `testnet`, `pretestnet`; every other value (including `mainnet` and typos) is treated as a non-development network | An unrecognised value does not abort startup, it fails closed: the node behaves as a non-development network, so the ephemeral JWT secret, faucet and public mint remain unavailable. |
| `BLEEP_CHAIN_ID` | from the embedded network config (`BLEEP_GENESIS_CONFIG` overrides that file) | Non-empty | Startup fails when empty. A production chain ID (`BLEEP-Mainnet`) disables the faucet and public mint regardless of the two flags below. |

## Issuance endpoints

| Variable | Default | Validation | Effect of a bad value |
|---|---|---|---|
| `BLEEP_FAUCET_ENABLED` | unset | `1`/`true`/`yes`/`on` | Only enables `POST /faucet/{address}` on a non-production chain; the flag alone cannot turn it on for a production chain ID. |
| `BLEEP_ENABLE_PUBLIC_MINT` | unset | `1`/`true`/`yes`/`on` | Same rule for the public mint endpoint: development/test networks only, and never on a production chain ID. |

## Shard state

Shard snapshots use the `BLEEPSH1` magic and a version byte. The current version
is **2**; version 1 snapshots are rejected instead of being reinterpreted. A node
upgraded across that change must re-sync shard state rather than expecting an old
snapshot to load.

## Related documentation

- [Node deployment](node-deployment.md)
- [Network configuration](network-configuration.md)
- [Monitoring and troubleshooting](monitoring.md)
- [Validator guide](validator-guide.md)
