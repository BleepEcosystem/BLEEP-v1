---
title: Local Multi-Validator Network
document_id: BLEEP-OPS-011
version: 1.0.0
status: Draft
category: Operations
owner: unassigned
reviewers: []
created: 2026-12-28
last_updated: 2026-12-28
implementation_status: Implemented
---

# Local Multi-Validator Network

`scripts/devnet/localnet.sh` runs a real N-validator BLEEP network on one host:
per-validator post-quantum key material, a pinned validator registry, a shared
JWT secret, a genesis prefund file derived from the validators' own public keys,
and one node process per validator on loopback addresses.

It exists because the capability register's largest gap is not code — it is
evidence that independent validator processes agree. A network that is healthy
per node is not a network; a network where every node reports the same hash for
the same block height is.

## Quick start

```bash
cargo build --release --bin bleep --bin bleep-validator-keygen

scripts/devnet/localnet.sh up --validators 4     # keys, registry, prefund, 4 nodes
scripts/devnet/localnet.sh verify                # liveness, mesh, block agreement
scripts/devnet/localnet.sh status
scripts/devnet/localnet.sh logs node-2
scripts/devnet/localnet.sh down                  # SIGTERM, then SIGKILL after 20s
```

The run directory defaults to `.bleep-localnet` and is created with `umask 077`;
it holds state, keys, node logs, `validators.registry`, `genesis-prefund.json`,
per-node `node.env` files and `layout.env` (which contains the shared JWT secret).

## Commands

| Command | Behaviour |
|---|---|
| `up` | Resolve binaries, check ports, generate keys, build the pinned registry, write the genesis prefund, start every node, wait for health |
| `down` | Stop every node: `SIGTERM`, 20-second grace period, then `SIGKILL`; removes pid files |
| `status` | Per-node pid, health state, height, peer count, tip age and RPC address |
| `verify` | Assert liveness, peer mesh, block production and cross-node block-hash agreement; exits non-zero on failure |
| `logs [node-N]` | Tail one node (120 lines) or all nodes (40 lines each) |
| `reset` | `down`, then delete the run directory |
| `env` | Print the environment each node would receive (includes the secret) |

## Options

| Option | Default | Notes |
|---|---|---|
| `--validators N` | 4 | Minimum 3: a private multi-validator registry requires three key directories |
| `--base-dir DIR` | `.bleep-localnet` | Run directory |
| `--binary PATH` | `target/release/bleep`, else `target/debug/bleep` | `bleep-validator-keygen` must sit beside it |
| `--network MODE` | `dev` | `BLEEP_NETWORK_MODE`; single-node development mode is never enabled |
| `--chain-id ID` | `BLEEP-Testnet` | Must match the genesis prefund `chain_id` |
| `--stake MICRO` | `1000000` | Validator stake in micro-BLEEP |
| `--genesis-fund N` | `1000000000000` | Prefund per validator; `0` disables the prefund file |
| `--p2p-port` / `--rpc-port` | `7700` / `8545` | Node N uses base + N - 1 |
| `--set KEY=VALUE` | — | Extra environment for every node (repeatable) |
| `--timeout SECS` | 180 | Startup health budget |
| `--min-height N` | 2 | Blocks required beyond genesis before agreement is checked |
| `--allow-partial-mesh` | off | Warn instead of fail when a node has fewer than N-1 peers |
| `--fresh` | off | Delete existing state first |
| `--dry-run` | off | Print the plan and generated environment; start nothing |

## What `up` does, in order

1. Verifies the node and keygen binaries are executable and every port is free.
2. Runs `bleep-validator-keygen <state-dir>` per validator (SPHINCS+ signing keys,
   ML-KEM-1024 KEM keys, private files at mode 0600).
3. Builds the pinned registry with `bleep-validator-keygen local-registry` and
   captures its SHA-256 — nodes refuse to start without
   `BLEEP_VALIDATOR_REGISTRY_SHA256`.
4. Generates one shared `BLEEP_JWT_SECRET` (`openssl rand -base64 48`) so a
   single session is valid network-wide.
5. Derives each validator's `BLEEP1` account address from its `sphincs.public`
   file and writes the genesis prefund file (dev/test networks only).
6. Records `layout.env`, then starts each node with a loopback P2P address, the
   full seed mesh excluding itself, loopback clock override, view change enabled
   and snapshotting every 200 blocks.
7. Polls `/rpc/health` on every node until all answer or the timeout expires.

## What `verify` asserts

1. Every node answers `/rpc/health`.
2. Every node is at or above `--min-height`.
3. Every node reports at least N-1 peers.
4. Every node returns the **same block hash** for the lowest height any node has
   reached, read from `/rpc/block/{height}`.

A failure prints one `FAIL` line per problem and exits 1. Disagreement is
reported with the per-node hash prefixes, so a forked validator is obvious.

## Observed behaviour to expect

Measured on the release build `279577b4` (2026-12-18), three validators, loopback:

| Observation | Meaning |
|---|---|
| Heights advance about one block per second with an extended STARK proof per block (24–27 KB) | The happy path is real: PBFT commit, proposer rotation and proof generation all run |
| `quorum_needed=3` at N=3 | The network tolerates **zero** faults by construction; run N≥4 for fault tolerance |
| A validator restart halts finality permanently (prepared, never committed; the restarted node re-enters no round) | Known defect, reproduced with view change on and off — see `PRODUCTION-READINESS-PLAN.md`, finding F2 |
| `/rpc/block/{height}` on builds before the lookup fix returns the height as the hash | `verify` now fails on this signature instead of passing |

Run `scripts/devnet/localnet.sh verify` after any change to consensus or state; it is
the cheapest way to catch a finality regression.

## Limitations

- Loopback only. Cross-host runs need `--p2p-port`/`--rpc-port` remapping, real
  addresses in `BLEEP_P2P_SEEDS`, and NTP-synchronised clocks (the loopback clock
  override is a development convenience and is only applied for `127.0.0.1`).
- The script does not submit transactions. Funded accounts come from the genesis
  prefund; signing and submission are covered by `scripts/send-transaction.sh`
  and the genesis-admin challenge flow in the devnet runbook.
- Sustained-operation measurements (hours, not seconds) belong in
  `test_tps.sh` and the chaos suite, not here.
