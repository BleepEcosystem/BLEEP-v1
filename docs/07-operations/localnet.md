---
title: Local Multi-Validator Network
document_id: BLEEP-OPS-011
version: 1.0.0
status: Draft
category: Operations
owner: unassigned
reviewers: []
created: 2026-12-28
last_updated: 2026-12-29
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
scripts/devnet/localnet.sh chaos --kill 4        # kill one validator, restart it, require re-sync
scripts/devnet/localnet.sh report                # finality report for this run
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
| `chaos [--kill N]` | Kill one validator, require the survivors to keep finalising, restart it, require the same block hash at the same height, forbid the stranded-validator log signatures, require heights to advance again; writes `chaos-report.json` |
| `report` | Finality report for the current run: heights gained, block rate, peer mesh, commits/view changes from the log, agreement hash; writes `finality-report.json` |
| `start N` | Start one stopped node against its existing state and keys, then wait for `/rpc/health` |
| `kill N` | Stop one node (`SIGTERM`, then `SIGKILL` after 20s) without touching the others |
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
| `--kill N` | last validator | Validator index that `chaos` stops |
| `--chaos-timeout S` | 180 | Budget for each chaos phase (survivor progress, catch-up, resume) |
| `--chaos-report PATH` | `<base-dir>/chaos-report.json` | Where `chaos` writes its JSON report |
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

## What `chaos` asserts

`verify` proves that a quiet network agrees. `chaos` proves that the network
survives losing a validator, which is the property the consensus rows actually
claim. It needs at least four validators: stopping one must still leave the
three-of-four quorum the engine requires (`count quorum=3`,
`stake=3000000/4000000`).

1. **Baseline** — every validator is reachable at height ≥ 1 and reports the same
   hash at the lowest height. A network that already disagrees fails here, so a
   later failure is attributable.
2. **Kill** — `localnet.sh kill N` stops the validator and its RPC stops
   answering.
3. **Survivors progress** — the remaining validators must add at least
   `--min-progress` heights (default 2). If they stall, finality did not survive
   one failure and the scenario fails.
4. **Restart** — `localnet.sh start N` relaunches it against its existing state
   and keys. The log gains a `=== restart at …` marker, which is the boundary the
   next check reads from.
5. **Re-sync** — the restarted validator must reach the survivors' height and
   report the **same block hash** at the common height.
6. **Log hygiene** — after the restart marker, the log must contain none of
   `certificate conflicts with the local prepare lock`, `unknown block at height`
   or a PBFT vote for an unknown block. Those three were the signature of the
   stranded-validator defect (F2 in `PRODUCTION-READINESS-PLAN.md`).
7. **Resume** — every validator must add `--min-progress` more heights, proving
   finality resumed rather than stalled.

`chaos-report.json` records per-phase heights, agreement hashes, restart
recovery seconds and the forbidden-fragment counts, so a CI run can cite the
numbers instead of attaching a log.

The scenario's own logic is pinned without needing four processes:
`scripts/tests/test_devnet_chaos.py` runs it against scripted RPC servers and
proves it accepts a re-syncing restart and rejects a stalled, forked or
stale-logging one. `scripts/tests/test_gates.sh` runs that test with the other
gate self-tests.

## Observed behaviour to expect

Measured on the release build `279577b4` (2026-12-18), three validators, loopback:

| Observation | Meaning |
|---|---|
| Heights advance about one block per second with an extended STARK proof per block (24–27 KB) | The happy path is real: PBFT commit, proposer rotation and proof generation all run |
| In CI (2-core runner, release build) the same network advanced 0.6–0.7 blocks/s per validator over a 10s window | Proving one block is CPU-bound and the rate tracks the host, so the job asserts agreement and progress, never a block rate |
| `quorum_needed=3` at N=3 | The network tolerates **zero** faults by construction; run N≥4 for fault tolerance |
| A validator restart used to halt finality permanently (prepared, never committed) | Fixed on 2026-12-28: a verified certificate supersedes a stale prepare lock, gossip repairs a missing session on demand, and a stale-key decryption failure no longer tears the session down. `chaos` is the regression gate for all three |
| `/rpc/block/{height}` on builds before the lookup fix returns the height as the hash | `verify` now fails on this signature instead of passing |

Run `scripts/devnet/localnet.sh verify` after any change to consensus or state; it is
the cheapest way to catch a finality regression.

## In CI

`.github/workflows/devnet-e2e.yml` runs the same sequence against the release
binary built in that job:

```
cargo build --locked --release --bin bleep --bin bleep-validator-keygen
scripts/devnet/localnet.sh up --validators 4 --binary target/release/bleep
scripts/devnet/localnet.sh verify
scripts/devnet/localnet.sh chaos --kill 4 --chaos-timeout 240
scripts/devnet/localnet.sh report
scripts/devnet/localnet.sh down
```

It runs for pull requests that touch `crates/bleep-consensus`, `bleep-p2p`,
`bleep-state`, `bleep-core`, `src/`, or `scripts/devnet/`, for every push to
`main`, and on demand. Documentation-only changes skip it. The job uploads
`chaos-report.json`, `finality-report.json` and the per-node logs as
`devnet-evidence`, turns each `FAIL` line into a check annotation, and — whether
it passes or fails — publishes the numbers that matter as two annotations, so a
run can be cited without downloading anything:

```
[chaos]    passed=True killed=node-4 resync=7.0s agreement_height=4
           final_heights={'1': 6, '2': 6, '3': 6, '4': 6}
           forbidden={'certificate conflicts with the local prepare lock': 0,
                      'unknown block at height': 0, 'PBFT vote': 1}
[finality] passed=True sample=10.0s heights_gained={'node-1': 7, ...}
           blocks_per_sec=[0.7, 0.6, 0.6, 0.6] agreed_height=12 distinct_hashes=1
```

`PBFT vote` is counted, not forbidden: it appears in ordinary commit lines. The
two signatures above are the ones that mean a restart went wrong.

First fully green run: `Devnet E2E` 52567622074 (2026-12-29, head `4da6d830`),
7m21s end to end — `up` → `verify` → `chaos --kill 4` → `report` → `down`.

`verify` waits before it asserts: it polls every 2 seconds for up to `--wait`
seconds (default 120) until every node is past `--min-height` and sees N-1
peers. A node answers `/rpc/health` before its mesh forms or its first block
commits, so a snapshot taken the instant `up` returns measures the boot, not the
network — the first CI attempt failed exactly that way.

## Limitations

- Loopback only. Cross-host runs need `--p2p-port`/`--rpc-port` remapping, real
  addresses in `BLEEP_P2P_SEEDS`, and NTP-synchronised clocks (the loopback clock
  override is a development convenience and is only applied for `127.0.0.1`).
- The script does not submit transactions. Funded accounts come from the genesis
  prefund; signing and submission are covered by `scripts/send-transaction.sh`
  and the genesis-admin challenge flow in the devnet runbook.
- `chaos` proves one validator loss and one restart. It does **not** prove
  multi-hour soak behaviour, two simultaneous failures (which must stop finality,
  and is a separate negative test), cross-host timing, or a validator-set
  rotation under load.
- Sustained-operation measurements (hours, not seconds) belong in
  `test_tps.sh`, not here.
