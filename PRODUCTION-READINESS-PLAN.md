# BLEEP Production-Readiness Program

**Created:** 2026-12-28 · **Baseline:** `main` @ `58d1b35` (contains PR #19, merge `20256a0`)
**Scope:** turn every "partially implemented" capability in `docs/CAPABILITY_STATUS.md` into a verified, production-grade module, wired end to end.
**Posture:** tranche by tranche, each one merged only when CI proves it. No capability is relabelled "implemented" on the strength of a design document.

---

## 1. What "production grade" means here

A module is production grade only when **all** of the following hold:

| # | Requirement | Evidence |
|---|---|---|
| 1 | No stubs, shims or `todo!()` on any live path | `scripts/check_no_stub_verifiers.sh`, review |
| 2 | Every public entry point returns typed errors; no panics on input | unit + fuzz tests |
| 3 | Persistence is atomic, fsync'd, permission-restricted, and versioned | tests for corruption/truncation/tamper |
| 4 | Failure modes are exercised, not assumed | fault-injection tests (partition, restart, corruption) |
| 5 | Wired into the node lifecycle, not just callable | integration test through `bleep_node` |
| 6 | Observable: health/metrics/audit trail for the module's decisions | RPC + log assertions |
| 7 | Documented at the same commit, with limitations stated | BPDS doc + capability row |
| 8 | Cross-node correctness where the module touches consensus/state | multi-validator localnet evidence |

Requirement 8 is the one the project has never been able to demonstrate. It is why tranche 0 exists.

---

## 2. Audit correction: code gaps versus evidence gaps

The register's "Partially Implemented" label conflates two very different situations. Verified against the source at the baseline commit:

| Capability | Register label | What the code actually shows | Real gap |
|---|---|---|---|
| Wallet and key management | Partially Implemented | Argon2id (19 MiB, t=2) → AES-256-GCM with the address as AAD, `BWK2` magic, atomic temp+fsync+rename, 0700 dir / 0600 file, symlink rejection, derivation-version validation, `Zeroizing` throughout, legacy-format migration | **Review + custody**: no HSM/PKCS#11 backend, no operational key ceremony, no independent review. Not a code hole. |
| PBFT and PoS consensus | Partially Implemented | 3,681-line PBFT engine, view change, finality gadget, slashing engine, chaos engine (504 lines), safety invariants (326 lines), committee snapshot and vote gossip wired in `src/node/mod.rs` | **Evidence**: no multi-process or multi-host agreement run ever recorded |
| Cross-shard 2PC and recovery | Partially Implemented | `cross_shard_2pc.rs`, locking, recovery, rollback engine, staged-clone commits, per-shard slashing | **Evidence + crash matrix**: restart mid-commit is untested outside unit scope |
| Shard state projection | Partially Implemented | `StateManager` is authoritative; typed `ShardTransfer`, shared `Value` (`u128`), snapshot v2, staging, read-only reconciliation | **Verification**: projection is a cache, not a second ledger; current-head CI and snapshot tests must be green before closure |
| BLEEP Connect verification and intent settlement | Partially Implemented | EVM header/MPT/finality verification, Bitcoin SPV, explicitly pinned BLEEP committees, fail-closed defaults, canonical V2 intent IDs, durable Layer-4 snapshots/recovery, and complete pending-intent RPC payloads | **Coverage**: focused adapter/types/Layer-4 tests pass; live foreign-chain conformance, full RPC tests, independent audit, and production deployment evidence remain open. Unsupported chains fail closed rather than being silently trusted |
| BIP documentation process | Partially Implemented | Templates and drafts present | **Ratification**: owner assignment and review |
| Documentation checks | Partially Implemented | Local checker + CI workflow; 125 files, 53 BPDS, 373 links green | **External links / technical claim review** |
| Execution-validity STARK | **Planned** | 48-column AIR proves bounded metadata only | **Research**: a validity circuit does not exist |

**Consequence for the program:** three of the eight "partials" are review/evidence work, not implementation. The genuinely missing code is non-EVM verifiers, full-state sharding, an execution-validity circuit, and HSM custody.

---

## 2b. Findings from the first real multi-validator run (2026-12-28)

The harness was run against the published release build `279577b4` (rustc 1.98.1,
built 2026-12-18) fetched from the `bin-artifacts` branch, three validators, loopback.

**What works.** Keys, pinned registry, shared JWT, genesis prefund and P2P mesh come
up from one command. PBFT runs the full path — pre-prepare → PREPARED (3 votes,
stake 3,000,000/3,000,000) → COMMITTED and finalised — with proposer rotation
("Skipping slot; selected proposer is another validator") and an extended STARK
proof generated per block (24–27 KB, 1–25 ms). Three independent processes reached
height 47 in roughly 45 seconds, all reporting the same tip hash. That is the
cross-process agreement evidence the capability register has been missing.

**Finding F1 — `/rpc/block/{id}` was a stub.** It echoed the path segment back as
the block hash with `height: 0`, so every block "existed" and no consumer could
distinguish a hit from a miss. Fixed in this commit: numeric ids resolve as heights,
other ids as hashes, misses return 404, and `verify_localnet.py` now fails if an
endpoint returns the requested height as the hash.

**Finding F2 — a single validator restart permanently halts finality.** Reproduced
twice, at height 47 (view change enabled) and at height 13 (view change disabled),
so the view-change flag is not the cause:

```
PBFT: Pre-prepare block 14 view=0 quorum_needed=3     (node-1, node-2)
PBFT: Block 14 reached PREPARED state (3 votes ...)   (node-1, node-2)
                                                      ... and nothing further
```
The restarted node reconnects (`Peer status changed`, peer count back to 2) but
never logs a pre-prepare or a vote: it does not re-enter the consensus round. The
surviving validators prepare every height forever and never commit, because at N=3
the commit quorum is 3 of 3. Network death, not degradation, from one restart.

**Finding F3 — N=3 tolerates zero faults.** `quorum_needed=3` with three validators
means any single fault halts the network by construction. Operators must run N≥4;
the N=4 fault-tolerance test is the first task of tranche 1.

**Caveat that must be closed first.** These results come from the December release
build, not from current `main`. Before any of this becomes a register row, re-run
`make localnet` on a build of the current commit — the harness is one command, and
the finding is only actionable if it still reproduces.

### 2c. F2 mechanism, from the persisted run (2026-12-28)

The reproduction was re-examined from the artefacts the run left behind
(`/tmp/ln-f2`: per-node logs, prepare-lock journals, durable state), on the
published build `279577b4`. All three nodes persisted a prepare lock for height 13
with the same block hash and all three logged
`Block 13 reached PREPARED state (3 votes, count quorum=3, stake=3000000/3000000)`
— so the engine state was intact and no certificate was dropped. `COMMITTED` never
followed, and the surviving evidence is a delivery failure, not a consensus one:

```
16:40:30.29  PBFT: Block 13 reached PREPARED state (3 votes ...)      node-1
16:40:30.59  WARN Gossip: send failed peer=e53568...  I/O error: Connection refused (os error 111)
16:40:30.66  WARN Gossip: no session, skipping peer=e53568...
```

`e53568…` is node-3's P2P peer id (`P2P node e53568… | peers: 0` in its own boot
log), i.e. the peer that had just restarted. From that point on, every message
node-1 addressed to it was dropped, and node-3's log ends at 16:41:20 without ever
seeing a commit for height 13. At N=3 the commit quorum is 3 of 3, so a single
undelivered commit vote is fatal — and **nothing in PBFT retransmits a vote**:
`broadcast()` is fire-and-forget (`p2p.broadcast_priority(...)`, result ignored),
`send_local_vote()` records "already voted" and never re-sends, and the block
producer's 30 s retry re-proposes the same block, which `start_proposal()` treats
as a no-op (`Ok(false)`), so it neither re-votes nor re-arms anything.

Two defects in the engine make this worse and one of them is a latent
correctness bug in its own right (all three are fixed here):

1. **No vote retransmission (the direct cause).** A vote that is lost with a
   dropped session is lost permanently.
2. **`clear_proposal_state()` erased a prepared certificate.** It wiped the block
   hash, prepare votes, commit votes and block state for a height from the 30 s
   proposal timer, `abandon_proposal()` and `expire_stalled_proposal()`, with no
   check that the height had reached `Prepared`.
3. **`process_commit()` dropped commit votes silently** whenever the height was not
   exactly `Prepared` — including when the height had just been wiped by (2) — so
   the loss was invisible in the logs.

**Changed in this commit (CI-verified compile and tests only, see below):**

- `retransmit_stalled_commit_votes()`, driven from the block-producer tick, re-sends
  this node's commit vote for any height that is prepared but not committed, at
  most once per half view timeout per height, for proposers and non-proposers
  alike. Votes are idempotent (a vote map is keyed by validator id), so repeating
  one cannot break safety. `vote_retransmissions()` exposes the counter.
- A prepared or committed height is never discarded: `clear_proposal_state()`
  refuses and reports it; `abandon_proposal()` returns an error instead of erasing
  a prepared height; `expire_stalled_proposal()` leaves it alone with a warning.
- A fresh attempt at a height clears the local "already voted" latches, so a
  re-proposal can vote again.
- A commit vote that cannot be counted logs its height, sender and state instead of
  vanishing silently.
- Tests: `prepared_height_keeps_commit_path_after_view_timeout`,
  `prepared_height_retransmits_its_commit_vote` (including the throttle and the
  "committed heights are not retransmitted" rule), and
  `clear_proposal_state_only_discards_unprepared_heights`.

**Still open.** (a) The retransmission is driven by a 1 s tick, so it repairs lost
votes but not a *lost peer*: with `quorum_needed = N` and N = 3 there is still no
fault tolerance, which is F3 and needs N ≥ 4. (b) Prepared-but-uncommitted heights
have no view-change escalation; view change collects a single vote
(`advanced=false`) and is the next defect in this tranche. (c) This workspace cannot
compile Rust, so the fix is verified by CI and unit tests only — the restart repro
must be re-run against a build containing it before the finding is closed.

## 3. Tranches

Each tranche is independently mergeable, CI-proven, and leaves the tree green.

### Tranche 0 — Multi-validator evidence (**done**)

| Deliverable | Status |
|---|---|
| `scripts/devnet/localnet.sh`: `up`/`down`/`status`/`verify`/`logs`/`reset`/`env` for an N-validator loopback network with per-validator PQ keys, pinned registry, shared JWT secret, derived genesis prefund | **Done** |
| `scripts/devnet/verify_localnet.py`: liveness, peer mesh, block production, cross-node block-hash agreement | **Done** |
| Runbook `docs/07-operations/localnet.md` | **Done** |
| Exercised against a mock node harness: `up` (3 nodes), `status`, agreement pass, disagreement **fail**, stopped-network **fail**, `down`, `reset`; and, since 2026-12-29, against the compiled release node by the `Devnet E2E` workflow | **Done** (mocks for the failure paths, a real build for the happy path) |
| `scripts/devnet/chaos_localnet.py` (`localnet.sh chaos`) and `scripts/devnet/finality_report.py` (`localnet.sh report`), with `scripts/tests/test_devnet_chaos.py` pinning the scenario's accept/reject logic | **Done** |

**Acceptance for closing tranche 0:** one CI job runs `localnet.sh up --validators 4 && verify && down` against the release binary built in that job.

**Closed 2026-12-29.** `.github/workflows/devnet-e2e.yml` does exactly that (plus `chaos` and `report`), and run [52567622074](https://github.com/darulfikr62-droid/BLEEP-v1/actions/runs/52567622074) — head `4da6d830`, four validators, release build, 7m21s — is green end to end. The mock-harness caveat below no longer applies: the job runs the compiled node.

### Tranche 1 — Consensus evidence and partition behaviour (**done, one item pending repo settings**)

- **Done** — `localnet.sh verify` runs in CI with four validators (`.github/workflows/devnet-e2e.yml`). Marking the job a *required* check is a branch-protection setting, not a code change; until someone sets it, the job is a required *signal* only by convention.
- **Done** — `localnet.sh chaos --kill N`: kill one validator, require the survivors to add ≥ 2 heights, restart it, require the same block hash at the same height, require zero `certificate conflicts with the local prepare lock` and zero `unknown block at height` after the restart, then require heights to advance again. Its accept/reject logic is pinned by `scripts/tests/test_devnet_chaos.py` (healthy → 0, stalled/forked/stale-log → 1), which runs in the gate self-tests.
- **Done** — `crates/bleep-consensus/src/integration_tests.rs` is wired (`mod integration_tests;`), 17 tests, and runs under `cargo test -p bleep-consensus`; its stale "does not compile" header is gone.
- **Done** — `localnet.sh report` writes `finality-report.json` per run: heights gained, blocks/sec, peer mesh, commits and view changes, prepare-lock conflicts, unknown-block votes, agreement hashes. `chaos` writes `chaos-report.json` with per-phase timings and the restart recovery time. Both are uploaded and summarised as annotations.

**Definition of done:** partition and restart scenarios pass deterministically in CI; the register's consensus row can cite a run ID. **Closed 2026-12-29** — run [52567622074](https://github.com/darulfikr62-droid/BLEEP-v1/actions/runs/52567622074): chaos passed (node-4 killed, survivors progressed, restart re-synced in 7.0s to the survivors' hash, forbidden signatures zero, all four at height 6), report passed (1 distinct hash at height 12).

**Still open in this area** (deliberately not claimed): multi-hour soak, multi-host timing, a two-simultaneous-failure negative test, view change beyond one round on a real network, and rotation of the validator set under load.

### Tranche 2 — State and sharding

- **Decision (2026-12-30)** — `StateManager` is the single authority for value. `state_storage::BlockchainState` is a per-shard projection/cache, not an independent ledger. `value.rs` defines the shared `u128` representation and checked wire/compatibility conversions; the core `u64` API is a checked narrowing view. `ShardManager::reconcile_state_for_shard` is the read-only reconciliation boundary: it rejects mismatches and wrong-shard accounts and never overwrites either side. Snapshot v1/unknown shard versions and unsupported RocksDB manifest versions are refused explicitly.
- **Done (2026-12-29)** — Crash matrix for cross-shard 2PC: `crates/bleep-state/src/two_phase_crash_matrix.rs` kills the coordinator at nine points (before/after each decision, after one shard committed, after all, torn terminal record, abort path, clean commit), reboots from the journal directory, and asserts every shard applied the transaction exactly once — or never, on the abort path. It found that the journal was written and never replayed; `CoordinatorManager::recover_from_disk()` now replays it and the node refuses to start if a journal cannot be read. Documented in `docs/02-protocol/state-management.md`; focused run [52670881385](https://github.com/darulfikr62-droid/BLEEP-v1/actions/runs/52670881385) passed and recorded the per-crash-point timings.
- **Done** — `crates/bleep-state/src/tests.rs` is wired through `#[cfg(test)] mod tests;` in `lib.rs`; it runs with the crate's library tests.
- **Implemented; closure requires green current-head CI** — Snapshot upgrade path is an explicit refusal, not a silent migration: shard v1 (legacy `u64` layout) and unknown versions are refused with an operator remedy, current v2 is accepted, and unsupported RocksDB manifest versions are refused on restore. Tests and the format boundary are documented in `docs/02-protocol/state-management.md`; closure requires execution of the snapshot and reconciliation tests on the final head.

**Definition of done:** crash matrix green; one representation of value; recovery documented with observed timings.

### Tranche 3 — Interop coverage

- Bitcoin SPV verifier (header chain + Merkle inclusion) using existing `sha2` — no new dependency.
- Cosmos/Tendermint light-client verifier and Solana signature verification — **explicitly unsupported in this build**. No `ed25519-dalek` dependency or Ed25519 verification path is introduced; both are rejected at admission with `UnsupportedChain`.
- Relayer/executor liveness: heartbeat expiry, intent timeout, execution-proof rejection paths.
- Replace the "fails closed" default with an explicit per-chain support matrix that the RPC reports.

**Definition of done:** every declared chain ID is either verified with tests or explicitly marked unsupported and rejected at admission with a typed error.

### Tranche 4 — Wallet, custody and key management

- PKCS#11 provider behind a `KeyBackend` trait (software keystore behind the same trait) — **dependency decision**.
- Argon2id parameter calibration recorded in the keystore header so parameters can be raised without breaking old files.
- Operational key ceremony script: offline keygen, quorum-split admin keys, documented rotation.
- Independent review checklist for the crypto path.

### Tranche 5 — Zero knowledge

- Either implement an execution-validity circuit for a restricted, explicitly enumerated instruction subset, or formalise the current claim as "metadata proof" everywhere (docs and RPC already say so; the register, README and marketing must match).
- Recommendation: ship the restricted circuit for transfers only (balance conservation + non-negativity + signature commitment), which is provable with the existing 48-column AIR framework and honestly describable.

### Tranche 6 — Process and documentation

- Ratify the BIP process: named owner, reviewers, acceptance criteria.
- Re-verify every register row against a clean checkout; drop stale labels (§2 shows three).
- Refresh `DEAD_CODE_DISPOSITIONS.md`; decide the archived governance code.

### Tranche 7 — Public testnet

- Genesis ceremony automation (`scripts/public_genesis_ceremony.py` hardened, reproducible, hash-published).
- Validator admission runbook, monitoring dashboards, incident response drill.
- External audit engagement (cannot be produced by this workspace — see §6).

---

## 4. Verification matrix

| Tranche | Proved by CI | Requires a human | Cannot be proved here |
|---|---|---|---|
| 0 | `up`/`verify` against a real build | cross-host run | internet-scale timing |
| 1 | partition/restart scenarios | adversarial review | long soak (hours) |
| 2 | crash matrix, invariants | failure-mode review | disk/OS-level fault injection |
| 3 | per-chain verifier vectors | live-chain integration | mainnet reorg behaviour |
| 4 | keystore tests, backend trait | HSM hardware test | vendor HSM validation |
| 5 | proof verification tests | cryptographic review | soundness proof |
| 6 | docs gates | maintainer ratification | — |
| 7 | ceremony reproducibility | operations drill | public network behaviour |

---

## 5. Decisions required

1. **Dependency policy.** Tranche 4 needs `pkcs11`, which is *not* in `Cargo.lock`. Tranche 3 uses the existing `sha2` and post-quantum stack; `ed25519-dalek` is explicitly rejected for this tranche rather than added as a supply-chain decision.
2. **ZK scope.** Restricted execution-validity circuit (recommended) versus formally narrowing every public claim.
3. **Custody target.** Software keystore only, PKCS#11 (HSM), or both behind one trait.
4. **Chain priority** for tranche 3: Bitcoin SPV first (existing `sha2`, no new dependency). Cosmos/Solana remain deferred and unsupported; their former Ed25519 path is not pursued.
5. **Testnet timing**, because tranche 7 gates every "usable network" claim.

---

## 6. What this workspace cannot deliver

| Item | Why | Substitute |
|---|---|---|
| Independent third-party audit | Requires an external firm | Documented scope, threat model, and a review-ready evidence pack |
| Multi-host network evidence | Single sandbox, no orchestration budget | `localnet.sh` + the `Devnet E2E` CI job — loopback, but a real four-process network anyone can reproduce; cross-host timing is still unmeasured |
| Live foreign-chain integration | No egress to those chains | Static verifier vectors + fail-closed defaults |
| Hardware HSM validation | No device | Backend trait + software implementation, HSM-ready |
| Long-running soak (hours) | Session limits | Seeded, deterministic scenario matrices; CI nightly job |
| Compilation feedback faster than CI | No registry access in this sandbox | Small tranches, clippy-clean review, `scripts/offline_typecheck/` for critical modules |

---

## 7. Sequencing recommendation

Tranche 0 (done) → 1 (done 2026-12-29) → 2 (state correctness) → 3 (interop breadth) → 4 (custody) → 6 (process, parallel throughout) → 5 (ZK, research-heavy) → 7 (testnet, after 1–4 are green).

The register's "partially implemented" list collapses fastest under tranches 0–2: those are evidence and correctness, and they cost weeks, not quarters.
