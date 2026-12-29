# Orphan File Dispositions — Cleanup PR-2

This document records the disposition of all **54 orphan source files** (files
present in the tree but not reachable from any crate's module tree) identified
by the pre-cleanup audit and re-verified by PR-2's module-tree resolver
(exact match: 54/54). Standing policy: **no orphan or AI file is ever deleted**
— every file stays in the tree with an explicit, documented disposition.

Disposition counts: **12 integrate · 30 archive · 12 defer to PR-5 = 54**.

Each `ARCHIVE` file carries an `ARCHIVED — Cleanup PR-2` header and has since
been relocated to `archive/orphans/` (see PR-6 below); the paths in the tables are
their original locations. The 12 `DEFER` entries were re-evaluated in PR-5: 8 were
wired into the build and 4 disappeared with their stub modules — see
`TEST_RESTORATION.md` and the section below, which replace the original
`DEFERRED TO PR-5` headers.

## INTEGRATE (12) — wired into the module tree

These files compile cleanly with existing dependencies and were declared in
their crate's `lib.rs` (or parent module). Pure types/logic: importing them
has no runtime side effects. Small compile fixes for never-compiled code are
part of this PR (listed below).

| File | Notes |
|---|---|
| `crates/bleep-core/src/adversarial_testnet.rs` | Fix: `u64 += usize` cast; borrow-order fix in incident commit. |
| `crates/bleep-core/src/migration_rules.rs` | Intra-cluster dependency of upgrade_engine. |
| `crates/bleep-core/src/observability.rs` | Fix: `u64 → usize` push cast. |
| `crates/bleep-core/src/protocol_version.rs` | Intra-cluster dependency of upgrade_engine. |
| `crates/bleep-core/src/rollback_mechanism.rs` | Fix: `_current_epoch` param that the body uses (renamed). |
| `crates/bleep-core/src/scenario_injector.rs` | Fixes: `finalize_reset().as_ref()` ambiguity ×3; move-before-use of `attack_type`. |
| `crates/bleep-core/src/upgrade_engine.rs` | Fix: test-only `MigrationRule` import moved under `#[cfg(test)]`. |
| `crates/bleep-consensus/src/ai_advisory.rs` | AI-adjacent; declares `BoundedScore`/`AiAdvisoryReport`. Fix: non-exhaustive `as_health` match (conservative `_ => "Poor"` for out-of-invariant deserialized values) + unused import. Has 12 inline tests. |
| `crates/bleep-consensus/src/safety_invariants.rs` | Consensus-protected subsystem; pure invariant types. |
| `crates/bleep-consensus/src/consensus/networking.rs` | Declared as `consensus::networking` inside `src/consensus.rs`. |
| `crates/bleep-pat/src/pat_engine.rs` | RocksDB-persistent PAT registry; shares bleep-pat's `rocksdb` dep; types live under `pat_engine::` (no collision with v2 re-exports). **Repair:** file contained a torn duplicate of ~670 lines (bad paste); the corrupt region was removed, restoring a balanced single copy. Fixes: bincode2 `decode_from_slice::<T, _>` generics ×2. Has 18 inline persistence tests. |
| `crates/bleep-pat/src/asset_token.rs` | Standalone `PATConfig` supply-cap type. |

## ARCHIVE (30) — annotated in place, not wired, never deleted

Each file begins with an `ARCHIVED — Cleanup PR-2` header stating its reason.
Summary by reason:

- **Superseded module indexes (`src/mod.rs`)** — 8 files (`bleep-ai`,
  `bleep-consensus`, `bleep-core`, `bleep-governance`, `bleep-p2p`,
  `bleep-pat`, `bleep-state`, `bleep-wallet-core`): the crate root `lib.rs`
  is authoritative; declaring these would duplicate module paths (E0761).
- **Cannot compile — missing dependencies** — `bleep-ai` ×4
  (`bleep_automation` needs nonexistent `crate::state_merkle`/`crate::p2p`;
  `contract_optimization` needs ethers/web3; `decision_engine` +
  `machine_learning` need the onnxruntime crate), `bleep-governance` ×2
  (`off_chain_voting`, `self_amending` — deps deliberately removed per the
  crate's Cargo.toml NOTE), `bleep-pat` ×2 (`pat_core` needs Substrate
  ink!/frame; `ai_automation` needs tch/aes-gcm/rand), `bleep-telemetry`
  ×1 (`energy_module` needs tch, removed per Cargo.toml NOTE).
- **Superseded by a live implementation** — `bleep-consensus`
  `ai_adaptive_logic.rs` (live: `legacy_adaptive_logic.rs`), `bleep-p2p`
  `P2PNode.rs` (live: `p2p_node.rs`), `bleep-p2p` `p2p_network.rs` (live:
  p2p_node + onion/dark/multi-hop), 7 empty `peer_manager/*.rs`
  placeholders (live: `peer_manager.rs` + `ai_security`/`onion_routing`/
  `quantum_crypto`/…), `bleep-crypto` `pq_crypto_old.rs` (live: pqcrypto
  modules).
- **Invalid legacy code** — `bleep-rpc` `rpc.rs` (hyphenated crate imports;
  superseded by lib.rs route composition).
- **Must never be wired** — `src/bin/zksnarks/mod.rs` (dummy-proof stub
  returning fixed bytes; wiring it would violate cryptographic honesty).
- **Empty p2p stubs** — covered above (7 files).

## FORMERLY DEFERRED TEST MODULES — now wired and part of the build

These files once carried a `DEFERRED TO PR-5` header claiming they were "not
wired into any module tree" and "do not compile today". That is no longer true:
each one is declared as `#[cfg(test)] mod <name>;` in its crate's `lib.rs`, so it
compiles and runs under `cargo test`, and the green Workspace Tests job is the
evidence. The headers were corrected, and the table below records the state as
built rather than as originally deferred.

| File | Wired as | Crate |
|---|---|---|
| `crates/bleep-consensus/src/integration_tests.rs` | `mod integration_tests;` | `bleep-consensus` |
| `crates/bleep-consensus/src/phase1_integration_tests.rs` | `mod phase1_integration_tests;` | `bleep-consensus` |
| `crates/bleep-core/src/phase5_quick_verification.rs` | `mod phase5_quick_verification;` | `bleep-core` |
| `crates/bleep-core/src/phase5_upgrade_tests.rs` | `mod phase5_upgrade_tests;` | `bleep-core` |
| `crates/bleep-core/src/phase6_adversarial_tests.rs` | `mod phase6_adversarial_tests;` | `bleep-core` |
| `crates/bleep-state/src/proptest_sprint8.rs` | `mod proptest_sprint8;` | `bleep-state` |
| `crates/bleep-state/src/tests.rs` | `mod tests;` | `bleep-state` |
| `crates/bleep-wallet-core/src/tests.rs` | `mod tests;` | `bleep-wallet-core` |

Four entries of the original list no longer exist in the tree (`bleep-ai`,
`bleep-governance`, `bleep-pat` and `bleep-telemetry` `tests.rs` were removed with
their stub modules), so they are dropped from the table rather than resurrected.

## Investigate notes (findings recorded, no further action in PR-2)

1. **`pat_engine.rs` structural corruption** — the file was a doubled paste
   (a complete copy followed by a torn duplicate of ~670 lines). Repaired by
   truncating the corrupt region; braces verified balanced. Root cause
   unknown (historic bad merge/edit); watch for recurrence.
2. **`src/bin/zksnarks/`** — an autobin directory that cargo ignores
   (autobins only pick up `src/bin/*.rs`). The dummy-proof stub inside must
   never be promoted to a real module.
3. **Fuzz targets** (`crates/*/fuzz/…` with their own `Cargo.toml`, plus
   `bleep-state/src/fuzz/…` without one) are not counted as orphans: the
   former are standalone cargo-fuzz crates, the latter are excluded by the
   audit's fuzz convention. `bleep-state/src/fuzz/` lacking its own
   manifest is noted for PR-4 (binary/tooling cleanup).
4. **`.github-deny.toml`** — zero references; deletion still requires
   explicit user approval (tracked from the audit; not touched here).

## PR-6 — archived files relocated to `archive/orphans/`

The 33 files this document recorded as archived (`ARCHIVE`) or deferred
(`DEFER`) for never having been wired into a module tree had been left inside
`crates/*/src/`, where `rustc` never reads them but readers and grep-based
rules do. Two of them (`bleep-governance/src/off_chain_voting.rs`,
`bleep-governance/src/self_amending.rs`) plus `bleep-rpc/src/rpc.rs` had
stopped parsing entirely without anyone noticing, because no build ever
compiled them.

They now live under `archive/orphans/<crate>/src/…` with their dispositions
unchanged: still in the tree, still never deleted, no longer masquerading as
live code. See [`archive/README.md`](archive/README.md) for the layout and for
how to bring one back.

Two consequences worth noting:

- `crates/bleep-consensus/src/consensus/networking.rs` was **not** moved: the
  earlier audit had integrated it (`pub mod networking;` in `src/consensus.rs`),
  and it is live.
- Every remaining `.rs` file under `crates/` now parses, so a new parse error is
  a real signal rather than one of three known-bad files.

`scripts/check_no_orphan_sources.sh` (run in CI and from `make check`) fails if a
file under `crates/*/src/` is unreachable from `lib.rs` / `main.rs` / a `[[bin]]`
path / an inline `mod` block, so this drift cannot come back.

| Original path | Archived path |
|---|---|
| `crates/bleep-ai/src/bleep_automation.rs` | `archive/orphans/bleep-ai/src/bleep_automation.rs` |
| `crates/bleep-ai/src/contract_optimization.rs` | `archive/orphans/bleep-ai/src/contract_optimization.rs` |
| `crates/bleep-ai/src/decision_engine.rs` | `archive/orphans/bleep-ai/src/decision_engine.rs` |
| `crates/bleep-ai/src/machine_learning.rs` | `archive/orphans/bleep-ai/src/machine_learning.rs` |
| `crates/bleep-ai/src/mod.rs` | `archive/orphans/bleep-ai/src/mod.rs` |
| `crates/bleep-ai/src/tests.rs` | `archive/orphans/bleep-ai/src/tests.rs` |
| `crates/bleep-consensus/src/ai_adaptive_logic.rs` | `archive/orphans/bleep-consensus/src/ai_adaptive_logic.rs` |
| `crates/bleep-consensus/src/mod.rs` | `archive/orphans/bleep-consensus/src/mod.rs` |
| `crates/bleep-core/src/mod.rs` | `archive/orphans/bleep-core/src/mod.rs` |
| `crates/bleep-crypto/src/pq_crypto_old.rs` | `archive/orphans/bleep-crypto/src/pq_crypto_old.rs` |
| `crates/bleep-governance/src/mod.rs` | `archive/orphans/bleep-governance/src/mod.rs` |
| `crates/bleep-governance/src/off_chain_voting.rs` | `archive/orphans/bleep-governance/src/off_chain_voting.rs` |
| `crates/bleep-governance/src/self_amending.rs` | `archive/orphans/bleep-governance/src/self_amending.rs` |
| `crates/bleep-governance/src/tests.rs` | `archive/orphans/bleep-governance/src/tests.rs` |
| `crates/bleep-p2p/src/P2PNode.rs` | `archive/orphans/bleep-p2p/src/P2PNode.rs` |
| `crates/bleep-p2p/src/mod.rs` | `archive/orphans/bleep-p2p/src/mod.rs` |
| `crates/bleep-p2p/src/p2p_network.rs` | `archive/orphans/bleep-p2p/src/p2p_network.rs` |
| `crates/bleep-p2p/src/peer_manager/ai_trust_scoring.rs` | `archive/orphans/bleep-p2p/src/peer_manager/ai_trust_scoring.rs` |
| `crates/bleep-p2p/src/peer_manager/gossip_protocol.rs` | `archive/orphans/bleep-p2p/src/peer_manager/gossip_protocol.rs` |
| `crates/bleep-p2p/src/peer_manager/mesh_network.rs` | `archive/orphans/bleep-p2p/src/peer_manager/mesh_network.rs` |
| `crates/bleep-p2p/src/peer_manager/multi_hop.rs` | `archive/orphans/bleep-p2p/src/peer_manager/multi_hop.rs` |
| `crates/bleep-p2p/src/peer_manager/onion_routing.rs` | `archive/orphans/bleep-p2p/src/peer_manager/onion_routing.rs` |
| `crates/bleep-p2p/src/peer_manager/quantum_crypto.rs` | `archive/orphans/bleep-p2p/src/peer_manager/quantum_crypto.rs` |
| `crates/bleep-p2p/src/peer_manager/zero_knowledge.rs` | `archive/orphans/bleep-p2p/src/peer_manager/zero_knowledge.rs` |
| `crates/bleep-pat/src/ai_automation.rs` | `archive/orphans/bleep-pat/src/ai_automation.rs` |
| `crates/bleep-pat/src/mod.rs` | `archive/orphans/bleep-pat/src/mod.rs` |
| `crates/bleep-pat/src/pat_core.rs` | `archive/orphans/bleep-pat/src/pat_core.rs` |
| `crates/bleep-pat/src/tests.rs` | `archive/orphans/bleep-pat/src/tests.rs` |
| `crates/bleep-rpc/src/rpc.rs` | `archive/orphans/bleep-rpc/src/rpc.rs` |
| `crates/bleep-state/src/mod.rs` | `archive/orphans/bleep-state/src/mod.rs` |
| `crates/bleep-telemetry/src/energy_module.rs` | `archive/orphans/bleep-telemetry/src/energy_module.rs` |
| `crates/bleep-telemetry/src/tests.rs` | `archive/orphans/bleep-telemetry/src/tests.rs` |
| `crates/bleep-wallet-core/src/mod.rs` | `archive/orphans/bleep-wallet-core/src/mod.rs` |

## Validation (PR-2)

- Targeted tests: `bleep-core`, `bleep-consensus`, `bleep-pat` lib suites
  (includes the newly wired inline tests: ai_advisory ×12, pat_engine
  persistence ×18).
- `cargo build --workspace` (full, post-fmt).
- `cargo fmt` applied to compiled targets.
