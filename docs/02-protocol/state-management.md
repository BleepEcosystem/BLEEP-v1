---
title: BLEEP State Management Overview
document_id: BLEEP-PROTOCOL-005
version: 0.1.0
status: Draft
category: Protocol Specification
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-19
implementation_status: In Progress
---

# BLEEP State Management Overview

## Source map

State-related implementation is concentrated in `crates/bleep-state/`, including Merkle state, RocksDB persistence, shard management, cross-shard 2PC, snapshots, rollback, and recovery modules.

The crate README and `docs/shard_recovery.md` provide additional implementation narrative. They remain subject to source and test reconciliation.

## Verification status

Source modules are present and the crate's tests run under `cargo test -p bleep-state`. Cross-shard 2PC now has a crash matrix with real journal files (below); the rest of this document's recovery claims have not been validated on independent hosts, and local recovery descriptions are not evidence of sustained operational resilience.

## Required specification content

A future state specification should define:

- account and transaction state formats;
- Merkle proof semantics;
- persistence and atomicity boundaries;
- shard assignment and cross-shard atomicity;
- snapshot, rollback, and recovery behavior;
- failure handling and migration;
- reproducible tests and known limitations.

## Cross-shard 2PC crash matrix

`crates/bleep-state/src/two_phase_crash_matrix.rs` kills a coordinator at every
point in the protocol, reboots it from its journal directory through the same
code path the node uses, and asserts what actually matters about the effect:

| Crash point | Durable at the crash | What recovery must do |
|---|---|---|
| before any prepare vote | nothing | the transaction is unknown; the submitter retries, nothing was applied |
| after the first prepare vote | nothing — votes ride with the decision | same as above, and the lost vote is the honest cost of not journaling per vote |
| after the second vote | `ReadyToCommit` | decide and commit |
| after the commit decision | `CommittingPhase` | resend COMMIT, never re-decide |
| after the first shard committed | `CommittingPhase`, one shard applied | resend to all; the applied shard must not apply twice |
| after every shard committed | `CommittingPhase`, all applied, no receipts | resend, collect receipts, finish |
| while writing the terminal record | `CommittingPhase` plus a torn tail | discard the torn line, finish as above |
| after the abort decision | `Aborting` / `AbortedPrepare` | deliver ABORT to every shard, then finish as aborted; never apply or COMMIT |
| after a clean commit | `Terminal` | nothing; it stays terminal across further restarts |

Every commit row asserts each shard applied the transaction **exactly once**;
every abort row asserts nothing was applied, every shard received ABORT, and no shard received a COMMIT. The
modelled shard is idempotent by transaction id, because a resent COMMIT is normal
in 2PC and a second *effect* is not. Recovery is additionally asserted to finish
inside a five-second budget, and the measured per-crash-point timings are printed
by `cargo test -p bleep-state --lib two_phase_crash_matrix -- --nocapture`.

The focused verification in [run 52664410800](https://github.com/darulfikr62-droid/BLEEP-v1/actions/runs/52664410800)
passed. Its observed recovery timings were:

```text
before-any-vote=2.434µs
after-first-vote=2.545µs
after-ready-to-commit=58.185718ms
after-commit-decision=16.468351ms
after-first-shard-commit=16.796559ms
after-all-shard-commits=16.624159ms
torn-terminal-record=18.640683ms
after-abort-decision=16.429546ms
after-clean-commit=1.513µs
```

### What the matrix found

The journal was written and never read. `CoordinatorManager::set_journal_dir`
created the directory and `register_transaction` wrote one file per transaction,
but nothing replayed them at startup: a node that died after its commit decision
came back believing it coordinated nothing, leaving the transaction permanently
half-applied while the file that could have finished it sat on disk.

A second defect sits one line later: replay ignored a torn tail but the writer
did not repair it, so the next record was appended onto the partial bytes and the
following replay saw a corrupt line *in the middle* of the file — losing a record
that had been written correctly. `FileCoordinatorJournal::open` now truncates a
partial final line before appending (`repair_torn_tail`), and
`a_torn_tail_does_not_corrupt_the_record_written_after_it` pins the second
restart.

`CoordinatorManager::recover_from_disk()` now replays every `*.jsonl` in the
journal directory, restores active coordinators with their journal re-attached
(so resumed work appends to the same history) and terminal ones into
`terminal_transactions`. `src/node/mod.rs` calls it during startup and **refuses
to boot** when a journal cannot be replayed, rather than running with an
unknown number of half-finished cross-shard transactions. A coordinator restored
in `CommittingPhase` still has to be resumed by its caller; this change makes
the decision survive and visible, not self-healing.

### Limits

- The journal protects one coordinator process from its own crash. It is not
  replicated, not authenticated, and not shared between hosts, so it does not
  survive disk loss or a hostile writer.
- The crash matrix models shards with an idempotent ledger, not with real shard
  processes; it proves the coordinator protocol and the recovery path, not the
  shard side of the wire.
- Parameterised crash *timing* (a crash in the middle of a network send, a
  partial write to a shard) is out of scope here.

## Related documents

- [Consensus](consensus.md)
- [Execution engine](execution-engine.md)
- [Existing shard recovery guide](../shard_recovery.md)
- [Known limitations](../06-security/known-limitations.md)
