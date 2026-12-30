//! Crash matrix for cross-shard two-phase commit.
//!
//! Two-phase commit is only atomic if a coordinator that dies at *any* point can
//! come back and finish without applying an effect twice or leaving half of a
//! transaction behind. The journal module proves the coordinator's own state
//! replays; this module proves the thing the journal exists for — the **effect**:
//! what the shards applied, how many times, and whether a restart can still tell
//! a commit from an abort.
//!
//! Each row of the matrix is one process death. The shards outlive the
//! coordinator (they are separate machines with their own durability), so their
//! ledgers survive the reboot while the coordinator's memory does not:
//!
//! | Crash point | What is durable when the process dies |
//! |---|---|
//! | before any prepare vote | nothing |
//! | after the first prepare vote | nothing — votes ride with the decision |
//! | after the second vote | `ReadyToCommit` |
//! | after the commit decision | `CommittingPhase` — durable, nothing sent |
//! | after the first shard committed | `CommittingPhase`, one shard applied |
//! | after every shard committed | `CommittingPhase`, every shard applied, no receipts |
//! | while writing the terminal record | `CommittingPhase` plus a torn tail |
//! | after the abort decision | `Aborting` / `AbortedPrepare` |
//! | after a clean commit | `Terminal` |
//!
//! For each row the test reboots from the journal directory (a real
//! [`CoordinatorManager`] over real [`FileCoordinatorJournal`] files), resumes the
//! way the node must, and asserts: every shard applied the transaction **exactly
//! once** for a commit, **never** for an abort, and no shard ever applies a
//! transaction the coordinator decided to abort.
//!
//! The modelled shard is deliberately idempotent by transaction id — a resend is
//! normal in 2PC, a second *effect* is not.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pqcrypto_sphincsplus::sphincsshake256fsimple;
use pqcrypto_traits::sign::{PublicKey as _, SecretKey as _};

use crate::cross_shard_2pc::{CommitPhase, CoordinatorManager};
use crate::cross_shard_transaction::{
    CrossShardReceipt, CrossShardTransaction, CrossShardTransactionStatus, PrepareVote,
    TransactionId,
};
use crate::shard_registry::{EpochId, ShardId};

/// Shards involved in every transaction in this matrix.
const SHARDS: [u64; 2] = [0, 1];

/// Recovery budget for a single transaction. Generous on purpose: the point is to
/// catch a recovery that hangs, not to benchmark one.
const RECOVERY_BUDGET: Duration = Duration::from_secs(5);

/// One shard's durable state.
#[derive(Debug, Default)]
struct ShardLedger {
    applied: BTreeMap<TransactionId, u32>,
    locks: BTreeSet<TransactionId>,
    commits_received: BTreeMap<TransactionId, u32>,
    aborts_received: u32,
}

impl ShardLedger {
    fn lock(&mut self, transaction: TransactionId) {
        self.locks.insert(transaction);
    }

    /// Apply a COMMIT. Returns `true` only for the first application.
    fn apply_commit(&mut self, transaction: TransactionId) -> bool {
        *self.commits_received.entry(transaction).or_insert(0) += 1;
        // Idempotent by transaction id: a resent COMMIT is expected and must not
        // produce a second effect.
        let first = !self.applied.contains_key(&transaction);
        if first {
            self.applied.insert(transaction, 1);
            self.locks.remove(&transaction);
        }
        first
    }

    fn apply_abort(&mut self, transaction: TransactionId) {
        self.aborts_received += 1;
        self.locks.remove(&transaction);
    }

    fn applications(&self, transaction: TransactionId) -> u32 {
        self.applied.get(&transaction).copied().unwrap_or(0)
    }

    fn commits_received(&self, transaction: TransactionId) -> u32 {
        self.commits_received
            .get(&transaction)
            .copied()
            .unwrap_or(0)
    }
}

/// Every shard in the cluster. This outlives any one coordinator process.
struct Shards {
    ledgers: BTreeMap<u64, ShardLedger>,
}

impl Shards {
    fn new() -> Self {
        Self {
            ledgers: SHARDS
                .iter()
                .map(|shard| (*shard, ShardLedger::default()))
                .collect(),
        }
    }

    fn lock(&mut self, id: TransactionId) {
        for ledger in self.ledgers.values_mut() {
            ledger.lock(id);
        }
    }

    /// Send COMMIT to every shard. Resends are expected and must be harmless.
    fn commit(&mut self, id: TransactionId) {
        for ledger in self.ledgers.values_mut() {
            ledger.apply_commit(id);
        }
    }

    fn abort(&mut self, id: TransactionId) {
        for ledger in self.ledgers.values_mut() {
            ledger.apply_abort(id);
        }
    }

    fn applications(&self, id: TransactionId) -> Vec<u32> {
        SHARDS
            .iter()
            .map(|shard| self.ledgers[shard].applications(id))
            .collect()
    }

    fn commits_received(&self, id: TransactionId) -> Vec<u32> {
        SHARDS
            .iter()
            .map(|shard| self.ledgers[shard].commits_received(id))
            .collect()
    }

    fn aborts_received(&self) -> Vec<u32> {
        SHARDS
            .iter()
            .map(|shard| self.ledgers[shard].aborts_received)
            .collect()
    }
}

/// What a crash point leaves the recovery able to prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    /// Nothing was journaled, so the transaction is simply unknown.
    Unknown,
    /// A commit decision is durable; recovery must finish it.
    Commits,
    /// An abort decision is durable; nothing may be applied.
    Aborts,
}

/// Where the process dies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrashPoint {
    BeforeAnyVote,
    AfterFirstVote,
    AfterReadyToCommit,
    AfterCommitDecision,
    AfterFirstShardCommit,
    AfterAllShardCommits,
    TornTerminalRecord,
    AfterAbortDecision,
    AfterCleanCommit,
}

impl CrashPoint {
    fn label(self) -> &'static str {
        match self {
            Self::BeforeAnyVote => "before-any-vote",
            Self::AfterFirstVote => "after-first-vote",
            Self::AfterReadyToCommit => "after-ready-to-commit",
            Self::AfterCommitDecision => "after-commit-decision",
            Self::AfterFirstShardCommit => "after-first-shard-commit",
            Self::AfterAllShardCommits => "after-all-shard-commits",
            Self::TornTerminalRecord => "torn-terminal-record",
            Self::AfterAbortDecision => "after-abort-decision",
            Self::AfterCleanCommit => "after-clean-commit",
        }
    }

    /// What the journal can still prove after this crash.
    fn outcome(self) -> Outcome {
        match self {
            // No records exist: the transaction is unknown and must be retried by
            // whoever submitted it. Nothing was applied, so retrying is safe.
            Self::BeforeAnyVote | Self::AfterFirstVote => Outcome::Unknown,
            Self::AfterAbortDecision => Outcome::Aborts,
            _ => Outcome::Commits,
        }
    }

    fn all() -> [Self; 9] {
        [
            Self::BeforeAnyVote,
            Self::AfterFirstVote,
            Self::AfterReadyToCommit,
            Self::AfterCommitDecision,
            Self::AfterFirstShardCommit,
            Self::AfterAllShardCommits,
            Self::TornTerminalRecord,
            Self::AfterAbortDecision,
            Self::AfterCleanCommit,
        ]
    }
}

/// One validator keypair per shard, so prepare votes carry real signatures and the
/// whole protocol runs through its public entry points.
struct Keys {
    secret: BTreeMap<u64, Vec<u8>>,
    public: BTreeMap<u64, Vec<u8>>,
}

impl Keys {
    fn generate() -> Self {
        let mut secret = BTreeMap::new();
        let mut public = BTreeMap::new();
        for shard in SHARDS {
            let (pk, sk) = sphincsshake256fsimple::keypair();
            secret.insert(shard, sk.as_bytes().to_vec());
            public.insert(shard, pk.as_bytes().to_vec());
        }
        Self { secret, public }
    }

    fn vote(&self, transaction: TransactionId, shard: u64, can_commit: bool) -> PrepareVote {
        let mut vote = PrepareVote {
            transaction_id: transaction,
            shard_id: ShardId(shard),
            can_commit,
            lock_id: None,
            rejection_reason: None,
            signature: Vec::new(),
            vote_height: 10,
        };
        vote.sign(&self.secret[&shard]).expect("vote signs");
        vote
    }
}

fn transaction() -> CrossShardTransaction {
    let shards: BTreeSet<ShardId> = SHARDS.iter().map(|shard| ShardId(*shard)).collect();
    CrossShardTransaction::new(vec![7, 8, 9], shards, EpochId(5), 42).expect("transaction")
}

fn scratch_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bleep-2pc-crash-{}-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("test"),
        label
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// A coordinator process: its manager and nothing else. Everything a crash
/// destroys lives here; the shards live in [`Shards`].
struct Coordinator {
    manager: CoordinatorManager,
}

impl Coordinator {
    /// Boot against `directory`, replaying whatever journal is there.
    fn boot(directory: &Path, keys: &Keys) -> Self {
        let mut manager = CoordinatorManager::new();
        manager
            .set_journal_dir(directory)
            .expect("journal directory is creatable");
        for shard in SHARDS {
            manager
                .set_shard_validator_keys(ShardId(shard), vec![keys.public[&shard].clone()])
                .expect("validator keys register");
        }
        let report = manager.recover_from_disk().expect("journals replay");
        assert!(
            report.is_clean(),
            "recovery reported failures: {:?}",
            report.failures
        );
        Self { manager }
    }

    /// Terminal status, wherever it currently lives: a finished coordinator keeps
    /// its final state until `advance_block` archives it.
    fn status_of(&self, id: TransactionId) -> Option<CrossShardTransactionStatus> {
        self.manager
            .get_terminal(&id)
            .map(|state| state.status)
            .or_else(|| {
                self.manager
                    .get_coordinator(&id)
                    .map(|c| c.lifecycle.status)
            })
    }

    fn phase_of(&self, id: TransactionId) -> Option<CommitPhase> {
        self.manager.get_coordinator(&id).map(|c| c.phase)
    }

    fn coordinator_mut(
        &mut self,
        id: TransactionId,
    ) -> &mut crate::cross_shard_2pc::TwoPhaseCommitCoordinator {
        self.manager.get_coordinator_mut(&id).expect("coordinator")
    }

    /// Collect prepare votes from every shard, locking on the shard side first.
    fn collect_votes(&mut self, keys: &Keys, id: TransactionId, reject_shard: Option<u64>) {
        for shard in SHARDS {
            let can_commit = reject_shard != Some(shard);
            let vote = keys.vote(id, shard, can_commit);
            self.manager
                .process_prepare_vote(id, vote)
                .expect("vote is accepted");
        }
    }

    /// Deliver an abort and record that delivery before archiving it.
    fn finish_abort(&mut self, shards: &mut Shards, id: TransactionId, reason: &str) {
        let status = self.status_of(id);
        if !matches!(
            status,
            Some(CrossShardTransactionStatus::AbortedPrepare)
                | Some(CrossShardTransactionStatus::AbortedTimeout)
        ) {
            self.coordinator_mut(id)
                .execute_abort(reason.to_string())
                .expect("abort is journaled");
        }
        shards.abort(id);
        self.coordinator_mut(id)
            .finalize_abort()
            .expect("abort delivery is journaled");
        // advance_block performs the manager's normal terminal archive step.
        let height = self.manager.current_height;
        self.manager.advance_block(height);
    }

    fn receipts(&self, id: TransactionId) -> BTreeMap<ShardId, CrossShardReceipt> {
        SHARDS
            .iter()
            .map(|shard| {
                (
                    ShardId(*shard),
                    CrossShardReceipt {
                        transaction_id: id,
                        shard_id: ShardId(*shard),
                        block_height: 11,
                        status: CrossShardTransactionStatus::Committed,
                        state_root_after: "11".repeat(32),
                        merkle_proof: Vec::new(),
                    },
                )
            })
            .collect()
    }

    /// Drive a durable `ReadyToCommit` or `CommittingPhase` decision to terminal.
    fn finish_commit(&mut self, shards: &mut Shards, id: TransactionId) {
        if self.phase_of(id) == Some(CommitPhase::ReadyToCommit) {
            self.coordinator_mut(id)
                .execute_commit()
                .expect("commit decision is journaled");
        }
        shards.commit(id);
        let receipts = self.receipts(id);
        self.coordinator_mut(id)
            .finalize_commit(receipts)
            .expect("terminal record is journaled");
    }
}

/// Run the protocol until `crash` and return the surviving coordinator.
fn run_until(crash: CrashPoint, keys: &Keys, directory: &Path, shards: &mut Shards) -> Coordinator {
    let mut coordinator = Coordinator::boot(directory, keys);
    let tx = transaction();
    let id = tx.id;
    coordinator
        .manager
        .register_transaction(tx, 150)
        .expect("transaction registers");

    if crash == CrashPoint::BeforeAnyVote {
        return coordinator;
    }

    if crash == CrashPoint::AfterFirstVote {
        shards.lock(id);
        let vote = keys.vote(id, SHARDS[0], true);
        coordinator
            .manager
            .process_prepare_vote(id, vote)
            .expect("first vote accepted");
        return coordinator;
    }

    if crash == CrashPoint::AfterAbortDecision {
        // One shard refuses to prepare, so the coordinator records an abort.
        coordinator.collect_votes(keys, id, Some(SHARDS[1]));
        coordinator
            .coordinator_mut(id)
            .execute_abort("shard rejected prepare".to_string())
            .expect("abort is journaled");
        return coordinator;
    }

    shards.lock(id);
    coordinator.collect_votes(keys, id, None);

    if crash == CrashPoint::AfterReadyToCommit {
        return coordinator;
    }

    coordinator
        .coordinator_mut(id)
        .execute_commit()
        .expect("commit decision is journaled");

    if crash == CrashPoint::AfterCommitDecision {
        return coordinator;
    }

    if crash == CrashPoint::AfterFirstShardCommit {
        shards
            .ledgers
            .get_mut(&SHARDS[0])
            .expect("shard")
            .apply_commit(id);
        return coordinator;
    }

    shards.commit(id);

    if crash == CrashPoint::AfterAllShardCommits {
        return coordinator;
    }

    if crash == CrashPoint::TornTerminalRecord {
        // A process that dies mid-write leaves a partial final line. Write one by
        // hand: replay must discard exactly that line and keep the decision.
        let path = directory.join(format!("{}.jsonl", id.as_hex()));
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("journal is open for append");
        file.write_all(br#"{"transaction":{"id":"deadbeef"#)
            .expect("torn line is written");
        file.sync_all().expect("torn line is flushed");
        return coordinator;
    }

    coordinator.finish_commit(shards, id);

    coordinator
}

/// Resume whatever the journal says is unfinished, the way the node must.
fn resume(coordinator: &mut Coordinator, shards: &mut Shards) -> Duration {
    let started = Instant::now();
    for id in coordinator.manager.active_transaction_ids() {
        match coordinator
            .phase_of(id)
            .expect("active coordinator has a phase")
        {
            CommitPhase::PreparingPhase => {
                coordinator.finish_abort(shards, id, "recovered before a decision");
            }
            // The decision is durable and may already have reached a shard:
            // resend, never re-decide.
            CommitPhase::ReadyToCommit | CommitPhase::CommittingPhase => {
                coordinator.finish_commit(shards, id);
            }
            CommitPhase::Aborting => {
                coordinator.finish_abort(shards, id, "recovered abort decision");
            }
            // Nothing to resume: the decision is final and already journaled.
            CommitPhase::Terminal => {}
        }
    }
    started.elapsed()
}

/// Run one crash point end to end and assert the effect is exactly-once.
fn exercise(crash: CrashPoint) -> Duration {
    let keys = Keys::generate();
    let directory = scratch_dir(crash.label());
    let tx_id = transaction().id;
    let mut shards = Shards::new();

    let crashed = run_until(crash, &keys, &directory, &mut shards);
    let applied_at_crash = shards.applications(tx_id);
    drop(crashed);

    // Reboot from the same journal directory: this is the process restart. The
    // shards are untouched, because a coordinator crash is not a shard crash.
    let mut rebooted = Coordinator::boot(&directory, &keys);
    let recovery = resume(&mut rebooted, &mut shards);

    let applications = shards.applications(tx_id);
    let status = rebooted.status_of(tx_id);

    match crash.outcome() {
        Outcome::Unknown => {
            assert_eq!(
                applications,
                vec![0, 0],
                "{crash:?}: nothing was journaled, so nothing may be applied"
            );
            assert!(
                status.is_none(),
                "{crash:?}: an unjournaled transaction cannot come back terminal"
            );
            let _ = std::fs::remove_dir_all(&directory);
            return recovery;
        }
        Outcome::Aborts => {
            assert_eq!(
                applications,
                vec![0, 0],
                "{crash:?}: an aborted transaction must never be applied"
            );
            assert_eq!(
                status,
                Some(CrossShardTransactionStatus::AbortedPrepare),
                "{crash:?}: terminal status must be AbortedPrepare"
            );
            assert_eq!(
                shards.commits_received(tx_id),
                vec![0, 0],
                "{crash:?}: a shard received COMMIT for an aborted transaction"
            );
            assert_eq!(
                shards.aborts_received(),
                vec![1, 1],
                "{crash:?}: recovery must deliver ABORT to every shard"
            );
            // A terminal abort must survive another restart. In particular, the
            // manager must not archive an Aborting coordinator before delivery.
            let rebooted = Coordinator::boot(&directory, &keys);
            assert_eq!(rebooted.status_of(tx_id), status);
            assert!(
                rebooted.manager.active_transaction_ids().is_empty(),
                "{crash:?}: a delivered abort must not become active again"
            );
        }
        Outcome::Commits => {
            assert_eq!(
                applications,
                vec![1, 1],
                "{crash:?} (applied before the restart: {applied_at_crash:?}): every shard \
                 must apply the transaction exactly once"
            );
            assert_eq!(
                status,
                Some(CrossShardTransactionStatus::Committed),
                "{crash:?}: a committed transaction must end terminal and Committed"
            );
            assert_eq!(
                shards.aborts_received(),
                vec![0, 0],
                "{crash:?}: a shard received ABORT for a committed transaction"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        recovery < RECOVERY_BUDGET,
        "{crash:?}: recovery took {recovery:?}, beyond the {RECOVERY_BUDGET:?} budget"
    );
    recovery
}

#[test]
fn every_crash_point_applies_the_transaction_exactly_once() {
    let mut slowest = Duration::ZERO;
    let mut timings = Vec::new();
    for crash in CrashPoint::all() {
        let elapsed = exercise(crash);
        timings.push(format!("{}={:?}", crash.label(), elapsed));
        slowest = slowest.max(elapsed);
    }
    // Printed by `cargo test -- --nocapture`; the documentation quotes these.
    println!("2PC crash matrix recovery timings: {}", timings.join(", "));
    assert!(
        slowest < RECOVERY_BUDGET,
        "slowest recovery {slowest:?} exceeds the {RECOVERY_BUDGET:?} budget"
    );
}

#[test]
fn a_crash_before_the_commit_decision_leaves_nothing_applied() {
    let keys = Keys::generate();
    let directory = scratch_dir("nothing-applied");
    let mut shards = Shards::new();
    let _ = run_until(
        CrashPoint::AfterReadyToCommit,
        &keys,
        &directory,
        &mut shards,
    );
    assert_eq!(
        shards.applications(transaction().id),
        vec![0, 0],
        "a transaction that never reached its commit decision cannot be applied"
    );
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn the_journal_is_useless_unless_it_is_replayed() {
    let keys = Keys::generate();
    let directory = scratch_dir("replay-required");
    let tx_id = transaction().id;
    let mut shards = Shards::new();
    let crashed = run_until(
        CrashPoint::AfterCommitDecision,
        &keys,
        &directory,
        &mut shards,
    );
    drop(crashed);

    // The behaviour this module pins: replay restores the durable decision.
    let rebooted = Coordinator::boot(&directory, &keys);
    let report = {
        let mut manager = CoordinatorManager::new();
        manager.set_journal_dir(&directory).expect("directory");
        manager.recover_from_disk().expect("journals replay")
    };
    assert!(report.is_clean(), "failures: {:?}", report.failures);
    assert_eq!(
        report.journals, 1,
        "one journal per coordinated transaction"
    );
    assert_eq!(report.active, 1, "the transaction is still owed a COMMIT");
    assert_eq!(
        rebooted.phase_of(tx_id),
        Some(CommitPhase::CommittingPhase),
        "the durable decision must come back as CommittingPhase"
    );

    // A manager that only points at the directory knows nothing about the crash.
    let mut forgetful = CoordinatorManager::new();
    forgetful.set_journal_dir(&directory).expect("directory");
    assert_eq!(
        forgetful.active_count(),
        0,
        "without replay the crash is invisible"
    );

    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn recovery_is_idempotent_and_keeps_terminal_transactions_terminal() {
    let keys = Keys::generate();
    let directory = scratch_dir("idempotent-recovery");
    let tx_id = transaction().id;
    let mut shards = Shards::new();
    let crashed = run_until(
        CrashPoint::AfterAllShardCommits,
        &keys,
        &directory,
        &mut shards,
    );
    drop(crashed);

    let mut coordinator = Coordinator::boot(&directory, &keys);
    resume(&mut coordinator, &mut shards);
    assert_eq!(
        coordinator.status_of(tx_id),
        Some(CrossShardTransactionStatus::Committed)
    );
    assert_eq!(shards.applications(tx_id), vec![1, 1]);

    // A second recovery over the same directory must find the finished
    // transaction terminal, not active again.
    let report = coordinator
        .manager
        .recover_from_disk()
        .expect("journals replay");
    assert!(report.is_clean());
    assert_eq!(
        report.active, 0,
        "a finished transaction cannot be active again"
    );
    assert_eq!(report.terminal, 1);
    assert_eq!(
        coordinator.status_of(tx_id),
        Some(CrossShardTransactionStatus::Committed)
    );

    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn a_torn_tail_does_not_corrupt_the_record_written_after_it() {
    let keys = Keys::generate();
    let directory = scratch_dir("torn-then-append");
    let tx_id = transaction().id;
    let mut shards = Shards::new();

    // Crash while the terminal record was being written: a partial line is on
    // disk and every shard has already applied the transaction.
    let crashed = run_until(
        CrashPoint::TornTerminalRecord,
        &keys,
        &directory,
        &mut shards,
    );
    drop(crashed);

    let mut coordinator = Coordinator::boot(&directory, &keys);
    resume(&mut coordinator, &mut shards);
    assert_eq!(
        coordinator.status_of(tx_id),
        Some(CrossShardTransactionStatus::Committed),
        "the resumed coordinator must reach a terminal commit"
    );

    // Boot a second time. If appending had glued the new record onto the torn
    // bytes, replay would now reject the file or lose the decision.
    let rebooted = Coordinator::boot(&directory, &keys);
    assert_eq!(
        rebooted.status_of(tx_id),
        Some(CrossShardTransactionStatus::Committed),
        "the commit must still be terminal after a second restart"
    );
    assert_eq!(shards.applications(tx_id), vec![1, 1]);

    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn a_corrupt_journal_in_the_middle_is_not_silently_skipped() {
    let keys = Keys::generate();
    let directory = scratch_dir("corrupt-middle");
    let tx_id = transaction().id;
    let mut shards = Shards::new();
    let crashed = run_until(
        CrashPoint::AfterAllShardCommits,
        &keys,
        &directory,
        &mut shards,
    );
    drop(crashed);

    // Damage the first record but leave a later one readable: only a torn *tail*
    // is a legitimate crash artefact, anything else means the file was spliced.
    let path = directory.join(format!("{}.jsonl", tx_id.as_hex()));
    let contents = std::fs::read_to_string(&path).expect("journal exists");
    let mut lines: Vec<String> = contents.lines().map(str::to_string).collect();
    assert!(lines.len() >= 2, "expected at least two journal records");
    lines[0] = "{\"transaction\":{\"id\":".to_string();
    std::fs::write(&path, lines.join("\n") + "\n").expect("journal is rewritten");

    let mut manager = CoordinatorManager::new();
    manager.set_journal_dir(&directory).expect("directory");
    let report = manager.recover_from_disk().expect("recovery runs");
    assert!(
        !report.is_clean(),
        "a corrupt record before the tail must be reported, not skipped"
    );
    assert_eq!(
        manager.active_count(),
        0,
        "nothing may be resurrected from a spliced journal"
    );

    let _ = std::fs::remove_dir_all(&directory);
}
