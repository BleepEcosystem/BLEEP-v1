//! Write-ahead journal for cross-shard two-phase commit.
//!
//! [`crate::cross_shard_2pc::TwoPhaseCommitCoordinator`] keeps its decisions in
//! memory. That is fine while nothing crashes, and wrong the moment something
//! does: a coordinator that decides to commit, tells one shard, and then dies has
//! no record of its decision, and on restart it can only guess between commit and
//! abort. Two-phase commit needs the decision *durable before it is acted on*.
//!
//! This module supplies that durability:
//!
//! * [`CoordinatorJournalRecord`] is one append-only entry: the transaction, the
//!   coordinator's heights, and the full [`CoordinatorStateSnapshot`].
//! * [`CoordinatorJournal`] is the storage seam; [`FileCoordinatorJournal`]
//!   writes newline-delimited JSON with an `fsync` per record, and
//!   [`MemoryCoordinatorJournal`] is for tests.
//! * [`recover`] replays the journal for one transaction and rebuilds the
//!   coordinator, refusing to move a terminal decision backwards.
//!
//! ## Ordering rule the callers must follow
//!
//! Persist **before** acting on a decision, never after:
//!
//! ```text
//! execute_commit()            // phase := CommittingPhase (in memory)
//! journal.append(snapshot)    // decision is now durable
//! send COMMIT to shards       // ...and only now is it safe to send
//! ```
//!
//! A crash between the append and the sends is recoverable: the recovered
//! coordinator is in `CommittingPhase` and resends. A crash *before* the append
//! leaves `ReadyToCommit` (or earlier), so the transaction is retried, and no
//! shard has been told to commit yet. The tests in this module walk that matrix
//! one crash point at a time.
//!
//! ## Limits
//!
//! Records are not authenticated and the journal is not replicated: it protects
//! one coordinator process against its own crash, not against a hostile disk or a
//! lost node. A torn final line (power loss mid-write) is discarded on replay,
//! which is why every record is a complete snapshot rather than a delta.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cross_shard_2pc::{CommitPhase, CoordinatorStateSnapshot, TwoPhaseCommitCoordinator};
use crate::cross_shard_transaction::{
    CrossShardTransaction, CrossShardTransactionStatus, TransactionId,
};

/// One durable coordinator state, sufficient to rebuild the coordinator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoordinatorJournalRecord {
    pub transaction: CrossShardTransaction,
    pub start_height: u64,
    pub timeout_height: u64,
    pub snapshot: CoordinatorStateSnapshot,
}

impl CoordinatorJournalRecord {
    /// Capture the current state of `coordinator`.
    pub fn capture(coordinator: &TwoPhaseCommitCoordinator) -> Self {
        Self {
            transaction: coordinator.transaction.clone(),
            start_height: coordinator.start_height,
            timeout_height: coordinator.timeout_height,
            snapshot: coordinator.get_state_snapshot(),
        }
    }

    pub fn transaction_id(&self) -> TransactionId {
        self.transaction.id
    }
}

/// Durable storage for coordinator state.
pub trait CoordinatorJournal {
    /// Append one record. Must not return `Ok` until the record survives a crash.
    fn append(&mut self, record: &CoordinatorJournalRecord) -> Result<(), String>;
    /// All records, in append order.
    fn replay(&self) -> Result<Vec<CoordinatorJournalRecord>, String>;
}

/// Append-only JSON-lines journal with an `fsync` per record.
#[derive(Debug)]
pub struct FileCoordinatorJournal {
    path: PathBuf,
}

impl FileCoordinatorJournal {
    /// Open (creating if needed) a journal at `path`.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|error| format!("cannot create journal directory: {error}"))?;
            }
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|error| format!("cannot open journal {}: {error}", path.display()))?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl CoordinatorJournal for FileCoordinatorJournal {
    fn append(&mut self, record: &CoordinatorJournalRecord) -> Result<(), String> {
        let line = serde_json::to_string(record)
            .map_err(|error| format!("cannot serialise journal record: {error}"))?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|error| format!("cannot open journal for append: {error}"))?;
        file.write_all(line.as_bytes())
            .and_then(|_| file.write_all(b"\n"))
            .map_err(|error| format!("cannot write journal record: {error}"))?;
        file.sync_all()
            .map_err(|error| format!("cannot fsync journal record: {error}"))?;
        Ok(())
    }

    fn replay(&self) -> Result<Vec<CoordinatorJournalRecord>, String> {
        let file = match File::open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(format!("cannot read journal: {error}")),
        };
        let mut records = Vec::new();
        for (index, line) in BufReader::new(file).lines().enumerate() {
            let line = line.map_err(|error| format!("journal read error: {error}"))?;
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<CoordinatorJournalRecord>(&line) {
                Ok(record) => records.push(record),
                Err(error) => {
                    // A torn tail record is expected after a crash mid-write; a
                    // corrupt record in the middle is not, and must not be
                    // silently skipped.
                    let is_last = BufReader::new(
                        File::open(&self.path)
                            .map_err(|open| format!("cannot re-read journal: {open}"))?,
                    )
                    .lines()
                    .filter(|l| {
                        l.as_ref()
                            .map(|line| !line.trim().is_empty())
                            .unwrap_or(true)
                    })
                    .count()
                        == index + 1;
                    if is_last {
                        log::warn!(
                            "discarding torn final journal record at line {}: {error}",
                            index + 1
                        );
                        break;
                    }
                    return Err(format!(
                        "journal line {} is corrupt and not at the tail: {error}",
                        index + 1
                    ));
                }
            }
        }
        Ok(records)
    }
}

/// In-memory journal for tests and for dry runs.
#[derive(Debug, Default, Clone)]
pub struct MemoryCoordinatorJournal {
    records: Vec<CoordinatorJournalRecord>,
}

impl MemoryCoordinatorJournal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Simulate a crash that tears the final record mid-write.
    pub fn truncate_last(&mut self) {
        self.records.pop();
    }
}

impl CoordinatorJournal for MemoryCoordinatorJournal {
    fn append(&mut self, record: &CoordinatorJournalRecord) -> Result<(), String> {
        self.records.push(record.clone());
        Ok(())
    }

    fn replay(&self) -> Result<Vec<CoordinatorJournalRecord>, String> {
        Ok(self.records.clone())
    }
}

/// Rank of a phase for replay ordering: a journal must never move backwards.
fn phase_rank(phase: CommitPhase) -> u8 {
    match phase {
        CommitPhase::PreparingPhase => 0,
        CommitPhase::ReadyToCommit => 1,
        CommitPhase::CommittingPhase => 2,
        CommitPhase::Aborting => 3,
        CommitPhase::Terminal => 4,
    }
}

fn status_is_terminal(status: CrossShardTransactionStatus) -> bool {
    matches!(
        status,
        CrossShardTransactionStatus::Committed
            | CrossShardTransactionStatus::AbortedPrepare
            | CrossShardTransactionStatus::AbortedTimeout
    )
}

/// Rebuild the coordinator for `transaction` from `records`.
///
/// Returns `Ok(None)` when the journal has no record for the transaction. A
/// record whose phase precedes the current one (a replay that would undo a
/// decision) is an error, because it means the journal was rewritten or the file
/// was spliced — neither is allowed.
pub fn recover(
    records: &[CoordinatorJournalRecord],
    transaction: TransactionId,
) -> Result<Option<TwoPhaseCommitCoordinator>, String> {
    let mut selected: Vec<&CoordinatorJournalRecord> = records
        .iter()
        .filter(|record| record.transaction_id() == transaction)
        .collect();
    if selected.is_empty() {
        return Ok(None);
    }
    // Replay in append order: sorting by phase would hide exactly the defect this
    // function is here to catch (a record that undoes a later decision).
    let first = selected.first().expect("non-empty");
    let last = selected.last().expect("non-empty");

    // Terminal decisions are final: a later record may repeat them, never leave
    // them, and an abort may not turn into a commit.
    let mut previous_rank: Option<u8> = None;
    let mut previous_status = CrossShardTransactionStatus::Pending;
    for record in &selected {
        let rank = phase_rank(record.snapshot.phase);
        if previous_rank.is_some_and(|previous| rank < previous) {
            return Err(format!(
                "journal for {} moves backwards: phase {:?} after a later phase",
                transaction.as_hex(),
                record.snapshot.phase
            ));
        }
        if status_is_terminal(previous_status) && record.snapshot.status != previous_status {
            return Err(format!(
                "journal for {} changes a terminal status {:?} to {:?}",
                transaction.as_hex(),
                previous_status,
                record.snapshot.status
            ));
        }
        previous_rank = Some(rank);
        previous_status = record.snapshot.status;
    }

    let mut coordinator = TwoPhaseCommitCoordinator::new(
        last.transaction.clone(),
        last.start_height,
        last.timeout_height,
    );
    coordinator.phase = last.snapshot.phase;
    coordinator.lifecycle.status = last.snapshot.status;
    coordinator.lifecycle.prepare_votes = last.snapshot.prepare_votes.clone();
    coordinator.lifecycle.receipts = last.snapshot.receipts.clone();
    coordinator.lifecycle.abort_reason = last.snapshot.abort_reason.clone();

    // Sanity: the transaction identity must be stable across records.
    if first.transaction.id != last.transaction.id {
        return Err("journal records disagree about the transaction id".to_string());
    }
    Ok(Some(coordinator))
}

/// Convenience: recover every transaction present in `records`.
pub fn recover_all(
    records: &[CoordinatorJournalRecord],
) -> Result<BTreeMap<TransactionId, TwoPhaseCommitCoordinator>, String> {
    let mut ids: Vec<TransactionId> = Vec::new();
    for record in records {
        let id = record.transaction_id();
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    let mut recovered = BTreeMap::new();
    for id in ids {
        if let Some(coordinator) = recover(records, id)? {
            recovered.insert(id, coordinator);
        }
    }
    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cross_shard_2pc::CommitPhase;
    use crate::cross_shard_transaction::{CrossShardTransactionStatus, PrepareVote};
    use crate::shard_registry::EpochId;
    use crate::shard_registry::ShardId;
    use std::collections::BTreeSet;

    fn transaction() -> CrossShardTransaction {
        let mut shards = BTreeSet::new();
        shards.insert(ShardId(0));
        shards.insert(ShardId(1));
        CrossShardTransaction::new(vec![7, 8, 9], shards, EpochId(5), 42).unwrap()
    }

    fn vote(shard: u64) -> PrepareVote {
        PrepareVote {
            transaction_id: transaction().id,
            shard_id: ShardId(shard),
            can_commit: true,
            lock_id: None,
            rejection_reason: None,
            signature: Vec::new(),
            vote_height: 10,
        }
    }

    /// A coordinator holding `shards` prepare votes, in the given phase.
    ///
    /// Votes are placed directly: signature verification is covered by
    /// `cross_shard_2pc`, and what these tests exercise is what survives a crash.
    fn coordinator_with_votes(shards: &[u64], phase: CommitPhase) -> TwoPhaseCommitCoordinator {
        let mut coordinator = TwoPhaseCommitCoordinator::new(transaction(), 100, 150);
        for shard in shards {
            coordinator
                .lifecycle
                .prepare_votes
                .insert(ShardId(*shard), vote(*shard));
        }
        coordinator.phase = phase;
        coordinator
    }

    fn coordinator_at_prepare() -> TwoPhaseCommitCoordinator {
        coordinator_with_votes(&[0], CommitPhase::PreparingPhase)
    }

    fn coordinator_ready_to_commit() -> TwoPhaseCommitCoordinator {
        coordinator_with_votes(&[0, 1], CommitPhase::ReadyToCommit)
    }

    #[test]
    fn crash_before_any_vote_recovers_in_preparing_phase() {
        let mut journal = MemoryCoordinatorJournal::new();
        let coordinator = TwoPhaseCommitCoordinator::new(transaction(), 100, 150);
        journal
            .append(&CoordinatorJournalRecord::capture(&coordinator))
            .unwrap();

        let recovered = recover(&journal.replay().unwrap(), transaction().id)
            .unwrap()
            .expect("record present");
        assert_eq!(recovered.phase, CommitPhase::PreparingPhase);
        assert_eq!(
            recovered.lifecycle.status,
            CrossShardTransactionStatus::Pending
        );
        assert!(recovered.lifecycle.prepare_votes.is_empty());
        assert!(!recovered.is_terminal());
    }

    #[test]
    fn crash_mid_prepare_keeps_votes_and_allows_the_rest() {
        let mut journal = MemoryCoordinatorJournal::new();
        let mut coordinator = coordinator_at_prepare();
        journal
            .append(&CoordinatorJournalRecord::capture(&coordinator))
            .unwrap();

        // Crash here: the second vote never arrived.
        let mut recovered = recover(&journal.replay().unwrap(), transaction().id)
            .unwrap()
            .expect("record present");
        assert_eq!(recovered.phase, CommitPhase::PreparingPhase);
        assert_eq!(recovered.lifecycle.prepare_votes.len(), 1);

        // The remaining vote lands after recovery and completes the prepare.
        recovered
            .lifecycle
            .prepare_votes
            .insert(ShardId(1), vote(1));
        assert_eq!(recovered.lifecycle.prepare_votes.len(), 2);
    }

    #[test]
    fn crash_after_ready_to_commit_completes_the_commit() {
        let mut journal = MemoryCoordinatorJournal::new();
        let mut coordinator = coordinator_ready_to_commit();
        journal
            .append(&CoordinatorJournalRecord::capture(&coordinator))
            .unwrap();

        let mut recovered = recover(&journal.replay().unwrap(), transaction().id)
            .unwrap()
            .expect("record present");
        assert_eq!(recovered.phase, CommitPhase::ReadyToCommit);
        assert_eq!(recovered.lifecycle.prepare_votes.len(), 2);

        // The decision must survive: commit is still allowed, prepare is not redone.
        recovered.execute_commit().unwrap();
        recover_into_receipts(&mut recovered);
        assert!(recovered.is_terminal());
        assert_eq!(
            recovered.lifecycle.status,
            CrossShardTransactionStatus::Committed
        );
    }

    #[test]
    fn crash_after_commit_decision_resends_instead_of_aborting() {
        let mut journal = MemoryCoordinatorJournal::new();
        let mut coordinator = coordinator_ready_to_commit();
        // Write-ahead: the decision is journaled before any COMMIT is sent.
        coordinator.execute_commit().unwrap();
        journal
            .append(&CoordinatorJournalRecord::capture(&coordinator))
            .unwrap();

        let mut recovered = recover(&journal.replay().unwrap(), transaction().id)
            .unwrap()
            .expect("record present");
        assert_eq!(recovered.phase, CommitPhase::CommittingPhase);
        assert_ne!(
            recovered.lifecycle.status,
            CrossShardTransactionStatus::AbortedPrepare,
            "a journalled commit decision must never come back as an abort"
        );

        recover_into_receipts(&mut recovered);
        journal
            .append(&CoordinatorJournalRecord::capture(&recovered))
            .unwrap();
        let again = recover(&journal.replay().unwrap(), transaction().id)
            .unwrap()
            .expect("record present");
        assert_eq!(again.phase, CommitPhase::Terminal);
        assert_eq!(again.lifecycle.receipts.len(), 2);
    }

    #[test]
    fn crash_after_abort_stays_aborted() {
        let mut journal = MemoryCoordinatorJournal::new();
        let mut coordinator = coordinator_at_prepare();
        coordinator
            .execute_abort("shard 1 rejected".to_string())
            .unwrap();
        journal
            .append(&CoordinatorJournalRecord::capture(&coordinator))
            .unwrap();

        let mut recovered = recover(&journal.replay().unwrap(), transaction().id)
            .unwrap()
            .expect("record present");
        assert_eq!(
            recovered.lifecycle.status,
            CrossShardTransactionStatus::AbortedPrepare
        );
        assert!(recovered.is_terminal());
        assert_eq!(
            recovered.lifecycle.abort_reason.as_deref(),
            Some("shard 1 rejected")
        );
        // Terminal coordinators cannot be driven into a commit.
        assert!(recovered.execute_commit().is_err());
    }

    /// Unique scratch directory without a `tempfile` dependency.
    fn scratch_dir(label: &str) -> PathBuf {
        let unique = format!(
            "bleep-2pc-journal-{label}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn torn_final_record_is_discarded_and_earlier_state_survives() {
        let directory = scratch_dir("torn");
        let path = directory.join("2pc.journal");
        let mut journal = FileCoordinatorJournal::open(&path).unwrap();
        let coordinator = coordinator_at_prepare();
        journal
            .append(&CoordinatorJournalRecord::capture(&coordinator))
            .unwrap();
        drop(journal);

        // Simulate a power loss mid-append: a half-written JSON line.
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b"{\"transaction\":{\"id\":\"deadb").unwrap();
        file.sync_all().unwrap();
        drop(file);

        let journal = FileCoordinatorJournal::open(&path).unwrap();
        let records = journal.replay().unwrap();
        assert_eq!(records.len(), 1, "torn tail must not be replayed");
        let recovered = recover(&records, transaction().id)
            .unwrap()
            .expect("record present");
        assert_eq!(recovered.phase, CommitPhase::PreparingPhase);
        assert_eq!(recovered.lifecycle.prepare_votes.len(), 1);
    }

    #[test]
    fn file_journal_round_trips_and_survives_reopen() {
        let directory = scratch_dir("roundtrip");
        let path = directory.join("nested/2pc.journal");
        let coordinator = coordinator_ready_to_commit();
        {
            let mut journal = FileCoordinatorJournal::open(&path).unwrap();
            journal
                .append(&CoordinatorJournalRecord::capture(&coordinator))
                .unwrap();
        }
        let journal = FileCoordinatorJournal::open(&path).unwrap();
        let records = journal.replay().unwrap();
        assert_eq!(records.len(), 1);
        let recovered = recover(&records, transaction().id)
            .unwrap()
            .expect("record present");
        assert_eq!(recovered.phase, CommitPhase::ReadyToCommit);
        assert_eq!(recovered.transaction.id, coordinator.transaction.id);
        assert_eq!(recovered.timeout_height, 150);
    }

    #[test]
    fn empty_journal_recovers_nothing() {
        let journal = MemoryCoordinatorJournal::new();
        assert!(recover(&journal.replay().unwrap(), transaction().id)
            .unwrap()
            .is_none());
        assert!(recover_all(&[]).unwrap().is_empty());
    }

    #[test]
    fn replay_refuses_to_move_a_terminal_decision_backwards() {
        let terminal = {
            let mut coordinator = coordinator_ready_to_commit();
            coordinator.execute_commit().unwrap();
            recover_into_receipts(&mut coordinator);
            assert!(coordinator.is_terminal());
            CoordinatorJournalRecord::capture(&coordinator)
        };
        let preparing = CoordinatorJournalRecord::capture(&coordinator_at_prepare());

        let error = recover(&[terminal.clone(), preparing.clone()], transaction().id)
            .err()
            .expect("a backwards journal must be refused");
        assert!(
            error.contains("backwards") || error.contains("terminal"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn recover_all_handles_several_transactions() {
        let mut journal = MemoryCoordinatorJournal::new();
        journal
            .append(&CoordinatorJournalRecord::capture(
                &coordinator_ready_to_commit(),
            ))
            .unwrap();
        let other = {
            let mut shards = BTreeSet::new();
            shards.insert(ShardId(2));
            let tx = CrossShardTransaction::new(vec![1], shards, EpochId(6), 43).unwrap();
            TwoPhaseCommitCoordinator::new(tx, 200, 260)
        };
        journal
            .append(&CoordinatorJournalRecord::capture(&other))
            .unwrap();

        let recovered = recover_all(&journal.replay().unwrap()).unwrap();
        assert_eq!(recovered.len(), 2);
    }

    /// Drive a coordinator from `CommittingPhase` to `Terminal` with receipts
    /// from both shards.
    fn recover_into_receipts(coordinator: &mut TwoPhaseCommitCoordinator) {
        let mut receipts = BTreeMap::new();
        for shard in coordinator.transaction.involved_shards.clone() {
            receipts.insert(
                shard,
                crate::cross_shard_transaction::CrossShardReceipt {
                    transaction_id: coordinator.transaction.id,
                    shard_id: shard,
                    block_height: 11,
                    status: CrossShardTransactionStatus::Committed,
                    state_root_after: "11".repeat(32),
                    merkle_proof: vec![],
                },
            );
        }
        coordinator.finalize_commit(receipts).unwrap();
    }
}
