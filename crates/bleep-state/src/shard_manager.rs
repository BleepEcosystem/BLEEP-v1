use crate::consensus::BLEEPAdaptiveConsensus;
use crate::p2p::P2PNode;
use crate::state_manager::StateManager;
use crate::state_storage::{BlockchainState, ShardTransfer, StateUpdateError};
use crate::transaction::Transaction;
use crate::value::{widen_wire_amount, Value};
use log::{error, info, warn};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const SHARD_SNAPSHOT_MAGIC: [u8; 8] = *b"BLEEPSH1";

/// Snapshot layout version.
///
/// Bumped from 1 when the shard balance projection widened from `u64` to `u128`
/// (matching `StateManager`). Version-1 payloads are rejected with an explicit
/// message instead of decoding into a wrong-width balance table.
const SHARD_SNAPSHOT_VERSION: u8 = 2;
/// First snapshot generation: identical envelope, but `BlockchainState` carried
/// `u64` balances. It cannot be decoded by this build (the balance field widened
/// to `u128`, which changes the binary layout), so it is refused explicitly.
const SHARD_SNAPSHOT_VERSION_V1: u8 = 1;
/// Bytes of `PersistedShard` that precede the version-dependent payload:
/// the 8-byte magic and the 1-byte version.
const SHARD_SNAPSHOT_HEADER_LEN: usize = 9;

#[derive(Debug)]
pub enum BLEEPError {
    MutexPoisoned,
    InvalidShard,
    BroadcastFailed,
    Other(String),
}

/// Failure to reconcile a shard projection with the authoritative ledger.
///
/// Reconciliation is deliberately read-only. A mismatch is an error: copying
/// either side over the other could hide a lost commit or a divergent shard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueReconciliationError {
    InvalidShard,
    MutexPoisoned,
    AccountOutsideShard {
        shard_id: u64,
        account: String,
        routed_shard_id: u64,
    },
    BalanceMismatch {
        shard_id: u64,
        account: String,
        projected: Value,
        authoritative: Value,
    },
}

impl std::fmt::Display for ValueReconciliationError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidShard => write!(formatter, "shard is not available for reconciliation"),
            Self::MutexPoisoned => write!(formatter, "shard manager lock is poisoned"),
            Self::AccountOutsideShard {
                shard_id,
                account,
                routed_shard_id,
            } => write!(
                formatter,
                "shard {shard_id} projection contains {account}, which routes to shard {routed_shard_id}"
            ),
            Self::BalanceMismatch {
                shard_id,
                account,
                projected,
                authoritative,
            } => write!(
                formatter,
                "shard {shard_id} balance for {account} is {projected}, but StateManager has {authoritative}"
            ),
        }
    }
}

impl std::error::Error for ValueReconciliationError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedTransaction {
    pub transaction: Transaction,
    pub home_shard_id: u64,
}

pub struct Shard {
    pub transactions: VecDeque<QueuedTransaction>,
    pub load: usize,
}

#[derive(Serialize, Deserialize)]
struct PersistedShard {
    magic: [u8; 8],
    version: u8,
    shard_id: u64,
    state: BlockchainState,
    transactions: Vec<QueuedTransaction>,
    committed_transaction_ids: Vec<u64>,
}

pub struct BLEEPShardingModule {
    pub shards: HashMap<u64, Arc<Mutex<Shard>>>,
    pub shard_states: HashMap<u64, BlockchainState>,
    committed_transaction_ids: std::collections::HashSet<(u64, u64)>,
    pub persistence_dir: PathBuf,
    pub p2p_node: Arc<P2PNode>,
}

impl BLEEPShardingModule {
    pub fn new(
        num_shards: u64,
        _consensus: Arc<Mutex<BLEEPAdaptiveConsensus>>,
        p2p_node: Arc<P2PNode>,
    ) -> Result<Self, BLEEPError> {
        let persistence_dir = std::env::var_os("BLEEP_SHARD_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("state/shards"));
        Self::new_with_persistence_dir(num_shards, persistence_dir, p2p_node)
    }

    fn new_with_persistence_dir(
        num_shards: u64,
        persistence_dir: PathBuf,
        p2p_node: Arc<P2PNode>,
    ) -> Result<Self, BLEEPError> {
        let mut shards = HashMap::new();
        let mut shard_states = HashMap::new();
        for shard_id in 0..num_shards {
            shards.insert(
                shard_id,
                Arc::new(Mutex::new(Shard {
                    transactions: VecDeque::new(),
                    load: 0,
                })),
            );
            shard_states.insert(shard_id, BlockchainState::new(shard_id));
        }
        let mut module = Self {
            shards,
            shard_states,
            committed_transaction_ids: std::collections::HashSet::new(),
            persistence_dir,
            p2p_node,
        };
        for shard_id in 0..num_shards {
            module.recover_shard_state(shard_id)?;
        }
        let mut transaction_ids = std::collections::HashSet::new();
        for shard in module.shards.values() {
            let shard = shard.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
            if shard
                .transactions
                .iter()
                .any(|queued| !transaction_ids.insert(queued.transaction.id))
            {
                return Err(BLEEPError::Other(
                    "duplicate transaction id found across recovered shard queues".into(),
                ));
            }
        }
        let shard_ids: Vec<_> = module.shards.keys().copied().collect();
        for shard_id in shard_ids {
            let changed = {
                let shard = module
                    .shards
                    .get(&shard_id)
                    .ok_or(BLEEPError::InvalidShard)?;
                let mut shard = shard.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
                let previous_len = shard.transactions.len();
                shard.transactions.retain(|entry| {
                    !module
                        .committed_transaction_ids
                        .contains(&(entry.home_shard_id, entry.transaction.id))
                });
                shard.load = shard.transactions.len();
                shard.transactions.len() != previous_len
            };
            if changed {
                module.persist_shard_state(shard_id)?;
            }
        }
        Ok(module)
    }

    pub fn get_shard_state(&self, shard_id: u64) -> Option<BlockchainState> {
        self.shard_states.get(&shard_id).cloned()
    }

    /// Compare this shard's value projection with the authoritative ledger.
    ///
    /// Only accounts routed to `shard_id` participate. Missing and zero balances
    /// are equivalent, matching `StateManager`'s sparse account representation.
    /// The method never mutates either side; a divergence is returned to the
    /// caller instead of being silently resolved in favour of either ledger.
    pub fn reconcile_shard_state(
        &self,
        shard_id: u64,
        authoritative: &StateManager,
    ) -> Result<(), ValueReconciliationError> {
        let shard_count = self.shards.len() as u64;
        if shard_count == 0 || !self.shards.contains_key(&shard_id) {
            return Err(ValueReconciliationError::InvalidShard);
        }
        let projected = self
            .shard_states
            .get(&shard_id)
            .ok_or(ValueReconciliationError::InvalidShard)?;
        for account in projected.balances.keys() {
            let routed_shard_id = Self::route_account(account, shard_count);
            if routed_shard_id != shard_id {
                return Err(ValueReconciliationError::AccountOutsideShard {
                    shard_id,
                    account: account.clone(),
                    routed_shard_id,
                });
            }
        }

        let authoritative_balances = authoritative.export_balances();
        let mut accounts = std::collections::BTreeSet::new();
        accounts.extend(projected.balances.keys().cloned());
        accounts.extend(authoritative_balances.keys().cloned());

        for account in accounts {
            if Self::route_account(&account, shard_count) != shard_id {
                continue;
            }
            let projected_balance = projected.get_balance(&account);
            let authoritative_balance = authoritative_balances.get(&account).copied().unwrap_or(0);
            if projected_balance != authoritative_balance {
                return Err(ValueReconciliationError::BalanceMismatch {
                    shard_id,
                    account,
                    projected: projected_balance,
                    authoritative: authoritative_balance,
                });
            }
        }
        Ok(())
    }

    /// Load a persisted shard snapshot when initializing or recovering a node.
    pub fn recover_shard_state(&mut self, shard_id: u64) -> Result<bool, BLEEPError> {
        if !self.shards.contains_key(&shard_id) {
            return Err(BLEEPError::InvalidShard);
        }
        let path = self.persistence_dir.join(format!("shard-{shard_id}.bin"));
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                return Err(BLEEPError::Other(format!(
                    "failed reading shard {} state: {error}",
                    shard_id
                )))
            }
        };
        // Refuse a previous-generation snapshot with a diagnosis instead of a
        // generic "invalid persisted snapshot": the envelope is byte-identical
        // apart from the version, so the only difference an operator can act on
        // is that the file predates the `u128` balance widening.
        if bytes.len() >= SHARD_SNAPSHOT_HEADER_LEN && bytes[..8] == SHARD_SNAPSHOT_MAGIC {
            match bytes[8] {
                SHARD_SNAPSHOT_VERSION => {}
                SHARD_SNAPSHOT_VERSION_V1 => {
                    return Err(BLEEPError::Other(format!(
                        "shard {shard_id} snapshot uses format v1 (u64 balances); this build                          reads v{SHARD_SNAPSHOT_VERSION} (u128 balances) and does not migrate v1.                          Archive {} and resync the shard from genesis",
                        path.display()
                    )))
                }
                other => {
                    return Err(BLEEPError::Other(format!(
                        "shard {shard_id} snapshot has unsupported format version {other}                          (this build reads v{SHARD_SNAPSHOT_VERSION}); archive {} and resync the shard",
                        path.display()
                    )))
                }
            }
        }
        if let Ok((snapshot, consumed)) = bincode::serde::decode_from_slice::<PersistedShard, _>(
            &bytes,
            bincode::config::standard(),
        ) {
            if snapshot.magic == SHARD_SNAPSHOT_MAGIC {
                let mut seen_committed = std::collections::HashSet::new();
                let commits_valid = snapshot.committed_transaction_ids.iter().all(|id| {
                    seen_committed.insert(*id)
                        && !self
                            .committed_transaction_ids
                            .iter()
                            .any(|(_, committed_id)| committed_id == id)
                });
                if consumed != bytes.len()
                    || snapshot.version != SHARD_SNAPSHOT_VERSION
                    || snapshot.shard_id != shard_id
                    || snapshot.state.shard_id != shard_id
                    || !commits_valid
                    || snapshot.transactions.iter().any(|entry| {
                        entry.home_shard_id >= self.shards.len() as u64
                            || Self::route_transaction(&entry.transaction, self.shards.len() as u64)
                                .ok()
                                != Some(entry.home_shard_id)
                    })
                {
                    return Err(BLEEPError::Other(format!(
                        "invalid persisted snapshot for shard {}",
                        shard_id
                    )));
                }
                let shard = self.shards.get(&shard_id).ok_or(BLEEPError::InvalidShard)?;
                let mut shard = shard.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
                shard.load = snapshot.transactions.len();
                shard.transactions = snapshot.transactions.into();
                for id in snapshot.committed_transaction_ids {
                    self.committed_transaction_ids.insert((shard_id, id));
                }
                self.shard_states.insert(shard_id, snapshot.state);
                info!("[ShardManager] Recovered shard {} snapshot", shard_id);
                return Ok(true);
            }
        }

        // Migrate snapshots written by the earlier state-only format.
        let (state, consumed) = bincode::serde::decode_from_slice::<BlockchainState, _>(
            &bytes,
            bincode::config::standard(),
        )
        .map_err(|error| {
            BLEEPError::Other(format!(
                "failed decoding shard {} snapshot: {error}",
                shard_id
            ))
        })?;
        if consumed != bytes.len() || state.shard_id != shard_id {
            return Err(BLEEPError::Other(format!(
                "invalid persisted state for shard {}",
                shard_id
            )));
        }
        self.shard_states.insert(shard_id, state);
        info!(
            "[ShardManager] Recovered persisted state for shard {}",
            shard_id
        );
        Ok(true)
    }

    pub fn assign_transaction(&mut self, transaction: Transaction) -> Result<(), BLEEPError> {
        let shard_count = self.shards.len() as u64;
        if shard_count == 0 {
            return Err(BLEEPError::InvalidShard);
        }
        let shard_id = Self::route_transaction(&transaction, shard_count)?;
        self.enqueue_transaction(shard_id, transaction)
    }

    fn route_account(address: &str, shard_count: u64) -> u64 {
        let mut input = b"BLEEP:SHARD:ACCOUNT-ROUTE:V1\0".to_vec();
        input.extend_from_slice(&(address.len() as u64).to_le_bytes());
        input.extend_from_slice(address.as_bytes());
        let digest = blake3::hash(&input);
        let route = u64::from_le_bytes(
            digest.as_bytes()[..8]
                .try_into()
                .expect("BLAKE3 output contains at least eight bytes"),
        );
        route % shard_count
    }

    fn route_transaction(transaction: &Transaction, shard_count: u64) -> Result<u64, BLEEPError> {
        let sender_shard = Self::route_account(&transaction.from, shard_count);
        let receiver_shard = Self::route_account(&transaction.to, shard_count);
        if sender_shard != receiver_shard {
            return Err(BLEEPError::Other(format!(
                "cross-shard transfer {} -> {} must be coordinated through 2PC",
                transaction.from, transaction.to
            )));
        }
        Ok(sender_shard)
    }

    pub fn shard_for_account(&self, address: &str) -> Result<u64, BLEEPError> {
        let shard_count = self.shards.len() as u64;
        if shard_count == 0 {
            return Err(BLEEPError::InvalidShard);
        }
        Ok(Self::route_account(address, shard_count))
    }

    fn enqueue_transaction(
        &mut self,
        shard_id: u64,
        transaction: Transaction,
    ) -> Result<(), BLEEPError> {
        if self
            .committed_transaction_ids
            .iter()
            .any(|(_, id)| *id == transaction.id)
        {
            return Err(BLEEPError::Other(format!(
                "transaction id {} is already committed",
                transaction.id
            )));
        }
        for shard in self.shards.values() {
            if shard
                .lock()
                .map_err(|_| BLEEPError::MutexPoisoned)?
                .transactions
                .iter()
                .any(|queued| queued.transaction.id == transaction.id)
            {
                return Err(BLEEPError::Other(format!(
                    "duplicate transaction id {}",
                    transaction.id
                )));
            }
        }
        let shard = self.shards.get(&shard_id).ok_or(BLEEPError::InvalidShard)?;
        let mut shard_guard = shard.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
        shard_guard.transactions.push_back(QueuedTransaction {
            transaction: transaction.clone(),
            home_shard_id: shard_id,
        });
        shard_guard.load = shard_guard.transactions.len();
        drop(shard_guard);
        if let Err(error) = self.persist_shard_state(shard_id) {
            if let Some(shard) = self.shards.get(&shard_id) {
                let mut shard = shard.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
                shard.transactions.retain(|queued| {
                    queued.transaction.id != transaction.id
                        || queued.transaction.from != transaction.from
                        || queued.transaction.to != transaction.to
                });
                shard.load = shard.transactions.len();
            }
            return Err(error);
        }
        Ok(())
    }

    /// Apply a single-shard, fee-less transfer only after its transaction has
    /// reached canonical commit. Cross-shard transfers must use the 2PC
    /// coordinator. The compact wire transaction has no fee field; fee-bearing
    /// canonical transfers belong to `StateManager`, not this projection.
    pub fn apply_committed_transaction(
        &mut self,
        home_shard_id: u64,
        transaction: &Transaction,
    ) -> Result<(), BLEEPError> {
        let shard_count = self.shards.len() as u64;
        if shard_count == 0 || Self::route_transaction(transaction, shard_count)? != home_shard_id {
            return Err(BLEEPError::InvalidShard);
        }
        let fingerprint = bincode::serde::encode_to_vec(transaction, bincode::config::standard())
            .map(|bytes| blake3::hash(&bytes).to_hex().to_string())
            .map_err(|error| {
                BLEEPError::Other(format!(
                    "cannot fingerprint committed transaction {}: {error}",
                    transaction.id
                ))
            })?;
        if self
            .committed_transaction_ids
            .contains(&(home_shard_id, transaction.id))
        {
            let key = format!("bleep:committed-transaction:v1:{}", transaction.id);
            return match self
                .shard_states
                .get(&home_shard_id)
                .and_then(|state| state.metadata.get(&key))
            {
                Some(committed_fingerprint) if committed_fingerprint == &fingerprint => Ok(()),
                Some(_) => Err(BLEEPError::Other(format!(
                    "transaction id {} was replayed with different contents",
                    transaction.id
                ))),
                None => Ok(()),
            };
        }
        if self
            .committed_transaction_ids
            .iter()
            .any(|(_, id)| *id == transaction.id)
        {
            return Err(BLEEPError::Other(format!(
                "transaction id {} is committed to another shard",
                transaction.id
            )));
        }
        let mut queue_locations = Vec::new();
        for (queue_shard_id, shard) in &self.shards {
            let shard = shard.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
            if shard.transactions.iter().any(|entry| {
                entry.home_shard_id == home_shard_id && entry.transaction.id == transaction.id
            }) {
                queue_locations.push(*queue_shard_id);
            }
        }
        if queue_locations.len() != 1 {
            return Err(BLEEPError::Other(format!(
                "transaction {} must be present in exactly one execution queue",
                transaction.id
            )));
        }
        let queue_shard_id = queue_locations[0];
        let sender_balance = self
            .shard_states
            .get(&home_shard_id)
            .ok_or(BLEEPError::InvalidShard)?
            .get_balance(&transaction.from);
        // The compact wire transaction carries u64; the shared ledger value
        // representation is u128. Widening is lossless and never truncates.
        let amount = widen_wire_amount(transaction.amount);
        if transaction.amount == 0 || sender_balance < amount {
            return Err(BLEEPError::Other(format!(
                "transaction {} has zero amount or insufficient sender balance",
                transaction.id
            )));
        }
        if transaction.from != transaction.to {
            self.shard_states
                .get(&home_shard_id)
                .and_then(|state| state.balances.get(&transaction.to))
                .copied()
                .unwrap_or_default()
                .checked_add(amount)
                .ok_or_else(|| {
                    BLEEPError::Other(format!(
                        "transaction {} would overflow receiver balance",
                        transaction.id
                    ))
                })?;
        }

        let previous_state = self
            .shard_states
            .get(&home_shard_id)
            .cloned()
            .ok_or(BLEEPError::InvalidShard)?;
        let previous_queue = {
            let shard = self
                .shards
                .get(&queue_shard_id)
                .ok_or(BLEEPError::InvalidShard)?;
            shard
                .lock()
                .map_err(|_| BLEEPError::MutexPoisoned)?
                .transactions
                .clone()
        };
        // Stage the update on a clone: a rejected transfer must leave the shard
        // projection untouched rather than half-applied.
        let mut updated_state = self
            .shard_states
            .get(&home_shard_id)
            .cloned()
            .ok_or(BLEEPError::InvalidShard)?;
        // The shard projection tracks value movement only; the wire transaction
        // carries a u64 amount, which widens losslessly into the u128 ledger.
        let transfer = ShardTransfer::new(transaction.from.clone(), transaction.to.clone(), amount);
        updated_state
            .update_state(std::slice::from_ref(&transfer))
            .map_err(|error: StateUpdateError| {
                // The shard id is derived from the sender's address, so it stays out of
                // the log line: the transaction id already identifies the rejection.
                error!(
                    "Transaction {} rejected by shard state: {error}",
                    transaction.id
                );
                BLEEPError::Other(format!("shard state update rejected: {error}"))
            })?;
        updated_state.metadata.insert(
            format!("bleep:committed-transaction:v1:{}", transaction.id),
            fingerprint,
        );
        self.shard_states.insert(home_shard_id, updated_state);
        self.committed_transaction_ids
            .insert((home_shard_id, transaction.id));
        {
            let shard = self
                .shards
                .get(&queue_shard_id)
                .ok_or(BLEEPError::InvalidShard)?;
            let mut shard = shard.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
            shard.transactions.retain(|entry| {
                entry.home_shard_id != home_shard_id || entry.transaction.id != transaction.id
            });
            shard.load = shard.transactions.len();
        }

        if let Err(error) = self.persist_shard_state(home_shard_id) {
            self.shard_states.insert(home_shard_id, previous_state);
            self.committed_transaction_ids
                .remove(&(home_shard_id, transaction.id));
            let shard = self
                .shards
                .get(&queue_shard_id)
                .ok_or(BLEEPError::InvalidShard)?;
            let mut shard = shard.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
            shard.transactions = previous_queue;
            shard.load = shard.transactions.len();
            return Err(error);
        }
        if queue_shard_id != home_shard_id {
            self.persist_shard_state(queue_shard_id).map_err(|error| {
                BLEEPError::Other(format!(
                    "transaction {} committed durably, but execution-queue cleanup failed: {:?}",
                    transaction.id, error
                ))
            })?;
        }
        Ok(())
    }

    pub fn persist_shard_state(&self, shard_id: u64) -> Result<(), BLEEPError> {
        let Some(state) = self.shard_states.get(&shard_id) else {
            warn!("[ShardManager] Cannot persist missing shard {}", shard_id);
            return Err(BLEEPError::InvalidShard);
        };
        fs::create_dir_all(&self.persistence_dir).map_err(|error| {
            BLEEPError::Other(format!("cannot create shard state directory: {error}"))
        })?;
        let shard = self.shards.get(&shard_id).ok_or(BLEEPError::InvalidShard)?;
        let shard = shard.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
        let mut committed_transaction_ids: Vec<_> = self
            .committed_transaction_ids
            .iter()
            .filter_map(|(home_shard_id, id)| (*home_shard_id == shard_id).then_some(*id))
            .collect();
        committed_transaction_ids.sort_unstable();
        let snapshot = PersistedShard {
            magic: SHARD_SNAPSHOT_MAGIC,
            version: SHARD_SNAPSHOT_VERSION,
            shard_id,
            state: state.clone(),
            transactions: shard.transactions.iter().cloned().collect(),
            committed_transaction_ids,
        };
        let path = self.persistence_dir.join(format!("shard-{shard_id}.bin"));
        let temporary_path = self
            .persistence_dir
            .join(format!("shard-{shard_id}.bin.tmp"));
        let bytes = bincode::serde::encode_to_vec(&snapshot, bincode::config::standard()).map_err(
            |error| BLEEPError::Other(format!("cannot encode shard {shard_id}: {error}")),
        )?;
        let mut file = File::create(&temporary_path).map_err(|error| {
            BLEEPError::Other(format!("cannot create shard {shard_id} snapshot: {error}"))
        })?;
        file.write_all(&bytes).map_err(|error| {
            BLEEPError::Other(format!("cannot write shard {shard_id} snapshot: {error}"))
        })?;
        file.sync_all().map_err(|error| {
            BLEEPError::Other(format!("cannot sync shard {shard_id} snapshot: {error}"))
        })?;
        fs::rename(&temporary_path, &path).map_err(|error| {
            BLEEPError::Other(format!("cannot publish shard {shard_id} snapshot: {error}"))
        })?;
        Ok(())
    }

    pub fn monitor_and_auto_rebalance(&mut self) -> Result<(), BLEEPError> {
        let mut loads = self
            .shards
            .iter()
            .map(|(id, shard)| {
                let load = shard.lock().map_err(|_| BLEEPError::MutexPoisoned)?.load;
                Ok((*id, load))
            })
            .collect::<Result<Vec<_>, BLEEPError>>()?;
        loads.sort_by_key(|(_, load)| *load);
        let (target_id, target_load) = match loads.first() {
            Some(value) => *value,
            None => return Ok(()),
        };
        let (source_id, source_load) = match loads.last() {
            Some(value) => *value,
            None => return Ok(()),
        };
        if source_id == target_id || source_load <= target_load.saturating_add(1) {
            return Ok(());
        }
        let movable = (source_load - target_load) / 2;
        if movable == 0 {
            return Ok(());
        }
        let source = self
            .shards
            .get(&source_id)
            .ok_or(BLEEPError::InvalidShard)?;
        let target = self
            .shards
            .get(&target_id)
            .ok_or(BLEEPError::InvalidShard)?;
        let mut moved = Vec::with_capacity(movable);
        {
            let mut source = source.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
            for _ in 0..movable {
                if let Some(entry) = source.transactions.pop_back() {
                    moved.push(entry);
                }
            }
            source.load = source.transactions.len();
        }
        {
            let mut target = target.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
            target.transactions.extend(moved.iter().cloned());
            target.load = target.transactions.len();
        }
        let persist_result = self
            .persist_shard_state(source_id)
            .and_then(|()| self.persist_shard_state(target_id));
        if let Err(error) = persist_result {
            self.restore_rebalanced_transactions(source_id, target_id, &moved)?;
            return Err(error);
        }
        info!(
            "[ShardManager] Rebalanced {} queued execution tasks from shard {} to shard {}",
            moved.len(),
            source_id,
            target_id
        );
        Ok(())
    }

    fn restore_rebalanced_transactions(
        &self,
        source_id: u64,
        target_id: u64,
        moved: &[QueuedTransaction],
    ) -> Result<(), BLEEPError> {
        let source = self
            .shards
            .get(&source_id)
            .ok_or(BLEEPError::InvalidShard)?;
        let target = self
            .shards
            .get(&target_id)
            .ok_or(BLEEPError::InvalidShard)?;
        {
            let mut target = target.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
            target.transactions.retain(|entry| {
                !moved.iter().any(|moved| {
                    moved.home_shard_id == entry.home_shard_id
                        && moved.transaction.id == entry.transaction.id
                        && moved.transaction.from == entry.transaction.from
                        && moved.transaction.to == entry.transaction.to
                })
            });
            target.load = target.transactions.len();
        }
        {
            let mut source = source.lock().map_err(|_| BLEEPError::MutexPoisoned)?;
            source.transactions.extend(moved.iter().cloned());
            source.load = source.transactions.len();
        }
        self.persist_shard_state(source_id)?;
        self.persist_shard_state(target_id)?;
        Ok(())
    }

    pub fn get_shard_summary(&self) -> HashMap<u64, usize> {
        self.shards
            .iter()
            .map(|(id, shard)| {
                let load = shard.lock().map(|s| s.load).unwrap_or_default();
                (*id, load)
            })
            .collect()
    }
}

pub struct ShardManager {
    pub sharding_module: Arc<Mutex<BLEEPShardingModule>>,
}

impl ShardManager {
    /// Retrieve the current state for a specific shard
    ///
    /// Returns None if shard is not found or state is not available
    pub fn get_state_for_shard(&self, shard_id: u64) -> Option<BlockchainState> {
        // Attempt to lock the sharding module and retrieve shard state
        let sharding = self.sharding_module.lock().ok()?;
        sharding.get_shard_state(shard_id)
    }

    /// Reconcile a shard projection without changing either ledger.
    ///
    /// This is the explicit boundary between the compact shard projection and
    /// the authoritative RocksDB `StateManager`. Callers must handle a mismatch
    /// as a recovery/fail-closed condition, not overwrite the projection.
    pub fn reconcile_state_for_shard(
        &self,
        shard_id: u64,
        authoritative: &StateManager,
    ) -> Result<(), ValueReconciliationError> {
        self.sharding_module
            .lock()
            .map_err(|_| ValueReconciliationError::MutexPoisoned)?
            .reconcile_shard_state(shard_id, authoritative)
    }

    /// Initializes the ShardManager with a given number of shards
    pub fn new(
        num_shards: u64,
        consensus: Arc<Mutex<BLEEPAdaptiveConsensus>>,
        p2p_node: Arc<P2PNode>,
    ) -> Result<Self, BLEEPError> {
        let sharding_module = BLEEPShardingModule::new(num_shards, consensus, p2p_node)?;
        Ok(Self {
            sharding_module: Arc::new(Mutex::new(sharding_module)),
        })
    }

    /// Adds a transaction to the appropriate shard
    pub fn add_transaction(&self, transaction: Transaction) -> Result<(), BLEEPError> {
        let mut sharding_module = self
            .sharding_module
            .lock()
            .map_err(|_| BLEEPError::MutexPoisoned)?;
        info!(
            "[ShardManager] Adding transaction ID {} from {} to {} with amount {}",
            transaction.id, transaction.from, transaction.to, transaction.amount
        );

        match sharding_module.assign_transaction(transaction) {
            Ok(_) => Ok(()),
            Err(err) => {
                error!("[ShardManager] Transaction assignment failed: {:?}", err);
                Err(err)
            }
        }
    }

    /// Apply a transfer after the canonical consensus layer commits it.
    pub fn apply_committed_transaction(
        &self,
        home_shard_id: u64,
        transaction: &Transaction,
    ) -> Result<(), BLEEPError> {
        self.sharding_module
            .lock()
            .map_err(|_| BLEEPError::MutexPoisoned)?
            .apply_committed_transaction(home_shard_id, transaction)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn persistence_dir() -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock should be after UNIX epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "bleep-shard-manager-{}-{unique}",
            std::process::id()
        ))
    }

    /// The v1 payload's balance width was different from the current projection.
    /// Keep it in the test so the refusal is exercised with the old layout.
    #[derive(Serialize)]
    struct LegacyBlockchainState {
        balances: HashMap<String, u64>,
        metadata: HashMap<String, String>,
        merkle_root: String,
        shard_id: u64,
    }

    #[derive(Serialize)]
    struct LegacyPersistedShard {
        magic: [u8; 8],
        version: u8,
        shard_id: u64,
        state: LegacyBlockchainState,
        transactions: Vec<QueuedTransaction>,
        committed_transaction_ids: Vec<u64>,
    }

    fn v1_snapshot_bytes(shard_id: u64) -> Vec<u8> {
        let mut balances = HashMap::new();
        balances.insert("alice".into(), 100);
        let snapshot = LegacyPersistedShard {
            magic: SHARD_SNAPSHOT_MAGIC,
            version: SHARD_SNAPSHOT_VERSION_V1,
            shard_id,
            state: LegacyBlockchainState {
                balances,
                metadata: HashMap::new(),
                merkle_root: String::new(),
                shard_id,
            },
            transactions: Vec::new(),
            committed_transaction_ids: Vec::new(),
        };
        bincode::serde::encode_to_vec(&snapshot, bincode::config::standard()).unwrap()
    }

    /// Build a minimal, well-formed current snapshot envelope with an arbitrary
    /// version byte, so unknown-version refusal can be driven without a writer.
    fn snapshot_bytes_with_version(shard_id: u64, version: u8) -> Vec<u8> {
        let state = BlockchainState::new(shard_id);
        let snapshot = PersistedShard {
            magic: SHARD_SNAPSHOT_MAGIC,
            version,
            shard_id,
            state,
            transactions: Vec::new(),
            committed_transaction_ids: Vec::new(),
        };
        bincode::serde::encode_to_vec(&snapshot, bincode::config::standard()).unwrap()
    }

    #[test]
    fn v1_snapshot_is_refused_with_a_migration_diagnosis() {
        let directory = persistence_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let mut module = BLEEPShardingModule::new_with_persistence_dir(
            2,
            directory.clone(),
            Arc::new(P2PNode::new("test-node".into())),
        )
        .unwrap();

        let path = directory.join("shard-0.bin");
        let v1 = v1_snapshot_bytes(0);
        std::fs::write(&path, &v1).unwrap();

        let error = module
            .recover_shard_state(0)
            .expect_err("v1 snapshots must not be silently accepted");
        let message = format!("{error:?}");
        assert!(
            message.contains("format v1") && message.contains("resync the shard"),
            "diagnosis must name the format and the remedy, got: {message}"
        );
        // The file is left untouched so an operator can archive it.
        assert_eq!(std::fs::read(&path).unwrap(), v1);
    }

    #[test]
    fn unknown_snapshot_version_is_refused_without_decoding() {
        let directory = persistence_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let mut module = BLEEPShardingModule::new_with_persistence_dir(
            2,
            directory.clone(),
            Arc::new(P2PNode::new("test-node".into())),
        )
        .unwrap();

        std::fs::write(
            directory.join("shard-0.bin"),
            snapshot_bytes_with_version(0, 7),
        )
        .unwrap();
        let error = module.recover_shard_state(0).unwrap_err();
        assert!(
            format!("{error:?}").contains("unsupported format version 7"),
            "unexpected error: {error:?}"
        );
    }

    #[test]
    fn current_v2_snapshot_is_accepted() {
        let directory = persistence_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let mut module = BLEEPShardingModule::new_with_persistence_dir(
            2,
            directory.clone(),
            Arc::new(P2PNode::new("test-node".into())),
        )
        .unwrap();
        let current = snapshot_bytes_with_version(0, SHARD_SNAPSHOT_VERSION);
        std::fs::write(directory.join("shard-0.bin"), &current).unwrap();

        assert!(module.recover_shard_state(0).unwrap());
        assert_eq!(module.get_shard_state(0).unwrap().shard_id, 0);
        fs::remove_dir_all(directory).expect("test snapshot directory should be removed");
    }

    #[test]
    fn reconciliation_is_read_only_and_rejects_divergence() {
        let directory = persistence_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let mut module = BLEEPShardingModule::new_with_persistence_dir(
            2,
            directory.clone(),
            Arc::new(P2PNode::new("test-node".into())),
        )
        .expect("sharding module should initialize");
        let account = "alice";
        let shard_id = module.shard_for_account(account).unwrap();
        let mut authoritative = StateManager::new();
        authoritative.mint(account, 100).expect("fund account");
        module
            .shard_states
            .get_mut(&shard_id)
            .unwrap()
            .balances
            .insert(account.into(), 100);
        let zero_account = (0..100)
            .map(|index| format!("zero-{index}"))
            .find(|candidate| {
                candidate.as_str() != account
                    && module.shard_for_account(candidate).unwrap() == shard_id
            })
            .expect("test should find another account in the same shard");
        module
            .shard_states
            .get_mut(&shard_id)
            .unwrap()
            .balances
            .insert(zero_account, 0);
        module
            .reconcile_shard_state(shard_id, &authoritative)
            .expect("matching projection should reconcile");

        authoritative
            .set_balance(account, 101)
            .expect("diverge ledger");
        let before = module.get_shard_state(shard_id).unwrap();
        let error = module
            .reconcile_shard_state(shard_id, &authoritative)
            .expect_err("divergent projection must not be accepted");
        assert!(matches!(
            error,
            ValueReconciliationError::BalanceMismatch {
                projected: 100,
                authoritative: 101,
                ..
            }
        ));
        assert_eq!(module.get_shard_state(shard_id), Some(before));
        fs::remove_dir_all(directory).expect("test snapshot directory should be removed");
    }

    #[test]
    fn reconciliation_rejects_an_account_in_the_wrong_shard() {
        let directory = persistence_dir();
        std::fs::create_dir_all(&directory).unwrap();
        let mut module = BLEEPShardingModule::new_with_persistence_dir(
            2,
            directory.clone(),
            Arc::new(P2PNode::new("test-node".into())),
        )
        .expect("sharding module should initialize");
        let account = (0..100)
            .map(|index| format!("other-{index}"))
            .find(|account| module.shard_for_account(account).unwrap() == 1)
            .expect("test should find an account routed to shard 1");
        module
            .shard_states
            .get_mut(&0)
            .unwrap()
            .balances
            .insert(account.clone(), 1);
        let authoritative = StateManager::new();

        let error = module
            .reconcile_shard_state(0, &authoritative)
            .expect_err("an account routed elsewhere must not be hidden");
        assert!(matches!(
            error,
            ValueReconciliationError::AccountOutsideShard {
                shard_id: 0,
                routed_shard_id: 1,
                ..
            }
        ));
        fs::remove_dir_all(directory).expect("test snapshot directory should be removed");
    }

    #[test]
    fn assignment_updates_the_routed_shard_state_deterministically() {
        let directory = persistence_dir();
        let mut module = BLEEPShardingModule::new_with_persistence_dir(
            2,
            directory.clone(),
            Arc::new(P2PNode::new("test-node".into())),
        )
        .expect("sharding module should initialize");
        let tx = Transaction {
            id: 42,
            from: "alice".into(),
            to: "alice".into(),
            amount: 25,
        };

        module
            .assign_transaction(tx.clone())
            .expect("assignment should succeed");

        let expected = BLEEPShardingModule::route_transaction(&tx, 4).unwrap();
        let shard = module
            .shards
            .get(&expected)
            .expect("routed shard should exist");
        assert_eq!(shard.lock().expect("shard mutex").transactions.len(), 1);
        assert_eq!(
            shard.lock().expect("shard mutex").transactions[0].home_shard_id,
            expected
        );
        assert_eq!(
            module
                .get_shard_state(expected)
                .expect("routed state should exist")
                .get_balance("alice"),
            0
        );
        fs::remove_dir_all(directory).expect("test snapshot directory should be removed");
    }

    #[test]
    fn zero_shard_count_is_rejected() {
        let mut module = BLEEPShardingModule::new_with_persistence_dir(
            0,
            persistence_dir(),
            Arc::new(P2PNode::new("test-node".into())),
        )
        .expect("empty module should initialize");
        let result = module.assign_transaction(Transaction {
            id: 1,
            from: "a".into(),
            to: "b".into(),
            amount: 1,
        });
        assert!(matches!(result, Err(BLEEPError::InvalidShard)));
    }

    #[test]
    fn startup_recovers_queued_transactions_and_state_without_early_execution() {
        let directory = persistence_dir();
        let transaction = Transaction {
            id: 7,
            from: "alice".into(),
            to: "alice".into(),
            amount: 25,
        };
        let shard_id;
        {
            let mut module = BLEEPShardingModule::new_with_persistence_dir(
                2,
                directory.clone(),
                Arc::new(P2PNode::new("test-node".into())),
            )
            .expect("sharding module should initialize");
            shard_id = BLEEPShardingModule::route_transaction(&transaction, 2).unwrap();
            module
                .shard_states
                .get_mut(&shard_id)
                .unwrap()
                .balances
                .insert("alice".into(), 100);
            module
                .assign_transaction(transaction.clone())
                .expect("transaction should be queued");
            assert_eq!(
                module.shard_states[&shard_id].get_balance("alice"),
                100,
                "queue admission must not mutate committed state"
            );
        }

        let recovered = BLEEPShardingModule::new_with_persistence_dir(
            2,
            directory.clone(),
            Arc::new(P2PNode::new("test-node".into())),
        )
        .expect("startup should recover shard snapshots");
        let shard = recovered.shards[&shard_id].lock().unwrap();
        assert_eq!(shard.load, 1);
        assert_eq!(shard.transactions[0].transaction.id, transaction.id);
        assert_eq!(shard.transactions[0].home_shard_id, shard_id);
        assert_eq!(recovered.shard_states[&shard_id].get_balance("alice"), 100);
        drop(shard);
        fs::remove_dir_all(directory).expect("test snapshot directory should be removed");
    }

    #[test]
    fn committed_transfer_updates_one_shard_once_and_recovers_atomically() {
        let directory = persistence_dir();
        let mut module = BLEEPShardingModule::new_with_persistence_dir(
            2,
            directory.clone(),
            Arc::new(P2PNode::new("test-node".into())),
        )
        .expect("sharding module should initialize");
        let sender = "alice".to_string();
        let home_shard_id = module.shard_for_account(&sender).unwrap();
        let receiver = (0..1000)
            .map(|index| format!("bob-{index}"))
            .find(|address| module.shard_for_account(address).unwrap() == home_shard_id)
            .expect("test should find a receiver in the sender's shard");
        let transaction = Transaction {
            id: 8,
            from: sender.clone(),
            to: receiver.clone(),
            amount: 25,
        };
        for id in [80, 81] {
            module
                .assign_transaction(Transaction {
                    id,
                    from: sender.clone(),
                    to: sender.clone(),
                    amount: 1,
                })
                .unwrap();
        }
        module
            .shard_states
            .get_mut(&home_shard_id)
            .unwrap()
            .balances
            .insert(sender.clone(), 100);
        module.assign_transaction(transaction.clone()).unwrap();
        module
            .monitor_and_auto_rebalance()
            .expect("queued work should rebalance");
        let execution_shard_id = 1 - home_shard_id;
        assert_eq!(
            module.shards[&execution_shard_id]
                .lock()
                .unwrap()
                .transactions[0]
                .transaction
                .id,
            transaction.id
        );

        module
            .apply_committed_transaction(home_shard_id, &transaction)
            .expect("committed transfer should apply");
        module
            .apply_committed_transaction(home_shard_id, &transaction)
            .expect("replaying a committed transaction should be idempotent");
        let conflicting_replay = Transaction {
            amount: transaction.amount - 1,
            ..transaction.clone()
        };
        assert!(module
            .apply_committed_transaction(home_shard_id, &conflicting_replay)
            .is_err());
        let state = module.get_shard_state(home_shard_id).unwrap();
        assert_eq!(state.get_balance(&sender), 75);
        assert_eq!(state.get_balance(&receiver), 25);
        assert_eq!(module.shards[&home_shard_id].lock().unwrap().load, 2);
        assert_eq!(module.shards[&execution_shard_id].lock().unwrap().load, 0);
        drop(module);

        let recovered = BLEEPShardingModule::new_with_persistence_dir(
            2,
            directory.clone(),
            Arc::new(P2PNode::new("test-node".into())),
        )
        .expect("startup should recover committed state");
        let recovered_state = recovered.get_shard_state(home_shard_id).unwrap();
        assert_eq!(recovered_state.get_balance(&sender), 75);
        assert_eq!(recovered_state.get_balance(&receiver), 25);
        assert_eq!(recovered.shards[&home_shard_id].lock().unwrap().load, 2);
        assert_eq!(
            recovered.shards[&execution_shard_id].lock().unwrap().load,
            0
        );
        fs::remove_dir_all(directory).expect("test snapshot directory should be removed");
    }

    #[test]
    fn queue_rebalancing_preserves_logical_home_shard() {
        let directory = persistence_dir();
        let mut module = BLEEPShardingModule::new_with_persistence_dir(
            2,
            directory.clone(),
            Arc::new(P2PNode::new("test-node".into())),
        )
        .expect("sharding module should initialize");
        let mut assigned = 0;
        for id in 0..100 {
            let transaction = Transaction {
                id,
                from: format!("alice-{id}"),
                to: format!("alice-{id}"),
                amount: 1,
            };
            if BLEEPShardingModule::route_transaction(&transaction, 2)
                .is_ok_and(|shard_id| shard_id == 0)
            {
                module.assign_transaction(transaction).unwrap();
                assigned += 1;
                if assigned == 4 {
                    break;
                }
            }
        }
        assert_eq!(assigned, 4);
        module
            .monitor_and_auto_rebalance()
            .expect("queued work should rebalance");

        let source = module.shards[&0].lock().unwrap();
        let target = module.shards[&1].lock().unwrap();
        assert_eq!(source.load, 2);
        assert_eq!(target.load, 2);
        assert!(target
            .transactions
            .iter()
            .all(|entry| entry.home_shard_id == 0));
        drop(target);
        drop(source);
        fs::remove_dir_all(directory).expect("test snapshot directory should be removed");
    }

    #[test]
    fn cross_shard_transfer_is_not_assigned_as_a_local_transfer() {
        let directory = persistence_dir();
        fs::create_dir_all(&directory).expect("test snapshot directory should be created");
        let mut module = BLEEPShardingModule::new_with_persistence_dir(
            4,
            directory.clone(),
            Arc::new(P2PNode::new("test-node".into())),
        )
        .expect("sharding module should initialize");
        let sender = (0..100)
            .map(|index| format!("sender-{index}"))
            .find(|address| {
                module.shard_for_account(address).unwrap()
                    != module.shard_for_account("receiver").unwrap()
            })
            .expect("test should find accounts on separate shards");
        let result = module.assign_transaction(Transaction {
            id: 99,
            from: sender,
            to: "receiver".into(),
            amount: 1,
        });
        assert!(matches!(result, Err(BLEEPError::Other(_))));
        assert!(module.get_shard_summary().values().all(|load| *load == 0));
        fs::remove_dir_all(directory).expect("test snapshot directory should be removed");
    }
}
