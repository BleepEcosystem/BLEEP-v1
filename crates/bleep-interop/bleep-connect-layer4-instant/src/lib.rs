//! # bleep-connect-layer4-instant
//!
//! Optimistic intent-based execution layer. Users submit transfer intents;
//! competitive executors race to fill them fastest. 99.9% of transfers complete here
//! in 200ms–1000ms with economic security (executor bonds > transfer value).

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use dashmap::DashMap;
use tokio::time::sleep;
use tracing::{info, warn};

use bleep_connect_commitment_chain::CommitmentChain;
use bleep_connect_crypto::{sha256, ClassicalKeyPair};
use serde::{Deserialize, Serialize};

use bleep_connect_types::{
    constants::{
        EXECUTION_TIMEOUT, EXECUTOR_AUCTION_DURATION, INTENT_DEFAULT_EXPIRY, PROTOCOL_FEE_BPS,
        SLASH_PENALTY_BPS,
    },
    transfer_status_name, transfer_transition, BleepConnectError, BleepConnectResult,
    CommitmentType, ExecutorProfile, ExecutorTier, FailureReason, InstantIntent, StateCommitment,
    TransferStatus, UniversalAddress,
};

// ─────────────────────────────────────────────────────────────────────────────
// NULLIFIER SET (§9 duplicate suppression, §10 atomic nullifier management)
// ─────────────────────────────────────────────────────────────────────────────

/// Domain-separated settlement nullifier for an intent: exactly one
/// successful settlement can ever spend it, across any number of
/// competing relayers/executors and restarts (when backed by the
/// persistent `GlobalNullifierSet` in `bleep-interop`).
pub fn settlement_nullifier(intent_id: &[u8; 32]) -> [u8; 32] {
    let mut data = b"BLEEP-CONNECT-SETTLE-V1:".to_vec();
    data.extend_from_slice(intent_id);
    sha256(&data)
}

/// Atomic check-and-spend nullifier store. Implementations MUST make
/// `try_spend` atomic (single-winner under concurrency): the in-memory
/// implementation below uses a mutex; the production implementation in
/// `bleep-interop` wraps RocksDB `WriteBatch` with `sync=true`.
pub trait NullifierSet: Send + Sync {
    /// Returns `true` iff this call spent the nullifier (first spender).
    fn try_spend(&self, nullifier: [u8; 32]) -> bool;
    fn is_spent(&self, nullifier: &[u8; 32]) -> bool;

    /// Fallible form used by settlement and recovery. The default preserves
    /// compatibility with process-local/legacy implementations; durable
    /// implementations must override it so I/O errors are not misreported as
    /// an already-spent nullifier.
    fn try_spend_checked(&self, nullifier: [u8; 32]) -> BleepConnectResult<bool> {
        Ok(self.try_spend(nullifier))
    }

    /// Fallible form of [`NullifierSet::is_spent`]. A storage failure must be
    /// returned as an error, never converted to `false` and treated as an
    /// unused nullifier.
    fn is_spent_checked(&self, nullifier: &[u8; 32]) -> BleepConnectResult<bool> {
        Ok(self.is_spent(nullifier))
    }
}

/// Process-local nullifier set (tests, devnets, single-node deployments).
/// Production orchestrators should inject the RocksDB-backed set from
/// `bleep-interop::GlobalNullifierSet` via the builder.
#[derive(Default)]
pub struct InMemoryNullifierSet {
    spent: Mutex<HashSet<[u8; 32]>>,
}

impl InMemoryNullifierSet {
    pub fn new() -> Self {
        Self::default()
    }
}

impl NullifierSet for InMemoryNullifierSet {
    fn try_spend(&self, nullifier: [u8; 32]) -> bool {
        let mut guard = match self.spent.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(nullifier)
    }

    fn is_spent(&self, nullifier: &[u8; 32]) -> bool {
        match self.spent.lock() {
            Ok(g) => g.contains(nullifier),
            Err(poisoned) => poisoned.into_inner().contains(nullifier),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// DURABLE LAYER 4 STATE
// ─────────────────────────────────────────────────────────────────────────────

/// Opaque, atomically replaceable Layer-4 snapshot storage. The value is
/// encoded by `Layer4Instant`; implementations only provide durable bytes.
/// A single-value snapshot avoids a crash exposing only part of an intent's
/// status history, bids, or settlement metadata.
pub trait Layer4StateStore: Send + Sync {
    fn load(&self) -> BleepConnectResult<Option<Vec<u8>>>;
    fn save(&self, snapshot: &[u8]) -> BleepConnectResult<()>;
}

/// Volatile snapshot storage for explicit tests and single-process devnets.
/// Production wiring should use the orchestrator's RocksDB-backed store.
#[derive(Default)]
pub struct InMemoryLayer4StateStore {
    snapshot: Mutex<Option<Vec<u8>>>,
}

impl InMemoryLayer4StateStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Layer4StateStore for InMemoryLayer4StateStore {
    fn load(&self) -> BleepConnectResult<Option<Vec<u8>>> {
        let guard = self.snapshot.lock().map_err(|_| {
            BleepConnectError::InternalError("Layer 4 snapshot lock poisoned".into())
        })?;
        Ok(guard.clone())
    }

    fn save(&self, snapshot: &[u8]) -> BleepConnectResult<()> {
        let mut guard = self.snapshot.lock().map_err(|_| {
            BleepConnectError::InternalError("Layer 4 snapshot lock poisoned".into())
        })?;
        *guard = Some(snapshot.to_vec());
        Ok(())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// INTENT POOL
// ─────────────────────────────────────────────────────────────────────────────

/// Thread-safe in-memory store for pending intents.
///
/// Terminal records are RETAINED (settled/failed/expired/refunded) with a
/// full status history — §9 requires persistent state for recovery,
/// dispute handling and explorer queries; deleting completed intents
/// (the previous behaviour) made double-settlement attempts invisible
/// and broke post-completion intent lookups.
pub struct IntentPool {
    intents: DashMap<[u8; 32], InstantIntent>,
    statuses: DashMap<[u8; 32], TransferStatus>,
    history: DashMap<[u8; 32], Vec<TransferStatus>>,
}

impl IntentPool {
    pub fn new() -> Self {
        Self {
            intents: DashMap::new(),
            statuses: DashMap::new(),
            history: DashMap::new(),
        }
    }

    pub fn add(&self, mut intent: InstantIntent) -> BleepConnectResult<[u8; 32]> {
        let id = intent.validate_canonical_id()?;
        let ts = now();
        if intent.is_expired(ts) {
            return Err(BleepConnectError::IntentExpired(intent.expires_at));
        }
        // The serialized field is a derived cache. Keep it consistent with
        // the pool key even for callers that use IntentPool directly.
        intent.intent_id = id;
        self.intents.insert(id, intent);
        let created = TransferStatus::Created { created_at: ts };
        self.statuses.insert(id, created.clone());
        self.history.insert(id, vec![created]);
        Ok(id)
    }

    pub fn get(&self, id: &[u8; 32]) -> Option<InstantIntent> {
        self.intents.get(id).map(|e| e.value().clone())
    }

    pub fn get_status(&self, id: &[u8; 32]) -> Option<TransferStatus> {
        self.statuses.get(id).map(|e| e.value().clone())
    }

    pub fn update_status(&self, id: [u8; 32], status: TransferStatus) {
        self.statuses.insert(id, status.clone());
        self.history.entry(id).or_default().push(status);
    }

    /// Full ordered status history for an intent (empty if unknown).
    pub fn get_status_history(&self, id: &[u8; 32]) -> Vec<TransferStatus> {
        self.history
            .get(id)
            .map(|e| e.value().clone())
            .unwrap_or_default()
    }

    /// Atomically transition `id` to `to` iff the current status name is
    /// one of `allowed_from`. Single-winner under concurrency: the
    /// DashMap `RefMut` holds the shard lock across check-and-set, so
    /// exactly one competing caller can win a given transition. The
    /// transition is appended to the status history. Returns `true`
    /// iff this call performed the transition.
    pub fn transition_if(&self, id: &[u8; 32], allowed_from: &[&str], to: TransferStatus) -> bool {
        let Some(mut entry) = self.statuses.get_mut(id) else {
            return false;
        };
        if !allowed_from.contains(&transfer_status_name(&entry)) {
            return false;
        }
        *entry = to.clone();
        // Keep the status shard locked through the history append so another
        // transition cannot interleave between the two writes.
        self.history.entry(*id).or_default().push(to);
        true
    }

    pub fn remove(&self, id: &[u8; 32]) -> Option<InstantIntent> {
        self.intents.remove(id).map(|(_, v)| v)
    }

    /// Return all intents whose auction window has ended (created > 15s ago).
    pub fn expired_auctions(&self) -> Vec<[u8; 32]> {
        let ts = now();
        self.intents
            .iter()
            .filter(|e| {
                let _intent = e.value();
                matches!(
                    self.statuses.get(e.key()).map(|s| s.value().clone()),
                    Some(TransferStatus::AuctionOpen { opened_at, .. })
                    if ts >= opened_at + EXECUTOR_AUCTION_DURATION.as_secs()
                )
            })
            .map(|e| *e.key())
            .collect()
    }

    pub fn all_pending_ids(&self) -> Vec<[u8; 32]> {
        self.intents.iter().map(|e| *e.key()).collect()
    }
}

impl Default for IntentPool {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// EXECUTOR BID
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutorBid {
    pub intent_id: [u8; 32],
    pub executor_address: UniversalAddress,
    pub executor_tier: ExecutorTier,
    pub bid_reward_bps: u16, // Lower = more competitive
    pub estimated_time_ms: u64,
    pub placed_at: u64,
    pub signature: Vec<u8>,
}

// ─────────────────────────────────────────────────────────────────────────────
// EXECUTOR REGISTRY
// ─────────────────────────────────────────────────────────────────────────────

pub struct ExecutorRegistry {
    profiles: DashMap<String, ExecutorProfile>,
    bonds: DashMap<String, u128>, // executor key → bonded amount
    /// Registered SPHINCS+ public keys per executor, used to verify
    /// execution-proof signatures (§10 secure signing). Executors must
    /// register their key (`register_key`) before submitting proofs in
    /// strict mode.
    signing_keys: DashMap<String, Vec<u8>>,
}

impl ExecutorRegistry {
    pub fn new() -> Self {
        Self {
            profiles: DashMap::new(),
            bonds: DashMap::new(),
            signing_keys: DashMap::new(),
        }
    }

    pub fn register(&self, profile: ExecutorProfile) {
        let key = profile.address.to_string();
        self.profiles.insert(key, profile);
    }

    pub fn get_profile(&self, address: &UniversalAddress) -> Option<ExecutorProfile> {
        self.profiles
            .get(&address.to_string())
            .map(|e| e.value().clone())
    }

    /// Register (or replace) an executor's signing public key, used to
    /// verify execution-proof signatures. Keyed by `address.to_string()`,
    /// matching `register`/`get_profile`.
    pub fn register_key(&self, address: &UniversalAddress, public_key: Vec<u8>) {
        self.signing_keys.insert(address.to_string(), public_key);
    }

    /// Registered signing key for an executor, if any.
    pub fn get_key(&self, address: &UniversalAddress) -> Option<Vec<u8>> {
        self.signing_keys
            .get(&address.to_string())
            .map(|e| e.value().clone())
    }

    pub fn lock_bond(&self, executor: &str, amount: u128) -> BleepConnectResult<()> {
        let mut entry = self.bonds.entry(executor.to_string()).or_insert(0);
        *entry = entry
            .checked_add(amount)
            .ok_or(BleepConnectError::AmountOverflow)?;
        Ok(())
    }

    pub fn release_bond(&self, executor: &str, amount: u128) {
        if let Some(mut entry) = self.bonds.get_mut(executor) {
            *entry = entry.saturating_sub(amount);
        }
    }

    pub fn slash_bond(&self, executor: &str, transfer_amount: u128) -> u128 {
        let slash = transfer_amount.saturating_mul(SLASH_PENALTY_BPS as u128) / 10_000;
        self.release_bond(executor, slash);
        slash
    }

    pub fn record_success(&self, executor_addr: &UniversalAddress, volume: u128, time_ms: u64) {
        if let Some(mut p) = self.profiles.get_mut(&executor_addr.to_string()) {
            p.total_executions += 1;
            p.successful_executions += 1;
            p.total_volume += volume;
            // Exponential moving average of execution time
            p.average_execution_time_ms = (p.average_execution_time_ms * 9 + time_ms) / 10;
            p.last_execution_at = now();
        }
    }

    pub fn record_failure(&self, executor_addr: &UniversalAddress) {
        if let Some(mut p) = self.profiles.get_mut(&executor_addr.to_string()) {
            p.total_executions += 1;
            p.failed_executions += 1;
            p.last_execution_at = now();
        }
    }

    /// Check if executor is eligible to bid on a transfer of given value.
    pub fn can_execute(&self, executor_addr: &UniversalAddress, transfer_value: u128) -> bool {
        match self.get_profile(executor_addr) {
            Some(p) => {
                p.available_liquidity >= transfer_value
                    && transfer_value <= p.tier.max_transfer_value()
                    && p.failure_rate_bps() <= p.tier.max_failure_rate_bps()
            }
            None => false,
        }
    }
}

impl Default for ExecutorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// AUCTION ENGINE
// ─────────────────────────────────────────────────────────────────────────────

pub struct AuctionEngine {
    bids: DashMap<[u8; 32], Vec<ExecutorBid>>, // intent_id → bids
}

impl AuctionEngine {
    pub fn new() -> Self {
        Self {
            bids: DashMap::new(),
        }
    }

    pub fn place_bid(&self, bid: ExecutorBid) -> BleepConnectResult<()> {
        self.bids.entry(bid.intent_id).or_default().push(bid);
        Ok(())
    }

    /// Select the best bid: lowest reward bps, then fastest estimated time.
    pub fn select_winner(&self, intent_id: &[u8; 32]) -> Option<ExecutorBid> {
        let bids = self.bids.get(intent_id)?;
        bids.iter()
            .min_by(|a, b| {
                a.bid_reward_bps
                    .cmp(&b.bid_reward_bps)
                    .then(a.estimated_time_ms.cmp(&b.estimated_time_ms))
            })
            .cloned()
    }

    pub fn clear(&self, intent_id: &[u8; 32]) {
        self.bids.remove(intent_id);
    }
}

impl Default for AuctionEngine {
    fn default() -> Self {
        Self::new()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// EXECUTION PROOF
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionProof {
    pub intent_id: [u8; 32],
    pub executor: UniversalAddress,
    pub dest_tx_hash: String,
    pub dest_amount_delivered: u128,
    pub completed_at: u64,
    pub execution_time_ms: u64,
    pub executor_signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEscrow {
    pub amount: u128,
    pub recipient: String,
}

/// Verifies a finalized source-chain escrow against the complete transfer intent.
#[async_trait]
pub trait EscrowVerifier: Send + Sync {
    async fn verify_escrow(&self, intent: &InstantIntent) -> Result<VerifiedEscrow, String>;
}

impl ExecutionProof {
    pub fn verify_signature(&self, executor_pk: &[u8]) -> bool {
        let mut data = self.intent_id.to_vec();
        data.extend_from_slice(self.dest_tx_hash.as_bytes());
        data.extend_from_slice(&self.dest_amount_delivered.to_be_bytes());
        ClassicalKeyPair::verify(executor_pk, &sha256(&data), &self.executor_signature)
            .unwrap_or(false)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// LAYER 4: MAIN COORDINATOR
// ─────────────────────────────────────────────────────────────────────────────

const LAYER4_SNAPSHOT_VERSION: u32 = 1;
const LAYER4_SNAPSHOT_MAX_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
struct Layer4Snapshot {
    version: u32,
    intents: Vec<([u8; 32], InstantIntent)>,
    statuses: Vec<([u8; 32], TransferStatus)>,
    history: Vec<([u8; 32], Vec<TransferStatus>)>,
    execution_starts: Vec<([u8; 32], u64)>,
    bids: Vec<([u8; 32], Vec<ExecutorBid>)>,
    pending_settlements: Vec<([u8; 32], ExecutionProof)>,
    profiles: Vec<ExecutorProfile>,
    bonds: Vec<(String, u128)>,
    signing_keys: Vec<(String, Vec<u8>)>,
}

struct Layer4MutationGuard<'a> {
    engine: &'a Layer4Instant,
    previous: Option<Layer4Snapshot>,
    committed: bool,
    _lock: std::sync::MutexGuard<'a, ()>,
}

impl Drop for Layer4MutationGuard<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        // If a store write failed after reaching disk, prefer the durable
        // snapshot. If no snapshot exists (or it cannot be read), restore the
        // pre-mutation in-memory state; startup will still reject any bad
        // durable bytes rather than silently accepting them.
        let reloaded = self
            .engine
            .state_store
            .as_ref()
            .and_then(|store| store.load().ok().flatten())
            .and_then(|bytes| Layer4Instant::decode_snapshot(&bytes).ok())
            .and_then(|snapshot| self.engine.restore_snapshot(snapshot).ok())
            .is_some();
        if !reloaded {
            if let Some(previous) = self.previous.take() {
                let _ = self.engine.restore_snapshot(previous);
            }
        }
    }
}

pub struct Layer4Instant {
    intent_pool: Arc<IntentPool>,
    executor_registry: Arc<ExecutorRegistry>,
    auction_engine: Arc<AuctionEngine>,
    commitment_chain: Arc<CommitmentChain>,
    escrow_verifier: Option<Arc<dyn EscrowVerifier>>,
    // Tracks start time of each execution for timeout enforcement
    execution_starts: Arc<DashMap<[u8; 32], u64>>,
    /// A proof whose destination execution completed but whose settlement
    /// snapshot/nullifier transition was interrupted. Retained durably so
    /// recovery never mistakes it for a new execution attempt.
    pending_settlements: Arc<DashMap<[u8; 32], ExecutionProof>>,
    /// Optional atomic snapshot store. `None` preserves the legacy volatile
    /// constructor; the orchestrator always supplies its persistent store.
    state_store: Option<Arc<dyn Layer4StateStore>>,
    /// Serializes snapshot-producing mutations. Status-shard locks remain
    /// the per-intent compare-and-set mechanism inside this outer lock.
    mutation_lock: Mutex<()>,
    /// Atomic settlement nullifiers (§9/§10). Defaults to the in-memory
    /// set; production injects the RocksDB-backed set.
    nullifiers: Arc<dyn NullifierSet>,
    /// When true, execution proofs are accepted only from executors with
    /// a registered signing key and a valid signature. Defaults to
    /// `false` for direct legacy construction; the orchestrator enables
    /// it. (Proofs from executors WITH a registered key are always
    /// signature-checked regardless of this flag.)
    require_execution_signatures: std::sync::atomic::AtomicBool,
}

impl Layer4Instant {
    pub fn new(commitment_chain: Arc<CommitmentChain>) -> Self {
        Self::new_with_escrow_verifier(commitment_chain, None)
    }

    pub fn new_with_escrow_verifier(
        commitment_chain: Arc<CommitmentChain>,
        escrow_verifier: Option<Arc<dyn EscrowVerifier>>,
    ) -> Self {
        Self::new_with_verifier_and_nullifiers(commitment_chain, escrow_verifier, None)
    }

    /// Full constructor with an injectable nullifier set.
    pub fn new_with_verifier_and_nullifiers(
        commitment_chain: Arc<CommitmentChain>,
        escrow_verifier: Option<Arc<dyn EscrowVerifier>>,
        nullifiers: Option<Arc<dyn NullifierSet>>,
    ) -> Self {
        Self {
            intent_pool: Arc::new(IntentPool::new()),
            executor_registry: Arc::new(ExecutorRegistry::new()),
            auction_engine: Arc::new(AuctionEngine::new()),
            commitment_chain,
            escrow_verifier,
            execution_starts: Arc::new(DashMap::new()),
            pending_settlements: Arc::new(DashMap::new()),
            state_store: None,
            mutation_lock: Mutex::new(()),
            nullifiers: nullifiers.unwrap_or_else(|| Arc::new(InMemoryNullifierSet::new())),
            require_execution_signatures: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Construct with durable Layer-4 state. A missing snapshot is an empty
    /// new engine; malformed or inconsistent snapshots abort construction.
    /// The caller can then set strict signature policy and invoke
    /// `recover_pending_settlements` after executor keys are available.
    pub fn new_with_verifier_nullifiers_and_store(
        commitment_chain: Arc<CommitmentChain>,
        escrow_verifier: Option<Arc<dyn EscrowVerifier>>,
        nullifiers: Option<Arc<dyn NullifierSet>>,
        state_store: Arc<dyn Layer4StateStore>,
    ) -> BleepConnectResult<Self> {
        let mut engine =
            Self::new_with_verifier_and_nullifiers(commitment_chain, escrow_verifier, nullifiers);
        engine.state_store = Some(state_store);
        engine.load_persisted()?;
        Ok(engine)
    }

    fn snapshot(&self) -> Layer4Snapshot {
        Layer4Snapshot {
            version: LAYER4_SNAPSHOT_VERSION,
            intents: self
                .intent_pool
                .intents
                .iter()
                .map(|entry| (*entry.key(), entry.value().clone()))
                .collect(),
            statuses: self
                .intent_pool
                .statuses
                .iter()
                .map(|entry| (*entry.key(), entry.value().clone()))
                .collect(),
            history: self
                .intent_pool
                .history
                .iter()
                .map(|entry| (*entry.key(), entry.value().clone()))
                .collect(),
            execution_starts: self
                .execution_starts
                .iter()
                .map(|entry| (*entry.key(), *entry.value()))
                .collect(),
            bids: self
                .auction_engine
                .bids
                .iter()
                .map(|entry| (*entry.key(), entry.value().clone()))
                .collect(),
            pending_settlements: self
                .pending_settlements
                .iter()
                .map(|entry| (*entry.key(), entry.value().clone()))
                .collect(),
            profiles: self
                .executor_registry
                .profiles
                .iter()
                .map(|entry| entry.value().clone())
                .collect(),
            bonds: self
                .executor_registry
                .bonds
                .iter()
                .map(|entry| (entry.key().clone(), *entry.value()))
                .collect(),
            signing_keys: self
                .executor_registry
                .signing_keys
                .iter()
                .map(|entry| (entry.key().clone(), entry.value().clone()))
                .collect(),
        }
    }

    fn encode_snapshot(snapshot: &Layer4Snapshot) -> BleepConnectResult<Vec<u8>> {
        use bincode::Options as _;
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(LAYER4_SNAPSHOT_MAX_BYTES as u64)
            .serialize(snapshot)
            .map_err(|error| {
                BleepConnectError::InternalError(format!(
                    "could not encode Layer 4 snapshot: {error}"
                ))
            })
    }

    fn decode_snapshot(bytes: &[u8]) -> BleepConnectResult<Layer4Snapshot> {
        use bincode::Options as _;
        if bytes.len() > LAYER4_SNAPSHOT_MAX_BYTES {
            return Err(BleepConnectError::InternalError(
                "Layer 4 snapshot exceeds size limit".into(),
            ));
        }
        let snapshot: Layer4Snapshot = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(LAYER4_SNAPSHOT_MAX_BYTES as u64)
            .deserialize(bytes)
            .map_err(|error| {
                BleepConnectError::InternalError(format!(
                    "could not decode Layer 4 snapshot: {error}"
                ))
            })?;
        Self::validate_snapshot(&snapshot)?;
        Ok(snapshot)
    }

    fn validate_snapshot(snapshot: &Layer4Snapshot) -> BleepConnectResult<()> {
        let invalid = |message: String| {
            BleepConnectError::InternalError(format!("invalid Layer 4 snapshot: {message}"))
        };
        if snapshot.version != LAYER4_SNAPSHOT_VERSION {
            return Err(invalid(format!("unsupported version {}", snapshot.version)));
        }
        let mut intent_ids = HashSet::new();
        for (id, intent) in &snapshot.intents {
            if !intent_ids.insert(*id) {
                return Err(invalid(format!("duplicate intent {}", hex::encode(id))));
            }
            if intent.calculate_id() != *id || intent.intent_id != *id {
                return Err(invalid(format!(
                    "intent {} does not match its canonical ID and derived cache",
                    hex::encode(id)
                )));
            }
        }
        let mut status_ids = HashSet::new();
        for (id, _) in &snapshot.statuses {
            if !intent_ids.contains(id) || !status_ids.insert(*id) {
                return Err(invalid("status key is unknown or duplicate".into()));
            }
        }
        if status_ids.len() != intent_ids.len() {
            return Err(invalid("every intent must have one status".into()));
        }
        let mut history_ids = HashSet::new();
        for (id, history) in &snapshot.history {
            if !intent_ids.contains(id) || !history_ids.insert(*id) {
                return Err(invalid("history key is unknown or duplicate".into()));
            }
            if history.is_empty() || !matches!(history[0], TransferStatus::Created { .. }) {
                return Err(invalid("history must start at Created".into()));
            }
            for pair in history.windows(2) {
                // A bid updates AuctionOpen's count in place; all other
                // transitions must follow the protocol state machine.
                if matches!(pair[0], TransferStatus::AuctionOpen { .. })
                    && matches!(pair[1], TransferStatus::AuctionOpen { .. })
                {
                    continue;
                }
                transfer_transition(&pair[0], &pair[1])
                    .map_err(|error| invalid(format!("illegal history transition: {error}")))?;
            }
        }
        if history_ids.len() != intent_ids.len() {
            return Err(invalid("every intent must have a history".into()));
        }
        for (id, status) in &snapshot.statuses {
            let history = snapshot
                .history
                .iter()
                .find(|(history_id, _)| history_id == id)
                .map(|(_, history)| history)
                .ok_or_else(|| invalid("status has no history".into()))?;
            if history.last() != Some(status) {
                return Err(invalid("current status differs from history tip".into()));
            }
            match status {
                TransferStatus::ExecutionStarted { started_at, .. } => {
                    let start = snapshot
                        .execution_starts
                        .iter()
                        .find(|(start_id, _)| start_id == id)
                        .map(|(_, start)| *start);
                    if start != Some(*started_at) {
                        return Err(invalid(
                            "execution timeout anchor is missing or wrong".into(),
                        ));
                    }
                }
                _ => {
                    if snapshot
                        .execution_starts
                        .iter()
                        .any(|(start_id, _)| start_id == id)
                    {
                        return Err(invalid(
                            "timeout anchor remains after execution left Started".into(),
                        ));
                    }
                }
            }
        }
        let mut start_ids = HashSet::new();
        for (id, _) in &snapshot.execution_starts {
            if !intent_ids.contains(id) || !start_ids.insert(*id) {
                return Err(invalid(
                    "timeout anchor references an unknown or duplicate intent".into(),
                ));
            }
        }
        let mut bid_ids = HashSet::new();
        for (id, bids) in &snapshot.bids {
            if !bid_ids.insert(*id) || !intent_ids.contains(id) {
                return Err(invalid("bid key is unknown or duplicate".into()));
            }
            if !matches!(
                snapshot
                    .statuses
                    .iter()
                    .find(|(status_id, _)| status_id == id)
                    .map(|(_, status)| status),
                Some(TransferStatus::AuctionOpen { .. })
            ) || bids.iter().any(|bid| bid.intent_id != *id)
            {
                return Err(invalid("bids do not belong to an open intent".into()));
            }
            let count = snapshot
                .statuses
                .iter()
                .find(|(status_id, _)| status_id == id)
                .and_then(|(_, status)| match status {
                    TransferStatus::AuctionOpen { bids_received, .. } => Some(*bids_received),
                    _ => None,
                })
                .unwrap_or(0);
            if count as usize != bids.len() {
                return Err(invalid(
                    "auction bid count does not match stored bids".into(),
                ));
            }
        }
        for (id, status) in &snapshot.statuses {
            if let TransferStatus::AuctionOpen { bids_received, .. } = status {
                let stored = snapshot
                    .bids
                    .iter()
                    .find(|(bid_id, _)| bid_id == id)
                    .map(|(_, bids)| bids.len())
                    .unwrap_or(0);
                if *bids_received as usize != stored {
                    return Err(invalid("open auction has inconsistent bid count".into()));
                }
            }
        }
        let mut pending_ids = HashSet::new();
        for (id, proof) in &snapshot.pending_settlements {
            let intent = snapshot
                .intents
                .iter()
                .find(|(intent_id, _)| intent_id == id)
                .map(|(_, intent)| intent);
            let status_matches = matches!(
                snapshot
                    .statuses
                    .iter()
                    .find(|(status_id, _)| status_id == id)
                    .map(|(_, status)| status),
                Some(TransferStatus::ExecutionCompleted {
                    executor,
                    dest_tx,
                    completed_at,
                }) if executor == &proof.executor
                    && dest_tx == &proof.dest_tx_hash
                    && completed_at == &proof.completed_at
            );
            if !pending_ids.insert(*id)
                || intent.is_none()
                || proof.intent_id != *id
                || proof.dest_tx_hash.trim().is_empty()
                || !status_matches
                || intent.is_some_and(|intent| proof.dest_amount_delivered < intent.min_dest_amount)
            {
                return Err(invalid("pending settlement is inconsistent".into()));
            }
        }
        // ExecutionCompleted is the durable journal entry for the optimistic
        // settlement path. It must always have its pending proof; otherwise a
        // reload could strand an intent without any recovery action.
        for (id, status) in &snapshot.statuses {
            if matches!(status, TransferStatus::ExecutionCompleted { .. })
                && !pending_ids.contains(id)
            {
                return Err(invalid(
                    "completed intent has no pending settlement proof".into(),
                ));
            }
        }
        let mut bond_ids = HashSet::new();
        for (executor, _) in &snapshot.bonds {
            if !bond_ids.insert(executor) {
                return Err(invalid("duplicate executor bond".into()));
            }
        }
        let mut key_ids = HashSet::new();
        for (executor, key) in &snapshot.signing_keys {
            if !key_ids.insert(executor) || key.is_empty() {
                return Err(invalid("duplicate or empty executor signing key".into()));
            }
        }
        let mut profile_ids = HashSet::new();
        for profile in &snapshot.profiles {
            if !profile_ids.insert(profile.address.to_string()) {
                return Err(invalid("duplicate executor profile".into()));
            }
        }
        Ok(())
    }

    fn restore_snapshot(&self, snapshot: Layer4Snapshot) -> BleepConnectResult<()> {
        Self::validate_snapshot(&snapshot)?;
        self.intent_pool.intents.clear();
        self.intent_pool.statuses.clear();
        self.intent_pool.history.clear();
        self.execution_starts.clear();
        self.auction_engine.bids.clear();
        self.pending_settlements.clear();
        self.executor_registry.profiles.clear();
        self.executor_registry.bonds.clear();
        self.executor_registry.signing_keys.clear();
        for (id, intent) in snapshot.intents {
            self.intent_pool.intents.insert(id, intent);
        }
        for (id, status) in snapshot.statuses {
            self.intent_pool.statuses.insert(id, status);
        }
        for (id, history) in snapshot.history {
            self.intent_pool.history.insert(id, history);
        }
        for (id, start) in snapshot.execution_starts {
            self.execution_starts.insert(id, start);
        }
        for (id, bids) in snapshot.bids {
            self.auction_engine.bids.insert(id, bids);
        }
        for (id, proof) in snapshot.pending_settlements {
            self.pending_settlements.insert(id, proof);
        }
        for profile in snapshot.profiles {
            self.executor_registry
                .profiles
                .insert(profile.address.to_string(), profile);
        }
        for (executor, bond) in snapshot.bonds {
            self.executor_registry.bonds.insert(executor, bond);
        }
        for (executor, key) in snapshot.signing_keys {
            self.executor_registry.signing_keys.insert(executor, key);
        }
        Ok(())
    }

    /// Reload and validate the durable snapshot. This is public so startup
    /// code can explicitly choose when strict proof policy is enabled.
    pub fn load_persisted(&self) -> BleepConnectResult<()> {
        let Some(store) = self.state_store.as_ref() else {
            return Ok(());
        };
        let Some(bytes) = store.load()? else {
            return Ok(());
        };
        let snapshot = Self::decode_snapshot(&bytes)?;
        self.restore_snapshot(snapshot)
    }

    fn persist_snapshot(&self) -> BleepConnectResult<()> {
        let Some(store) = self.state_store.as_ref() else {
            return Ok(());
        };
        let bytes = Self::encode_snapshot(&self.snapshot())?;
        store.save(&bytes)
    }

    fn begin_mutation(&self) -> BleepConnectResult<Layer4MutationGuard<'_>> {
        let lock = self.mutation_lock.lock().map_err(|_| {
            BleepConnectError::InternalError("Layer 4 mutation lock poisoned".into())
        })?;
        let previous = self.snapshot();
        Ok(Layer4MutationGuard {
            engine: self,
            previous: Some(previous),
            committed: false,
            _lock: lock,
        })
    }

    /// Persist the candidate snapshot before acknowledging the mutation. On
    /// error the guard's Drop restores/reloads the prior state.
    fn commit_mutation(mut guard: Layer4MutationGuard<'_>) -> BleepConnectResult<()> {
        guard.engine.persist_snapshot()?;
        guard.committed = true;
        Ok(())
    }

    /// Enable/disable strict execution-proof signature enforcement.
    pub fn set_require_execution_signatures(&self, required: bool) {
        self.require_execution_signatures
            .store(required, std::sync::atomic::Ordering::SeqCst);
    }

    /// Register an executor's SPHINCS+ public key for proof verification.
    pub fn register_executor_key(
        &self,
        address: &UniversalAddress,
        public_key: Vec<u8>,
    ) -> BleepConnectResult<()> {
        let mutation = self.begin_mutation()?;
        self.executor_registry.register_key(address, public_key);
        Self::commit_mutation(mutation)
    }

    /// Register an executor profile and its signing key as one durable
    /// transition. Callers must not observe a profile without the key (or a
    /// key without the profile) after a failed persistence write.
    pub fn register_executor_with_key(
        &self,
        profile: ExecutorProfile,
        public_key: Vec<u8>,
    ) -> BleepConnectResult<()> {
        if public_key.is_empty() {
            return Err(BleepConnectError::InvalidAddress(
                "executor signing public key must not be empty".into(),
            ));
        }
        let address = profile.address.clone();
        let mutation = self.begin_mutation()?;
        self.executor_registry.register(profile);
        self.executor_registry.register_key(&address, public_key);
        Self::commit_mutation(mutation)
    }

    /// Full status transition history for an intent (§9 checkpoints).
    pub fn get_status_history(&self, id: &[u8; 32]) -> Vec<TransferStatus> {
        self.intent_pool.get_status_history(id)
    }

    /// Submit a new cross-chain intent. Returns the 32-byte transfer ID.
    pub async fn submit_intent(&self, mut intent: InstantIntent) -> BleepConnectResult<[u8; 32]> {
        // Admission is fail-closed for every declared chain without a real
        // verifier. This check happens before escrow verification or any
        // state/commitment write.
        intent.source_chain.ensure_supported()?;
        intent.dest_chain.ensure_supported()?;

        // Set expiry if not set
        if intent.expires_at == 0 {
            intent.expires_at = now() + INTENT_DEFAULT_EXPIRY.as_secs();
        }
        let submitted_at = now();
        if intent.is_expired(submitted_at) {
            return Err(BleepConnectError::IntentExpired(intent.expires_at));
        }
        let intent_id = intent.validate_canonical_id()?;
        // Populate the derived cache before escrow verification and before
        // the intent becomes visible to RPC/executor clients. A caller that
        // supplied a non-zero stale ID is rejected above rather than having
        // its transfer silently re-identified.
        intent.intent_id = intent_id;
        if self.intent_pool.get(&intent_id).is_some() {
            return Err(BleepConnectError::ReplayDetected(format!(
                "intent {} already submitted",
                hex::encode(intent_id)
            )));
        }

        if intent.escrow_tx_hash.trim().is_empty() || intent.escrow_proof.is_empty() {
            return Err(BleepConnectError::InternalError(
                "Missing escrow transaction hash or proof".into(),
            ));
        }

        let verifier = self.escrow_verifier.as_ref().ok_or_else(|| {
            BleepConnectError::InternalError("Escrow verification is not configured".into())
        })?;
        let escrow = verifier.verify_escrow(&intent).await.map_err(|e| {
            BleepConnectError::InternalError(format!("Escrow verification failed: {e}"))
        })?;
        if escrow.amount < intent.source_amount || escrow.recipient != intent.recipient.address {
            return Err(BleepConnectError::InternalError(
                "Escrow does not cover the intent amount or recipient".into(),
            ));
        }

        let mutation = self.begin_mutation()?;
        // Recheck after the async escrow verification and after acquiring the
        // mutation lock, so concurrent submissions cannot both pass admission.
        if self.intent_pool.get(&intent_id).is_some() {
            return Err(BleepConnectError::ReplayDetected(format!(
                "intent {} already submitted",
                hex::encode(intent_id)
            )));
        }
        let id = self.intent_pool.add(intent.clone())?;

        // Transition to EscrowLocked
        self.intent_pool.update_status(
            id,
            TransferStatus::EscrowLocked {
                escrow_tx: intent.escrow_tx_hash.clone(),
                locked_at: now(),
            },
        );

        // Open auction
        self.intent_pool.update_status(
            id,
            TransferStatus::AuctionOpen {
                opened_at: now(),
                bids_received: 0,
            },
        );
        Self::commit_mutation(mutation)?;

        info!("Intent {} submitted, auction open", hex::encode(id));

        // Anchor to commitment chain
        let commitment = StateCommitment {
            commitment_id: sha256(&[&b"L4-INTENT"[..], &id].concat()),
            commitment_type: CommitmentType::InstantTransfer,
            data_hash: sha256(&id),
            layer: 4,
            created_at: now(),
        };
        self.commitment_chain.submit_commitment(commitment).await?;

        Ok(id)
    }

    /// An executor places a bid on an open intent.
    pub fn place_bid(&self, bid: ExecutorBid) -> BleepConnectResult<()> {
        let mutation = self.begin_mutation()?;
        let intent = self
            .intent_pool
            .get(&bid.intent_id)
            .ok_or_else(|| BleepConnectError::InternalError("Intent not found".into()))?;
        if intent.calculate_id() != bid.intent_id || intent.intent_id != bid.intent_id {
            return Err(BleepConnectError::InternalError(
                "bid intent does not match its canonical ID".into(),
            ));
        }
        if intent.is_expired(now()) {
            return Err(BleepConnectError::IntentExpired(intent.expires_at));
        }
        if bid.bid_reward_bps > intent.max_solver_reward_bps {
            return Err(BleepConnectError::InternalError(
                "Bid reward exceeds user maximum".into(),
            ));
        }
        if !self
            .executor_registry
            .can_execute(&bid.executor_address, intent.source_amount)
        {
            return Err(BleepConnectError::ExecutorNotQualified(
                "Insufficient liquidity or tier for this transfer".into(),
            ));
        }

        // Hold the status shard lock across both the bid insertion and the
        // status/count update. close_auction takes the same lock for its
        // compare-and-set, so a bid cannot be inserted after closure and then
        // accidentally reopen the auction.
        let mut status = self
            .intent_pool
            .statuses
            .get_mut(&bid.intent_id)
            .ok_or_else(|| {
                BleepConnectError::InternalError("Intent has no recorded status".into())
            })?;
        let (opened_at, bids_received) = match &*status {
            TransferStatus::AuctionOpen {
                opened_at,
                bids_received,
            } => (*opened_at, *bids_received),
            other => {
                return Err(BleepConnectError::InvalidStateTransition {
                    from: transfer_status_name(other).to_string(),
                    to: "auction_open".to_string(),
                })
            }
        };
        self.auction_engine.place_bid(bid)?;
        let next = TransferStatus::AuctionOpen {
            opened_at,
            bids_received: bids_received.saturating_add(1),
        };
        *status = next.clone();
        self.intent_pool
            .history
            .entry(intent.calculate_id())
            .or_default()
            .push(next);
        drop(status);
        Self::commit_mutation(mutation)?;
        Ok(())
    }

    /// Close the auction for an intent and commit to the winning executor.
    pub async fn close_auction(&self, intent_id: [u8; 32]) -> BleepConnectResult<()> {
        let mutation = self.begin_mutation()?;
        let intent = self
            .intent_pool
            .get(&intent_id)
            .ok_or_else(|| BleepConnectError::InternalError("Intent not found".into()))?;
        if intent.calculate_id() != intent_id || intent.intent_id != intent_id {
            return Err(BleepConnectError::InternalError(
                "auction intent does not match its canonical ID".into(),
            ));
        }
        let invalid = |status: Option<TransferStatus>| {
            let from = status
                .as_ref()
                .map(transfer_status_name)
                .unwrap_or("unknown");
            BleepConnectError::InvalidStateTransition {
                from: from.to_string(),
                to: "execution_started".to_string(),
            }
        };

        // Bid insertion and winner selection use this same shard lock. Once
        // this guard is held, no new bid can change the selected winner or be
        // cleared by this closure.
        let mut status = self
            .intent_pool
            .statuses
            .get_mut(&intent_id)
            .ok_or_else(|| invalid(None))?;
        if !matches!(&*status, TransferStatus::AuctionOpen { .. }) {
            return Err(invalid(Some((*status).clone())));
        }
        let winner = self
            .auction_engine
            .select_winner(&intent_id)
            .ok_or_else(|| {
                warn!(
                    "No bids for intent {}, marking failed",
                    hex::encode(intent_id)
                );
                BleepConnectError::InternalError("No bids received in auction window".into())
            })?;

        let bond = intent.calculate_min_executor_bond(winner.executor_tier);
        self.executor_registry
            .lock_bond(&winner.executor_address.to_string(), bond)?;

        let accepted_at = now();
        // Publish the start timestamp before the status becomes visible as
        // ExecutionStarted; proof submission therefore cannot observe a
        // started status without its timeout anchor.
        self.execution_starts.insert(intent_id, accepted_at);
        let accepted = TransferStatus::BidAccepted {
            executor: winner.executor_address.clone(),
            bond_tx: format!(
                "local-bond:{}:{}",
                winner.executor_address,
                hex::encode(intent_id)
            ),
            accepted_at,
        };
        *status = accepted.clone();
        self.intent_pool
            .history
            .entry(intent_id)
            .or_default()
            .push(accepted);
        let started = TransferStatus::ExecutionStarted {
            executor: winner.executor_address.clone(),
            started_at: accepted_at,
        };
        *status = started.clone();
        self.intent_pool
            .history
            .entry(intent_id)
            .or_default()
            .push(started);
        self.auction_engine.clear(&intent_id);
        drop(status);
        Self::commit_mutation(mutation)?;
        info!(
            "Auction closed for {}; winner: {}",
            hex::encode(intent_id),
            winner.executor_address
        );
        Ok(())
    }

    /// Finish a durable `ExecutionCompleted` record after its nullifier has
    /// been spent (or is confirmed spent by recovery). The caller holds the
    /// outer mutation guard and must commit the resulting snapshot.
    fn settle_pending_locked(
        &self,
        intent_id: [u8; 32],
        proof: &ExecutionProof,
        settled_at: u64,
    ) -> BleepConnectResult<()> {
        let intent = self
            .intent_pool
            .get(&intent_id)
            .ok_or_else(|| BleepConnectError::InternalError("Intent not found".into()))?;
        if intent.calculate_id() != intent_id || intent.intent_id != intent_id {
            return Err(BleepConnectError::InternalError(
                "settlement intent does not match its canonical ID".into(),
            ));
        }
        let mut status = self
            .intent_pool
            .statuses
            .get_mut(&intent_id)
            .ok_or_else(|| BleepConnectError::InternalError("Intent has no status".into()))?;
        match &*status {
            TransferStatus::ExecutionCompleted {
                executor,
                dest_tx,
                completed_at,
            } if executor == &proof.executor
                && dest_tx == &proof.dest_tx_hash
                && completed_at == &proof.completed_at => {}
            _ => {
                return Err(BleepConnectError::InvalidStateTransition {
                    from: transfer_status_name(&*status).to_string(),
                    to: "settled".into(),
                })
            }
        }
        let settled = TransferStatus::Settled {
            executor: proof.executor.clone(),
            settlement_tx: proof.dest_tx_hash.clone(),
            settled_at,
        };
        *status = settled.clone();
        self.intent_pool
            .history
            .entry(intent_id)
            .or_default()
            .push(settled);
        drop(status);
        self.pending_settlements.remove(&intent_id);
        self.execution_starts.remove(&intent_id);

        let bond = intent.calculate_min_executor_bond(
            self.executor_registry
                .get_profile(&proof.executor)
                .map(|profile| profile.tier)
                .unwrap_or(ExecutorTier::Standard),
        );
        self.executor_registry
            .release_bond(&proof.executor.to_string(), bond);
        self.executor_registry.record_success(
            &proof.executor,
            intent.source_amount,
            proof.execution_time_ms,
        );
        Ok(())
    }

    async fn anchor_execution(
        &self,
        intent_id: [u8; 32],
        proof: &ExecutionProof,
        created_at: u64,
    ) -> BleepConnectResult<()> {
        let data = [&intent_id[..], proof.dest_tx_hash.as_bytes()].concat();
        let commitment = StateCommitment {
            commitment_id: sha256(&[&b"L4-EXEC"[..], &intent_id].concat()),
            commitment_type: CommitmentType::InstantTransfer,
            data_hash: sha256(&data),
            layer: 4,
            created_at,
        };
        self.commitment_chain.submit_commitment(commitment).await
    }

    /// Reconcile durable `ExecutionCompleted` records left by an interrupted
    /// settlement. Missing executor keys leave the proof pending (strict mode
    /// never settles it); a later sweeper pass retries after registration.
    pub async fn recover_pending_settlements(&self) -> BleepConnectResult<usize> {
        let pending: Vec<([u8; 32], ExecutionProof)> = self
            .pending_settlements
            .iter()
            .map(|entry| (*entry.key(), entry.value().clone()))
            .collect();
        let mut recovered = 0;
        for (intent_id, proof) in pending {
            let mutation = self.begin_mutation()?;
            let Some(current) = self
                .pending_settlements
                .get(&intent_id)
                .map(|p| p.value().clone())
            else {
                continue;
            };
            if current != proof {
                return Err(BleepConnectError::InternalError(
                    "pending settlement changed during recovery".into(),
                ));
            }
            let registered_key = self.executor_registry.get_key(&proof.executor);
            let strict = self
                .require_execution_signatures
                .load(std::sync::atomic::Ordering::SeqCst);
            if let Some(public_key) = registered_key.as_ref() {
                if !proof.verify_signature(public_key) {
                    warn!("pending execution proof has an invalid signature; leaving it pending");
                    continue;
                }
            } else if strict {
                warn!("pending execution proof has no registered key; leaving it pending");
                continue;
            }
            let intent = self
                .intent_pool
                .get(&intent_id)
                .ok_or_else(|| BleepConnectError::InternalError("Intent not found".into()))?;
            if intent.calculate_id() != intent_id || intent.intent_id != intent_id {
                return Err(BleepConnectError::InternalError(
                    "recovery intent does not match its canonical ID".into(),
                ));
            }
            if proof.dest_amount_delivered < intent.min_dest_amount {
                return Err(BleepConnectError::InternalError(
                    "pending settlement is below the intent minimum".into(),
                ));
            }
            // Validate the journal before spending anything. In particular,
            // a malformed/torn snapshot must not cause a nullifier side effect
            // merely because its status and proof disagree.
            match self.intent_pool.get_status(&intent_id) {
                Some(TransferStatus::ExecutionCompleted {
                    executor,
                    dest_tx,
                    completed_at,
                }) if &executor == &proof.executor
                    && &dest_tx == &proof.dest_tx_hash
                    && &completed_at == &proof.completed_at => {}
                _ => {
                    return Err(BleepConnectError::InvalidStateTransition {
                        from: "execution_completed".into(),
                        to: "settled".into(),
                    })
                }
            }
            let nullifier = settlement_nullifier(&intent_id);
            if !self.nullifiers.is_spent_checked(&nullifier)?
                && !self.nullifiers.try_spend_checked(nullifier)?
            {
                return Err(BleepConnectError::ReplayDetected(format!(
                    "could not spend settlement nullifier for intent {}",
                    hex::encode(intent_id)
                )));
            }
            self.settle_pending_locked(intent_id, &proof, proof.completed_at)?;
            Self::commit_mutation(mutation)?;
            self.anchor_execution(intent_id, &proof, proof.completed_at)
                .await?;
            recovered += 1;
        }
        Ok(recovered)
    }

    /// An executor submits proof of completed execution.
    ///
    /// Settlement gates, in order (§4/§9/§10):
    /// 1. Executor signature — always verified when the executor has a
    ///    registered key; required from every executor in strict mode.
    /// 2. Delivered amount ≥ intent minimum; execution not timed out.
    /// 3. **Atomic state claim**: exactly one concurrent proof can move
    ///    the intent `ExecutionStarted → ExecutionCompleted`.
    /// 4. **Atomic nullifier spend**: the domain-separated settlement
    ///    nullifier can be spent only once, ever.
    /// 5. Transition to `Settled`; the intent record and its full status
    ///    history are RETAINED for recovery/audit/explorer (§9).
    ///    (The previous behaviour deleted the record here, which made
    ///    double-settlement attempts undetectable and broke
    ///    post-completion lookups.)
    pub async fn submit_execution_proof(&self, proof: ExecutionProof) -> BleepConnectResult<()> {
        self.submit_execution_proof_at(proof, now()).await
    }

    /// Timestamp-explicit form used by deterministic timeout tests and
    /// recovery tooling. Production callers should normally use
    /// [`Self::submit_execution_proof`].
    pub async fn submit_execution_proof_at(
        &self,
        proof: ExecutionProof,
        now_ts: u64,
    ) -> BleepConnectResult<()> {
        let mutation = self.begin_mutation()?;
        let intent_id = proof.intent_id;
        let intent = self
            .intent_pool
            .get(&intent_id)
            .ok_or_else(|| BleepConnectError::InternalError("Intent not found".into()))?;
        if intent.calculate_id() != intent_id || intent.intent_id != intent_id {
            return Err(BleepConnectError::InternalError(
                "execution proof intent does not match its canonical ID".into(),
            ));
        }

        // ── Gate 1: executor signature ──
        let registered_key = self.executor_registry.get_key(&proof.executor);
        let strict = self
            .require_execution_signatures
            .load(std::sync::atomic::Ordering::SeqCst);
        match &registered_key {
            Some(pk) => {
                if !proof.verify_signature(pk) {
                    return Err(BleepConnectError::SignatureVerificationFailed);
                }
            }
            None => {
                if strict {
                    return Err(BleepConnectError::ExecutorNotQualified(
                        "executor has no registered signing key".into(),
                    ));
                }
                warn!(
                    "Accepting execution proof from {} without a registered key (legacy mode)",
                    proof.executor
                );
            }
        }

        // A destination tx reference must at least be present; real-chain
        // executors supply the RPC-verified hash (§8). Locally invented
        // identifiers are rejected by the executor layer, and the
        // commitment-chain anchor below binds whatever hash was reported.
        if proof.dest_tx_hash.trim().is_empty() {
            return Err(BleepConnectError::InternalError(
                "dest_tx_hash must not be empty".into(),
            ));
        }

        // ── Gate 2: amount + timeout ──
        if proof.dest_amount_delivered < intent.min_dest_amount {
            return Err(BleepConnectError::InternalError(format!(
                "Delivered {} < minimum {}",
                proof.dest_amount_delivered, intent.min_dest_amount
            )));
        }
        // No open execution window means the intent is not in
        // ExecutionStarted (already settled, failed, or never auctioned).
        // Reject without touching bonds or status: treating a missing start
        // as time 0 previously made every replay look like a timeout and
        // could slash an executor and overwrite a Settled record.
        let Some(start) = self.execution_starts.get(&intent_id).map(|e| *e.value()) else {
            let current = self.intent_pool.get_status(&intent_id);
            let name = current
                .as_ref()
                .map(transfer_status_name)
                .unwrap_or("unknown");
            return Err(BleepConnectError::InvalidStateTransition {
                from: name.to_string(),
                to: "execution_completed".to_string(),
            });
        };
        // Only the executor that won the auction may submit or trigger a
        // timeout for this intent. In particular, do not let a different
        // registered executor slash a bond before the state claim below.
        let winner = match self.intent_pool.get_status(&intent_id) {
            Some(TransferStatus::ExecutionStarted { executor, .. }) => executor,
            current => {
                let name = current
                    .as_ref()
                    .map(transfer_status_name)
                    .unwrap_or("unknown");
                return Err(BleepConnectError::InvalidStateTransition {
                    from: name.to_string(),
                    to: "execution_completed".to_string(),
                });
            }
        };
        if winner != proof.executor {
            return Err(BleepConnectError::ExecutorNotQualified(
                "execution proof is not from the auction winner".into(),
            ));
        }
        if now_ts > start.saturating_add(EXECUTION_TIMEOUT.as_secs()) {
            // Atomically claim the timeout before slashing. A concurrent
            // valid proof must not be overwritten or slashed twice.
            let failed = self.intent_pool.transition_if(
                &intent_id,
                &["execution_started"],
                TransferStatus::Failed {
                    reason: FailureReason::ExecutorTimeout,
                    failed_at: now_ts,
                },
            );
            if !failed {
                let current = self.intent_pool.get_status(&intent_id);
                let name = current
                    .as_ref()
                    .map(transfer_status_name)
                    .unwrap_or("unknown");
                return Err(BleepConnectError::InvalidStateTransition {
                    from: name.to_string(),
                    to: "failed".to_string(),
                });
            }
            self.executor_registry
                .slash_bond(&proof.executor.to_string(), intent.source_amount);
            self.executor_registry.record_failure(&proof.executor);
            self.execution_starts.remove(&intent_id);
            Self::commit_mutation(mutation)?;
            return Err(BleepConnectError::InternalError(
                "Execution timeout — executor slashed".into(),
            ));
        }

        // ── Gates 3–5: one status-shard critical section ────────────────
        // Completion, nullifier spend, and settlement must not be separated by
        // a timeout transition. The timeout path takes the same shard lock, so
        // exactly one of timeout and settlement can win.
        let mut status = match self.intent_pool.statuses.get_mut(&intent_id) {
            Some(status) => status,
            None => {
                return Err(BleepConnectError::InvalidStateTransition {
                    from: "unknown".into(),
                    to: "execution_completed".into(),
                })
            }
        };
        let current = (*status).clone();
        let current_name = transfer_status_name(&current);
        let current_executor = match &current {
            TransferStatus::ExecutionStarted { executor, .. } => executor,
            _ => {
                return Err(BleepConnectError::InvalidStateTransition {
                    from: current_name.to_string(),
                    to: "execution_completed".into(),
                })
            }
        };
        if current_executor != &proof.executor {
            return Err(BleepConnectError::ExecutorNotQualified(
                "execution proof is not from the auction winner".into(),
            ));
        }
        if now_ts > start.saturating_add(EXECUTION_TIMEOUT.as_secs()) {
            let failed = TransferStatus::Failed {
                reason: FailureReason::ExecutorTimeout,
                failed_at: now_ts,
            };
            *status = failed.clone();
            self.intent_pool
                .history
                .entry(intent_id)
                .or_default()
                .push(failed);
            drop(status);
            self.executor_registry
                .slash_bond(&proof.executor.to_string(), intent.source_amount);
            self.executor_registry.record_failure(&proof.executor);
            self.execution_starts.remove(&intent_id);
            Self::commit_mutation(mutation)?;
            return Err(BleepConnectError::InternalError(
                "Execution timeout — executor slashed".into(),
            ));
        }

        let nullifier = settlement_nullifier(&intent_id);
        // Reject an already-spent nullifier before publishing a pending
        // settlement. The outer mutation guard restores the started state on
        // this early return.
        if self.nullifiers.is_spent_checked(&nullifier)? {
            return Err(BleepConnectError::ReplayDetected(format!(
                "settlement nullifier already spent for intent {}",
                hex::encode(intent_id)
            )));
        }

        let completed = TransferStatus::ExecutionCompleted {
            executor: proof.executor.clone(),
            dest_tx: proof.dest_tx_hash.clone(),
            completed_at: proof.completed_at,
        };
        *status = completed.clone();
        self.intent_pool
            .history
            .entry(intent_id)
            .or_default()
            .push(completed);
        self.pending_settlements.insert(intent_id, proof.clone());
        self.execution_starts.remove(&intent_id);
        drop(status);
        // Phase 1: durably record the exact proof before any irreversible
        // nullifier spend. A crash here leaves a recoverable pending proof.
        Self::commit_mutation(mutation)?;

        if !self.nullifiers.try_spend_checked(nullifier)? {
            // The completed/pending snapshot remains durable. Recovery will
            // reconcile it without accepting a second execution proof. A
            // checked backend error is propagated instead of being mistaken
            // for a replay.
            return Err(BleepConnectError::ReplayDetected(format!(
                "settlement nullifier already spent for intent {}",
                hex::encode(intent_id)
            )));
        }

        // Phase 2: atomically replace the pending snapshot with Settled and
        // perform the associated bond/profile accounting.
        let settlement_mutation = self.begin_mutation()?;
        self.settle_pending_locked(intent_id, &proof, now_ts)?;
        Self::commit_mutation(settlement_mutation)?;

        // Compute protocol fee and executor reward (reward is taken from source escrow by protocol)
        let _protocol_fee = (intent.source_amount * PROTOCOL_FEE_BPS as u128) / 10_000;
        // Executor reward: half of user's max solver reward (competitive bids drive this lower)
        let _executor_reward =
            (intent.source_amount * (intent.max_solver_reward_bps as u128 / 2)) / 10_000;
        self.anchor_execution(intent_id, &proof, now_ts).await?;

        info!(
            "Transfer {} settled by {} in {}ms; dest_tx={}",
            hex::encode(intent_id),
            proof.executor,
            proof.execution_time_ms,
            proof.dest_tx_hash
        );
        // NOTE: the intent record is intentionally retained in Settled
        // state with full history (recovery, disputes, BleepScan).
        Ok(())
    }

    pub fn get_status(&self, id: &[u8; 32]) -> Option<TransferStatus> {
        self.intent_pool.get_status(id)
    }

    /// Return all intent IDs currently in the pool (for executor polling).
    pub fn intent_pool_ids(&self) -> Vec<[u8; 32]> {
        self.intent_pool.all_pending_ids()
    }

    /// Return a specific intent from the pool.
    pub fn get_intent(&self, id: &[u8; 32]) -> Option<bleep_connect_types::InstantIntent> {
        self.intent_pool.get(id)
    }

    pub fn register_executor(&self, profile: ExecutorProfile) -> BleepConnectResult<()> {
        let mutation = self.begin_mutation()?;
        self.executor_registry.register(profile);
        Self::commit_mutation(mutation)
    }

    /// Mark executions whose 120-second window has elapsed as failed and
    /// apply the same bond/failure accounting as proof submission.
    /// Returns the number of newly failed executions.
    pub fn sweep_execution_timeouts_at(&self, now_ts: u64) -> usize {
        let timed_out: Vec<([u8; 32], u64)> = self
            .execution_starts
            .iter()
            .filter(|entry| now_ts > entry.value().saturating_add(EXECUTION_TIMEOUT.as_secs()))
            .map(|entry| (*entry.key(), *entry.value()))
            .collect();
        let mut failed_count = 0;
        for (id, _) in timed_out {
            let mutation = match self.begin_mutation() {
                Ok(mutation) => mutation,
                Err(error) => {
                    warn!("Could not lock Layer 4 timeout mutation: {error}");
                    continue;
                }
            };
            let Some(intent) = self.intent_pool.get(&id) else {
                self.execution_starts.remove(&id);
                if let Err(error) = Self::commit_mutation(mutation) {
                    warn!("Could not persist stale timeout cleanup: {error}");
                }
                continue;
            };
            let executor = match self.intent_pool.get_status(&id) {
                Some(TransferStatus::ExecutionStarted { executor, .. }) => executor,
                _ => {
                    self.execution_starts.remove(&id);
                    if let Err(error) = Self::commit_mutation(mutation) {
                        warn!("Could not persist stale timeout cleanup: {error}");
                    }
                    continue;
                }
            };
            let failed = self.intent_pool.transition_if(
                &id,
                &["execution_started"],
                TransferStatus::Failed {
                    reason: FailureReason::ExecutorTimeout,
                    failed_at: now_ts,
                },
            );
            if failed {
                self.executor_registry
                    .slash_bond(&executor.to_string(), intent.source_amount);
                self.executor_registry.record_failure(&executor);
            }
            self.execution_starts.remove(&id);
            match Self::commit_mutation(mutation) {
                Ok(()) if failed => failed_count += 1,
                Ok(()) => {}
                Err(error) => warn!("Could not persist Layer 4 timeout: {error}"),
            }
        }
        failed_count
    }

    fn fail_auction_if_open(&self, id: [u8; 32], reason: String) -> BleepConnectResult<()> {
        let mutation = self.begin_mutation()?;
        let failed = self.intent_pool.transition_if(
            &id,
            &["auction_open"],
            TransferStatus::Failed {
                reason: FailureReason::Other(reason),
                failed_at: now(),
            },
        );
        if failed {
            Self::commit_mutation(mutation)?;
        }
        Ok(())
    }

    /// Background task: sweep expired auctions and mark them failed.
    pub async fn run_auction_sweeper(self: Arc<Self>) {
        loop {
            sleep(Duration::from_secs(5)).await;
            if let Err(error) = self.recover_pending_settlements().await {
                warn!("Could not recover pending Layer 4 settlements: {error}");
            }
            let expired = self.intent_pool.expired_auctions();
            for id in expired {
                warn!("Auction expired for {}, attempting close", hex::encode(id));
                if let Err(e) = self.close_auction(id).await {
                    warn!("Could not close auction {}: {}", hex::encode(id), e);
                    // A concurrent closer/proof may already have changed the
                    // state; never overwrite that winner with a fallback error.
                    if let Err(recovery_error) =
                        self.fail_auction_if_open(id, "No executors available".into())
                    {
                        warn!("Could not persist expired-auction failure: {recovery_error}");
                    }
                }
            }

            // Check execution timeouts with the same atomic state and bond
            // accounting used by `submit_execution_proof_at`.
            let ts = now();
            let failed = self.sweep_execution_timeouts_at(ts);
            if failed > 0 {
                warn!("Execution timeout sweep failed {failed} execution(s)");
            }
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bleep_connect_commitment_chain::{CommitmentChain, Validator};
    use bleep_connect_crypto::ClassicalKeyPair;
    use bleep_connect_types::{AssetId, ChainId, UniversalAddress};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tempfile::tempdir;

    /// Test store that can refuse the second write in a settlement,
    /// simulating a crash after the pending snapshot but before Settled.
    struct FailSecondSaveStore {
        inner: InMemoryLayer4StateStore,
        armed: AtomicBool,
        saves: AtomicUsize,
    }

    struct FailNextSaveStore {
        inner: InMemoryLayer4StateStore,
        fail: AtomicBool,
    }

    impl Layer4StateStore for FailNextSaveStore {
        fn load(&self) -> BleepConnectResult<Option<Vec<u8>>> {
            self.inner.load()
        }

        fn save(&self, snapshot: &[u8]) -> BleepConnectResult<()> {
            if self.fail.swap(false, Ordering::SeqCst) {
                return Err(BleepConnectError::DatabaseError(
                    "injected snapshot failure".into(),
                ));
            }
            self.inner.save(snapshot)
        }
    }

    struct FailOnceSpendSet {
        inner: InMemoryNullifierSet,
        fail_next_check: AtomicBool,
        successful_spends: AtomicUsize,
    }

    impl FailOnceSpendSet {
        fn new() -> Self {
            Self {
                inner: InMemoryNullifierSet::new(),
                fail_next_check: AtomicBool::new(true),
                successful_spends: AtomicUsize::new(0),
            }
        }
    }

    impl NullifierSet for FailOnceSpendSet {
        fn try_spend(&self, nullifier: [u8; 32]) -> bool {
            let spent = self.inner.try_spend(nullifier);
            if spent {
                self.successful_spends.fetch_add(1, Ordering::SeqCst);
            }
            spent
        }

        fn is_spent(&self, nullifier: &[u8; 32]) -> bool {
            self.inner.is_spent(nullifier)
        }

        fn try_spend_checked(&self, nullifier: [u8; 32]) -> BleepConnectResult<bool> {
            if self.fail_next_check.swap(false, Ordering::SeqCst) {
                return Err(BleepConnectError::DatabaseError(
                    "injected nullifier I/O failure".into(),
                ));
            }
            let spent = self.try_spend(nullifier);
            Ok(spent)
        }

        fn is_spent_checked(&self, nullifier: &[u8; 32]) -> BleepConnectResult<bool> {
            Ok(self.is_spent(nullifier))
        }
    }

    impl FailSecondSaveStore {
        fn new() -> Self {
            Self {
                inner: InMemoryLayer4StateStore::new(),
                armed: AtomicBool::new(false),
                saves: AtomicUsize::new(0),
            }
        }
    }

    impl Layer4StateStore for FailSecondSaveStore {
        fn load(&self) -> BleepConnectResult<Option<Vec<u8>>> {
            self.inner.load()
        }

        fn save(&self, snapshot: &[u8]) -> BleepConnectResult<()> {
            if self.armed.load(Ordering::SeqCst) {
                let write = self.saves.fetch_add(1, Ordering::SeqCst);
                if write == 1 {
                    return Err(BleepConnectError::DatabaseError(
                        "injected settlement snapshot failure".into(),
                    ));
                }
            }
            self.inner.save(snapshot)
        }
    }

    #[derive(Default)]
    struct TestEscrowVerifier {
        amount: Option<u128>,
        recipient: Option<String>,
    }

    #[async_trait]
    impl EscrowVerifier for TestEscrowVerifier {
        async fn verify_escrow(&self, intent: &InstantIntent) -> Result<VerifiedEscrow, String> {
            if intent.escrow_tx_hash != "0xescrowtx" || intent.escrow_proof != [0xA5, 0x5A] {
                return Err("unrecognized escrow fixture".into());
            }
            Ok(VerifiedEscrow {
                amount: self.amount.unwrap_or(intent.source_amount),
                recipient: self
                    .recipient
                    .clone()
                    .unwrap_or_else(|| intent.recipient.address.clone()),
            })
        }
    }

    async fn make_chain() -> Arc<CommitmentChain> {
        let dir = tempdir().unwrap();
        let kp = ClassicalKeyPair::generate();
        let pk = kp.public_key_bytes();
        let v = Validator::new(pk, 1_000_000);
        Arc::new(CommitmentChain::new(dir.path(), kp, vec![v]).unwrap())
    }

    fn make_intent(_chain: &Arc<CommitmentChain>) -> InstantIntent {
        use bleep_connect_types::UniversalAddress;
        InstantIntent {
            intent_id: [0u8; 32],
            created_at: now(),
            expires_at: now() + 300,
            source_chain: ChainId::BLEEP,
            dest_chain: ChainId::Ethereum,
            source_asset: AssetId::native(ChainId::BLEEP),
            dest_asset: AssetId::native(ChainId::Ethereum),
            source_amount: 1_000_000_000,
            min_dest_amount: 950_000_000,
            sender: UniversalAddress::new(ChainId::BLEEP, "bleep1abc".into()),
            recipient: UniversalAddress::ethereum("0xdeadbeef"),
            max_solver_reward_bps: 50,
            slippage_tolerance_bps: 100,
            nonce: 1,
            signature: vec![1],
            escrow_tx_hash: "0xescrowtx".into(),
            escrow_proof: vec![0xA5, 0x5A],
        }
    }

    #[tokio::test]
    async fn test_submit_and_status() {
        let chain = make_chain().await;
        let layer4 = Layer4Instant::new_with_escrow_verifier(
            chain,
            Some(Arc::new(TestEscrowVerifier::default())),
        );
        let intent = make_intent(&make_chain().await);
        let id = layer4.submit_intent(intent).await.unwrap();
        let status = layer4.get_status(&id);
        assert!(matches!(status, Some(TransferStatus::AuctionOpen { .. })));
    }

    #[tokio::test]
    async fn test_submit_rejects_stale_cached_intent_id() {
        let chain = make_chain().await;
        let layer4 = Layer4Instant::new_with_escrow_verifier(
            chain.clone(),
            Some(Arc::new(TestEscrowVerifier::default())),
        );
        let mut intent = make_intent(&chain);
        intent.intent_id = intent.calculate_id();
        intent.intent_id[0] ^= 1;
        assert!(layer4.submit_intent(intent).await.is_err());
        assert!(layer4.intent_pool_ids().is_empty());
    }

    fn corrupt_stored_cached_intent_id(layer4: &Layer4Instant, id: &[u8; 32]) {
        let mut stored = layer4.intent_pool.intents.get_mut(id).unwrap();
        stored.value_mut().intent_id[0] ^= 1;
    }

    #[tokio::test]
    async fn test_place_bid_rejects_cached_intent_id_mismatch() {
        let chain = make_chain().await;
        let layer4 = Layer4Instant::new_with_escrow_verifier(
            chain.clone(),
            Some(Arc::new(TestEscrowVerifier::default())),
        );
        let id = layer4.submit_intent(make_intent(&chain)).await.unwrap();
        let (addr, profile) = executor_fixture(&ClassicalKeyPair::generate());
        layer4.register_executor(profile).unwrap();
        corrupt_stored_cached_intent_id(&layer4, &id);

        let error = layer4
            .place_bid(ExecutorBid {
                intent_id: id,
                executor_address: addr,
                executor_tier: ExecutorTier::Standard,
                bid_reward_bps: 10,
                estimated_time_ms: 300,
                placed_at: now(),
                signature: vec![],
            })
            .unwrap_err();
        assert!(
            matches!(&error, BleepConnectError::InternalError(message) if message.contains("canonical ID")),
            "expected canonical-ID rejection, got {error:?}"
        );
        assert!(layer4.auction_engine.select_winner(&id).is_none());
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::AuctionOpen {
                bids_received: 0,
                ..
            })
        ));
    }

    #[tokio::test]
    async fn test_close_auction_rejects_cached_intent_id_mismatch() {
        let chain = make_chain().await;
        let layer4 = Layer4Instant::new_with_escrow_verifier(
            chain.clone(),
            Some(Arc::new(TestEscrowVerifier::default())),
        );
        let id = layer4.submit_intent(make_intent(&chain)).await.unwrap();
        let (addr, profile) = executor_fixture(&ClassicalKeyPair::generate());
        layer4.register_executor(profile).unwrap();
        layer4
            .place_bid(ExecutorBid {
                intent_id: id,
                executor_address: addr.clone(),
                executor_tier: ExecutorTier::Standard,
                bid_reward_bps: 10,
                estimated_time_ms: 300,
                placed_at: now(),
                signature: vec![],
            })
            .unwrap();
        corrupt_stored_cached_intent_id(&layer4, &id);

        let error = layer4.close_auction(id).await.unwrap_err();
        assert!(
            matches!(&error, BleepConnectError::InternalError(message) if message.contains("canonical ID")),
            "expected canonical-ID rejection, got {error:?}"
        );
        assert!(layer4.execution_starts.get(&id).is_none());
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::AuctionOpen {
                bids_received: 1,
                ..
            })
        ));
        assert!(layer4.auction_engine.select_winner(&id).is_some());
    }

    #[tokio::test]
    async fn test_missing_escrow_fails() {
        let chain = make_chain().await;
        let layer4 = Layer4Instant::new_with_escrow_verifier(
            chain,
            Some(Arc::new(TestEscrowVerifier::default())),
        );
        let mut intent = make_intent(&make_chain().await);
        intent.escrow_proof = vec![]; // no proof
        let result = layer4.submit_intent(intent).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_escrow_without_configured_verifier_fails_closed() {
        let layer4 = Layer4Instant::new(make_chain().await);
        let result = layer4.submit_intent(make_intent(&make_chain().await)).await;
        assert!(result.is_err());
        assert!(layer4.intent_pool_ids().is_empty());
    }

    #[tokio::test]
    async fn test_unmatched_escrow_is_not_submitted() {
        let layer4 = Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        );
        let mut intent = make_intent(&make_chain().await);
        intent.escrow_proof = vec![0x01];
        assert!(layer4.submit_intent(intent).await.is_err());
        assert!(layer4.intent_pool_ids().is_empty());
    }

    #[tokio::test]
    async fn test_underfunded_escrow_is_not_submitted() {
        let verifier = TestEscrowVerifier {
            amount: Some(0),
            recipient: None,
        };
        let layer4 =
            Layer4Instant::new_with_escrow_verifier(make_chain().await, Some(Arc::new(verifier)));
        assert!(layer4
            .submit_intent(make_intent(&make_chain().await))
            .await
            .is_err());
        assert!(layer4.intent_pool_ids().is_empty());
    }

    #[tokio::test]
    async fn test_wrong_escrow_recipient_is_not_submitted() {
        let verifier = TestEscrowVerifier {
            amount: None,
            recipient: Some("wrong-recipient".into()),
        };
        let layer4 =
            Layer4Instant::new_with_escrow_verifier(make_chain().await, Some(Arc::new(verifier)));
        assert!(layer4
            .submit_intent(make_intent(&make_chain().await))
            .await
            .is_err());
        assert!(layer4.intent_pool_ids().is_empty());
    }

    // ── Settlement hardening tests (§9/§10/§15 adversarial) ──────────────

    fn executor_fixture(kp: &ClassicalKeyPair) -> (UniversalAddress, ExecutorProfile) {
        let addr = UniversalAddress::new(ChainId::BLEEP, "bleep1executor".into());
        let _ = kp;
        (
            addr.clone(),
            ExecutorProfile {
                address: addr,
                tier: ExecutorTier::Standard,
                reputation_score: 1.0,
                total_executions: 100,
                successful_executions: 100,
                failed_executions: 0,
                total_volume: 50_000_000_000,
                average_execution_time_ms: 300,
                uptime_percentage: 99.9,
                total_staked: 10_000_000_000,
                available_liquidity: 100_000_000_000,
                registered_at: now(),
                last_execution_at: now(),
            },
        )
    }

    async fn drive_to_execution_started(layer4: &Arc<Layer4Instant>) -> [u8; 32] {
        let intent = make_intent(&make_chain().await);
        let id = layer4.submit_intent(intent.clone()).await.unwrap();
        let (addr, profile) = executor_fixture(&ClassicalKeyPair::generate());
        layer4.register_executor(profile).unwrap();
        layer4
            .place_bid(ExecutorBid {
                intent_id: id,
                executor_address: addr,
                executor_tier: ExecutorTier::Standard,
                bid_reward_bps: 10,
                estimated_time_ms: 300,
                placed_at: now(),
                signature: vec![],
            })
            .unwrap();
        layer4.close_auction(id).await.unwrap();
        id
    }

    fn signed_proof(
        kp: &ClassicalKeyPair,
        intent: &InstantIntent,
        executor: UniversalAddress,
        dest_tx: &str,
    ) -> ExecutionProof {
        let intent_id = intent.calculate_id();
        let mut data = intent_id.to_vec();
        data.extend_from_slice(dest_tx.as_bytes());
        data.extend_from_slice(&intent.min_dest_amount.to_be_bytes());
        ExecutionProof {
            intent_id,
            executor,
            dest_tx_hash: dest_tx.to_string(),
            dest_amount_delivered: intent.min_dest_amount,
            completed_at: now(),
            execution_time_ms: 250,
            executor_signature: kp.sign(&sha256(&data)),
        }
    }

    #[test]
    fn nullifier_set_is_single_spend() {
        let set = InMemoryNullifierSet::new();
        let n = settlement_nullifier(&[7u8; 32]);
        assert!(set.try_spend(n));
        assert!(!set.try_spend(n));
        assert!(set.is_spent(&n));
        assert!(!set.is_spent(&settlement_nullifier(&[8u8; 32])));
        // Domain separation: different intent -> different nullifier.
        assert_ne!(
            settlement_nullifier(&[7u8; 32]),
            settlement_nullifier(&[8u8; 32])
        );
    }

    #[tokio::test]
    async fn test_settlement_retains_record_and_history() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let kp = ClassicalKeyPair::generate();
        let (addr, _) = executor_fixture(&kp);
        let id = drive_to_execution_started(&layer4).await;
        layer4
            .register_executor_key(&addr, kp.public_key_bytes())
            .unwrap();
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, addr.clone(), "0xrealtxhash");
        layer4.submit_execution_proof(proof).await.unwrap();

        // Record retained in Settled state (previously deleted).
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::Settled { .. })
        ));
        assert!(layer4.get_intent(&id).is_some());
        let history = layer4.get_status_history(&id);
        let names: Vec<&str> = history.iter().map(transfer_status_name).collect();
        assert_eq!(
            names,
            vec![
                "created",
                "escrow_locked",
                "auction_open",
                // place_bid re-records AuctionOpen with the incremented
                // bid counter.
                "auction_open",
                "bid_accepted",
                "execution_started",
                "execution_completed",
                "settled"
            ]
        );
    }

    #[tokio::test]
    async fn test_double_settlement_is_rejected() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let kp = ClassicalKeyPair::generate();
        let (addr, _) = executor_fixture(&kp);
        let id = drive_to_execution_started(&layer4).await;
        layer4
            .register_executor_key(&addr, kp.public_key_bytes())
            .unwrap();
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, addr.clone(), "0xrealtxhash");
        layer4.submit_execution_proof(proof.clone()).await.unwrap();
        // Second settlement attempt with the same (validly signed) proof
        // must fail: the atomic state claim no longer sees
        // ExecutionStarted.
        let err = layer4.submit_execution_proof(proof).await.unwrap_err();
        assert!(
            matches!(err, BleepConnectError::InvalidStateTransition { .. }),
            "expected InvalidStateTransition, got {err:?}"
        );
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::Settled { .. })
        ));
    }

    #[tokio::test]
    async fn test_concurrent_proofs_have_single_winner() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let kp = ClassicalKeyPair::generate();
        let (addr, _) = executor_fixture(&kp);
        let id = drive_to_execution_started(&layer4).await;
        layer4
            .register_executor_key(&addr, kp.public_key_bytes())
            .unwrap();
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, addr.clone(), "0xrealtxhash");
        let a = {
            let l4 = layer4.clone();
            let p = proof.clone();
            tokio::spawn(async move { l4.submit_execution_proof(p).await })
        };
        let b = {
            let l4 = layer4.clone();
            tokio::spawn(async move { l4.submit_execution_proof(proof).await })
        };
        let ra = a.await.unwrap();
        let rb = b.await.unwrap();
        let successes = [ra, rb].iter().filter(|r| r.is_ok()).count();
        assert_eq!(successes, 1, "exactly one concurrent proof may settle");
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::Settled { .. })
        ));
    }

    #[tokio::test]
    async fn test_bad_executor_signature_rejected_when_key_registered() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let kp = ClassicalKeyPair::generate();
        let (addr, _) = executor_fixture(&kp);
        let id = drive_to_execution_started(&layer4).await;
        layer4
            .register_executor_key(&addr, kp.public_key_bytes())
            .unwrap();
        let intent = layer4.get_intent(&id).unwrap();
        let mut proof = signed_proof(&kp, &intent, addr.clone(), "0xrealtxhash");
        proof.executor_signature = vec![1, 2, 3]; // forged
        let err = layer4.submit_execution_proof(proof).await.unwrap_err();
        assert!(
            matches!(err, BleepConnectError::SignatureVerificationFailed),
            "got {err:?}"
        );
        // Intent was not settled and remains executable by the real executor.
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::ExecutionStarted { .. })
        ));
    }

    #[tokio::test]
    async fn test_strict_mode_requires_registered_key() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        layer4.set_require_execution_signatures(true);
        let kp = ClassicalKeyPair::generate();
        let (addr, _) = executor_fixture(&kp);
        let id = drive_to_execution_started(&layer4).await;
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, addr.clone(), "0xrealtxhash");
        // No key registered -> strict mode rejects.
        assert!(layer4.submit_execution_proof(proof.clone()).await.is_err());
        // Register the key -> same proof now verifies and settles.
        layer4
            .register_executor_key(&addr, kp.public_key_bytes())
            .unwrap();
        layer4.submit_execution_proof(proof).await.unwrap();
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::Settled { .. })
        ));
    }

    #[tokio::test]
    async fn test_bid_on_settled_intent_is_rejected() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let kp = ClassicalKeyPair::generate();
        let (addr, _) = executor_fixture(&kp);
        let id = drive_to_execution_started(&layer4).await;
        layer4
            .register_executor_key(&addr, kp.public_key_bytes())
            .unwrap();
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, addr.clone(), "0xrealtxhash");
        layer4.submit_execution_proof(proof).await.unwrap();
        let late_bid = ExecutorBid {
            intent_id: id,
            executor_address: addr,
            executor_tier: ExecutorTier::Standard,
            bid_reward_bps: 10,
            estimated_time_ms: 300,
            placed_at: now(),
            signature: vec![],
        };
        assert!(layer4.place_bid(late_bid).is_err());
    }

    #[tokio::test]
    async fn test_unsupported_destination_is_typed_admission_error() {
        let layer4 = Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        );
        let mut intent = make_intent(&make_chain().await);
        intent.dest_chain = ChainId::Solana;
        intent.dest_asset = AssetId::native(ChainId::Solana);
        intent.recipient = UniversalAddress::solana("xyz");

        let error = layer4.submit_intent(intent).await.unwrap_err();
        assert!(matches!(
            error,
            BleepConnectError::UnsupportedChain(ChainId::Solana)
        ));
        assert!(layer4.intent_pool_ids().is_empty());
    }

    #[tokio::test]
    async fn test_proof_from_non_winner_is_rejected_without_settling() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let id = drive_to_execution_started(&layer4).await;
        let winner = match layer4.get_status(&id) {
            Some(TransferStatus::ExecutionStarted { executor, .. }) => executor,
            other => panic!("expected execution started, got {other:?}"),
        };
        let other_kp = ClassicalKeyPair::generate();
        let other = UniversalAddress::new(ChainId::BLEEP, "bleep1other".into());
        assert_ne!(winner, other);
        layer4
            .register_executor_key(&other, other_kp.public_key_bytes())
            .unwrap();
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&other_kp, &intent, other, "0xrealtxhash");

        let error = layer4.submit_execution_proof(proof).await.unwrap_err();
        assert!(matches!(error, BleepConnectError::ExecutorNotQualified(_)));
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::ExecutionStarted { .. })
        ));
    }

    #[tokio::test]
    async fn test_proof_timeout_is_atomic_and_not_replayed() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let id = drive_to_execution_started(&layer4).await;
        let (winner, started_at) = match layer4.get_status(&id) {
            Some(TransferStatus::ExecutionStarted {
                executor,
                started_at,
            }) => (executor, started_at),
            other => panic!("expected execution started, got {other:?}"),
        };
        let kp = ClassicalKeyPair::generate();
        layer4
            .register_executor_key(&winner, kp.public_key_bytes())
            .unwrap();
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, winner, "0xrealtxhash");
        let deadline = started_at.saturating_add(EXECUTION_TIMEOUT.as_secs());

        let timeout_at = deadline.saturating_add(1);
        let error = layer4
            .submit_execution_proof_at(proof.clone(), timeout_at)
            .await
            .unwrap_err();
        assert!(matches!(error, BleepConnectError::InternalError(_)));
        let error = layer4
            .submit_execution_proof_at(proof, timeout_at.saturating_add(1))
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            BleepConnectError::InternalError(_) | BleepConnectError::InvalidStateTransition { .. }
        ));
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::Failed {
                reason: FailureReason::ExecutorTimeout,
                ..
            })
        ));
        assert_eq!(layer4.sweep_execution_timeouts_at(deadline + 1), 0);
    }

    #[tokio::test]
    async fn late_timeout_after_settlement_does_not_slash_or_overwrite() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let id = drive_to_execution_started(&layer4).await;
        let (winner, started_at) = match layer4.get_status(&id) {
            Some(TransferStatus::ExecutionStarted {
                executor,
                started_at,
            }) => (executor, started_at),
            other => panic!("expected execution started, got {other:?}"),
        };
        let kp = ClassicalKeyPair::generate();
        layer4
            .register_executor_key(&winner, kp.public_key_bytes())
            .unwrap();
        let intent = layer4.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, winner.clone(), "0xrealtxhash");
        layer4
            .submit_execution_proof_at(proof.clone(), started_at)
            .await
            .unwrap();
        let error = layer4
            .submit_execution_proof_at(
                proof,
                started_at.saturating_add(EXECUTION_TIMEOUT.as_secs() + 1),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            BleepConnectError::InvalidStateTransition { .. }
        ));
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::Settled { .. })
        ));
        let profile = layer4.executor_registry.get_profile(&winner).unwrap();
        assert_eq!(profile.failed_executions, 0);
        assert_eq!(profile.successful_executions, 101);
    }

    #[tokio::test]
    async fn concurrent_auction_closers_have_one_winner() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let intent = make_intent(&make_chain().await);
        let id = layer4.submit_intent(intent).await.unwrap();
        let kp = ClassicalKeyPair::generate();
        let (addr, profile) = executor_fixture(&kp);
        layer4.register_executor(profile).unwrap();
        layer4
            .place_bid(ExecutorBid {
                intent_id: id,
                executor_address: addr,
                executor_tier: ExecutorTier::Standard,
                bid_reward_bps: 10,
                estimated_time_ms: 300,
                placed_at: now(),
                signature: vec![],
            })
            .unwrap();
        let mut workers = Vec::new();
        for _ in 0..2 {
            let layer4 = layer4.clone();
            workers.push(tokio::spawn(async move { layer4.close_auction(id).await }));
        }
        let mut results = Vec::new();
        for worker in workers {
            results.push(worker.await.unwrap());
        }
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::ExecutionStarted { .. })
        ));
    }

    #[tokio::test]
    async fn nullifier_io_error_is_not_a_replay_and_recovers_once() {
        let chain = make_chain().await;
        let store = Arc::new(InMemoryLayer4StateStore::new());
        let nullifiers = Arc::new(FailOnceSpendSet::new());
        let engine = Arc::new(
            Layer4Instant::new_with_verifier_nullifiers_and_store(
                chain,
                Some(Arc::new(TestEscrowVerifier::default())),
                Some(nullifiers.clone()),
                store,
            )
            .unwrap(),
        );
        let id = drive_to_execution_started(&engine).await;
        let winner = match engine.get_status(&id) {
            Some(TransferStatus::ExecutionStarted { executor, .. }) => executor,
            other => panic!("expected execution started, got {other:?}"),
        };
        let kp = ClassicalKeyPair::generate();
        engine
            .register_executor_key(&winner, kp.public_key_bytes())
            .unwrap();
        engine.set_require_execution_signatures(true);
        let intent = engine.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, winner, "0xfailing-nullifier");

        let error = engine.submit_execution_proof(proof).await.unwrap_err();
        assert!(matches!(error, BleepConnectError::DatabaseError(_)));
        assert!(engine.pending_settlements.contains_key(&id));
        assert!(!nullifiers.is_spent(&settlement_nullifier(&id)));

        assert_eq!(engine.recover_pending_settlements().await.unwrap(), 1);
        assert!(matches!(
            engine.get_status(&id),
            Some(TransferStatus::Settled { .. })
        ));
        assert_eq!(nullifiers.successful_spends.load(Ordering::SeqCst), 1);
        assert_eq!(engine.recover_pending_settlements().await.unwrap(), 0);
        assert_eq!(nullifiers.successful_spends.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn combined_executor_registration_is_atomic_on_store_failure() {
        let chain = make_chain().await;
        let store = Arc::new(FailNextSaveStore {
            inner: InMemoryLayer4StateStore::new(),
            fail: AtomicBool::new(false),
        });
        let engine = Layer4Instant::new_with_verifier_nullifiers_and_store(
            chain.clone(),
            Some(Arc::new(TestEscrowVerifier::default())),
            None,
            store.clone(),
        )
        .unwrap();
        let kp = ClassicalKeyPair::generate();
        let (address, profile) = executor_fixture(&kp);
        let mut other = profile.clone();
        other.address = UniversalAddress::new(ChainId::BLEEP, "other-executor".into());
        engine.register_executor(other).unwrap();

        store.fail.store(true, Ordering::SeqCst);
        assert!(engine
            .register_executor_with_key(profile, kp.public_key_bytes())
            .is_err());
        assert!(engine.executor_registry.get_profile(&address).is_none());
        assert!(engine.executor_registry.get_key(&address).is_none());

        let restarted = Layer4Instant::new_with_verifier_nullifiers_and_store(
            chain,
            Some(Arc::new(TestEscrowVerifier::default())),
            None,
            store,
        )
        .unwrap();
        assert!(restarted.executor_registry.get_profile(&address).is_none());
        assert!(restarted.executor_registry.get_key(&address).is_none());
    }

    #[tokio::test]
    async fn durable_snapshot_recovers_auction_and_execution_start() {
        let chain = make_chain().await;
        let store = Arc::new(InMemoryLayer4StateStore::new());
        let nullifiers = Arc::new(InMemoryNullifierSet::new());
        let engine = Layer4Instant::new_with_verifier_nullifiers_and_store(
            chain.clone(),
            Some(Arc::new(TestEscrowVerifier::default())),
            Some(nullifiers.clone()),
            store.clone(),
        )
        .unwrap();
        let kp = ClassicalKeyPair::generate();
        let (addr, profile) = executor_fixture(&kp);
        engine.register_executor(profile).unwrap();
        engine
            .register_executor_key(&addr, kp.public_key_bytes())
            .unwrap();
        let intent = make_intent(&chain);
        let id = engine.submit_intent(intent).await.unwrap();
        engine
            .place_bid(ExecutorBid {
                intent_id: id,
                executor_address: addr.clone(),
                executor_tier: ExecutorTier::Standard,
                bid_reward_bps: 10,
                estimated_time_ms: 300,
                placed_at: now(),
                signature: vec![],
            })
            .unwrap();
        engine.close_auction(id).await.unwrap();
        let started_at = match engine.get_status(&id) {
            Some(TransferStatus::ExecutionStarted { started_at, .. }) => started_at,
            other => panic!("expected execution started, got {other:?}"),
        };

        let restarted = Layer4Instant::new_with_verifier_nullifiers_and_store(
            chain.clone(),
            Some(Arc::new(TestEscrowVerifier::default())),
            Some(nullifiers.clone()),
            store.clone(),
        )
        .unwrap();
        assert!(matches!(
            restarted.get_status(&id),
            Some(TransferStatus::ExecutionStarted { started_at: actual, .. }) if actual == started_at
        ));
        assert_eq!(restarted.get_status_history(&id).len(), 6);
        assert!(restarted.executor_registry.get_profile(&addr).is_some());
        assert!(restarted.execution_starts.contains_key(&id));
        assert_eq!(
            restarted.sweep_execution_timeouts_at(
                started_at.saturating_add(EXECUTION_TIMEOUT.as_secs()) + 1
            ),
            1
        );
        let after_timeout = Layer4Instant::new_with_verifier_nullifiers_and_store(
            chain,
            Some(Arc::new(TestEscrowVerifier::default())),
            Some(nullifiers),
            store,
        )
        .unwrap();
        assert!(matches!(
            after_timeout.get_status(&id),
            Some(TransferStatus::Failed {
                reason: FailureReason::ExecutorTimeout,
                ..
            })
        ));
        assert!(!after_timeout.execution_starts.contains_key(&id));
    }

    #[tokio::test]
    async fn interrupted_settlement_recovers_without_double_spend() {
        let chain = make_chain().await;
        let store = Arc::new(FailSecondSaveStore::new());
        let nullifiers = Arc::new(InMemoryNullifierSet::new());
        let engine = Arc::new(
            Layer4Instant::new_with_verifier_nullifiers_and_store(
                chain.clone(),
                Some(Arc::new(TestEscrowVerifier::default())),
                Some(nullifiers.clone()),
                store.clone(),
            )
            .unwrap(),
        );
        let id = drive_to_execution_started(&engine).await;
        let winner = match engine.get_status(&id) {
            Some(TransferStatus::ExecutionStarted { executor, .. }) => executor,
            other => panic!("expected execution started, got {other:?}"),
        };
        let kp = ClassicalKeyPair::generate();
        engine
            .register_executor_key(&winner, kp.public_key_bytes())
            .unwrap();
        let intent = engine.get_intent(&id).unwrap();
        let proof = signed_proof(&kp, &intent, winner, "0xinterrupted-settlement");
        store.armed.store(true, Ordering::SeqCst);
        assert!(engine.submit_execution_proof(proof.clone()).await.is_err());
        store.armed.store(false, Ordering::SeqCst);
        assert!(engine.pending_settlements.contains_key(&id));
        assert!(matches!(
            engine.get_status(&id),
            Some(TransferStatus::ExecutionCompleted { .. })
        ));

        // A pending proof whose destination does not match its status is
        // malformed durable state. Reject it before recovery can spend the
        // nullifier, rather than discovering the mismatch after the spend.
        let pending_bytes = store.inner.load().unwrap().expect("pending snapshot");
        let mut malformed = Layer4Instant::decode_snapshot(&pending_bytes).unwrap();
        malformed.pending_settlements[0].1.dest_tx_hash = "0x-tampered".into();
        let malformed_store = Arc::new(InMemoryLayer4StateStore::new());
        malformed_store
            .save(&Layer4Instant::encode_snapshot(&malformed).unwrap())
            .unwrap();
        assert!(Layer4Instant::new_with_verifier_nullifiers_and_store(
            chain.clone(),
            Some(Arc::new(TestEscrowVerifier::default())),
            Some(nullifiers.clone()),
            malformed_store,
        )
        .is_err());

        let mut wrong_completion_time = Layer4Instant::decode_snapshot(&pending_bytes).unwrap();
        let (_, status) = wrong_completion_time
            .statuses
            .iter_mut()
            .find(|(status_id, _)| status_id == &id)
            .expect("completed status");
        match status {
            TransferStatus::ExecutionCompleted { completed_at, .. } => {
                *completed_at = completed_at.wrapping_add(1);
            }
            other => panic!("expected completed status, got {other:?}"),
        }
        let wrong_time_store = Arc::new(InMemoryLayer4StateStore::new());
        wrong_time_store
            .save(&Layer4Instant::encode_snapshot(&wrong_completion_time).unwrap())
            .unwrap();
        assert!(Layer4Instant::new_with_verifier_nullifiers_and_store(
            chain.clone(),
            Some(Arc::new(TestEscrowVerifier::default())),
            Some(nullifiers.clone()),
            wrong_time_store,
        )
        .is_err());

        let restarted = Layer4Instant::new_with_verifier_nullifiers_and_store(
            chain,
            Some(Arc::new(TestEscrowVerifier::default())),
            Some(nullifiers.clone()),
            store,
        )
        .unwrap();
        restarted.set_require_execution_signatures(true);
        assert_eq!(restarted.recover_pending_settlements().await.unwrap(), 1);
        assert!(matches!(
            restarted.get_status(&id),
            Some(TransferStatus::Settled { .. })
        ));
        assert!(!restarted.pending_settlements.contains_key(&id));
        assert!(nullifiers.is_spent(&settlement_nullifier(&id)));
        assert!(restarted.submit_execution_proof(proof).await.is_err());
        assert_eq!(restarted.recover_pending_settlements().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn durable_snapshot_recovers_settlement_and_rejects_corruption() {
        let chain = make_chain().await;
        let store = Arc::new(InMemoryLayer4StateStore::new());
        let nullifiers = Arc::new(InMemoryNullifierSet::new());
        let engine = Layer4Instant::new_with_verifier_nullifiers_and_store(
            chain.clone(),
            Some(Arc::new(TestEscrowVerifier::default())),
            Some(nullifiers.clone()),
            store.clone(),
        )
        .unwrap();
        let kp = ClassicalKeyPair::generate();
        let (addr, profile) = executor_fixture(&kp);
        engine.register_executor(profile).unwrap();
        engine
            .register_executor_key(&addr, kp.public_key_bytes())
            .unwrap();
        let intent = make_intent(&chain);
        let id = engine.submit_intent(intent.clone()).await.unwrap();
        engine
            .place_bid(ExecutorBid {
                intent_id: id,
                executor_address: addr.clone(),
                executor_tier: ExecutorTier::Standard,
                bid_reward_bps: 10,
                estimated_time_ms: 300,
                placed_at: now(),
                signature: vec![],
            })
            .unwrap();
        engine.close_auction(id).await.unwrap();
        let proof = signed_proof(&kp, &intent, addr, "0xrestart-settlement");
        engine.submit_execution_proof(proof.clone()).await.unwrap();

        let restarted = Layer4Instant::new_with_verifier_nullifiers_and_store(
            chain,
            Some(Arc::new(TestEscrowVerifier::default())),
            Some(nullifiers.clone()),
            store.clone(),
        )
        .unwrap();
        assert!(matches!(
            restarted.get_status(&id),
            Some(TransferStatus::Settled { .. })
        ));
        assert!(nullifiers.is_spent(&settlement_nullifier(&id)));
        assert!(restarted.submit_execution_proof(proof).await.is_err());

        store.save(b"not a snapshot").unwrap();
        assert!(Layer4Instant::new_with_verifier_nullifiers_and_store(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
            Some(nullifiers),
            store,
        )
        .is_err());
    }

    #[tokio::test]
    async fn durable_snapshot_rejects_noncanonical_ids_and_unsupported_versions() {
        let chain = make_chain().await;
        let store = Arc::new(InMemoryLayer4StateStore::new());
        let engine = Layer4Instant::new_with_verifier_nullifiers_and_store(
            chain.clone(),
            Some(Arc::new(TestEscrowVerifier::default())),
            None,
            store.clone(),
        )
        .unwrap();
        engine.submit_intent(make_intent(&chain)).await.unwrap();
        let bytes = store.load().unwrap().expect("submitted snapshot");
        Layer4Instant::decode_snapshot(&bytes).unwrap();

        let mut changed_fields = Layer4Instant::decode_snapshot(&bytes).unwrap();
        changed_fields.intents[0].1.source_amount += 1;
        store
            .save(&Layer4Instant::encode_snapshot(&changed_fields).unwrap())
            .unwrap();
        let changed_fields = store.load().unwrap().expect("changed snapshot");
        assert!(Layer4Instant::decode_snapshot(&changed_fields).is_err());

        let mut changed_cache = Layer4Instant::decode_snapshot(&bytes).unwrap();
        changed_cache.intents[0].1.intent_id[0] ^= 1;
        store
            .save(&Layer4Instant::encode_snapshot(&changed_cache).unwrap())
            .unwrap();
        let changed_cache = store.load().unwrap().expect("changed cache snapshot");
        assert!(Layer4Instant::decode_snapshot(&changed_cache).is_err());

        let mut unsupported = Layer4Instant::decode_snapshot(&bytes).unwrap();
        unsupported.version += 1;
        store
            .save(&Layer4Instant::encode_snapshot(&unsupported).unwrap())
            .unwrap();
        let unsupported = store.load().unwrap().expect("unsupported snapshot");
        assert!(Layer4Instant::decode_snapshot(&unsupported).is_err());
    }

    #[tokio::test]
    async fn test_background_timeout_sweep_uses_failure_accounting() {
        let layer4 = Arc::new(Layer4Instant::new_with_escrow_verifier(
            make_chain().await,
            Some(Arc::new(TestEscrowVerifier::default())),
        ));
        let id = drive_to_execution_started(&layer4).await;
        let started_at = match layer4.get_status(&id) {
            Some(TransferStatus::ExecutionStarted { started_at, .. }) => started_at,
            other => panic!("expected execution started, got {other:?}"),
        };
        let deadline = started_at.saturating_add(EXECUTION_TIMEOUT.as_secs());

        assert_eq!(layer4.sweep_execution_timeouts_at(deadline), 0);
        assert_eq!(layer4.sweep_execution_timeouts_at(deadline + 1), 1);
        assert_eq!(layer4.sweep_execution_timeouts_at(deadline + 2), 0);
        assert!(matches!(
            layer4.get_status(&id),
            Some(TransferStatus::Failed {
                reason: FailureReason::ExecutorTimeout,
                ..
            })
        ));
    }
}
