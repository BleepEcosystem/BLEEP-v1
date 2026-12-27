use bleep_crypto::quantum_secure::QuantumSecure;
use bleep_state::state_manager::StateManager;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;

// Re-export these from bleep_p2p once available
pub struct PeerManager;
pub struct GossipProtocol;
pub struct MultiHopRouting;
pub struct DarkRouting;

/// Error type for P2P operations not yet implemented
#[derive(Debug)]
pub struct P2PNotImplementedError;

impl std::fmt::Display for P2PNotImplementedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "P2P networking not yet integrated (Phase 0: Crypto only)"
        )
    }
}

impl std::error::Error for P2PNotImplementedError {}

impl PeerManager {
    /// Add transaction to pool
    /// Currently unimplemented - P2P integration pending
    pub async fn add_transaction_to_pool(
        &self,
        _tx: ZKTransaction,
    ) -> Result<(), P2PNotImplementedError> {
        Err(P2PNotImplementedError)
    }
}

impl GossipProtocol {
    /// Broadcast message to network
    /// Currently unimplemented - P2P integration pending
    pub async fn broadcast_message(
        &self,
        _message: P2PMessage,
    ) -> Result<(), P2PNotImplementedError> {
        Err(P2PNotImplementedError)
    }
}

impl MultiHopRouting {
    /// Select a route for message
    /// Currently unimplemented - P2P integration pending
    pub async fn select_route(
        &self,
        _sender: &str,
        _receiver: &str,
    ) -> Result<Vec<String>, P2PNotImplementedError> {
        Err(P2PNotImplementedError)
    }

    /// Forward message along route
    /// Currently unimplemented - P2P integration pending
    pub async fn forward_message(
        &self,
        _route: Vec<String>,
        _message: P2PMessage,
    ) -> Result<(), P2PNotImplementedError> {
        Err(P2PNotImplementedError)
    }
}

impl DarkRouting {
    /// Select anonymous route
    /// Currently unimplemented - P2P integration pending
    pub async fn select_anonymous_route(
        &self,
        _sender: &str,
    ) -> Result<Vec<String>, P2PNotImplementedError> {
        Err(P2PNotImplementedError)
    }

    /// Forward message anonymously
    /// Currently unimplemented - P2P integration pending
    pub async fn forward_anonymous(
        &self,
        _route: Vec<String>,
        _message: P2PMessage,
    ) -> Result<(), P2PNotImplementedError> {
        Err(P2PNotImplementedError)
    }
}

/// Peer-to-peer message types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum P2PMessage {
    Transaction(ZKTransaction),
    Block(Box<Block>),
    Consensus(ConsensusMessage),
}

/// Represents a Zero-Knowledge Proof (ZKP)-based transaction
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ZKTransaction {
    #[serde(default = "legacy_transaction_version")]
    pub version: u16,
    pub chain_id: String,
    pub sender: String,
    pub receiver: String,
    /// Transferred amount in micro-BLEEP.
    ///
    /// `u128` matches the authoritative ledger (`StateManager` balances) and
    /// every reservation sum, so no ledger arithmetic can overflow here. A
    /// single transaction is still bounded by [`MAX_TRANSACTION_AMOUNT`],
    /// because the signed payload commits to a `u64`; the bound is enforced by
    /// [`ZKTransaction::payload_amount`] and never by truncation.
    pub amount: u128,
    #[serde(default)]
    pub fee: u128,
    pub timestamp: u64,
    pub nonce: u64,
    pub signature: Vec<u8>,
}

fn legacy_transaction_version() -> u16 {
    1
}

pub const MAX_PENDING_NONCE_GAP: u64 = 64;
/// One extra slot lets the missing lowest nonce arrive after the full gap.
pub const MAX_PENDING_PER_SENDER: usize = MAX_PENDING_NONCE_GAP as usize + 1;
/// Accounted transaction bytes per pool; excludes container and allocator overhead.
pub const MAX_POOL_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_POOL_ENTRIES: usize = 20_000;

pub(crate) fn configured_pool_limits(
    requested_entries: usize,
    requested_bytes: usize,
) -> (usize, usize) {
    let host_ram_bytes = host_ram_bytes().unwrap_or(MAX_POOL_BYTES as u64) as usize;
    let host_aware_bytes = (MAX_POOL_BYTES).min(host_ram_bytes / 20).max(1);
    let base_entries = requested_entries.min(MAX_POOL_ENTRIES);
    let base_bytes = requested_bytes.min(MAX_POOL_BYTES).min(host_aware_bytes);

    let max_entries =
        configured_pool_limit("BLEEP_MEMPOOL_MAX_ENTRIES", base_entries, MAX_POOL_ENTRIES);
    let max_bytes = configured_pool_limit(
        "BLEEP_MEMPOOL_MAX_BYTES",
        base_bytes,
        host_aware_bytes.max(base_bytes),
    );
    (max_entries, max_bytes)
}

fn host_ram_bytes() -> Option<u64> {
    std::fs::read_to_string("/proc/meminfo")
        .ok()?
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name != "MemTotal" {
                return None;
            }
            let kb = value.split_whitespace().next()?.parse::<u64>().ok()?;
            Some(kb.saturating_mul(1024))
        })
}

fn configured_pool_limit(name: &str, requested: usize, ceiling: usize) -> usize {
    let default = requested.min(ceiling);
    match std::env::var(name) {
        Ok(value) => match value.parse::<usize>() {
            Ok(limit) => limit.min(ceiling),
            Err(error) => {
                log::error!("Ignoring invalid {name}={value:?}: {error}");
                default
            }
        },
        Err(std::env::VarError::NotPresent) => default,
        Err(error) => {
            log::error!("Unable to read {name}: {error}");
            default
        }
    }
}
/// Maximum compact transaction payload size for a single P2P frame.
pub const MAX_TRANSACTION_BYTES: usize = 60 * 1024;
pub const MIN_TRANSACTION_FEE: u64 = 1;

/// Largest `amount` or `fee` a single signed transaction can carry.
///
/// The signed payload (`bleep_crypto::tx_signer::tx_payload*`) commits to `u64`
/// money fields, so a larger value could never be authorized by any signature and
/// must be rejected rather than truncated. This is a *per-transaction* ceiling,
/// not a ledger one: balances, reservation sums and fee totals are `u128`, and the
/// protocol supply cap (2·10^8 BLEEP = 2·10^14 micro-BLEEP) is far below it.
pub const MAX_TRANSACTION_AMOUNT: u128 = u64::MAX as u128;

/// A money value outside the range the signed payload can commit to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoneyRangeError {
    /// Field name (`"amount"` or `"fee"`).
    pub field: &'static str,
    /// Rejected value.
    pub value: u128,
}

impl std::fmt::Display for MoneyRangeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "transaction {} {} exceeds the maximum {} the signed payload can carry",
            self.field, self.value, MAX_TRANSACTION_AMOUNT
        )
    }
}

impl std::error::Error for MoneyRangeError {}

/// Narrow a ledger money value to the `u64` width of the signed payload.
///
/// Returns an error instead of truncating: a silent wrap here would let two
/// different amounts produce the same signed bytes.
pub fn payload_money(field: &'static str, value: u128) -> Result<u64, MoneyRangeError> {
    u64::try_from(value).map_err(|_| MoneyRangeError { field, value })
}

/// Ledger view of a committed block-body transaction.
///
/// Widening, so it cannot fail: the block body's `u64` money always fits the
/// ledger's `u128`.
pub fn from_block_transaction(transaction: &crate::block::Transaction) -> ZKTransaction {
    ZKTransaction {
        version: transaction.version,
        chain_id: transaction.chain_id.clone(),
        sender: transaction.sender.clone(),
        receiver: transaction.receiver.clone(),
        amount: u128::from(transaction.amount),
        fee: u128::from(transaction.fee),
        timestamp: transaction.timestamp,
        nonce: transaction.nonce,
        signature: transaction.signature.clone(),
    }
}

/// Deterministic hash for a transaction whose money fields cannot be represented
/// in the signed payload.
///
/// Domain separated from [`bleep_crypto::tx_signer::tx_payload`], so such a
/// transaction never shares an id with a valid one; and it commits to all 16 bytes
/// of each field, so two out-of-range transactions never collide either.
pub fn out_of_range_transaction_hash(amount: u128, fee: u128) -> String {
    use sha3::{Digest, Sha3_256};
    let mut hasher = Sha3_256::new();
    hasher.update(b"BLEEP_TX_OUT_OF_RANGE_ID_V1\0");
    hasher.update(amount.to_le_bytes());
    hasher.update(fee.to_le_bytes());
    hex::encode(hasher.finalize())
}

pub fn pending_admission_allowed(
    state: &StateManager,
    pending: &[ZKTransaction],
    candidate: &ZKTransaction,
) -> bool {
    let committed_nonce = state.get_nonce(&candidate.sender);
    let pending_nonces: BTreeSet<u64> = pending
        .iter()
        .filter(|tx| tx.sender == candidate.sender)
        .map(|tx| tx.nonce)
        .collect();
    if candidate.nonce == u64::MAX
        || candidate.nonce < committed_nonce
        || pending_nonces.contains(&candidate.nonce)
        || candidate.nonce > committed_nonce.saturating_add(MAX_PENDING_NONCE_GAP)
        || pending
            .iter()
            .filter(|tx| tx.sender == candidate.sender)
            .count()
            >= MAX_PENDING_PER_SENDER
    {
        return false;
    }

    let reserved = pending
        .iter()
        .filter(|tx| tx.sender == candidate.sender)
        .try_fold(0u128, |total, tx| {
            total.checked_add(tx.amount.checked_add(tx.fee)?)
        });
    let Some(reserved) = reserved else {
        return false;
    };
    let Some(candidate_total) = candidate.amount.checked_add(candidate.fee) else {
        return false;
    };
    let Some(required) = reserved.checked_add(candidate_total) else {
        return false;
    };
    required <= state.get_balance(&candidate.sender)
}

pub fn transaction_size(transaction: &ZKTransaction) -> usize {
    transaction
        .chain_id
        .len()
        .saturating_add(transaction.sender.len())
        .saturating_add(transaction.receiver.len())
        .saturating_add(transaction.signature.len())
        .saturating_add(std::mem::size_of::<u16>())
        // amount + fee are u128, timestamp + nonce are u64.
        .saturating_add(2 * std::mem::size_of::<u128>())
        .saturating_add(2 * std::mem::size_of::<u64>())
}

pub fn compact_transaction_size(transaction: &ZKTransaction) -> Result<usize, String> {
    bincode::serde::encode_to_vec(transaction, bincode::config::standard())
        .map(|payload| payload.len())
        .map_err(|error| format!("Failed to encode compact transaction: {error}"))
}

pub fn compare_fee_priority(left: &ZKTransaction, right: &ZKTransaction) -> std::cmp::Ordering {
    let left_size = transaction_size(left).max(1) as u128;
    let right_size = transaction_size(right).max(1) as u128;
    (left.fee * right_size)
        .cmp(&(right.fee * left_size))
        .then_with(|| left.get_hash().cmp(&right.get_hash()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorStakeAction {
    pub label: String,
    pub kyber_public_key: Vec<u8>,
    pub vrf_public_key: Vec<u8>,
}

const VALIDATOR_STAKE_RECEIVER_PREFIX: &str = "bleep:validator-stake:v1:";

pub fn parse_validator_stake_receiver(
    receiver: &str,
) -> Result<Option<ValidatorStakeAction>, String> {
    let Some(encoded) = receiver.strip_prefix(VALIDATOR_STAKE_RECEIVER_PREFIX) else {
        return Ok(None);
    };
    let mut fields = encoded.split(':');
    let label = fields
        .next()
        .and_then(|value| hex::decode(value).ok())
        .and_then(|value| String::from_utf8(value).ok())
        .filter(|value| {
            !value.trim().is_empty()
                && value.len() <= 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
        .ok_or_else(|| "invalid validator stake label".to_string())?;
    let kyber_public_key = fields
        .next()
        .and_then(|value| hex::decode(value).ok())
        .filter(|value| value.len() == 1568)
        .ok_or_else(|| "invalid validator stake Kyber key".to_string())?;
    let vrf_public_key = fields
        .next()
        .and_then(|value| hex::decode(value).ok())
        .ok_or_else(|| "invalid validator stake VRF key encoding".to_string())?;
    if fields.next().is_some() || vrf_public_key.len() != 32 {
        return Err("invalid validator stake receiver encoding".into());
    }

    let canonical = bleep_crypto::tx_signer::validator_stake_receiver(
        &label,
        &kyber_public_key,
        &vrf_public_key,
    );
    if canonical != receiver {
        return Err("non-canonical validator stake receiver".into());
    }

    Ok(Some(ValidatorStakeAction {
        label,
        kyber_public_key,
        vrf_public_key,
    }))
}

pub fn validator_bond_account(label: &str, timestamp: u64) -> String {
    format!("bleep:validator-bond:val-{label}-{timestamp}")
}

pub fn validator_id(label: &str, timestamp: u64) -> String {
    format!("val-{label}-{timestamp}")
}

pub fn transaction_execution_receiver(
    sender: &str,
    receiver: &str,
    timestamp: u64,
) -> Result<String, String> {
    match parse_validator_stake_receiver(receiver)? {
        Some(action) => Ok(validator_bond_account(&action.label, timestamp)),
        None => {
            if sender == receiver {
                return Err(format!("Self-transfer rejected for {sender}"));
            }
            Ok(receiver.to_string())
        }
    }
}

impl ZKTransaction {
    /// Creates a new ZKP transaction and signs it with quantum-safe signature (SPHINCS+)
    pub fn new(sender: &str, receiver: &str, amount: u128, quantum_secure: &QuantumSecure) -> Self {
        let timestamp = Utc::now().timestamp() as u64;
        let data = format!("{}{}{}{}", sender, receiver, amount, timestamp);
        let signature = quantum_secure.sign(data.as_bytes());
        Self {
            version: 1,
            chain_id: bleep_crypto::DEFAULT_CHAIN_ID.to_string(),
            sender: sender.to_string(),
            receiver: receiver.to_string(),
            amount,
            fee: 0,
            timestamp,
            nonce: 0,
            signature,
        }
    }

    /// Verifies transaction validity using quantum-safe signatures (SPHINCS+)
    pub fn verify(&self, quantum_secure: &QuantumSecure) -> bool {
        let data = format!(
            "{}{}{}{}",
            self.sender, self.receiver, self.amount, self.timestamp
        );
        quantum_secure.verify(data.as_bytes(), &self.signature)
    }

    /// Money fields narrowed to the width the signed payload commits to.
    ///
    /// Signing and verification must use exactly these values; a transaction whose
    /// amount or fee does not fit returns [`MoneyRangeError`] instead of a silently
    /// truncated payload.
    pub fn payload_amount(&self) -> Result<u64, MoneyRangeError> {
        payload_money("amount", self.amount)
    }

    /// See [`ZKTransaction::payload_amount`].
    pub fn payload_fee(&self) -> Result<u64, MoneyRangeError> {
        payload_money("fee", self.fee)
    }

    /// Verify the versioned transaction signature and bind its key to `sender`.
    pub fn verify_account_authorization(&self) -> bool {
        const SPHINCS_PK_LEN: usize = 64;
        if self.chain_id.is_empty() || self.signature.len() <= SPHINCS_PK_LEN {
            return false;
        }
        // An out-of-range amount or fee cannot be authorized by any signature: the
        // payload commits to `u64`, so refuse rather than sign over a truncated
        // value.
        let (Ok(amount), Ok(fee)) = (self.payload_amount(), self.payload_fee()) else {
            return false;
        };
        let (pk_bytes, sig_bytes) = self.signature.split_at(SPHINCS_PK_LEN);
        if !bleep_crypto::account_address_matches_public_key(&self.sender, pk_bytes) {
            return false;
        }
        let payload = match self.version {
            1 if fee == 0 => match parse_validator_stake_receiver(&self.receiver) {
                Ok(Some(action)) => bleep_crypto::tx_signer::validator_stake_payload(
                    &self.chain_id,
                    &self.sender,
                    bleep_crypto::tx_signer::ValidatorKeyBindings {
                        label: &action.label,
                        kyber_public_key: &action.kyber_public_key,
                        vrf_public_key: &action.vrf_public_key,
                    },
                    amount,
                    self.timestamp,
                    self.nonce,
                ),
                Ok(None) => bleep_crypto::tx_signer::tx_payload(
                    &self.chain_id,
                    &self.sender,
                    &self.receiver,
                    amount,
                    self.timestamp,
                    self.nonce,
                ),
                Err(_) => return false,
            },
            2 if fee > 0 => match parse_validator_stake_receiver(&self.receiver) {
                Ok(Some(action)) => bleep_crypto::tx_signer::validator_stake_payload_v2(
                    &self.chain_id,
                    &self.sender,
                    bleep_crypto::tx_signer::ValidatorKeyBindings {
                        label: &action.label,
                        kyber_public_key: &action.kyber_public_key,
                        vrf_public_key: &action.vrf_public_key,
                    },
                    amount,
                    fee,
                    self.timestamp,
                    self.nonce,
                ),
                Ok(None) => bleep_crypto::tx_signer::tx_payload_v2(
                    &self.chain_id,
                    &self.sender,
                    &self.receiver,
                    amount,
                    fee,
                    self.timestamp,
                    self.nonce,
                ),
                Err(_) => return false,
            },
            _ => return false,
        };
        bleep_crypto::verify_tx_signature_for_address(&payload, sig_bytes, pk_bytes, &self.sender)
    }
}

/// Consensus message types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ConsensusMessage {
    Propose,
    Vote,
    Commit,
}

use crate::block::Block;

/// Manages transaction lifecycle and validation
// Cleanup PR-4: fields' only readers were removed dead pub fns; retained for state shape.
#[allow(dead_code)]
pub struct TransactionManager {
    quantum_secure: Arc<QuantumSecure>,
    pub(crate) peer_manager: Arc<PeerManager>,
    pub(crate) gossip_protocol: Arc<GossipProtocol>,
    pub(crate) multi_hop_routing: Arc<MultiHopRouting>,
    pub(crate) dark_routing: Arc<DarkRouting>,
}

impl Default for TransactionManager {
    fn default() -> Self {
        Self::new(
            Arc::new(PeerManager),
            Arc::new(GossipProtocol),
            Arc::new(MultiHopRouting),
            Arc::new(DarkRouting),
        )
    }
}

impl TransactionManager {
    /// Creates a new TransactionManager with quantum-secure cryptography
    pub fn new(
        peer_manager: Arc<PeerManager>,
        gossip_protocol: Arc<GossipProtocol>,
        multi_hop_routing: Arc<MultiHopRouting>,
        dark_routing: Arc<DarkRouting>,
    ) -> Self {
        Self {
            quantum_secure: Arc::new(QuantumSecure::keygen()),
            peer_manager,
            gossip_protocol,
            multi_hop_routing,
            dark_routing,
        }
    }

    /// Routes a transaction securely over multiple hops
    pub async fn route_transaction(
        &self,
        sender: &str,
        receiver: &str,
        transaction: ZKTransaction,
    ) {
        let route = match self.multi_hop_routing.select_route(sender, receiver).await {
            Ok(r) => r,
            Err(_) => return,
        };
        let _ = self
            .multi_hop_routing
            .forward_message(route, P2PMessage::Transaction(transaction))
            .await;
    }
}

#[cfg(test)]
mod money_width_tests {
    use super::*;

    fn ledger_tx(amount: u128, fee: u128) -> ZKTransaction {
        ZKTransaction {
            version: 2,
            chain_id: bleep_crypto::DEFAULT_CHAIN_ID.to_string(),
            sender: "BLEEP1sender".to_string(),
            receiver: "BLEEP1receiver".to_string(),
            amount,
            fee,
            timestamp: 1_700_000_000,
            nonce: 3,
            signature: Vec::new(),
        }
    }

    #[test]
    fn payload_money_rejects_values_the_signed_payload_cannot_hold() {
        assert_eq!(payload_money("amount", 0).expect("zero fits"), 0);
        assert_eq!(
            payload_money("amount", MAX_TRANSACTION_AMOUNT).expect("boundary fits"),
            u64::MAX
        );
        assert!(payload_money("fee", MAX_TRANSACTION_AMOUNT + 1).is_err());
    }

    #[test]
    fn out_of_range_transactions_get_distinct_domain_separated_ids() {
        let first = out_of_range_transaction_hash(MAX_TRANSACTION_AMOUNT + 1, 1);
        let second = out_of_range_transaction_hash(MAX_TRANSACTION_AMOUNT + 2, 1);
        assert_ne!(first, second);
        assert_eq!(first.len(), 64);
    }

    #[test]
    fn ledger_transactions_narrow_only_when_the_block_body_can_hold_them() {
        let ledger = ledger_tx(42, 1);
        assert_eq!(ledger.payload_amount().expect("fits"), 42);
        assert_eq!(ledger.payload_fee().expect("fits"), 1);
        let block = crate::block::Transaction::from_ledger(&ledger).expect("fits");
        assert_eq!((block.amount, block.fee), (42, 1));

        let oversized = ledger_tx(MAX_TRANSACTION_AMOUNT + 1, 1);
        assert!(crate::block::Transaction::from_ledger(&oversized).is_none());
        assert!(oversized.payload_amount().is_err());
        // The id stays canonical and cannot collide with a valid transaction's.
        assert_eq!(oversized.get_hash().len(), 64);
        assert_ne!(oversized.get_hash(), ledger.get_hash());
    }

    #[test]
    fn block_body_money_survives_the_round_trip() {
        let block = crate::block::Transaction {
            version: 2,
            chain_id: bleep_crypto::DEFAULT_CHAIN_ID.to_string(),
            sender: "BLEEP1sender".to_string(),
            receiver: "BLEEP1receiver".to_string(),
            amount: 3_000_000_000,
            fee: 1,
            timestamp: 1_700_000_000,
            nonce: 7,
            signature: Vec::new(),
        };
        let ledger = from_block_transaction(&block);
        assert_eq!((ledger.amount, ledger.fee), (3_000_000_000, 1));
        let back = crate::block::Transaction::from_ledger(&ledger).expect("fits");
        assert_eq!((back.amount, back.fee), (block.amount, block.fee));
        assert_eq!(back.nonce, block.nonce);
    }
}
