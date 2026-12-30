//! # Shard state projection
//!
//! A per-shard balance/metadata view used by the sharding module. The
//! authoritative ledger lives in [`crate::state_manager::StateManager`]; this
//! type is the compact, serialisable per-shard projection that shard snapshots
//! persist and replay.
//!
//! ## Invariants
//!
//! * Balances are `u128` micro-BLEEP, matching `StateManager`. They are never
//!   narrowed to `u64` anywhere in this module.
//! * Every mutation is checked arithmetic. A transfer that would overflow, or a
//!   debit larger than the balance, returns [`StateUpdateError`] instead of
//!   panicking or silently dropping the transaction.
//! * No error path panics: callers decide how to react to a rejected update.
//! * The type holds no cryptographic material and no stub cipher types.

use crate::ai::anomaly_detector::{detect_state_anomalies, StateAnomaly};
use crate::shard_manager::ShardManager;
use crate::value::Value;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A value transfer applied to a shard's balance projection.
///
/// Deliberately narrower than the node's wire `Transaction`: the shard
/// projection only needs the movement of value, and using `u128` here keeps it
/// consistent with [`crate::state_manager::StateManager`] (the wire type carries
/// `u64` amounts).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardTransfer {
    /// Debited account.
    pub from: String,
    /// Credited account.
    pub to: String,
    /// Amount to credit the receiver, in micro-BLEEP.
    pub amount: Value,
    /// Fee burned by this transfer, in micro-BLEEP.
    pub fee: Value,
}

impl ShardTransfer {
    /// Build a transfer with no fee.
    pub fn new(from: impl Into<String>, to: impl Into<String>, amount: Value) -> Self {
        Self {
            from: from.into(),
            to: to.into(),
            amount,
            fee: 0,
        }
    }
}

/// Failure modes for [`BlockchainState::update_state`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateUpdateError {
    /// The sender's balance is smaller than `amount + fee`.
    InsufficientBalance {
        /// Account that could not fund the transfer.
        account: String,
        /// Balance held at the time of the transfer.
        balance: Value,
        /// Amount plus fee required.
        required: Value,
    },
    /// `amount + fee` overflowed `u128`.
    AmountOverflow {
        /// Account whose transfer overflowed.
        account: String,
    },
    /// Crediting the receiver overflowed `u128`.
    BalanceOverflow {
        /// Account whose balance would have overflowed.
        account: String,
    },
    /// The state failed the deterministic anomaly detector.
    Anomaly(StateAnomaly),
}

impl std::fmt::Display for StateUpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StateUpdateError::InsufficientBalance {
                account,
                balance,
                required,
            } => write!(
                f,
                "insufficient balance for {account}: has {balance} microBLEEP, needs {required}"
            ),
            StateUpdateError::AmountOverflow { account } => {
                write!(f, "amount plus fee overflowed u128 for {account}")
            }
            StateUpdateError::BalanceOverflow { account } => {
                write!(f, "crediting {account} overflowed u128")
            }
            StateUpdateError::Anomaly(anomaly) => write!(f, "state anomaly detected: {anomaly}"),
        }
    }
}

impl std::error::Error for StateUpdateError {}

/// **Represents the blockchain state of a single shard.**
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockchainState {
    /// Account balances in micro-BLEEP (`u128`, matching `StateManager`).
    pub balances: HashMap<String, Value>,
    /// Smart contract and system metadata belonging to this shard.
    pub metadata: HashMap<String, String>,
    /// Merkle root over the shard's modified accounts, hex encoded.
    pub merkle_root: String,
    /// Shard this projection belongs to.
    pub shard_id: u64,
}

impl BlockchainState {
    /// **Initialize a new blockchain state (per shard)**
    pub fn new(shard_id: u64) -> Self {
        BlockchainState {
            balances: HashMap::new(),
            metadata: HashMap::new(),
            merkle_root: String::new(),
            shard_id,
        }
    }

    /// Apply `transactions` in order and recompute the Merkle root.
    ///
    /// Every transaction is all-or-nothing: a rejected transaction changes
    /// nothing, and the returned error identifies the offending account. The
    /// update is transactional per call — if any transaction fails, the state is
    /// left exactly as it was before the call.
    pub fn update_state(&mut self, transfers: &[ShardTransfer]) -> Result<(), StateUpdateError> {
        if transfers.is_empty() {
            // An empty batch is a no-op, not an inconsistent projection: without
            // this the anomaly gate below would reject it for having a root that
            // describes no modified accounts.
            return Ok(());
        }

        let mut staged = self.balances.clone();
        let mut modified_accounts: Vec<String> = Vec::new();

        for tx in transfers {
            let required =
                tx.amount
                    .checked_add(tx.fee)
                    .ok_or_else(|| StateUpdateError::AmountOverflow {
                        account: tx.from.clone(),
                    })?;

            let sender_balance = staged.get(&tx.from).copied().unwrap_or(0);
            let next_sender = sender_balance.checked_sub(required).ok_or_else(|| {
                StateUpdateError::InsufficientBalance {
                    account: tx.from.clone(),
                    balance: sender_balance,
                    required,
                }
            })?;
            staged.insert(tx.from.clone(), next_sender);

            // The fee is burned at the shard level; only `amount` is credited.
            let receiver_balance = staged.get(&tx.to).copied().unwrap_or(0);
            let next_receiver = receiver_balance.checked_add(tx.amount).ok_or_else(|| {
                StateUpdateError::BalanceOverflow {
                    account: tx.to.clone(),
                }
            })?;
            staged.insert(tx.to.clone(), next_receiver);

            if !modified_accounts.iter().any(|account| account == &tx.from) {
                modified_accounts.push(tx.from.clone());
            }
            if !modified_accounts.iter().any(|account| account == &tx.to) {
                modified_accounts.push(tx.to.clone());
            }
        }

        // Deterministic ordering: the root must not depend on transaction order
        // beyond the mutations themselves, or two nodes could disagree.
        modified_accounts.sort();
        let state_data: Vec<String> = modified_accounts
            .iter()
            .map(|account| format!("{}:{}", account, staged.get(account).copied().unwrap_or(0)))
            .collect();

        let mut candidate = Self {
            balances: staged,
            metadata: self.metadata.clone(),
            merkle_root: crate::state_merkle::calculate_merkle_root(&state_data),
            shard_id: self.shard_id,
        };

        if let Some(anomaly) = detect_state_anomalies(&candidate) {
            return Err(StateUpdateError::Anomaly(anomaly));
        }

        // Commit only after every check passed.
        std::mem::swap(self, &mut candidate);
        Ok(())
    }

    /// **Retrieves account balance**
    pub fn get_balance(&self, account: &str) -> Value {
        self.balances.get(account).copied().unwrap_or(0)
    }

    /// **Handles sharded state retrieval**
    pub fn get_shard_state(shard_id: u64, shard_manager: &ShardManager) -> Option<Self> {
        shard_manager.get_state_for_shard(shard_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tx(from: &str, to: &str, amount: u128, fee: u128) -> ShardTransfer {
        ShardTransfer {
            from: from.to_string(),
            to: to.to_string(),
            amount,
            fee,
        }
    }

    fn funded() -> BlockchainState {
        let mut state = BlockchainState::new(0);
        state.balances.insert("alice".into(), 1_000);
        state
    }

    #[test]
    fn transfers_debit_amount_plus_fee_and_credit_amount() {
        let mut state = funded();
        state.update_state(&[tx("alice", "bob", 100, 5)]).unwrap();
        assert_eq!(state.get_balance("alice"), 895);
        assert_eq!(state.get_balance("bob"), 100);
        assert!(!state.merkle_root.is_empty());
    }

    #[test]
    fn insufficient_balance_is_an_error_and_changes_nothing() {
        let mut state = funded();
        let before = state.clone();
        let error = state
            .update_state(&[tx("alice", "bob", 1_000, 5)])
            .unwrap_err();
        assert!(matches!(
            error,
            StateUpdateError::InsufficientBalance { .. }
        ));
        assert_eq!(state, before, "a rejected update must not mutate state");
    }

    #[test]
    fn unknown_sender_cannot_spend() {
        let mut state = funded();
        assert!(state.update_state(&[tx("mallory", "bob", 1, 1)]).is_err());
        assert_eq!(state.get_balance("mallory"), 0);
        assert_eq!(state.get_balance("bob"), 0);
    }

    #[test]
    fn amount_plus_fee_overflow_is_rejected() {
        let mut state = BlockchainState::new(0);
        state.balances.insert("alice".into(), u128::MAX);
        let error = state
            .update_state(&[tx("alice", "bob", u128::MAX, 1)])
            .unwrap_err();
        assert!(matches!(error, StateUpdateError::AmountOverflow { .. }));
    }

    #[test]
    fn credit_overflow_is_rejected() {
        let mut state = BlockchainState::new(0);
        state.balances.insert("alice".into(), 10);
        state.balances.insert("bob".into(), u128::MAX);
        let error = state.update_state(&[tx("alice", "bob", 1, 0)]).unwrap_err();
        assert!(matches!(error, StateUpdateError::BalanceOverflow { .. }));
        assert_eq!(state.get_balance("alice"), 10);
    }

    #[test]
    fn merkle_root_is_independent_of_transaction_order() {
        let mut first = funded();
        first.balances.insert("carol".into(), 500);
        let mut second = first.clone();

        first
            .update_state(&[tx("alice", "bob", 10, 0), tx("carol", "dave", 20, 0)])
            .unwrap();
        second
            .update_state(&[tx("carol", "dave", 20, 0), tx("alice", "bob", 10, 0)])
            .unwrap();

        assert_eq!(first.balances, second.balances);
        assert_eq!(first.merkle_root, second.merkle_root);
    }

    #[test]
    fn repeated_accounts_are_hashed_once_per_update() {
        let mut state = funded();
        state
            .update_state(&[tx("alice", "bob", 1, 0), tx("alice", "bob", 1, 0)])
            .unwrap();
        assert_eq!(state.get_balance("alice"), 998);
        assert_eq!(state.get_balance("bob"), 2);
    }
}
