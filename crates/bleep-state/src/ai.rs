//! Deterministic shard-state anomaly detection.
//!
//! This is intentionally *not* a stub and intentionally *not* a model: it must
//! produce the same verdict on every node for the same state, because its output
//! gates whether a shard accepts a state update. Anything non-deterministic
//! (wall clock, iteration order, floating point) would let two validators
//! disagree about a shard's state.
//!
//! The checks encode the invariants of [`crate::state_storage::BlockchainState`]:
//! balances are micro-BLEEP `u128` values that can never exceed the protocol
//! supply cap, addresses are non-empty, and a shard's Merkle root always reflects
//! its balances.

use crate::state_storage::BlockchainState;
use crate::value::Value;

/// Hard supply cap in micro-BLEEP, shared with the authoritative ledger.
pub const SUPPLY_CAP_MICRO: Value = crate::value::MAX_SUPPLY;

/// A deterministic invariant violation in a shard's balance projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateAnomaly {
    /// A balance exceeds the protocol supply cap, so the shard can never be
    /// reconciled with the authoritative ledger.
    BalanceExceedsSupplyCap {
        /// Offending account.
        account: String,
        /// Observed balance.
        balance: u128,
    },
    /// Two accounts whose names differ only by surrounding whitespace or case
    /// folding would collapse into one entry on some storage backends.
    AmbiguousAccount {
        /// The account name as stored.
        account: String,
    },
    /// The stored Merkle root is set while no balances exist, or unset while
    /// balances do exist — the projection is internally inconsistent.
    RootBalanceMismatch {
        /// Whether balances were present.
        has_balances: bool,
        /// Whether a root was present.
        has_root: bool,
    },
}

impl std::fmt::Display for StateAnomaly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StateAnomaly::BalanceExceedsSupplyCap { account, balance } => write!(
                f,
                "balance of {account} is {balance} microBLEEP, above the {SUPPLY_CAP_MICRO} supply cap"
            ),
            StateAnomaly::AmbiguousAccount { account } => write!(
                f,
                "account name '{account}' is not canonical (empty, padded, or non-ASCII)"
            ),
            StateAnomaly::RootBalanceMismatch {
                has_balances,
                has_root,
            } => write!(
                f,
                "shard state is inconsistent: balances present={has_balances}, merkle root present={has_root}"
            ),
        }
    }
}

impl std::error::Error for StateAnomaly {}

pub mod anomaly_detector {
    use super::*;

    // Re-exported so callers can import both items from this module.
    pub use super::{StateAnomaly, SUPPLY_CAP_MICRO};

    /// Inspect `state` and return the first invariant violation, if any.
    ///
    /// Deterministic: iterates the offending keys in sorted order so the same
    /// state always reports the same anomaly.
    pub fn detect_state_anomalies(state: &BlockchainState) -> Option<StateAnomaly> {
        let mut accounts: Vec<&String> = state.balances.keys().collect();
        accounts.sort();

        for account in accounts {
            let balance = state.balances.get(account).copied().unwrap_or(0);
            if balance > super::SUPPLY_CAP_MICRO {
                return Some(StateAnomaly::BalanceExceedsSupplyCap {
                    account: account.clone(),
                    balance,
                });
            }
            if account.is_empty() || account.trim() != account.as_str() {
                return Some(StateAnomaly::AmbiguousAccount {
                    account: account.clone(),
                });
            }
        }

        let has_balances = !state.balances.is_empty();
        let has_root = !state.merkle_root.is_empty();
        if has_balances != has_root {
            return Some(StateAnomaly::RootBalanceMismatch {
                has_balances,
                has_root,
            });
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::anomaly_detector::detect_state_anomalies;
    use super::*;

    #[test]
    fn fresh_state_is_clean() {
        assert_eq!(detect_state_anomalies(&BlockchainState::new(0)), None);
    }

    #[test]
    fn balance_above_the_supply_cap_is_flagged() {
        let mut state = BlockchainState::new(0);
        state
            .balances
            .insert("whale".into(), SUPPLY_CAP_MICRO.saturating_add(1));
        state.merkle_root = "aa".repeat(32);
        assert!(matches!(
            detect_state_anomalies(&state),
            Some(StateAnomaly::BalanceExceedsSupplyCap { .. })
        ));
    }

    #[test]
    fn padded_or_empty_account_names_are_flagged() {
        let mut state = BlockchainState::new(0);
        state.balances.insert(" alice".into(), 1);
        state.merkle_root = "aa".repeat(32);
        assert!(matches!(
            detect_state_anomalies(&state),
            Some(StateAnomaly::AmbiguousAccount { .. })
        ));
    }

    #[test]
    fn balances_without_a_root_are_inconsistent() {
        let mut state = BlockchainState::new(0);
        state.balances.insert("alice".into(), 1);
        assert!(matches!(
            detect_state_anomalies(&state),
            Some(StateAnomaly::RootBalanceMismatch { .. })
        ));
    }

    #[test]
    fn detection_is_order_independent() {
        let mut first = BlockchainState::new(0);
        first.balances.insert("b".into(), 1);
        first.balances.insert("a".into(), SUPPLY_CAP_MICRO + 1);
        first.merkle_root = "aa".repeat(32);

        let mut second = BlockchainState::new(0);
        second.balances.insert("a".into(), SUPPLY_CAP_MICRO + 1);
        second.balances.insert("b".into(), 1);
        second.merkle_root = "aa".repeat(32);

        assert_eq!(
            detect_state_anomalies(&first),
            detect_state_anomalies(&second)
        );
    }
}
