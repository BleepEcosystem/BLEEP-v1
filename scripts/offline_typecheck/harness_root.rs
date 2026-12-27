//! Type-check harness for `crates/bleep-core/src/transaction.rs`.
//!
//! `cargo check` cannot run in this sandbox (no crates.io mirror, no vendor
//! tree), so the real file is compiled against hand-written stubs of the exact
//! APIs it touches. This is NOT a substitute for `cargo check`: it proves the
//! file type-checks against these signatures, nothing more. The stub signatures
//! were copied from the real crates in this repository.
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]

pub mod block {
    pub const SPHINCS_PK_LEN: usize = 64;
    pub const SPHINCS_SIG_LEN: usize = 49_856;

    #[derive(Debug, Clone)]
    pub struct Transaction {
        pub version: u16,
        pub chain_id: String,
        pub sender: String,
        pub receiver: String,
        pub amount: u64,
        pub fee: u64,
        pub timestamp: u64,
        pub nonce: u64,
        pub signature: Vec<u8>,
    }

    #[derive(Debug, Clone)]
    pub struct Block {
        pub index: u64,
        pub transactions: Vec<Transaction>,
    }

    impl Block {
        pub fn compute_hash(&self) -> String {
            String::new()
        }
    }

    impl Transaction {
        pub fn tx_hash(&self) -> [u8; 32] {
            [0u8; 32]
        }

        /// Faithful copy of `crates/bleep-core/src/block.rs::Transaction::from_ledger`.
        pub fn from_ledger(
            transaction: &crate::transaction::ZKTransaction,
        ) -> Option<Transaction> {
            Some(Transaction {
                version: transaction.version,
                chain_id: transaction.chain_id.clone(),
                sender: transaction.sender.clone(),
                receiver: transaction.receiver.clone(),
                amount: u64::try_from(transaction.amount).ok()?,
                fee: u64::try_from(transaction.fee).ok()?,
                timestamp: transaction.timestamp,
                nonce: transaction.nonce,
                signature: transaction.signature.clone(),
            })
        }
    }
}

#[path = "transaction.rs"]
pub mod transaction;

#[path = "mempool.rs"]
pub mod mempool;
