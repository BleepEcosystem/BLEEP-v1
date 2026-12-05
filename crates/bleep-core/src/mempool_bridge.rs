//! # MempoolBridge — Sprint 3
//!
//! Background task that drains `Mempool` (P2P-facing) into `TransactionPool`
//! (execution-facing), connecting the networking layer to the block producer.
//!
//! ## Why two pools?
//!
//! | Pool              | Role                                   | API           |
//! |-------------------|----------------------------------------|---------------|
//! | `Mempool`         | Receives transactions from P2P gossip  | keyed HashMap |
//! | `TransactionPool` | Feeds `BlockProducer::peek_for_block`  | FIFO VecDeque |
//!
//! A staged transaction is removed only after the durable pool confirms it is
//! present. Rejected transactions remain staged and are retried.

use std::sync::Arc;
use std::time::Duration;

use crate::mempool::Mempool;
use crate::transaction_pool::TransactionPool;

use tracing::{debug, info};

/// How often to drain the Mempool into the TransactionPool.
const BRIDGE_INTERVAL_MS: u64 = 500; // 2× per second

/// Run the Mempool → TransactionPool bridge forever.
///
/// Call this inside `tokio::spawn`. It runs until the process exits.
pub async fn run_mempool_bridge(mempool: Arc<Mempool>, tx_pool: Arc<TransactionPool>) {
    let mut ticker = tokio::time::interval(Duration::from_millis(BRIDGE_INTERVAL_MS));

    info!(
        "[MempoolBridge] Started — draining every {}ms",
        BRIDGE_INTERVAL_MS
    );

    loop {
        ticker.tick().await;

        let pending = mempool.get_pending_transactions().await;
        if pending.is_empty() {
            continue;
        }

        let mut forwarded = 0usize;

        for tx in pending {
            let tx_id = tx.get_hash();

            if tx_pool.contains_transaction(&tx_id).await {
                mempool.remove_transaction(&tx_id).await;
                continue;
            }

            if tx_pool.add_transaction(tx.clone()).await {
                forwarded += 1;
                mempool.remove_transaction(&tx_id).await;
            } else {
                debug!(
                    "[MempoolBridge] tx_pool rejected {}; retaining staged transaction for retry",
                    tx_id
                );
            }
        }

        if forwarded > 0 {
            debug!(
                "[MempoolBridge] Forwarded {} txs to TransactionPool",
                forwarded
            );
        }
    }
}
