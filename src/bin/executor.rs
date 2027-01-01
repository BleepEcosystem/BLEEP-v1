//! # BLEEP Connect Executor Node
//!
//! Standalone binary that participates in the BLEEP Connect Layer 4
//! intent-filling market with **real destination-chain execution** (§8).
//!
//! ## Lifecycle
//! ```text
//! 1. Load/generate the SPHINCS+ signing keypair (proof signatures)
//! 2. If BLEEP_EXECUTOR_PRIVATE_KEY is set, build a real
//!    EvmDestinationExecutor (signed broadcast + receipt/finality
//!    monitoring on Sepolia). Without it the node refuses to bid —
//!    it never simulates execution (§19: no simulated execution in
//!    production paths, no fabricated tx hashes).
//! 3. Register the executor profile on the node
//!    (POST /rpc/connect/executor/register).
//! 4. Poll loop (BLEEP_EXECUTOR_POLL_MS, default 500ms):
//!    a. GET  /rpc/connect/intents/pending
//!    b. build_bid(intent) → POST /rpc/connect/bid
//!    c. Poll GET /rpc/connect/intent/<id> until the auction is won
//!       (status ExecutionStarted with this executor as winner)
//!    d. execute_remote(intent) — real broadcast via the configured
//!       EvmDestinationExecutor; returns the signed ExecutionProof
//!    e. POST /rpc/connect/execution-proof (node runs settlement gates)
//! 5. Print metrics every 60 s
//! ```
//!
//! ## Environment variables
//! | Variable                     | Default                    | Description                         |
//! |------------------------------|----------------------------|-------------------------------------|
//! | BLEEP_RPC                    | http://127.0.0.1:8545      | BLEEP node RPC base URL             |
//! | BLEEP_RPC_TOKEN              | (none)                     | Bearer token for authed endpoints   |
//! | BLEEP_EXECUTOR_KEY           | (ephemeral)                | Hex SPHINCS+ key bundle (proof signing) |
//! | BLEEP_EXECUTOR_PRIVATE_KEY   | (unset → poll-only)        | EVM private key (hex) for destination execution |
//! | BLEEP_EXECUTOR_RPC_URL       | https://rpc.sepolia.org    | Destination-chain JSON-RPC URL      |
//! | BLEEP_EXECUTOR_CHAIN_ID      | 11155111                   | Destination EIP-155 chain id        |
//! | BLEEP_EXECUTOR_FINALITY      | 12                         | Confirmations before reporting success |
//! | BLEEP_EXECUTOR_CAPITAL_BLEEP | 10_000_000                 | µBLEEP capital deposited on BLEEP   |
//! | BLEEP_EXECUTOR_CAPITAL_ETH   | 5_000_000_000_000_000_000  | Wei capital deposited on Ethereum   |
//! | BLEEP_EXECUTOR_POLL_MS       | 500                        | Intent poll interval in ms          |
//! | BLEEP_EXECUTOR_RISK          | Medium                     | Conservative / Medium / Aggressive  |

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio::time::sleep;
use tracing::{debug, error, info, warn};

use bleep_interop::adapters::{EvmDestinationExecutor, EvmExecutorConfig, PrivateKeySigner};
use bleep_interop::crypto::ClassicalKeyPair;
use bleep_interop::executor::{ExecutionStrategy, ExecutorNode, RiskTolerance};
use bleep_interop::types::{ChainId, ExecutorTier, InstantIntent, UniversalAddress};

// ── Constants ─────────────────────────────────────────────────────────────────
const DEFAULT_CAPITAL_BLEEP: u128 = 10_000_000; // 0.1 BLEEP
const DEFAULT_CAPITAL_ETH: u128 = 5_000_000_000_000_000_000; // 5 ETH in wei
const DEFAULT_POLL_MS: u64 = 500;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    info!("╔══════════════════════════════════════════════════════════╗");
    info!("║  BLEEP Connect Executor Node                             ║");
    info!("║  Layer 4 Instant Intent Market Maker (real execution)    ║");
    info!("╚══════════════════════════════════════════════════════════╝");

    if let Err(e) = run().await {
        tracing::error!("❌ Executor failed: {}", e);
        std::process::exit(1);
    }
}

fn tier_name(tier: ExecutorTier) -> &'static str {
    match tier {
        ExecutorTier::Bootstrap => "bootstrap",
        ExecutorTier::Standard => "standard",
        ExecutorTier::Premium => "premium",
        ExecutorTier::Institutional => "institutional",
    }
}

fn env_u128(name: &str, default: u128) -> u128 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // ── Config ────────────────────────────────────────────────────────────────
    let rpc_base =
        std::env::var("BLEEP_RPC").unwrap_or_else(|_| "http://127.0.0.1:8545".to_string());
    let rpc_token = std::env::var("BLEEP_RPC_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    let capital_bleep = env_u128("BLEEP_EXECUTOR_CAPITAL_BLEEP", DEFAULT_CAPITAL_BLEEP);
    let capital_eth = env_u128("BLEEP_EXECUTOR_CAPITAL_ETH", DEFAULT_CAPITAL_ETH);
    let poll_ms = env_u64("BLEEP_EXECUTOR_POLL_MS", DEFAULT_POLL_MS);
    let risk = match std::env::var("BLEEP_EXECUTOR_RISK")
        .unwrap_or_default()
        .to_lowercase()
        .as_str()
    {
        "conservative" => RiskTolerance::Conservative,
        "aggressive" => RiskTolerance::Aggressive,
        _ => RiskTolerance::Medium,
    };

    // ── SPHINCS+ keypair (proof signatures) ───────────────────────────────────
    let keypair = if let Ok(hex_seed) = std::env::var("BLEEP_EXECUTOR_KEY") {
        let bytes = hex::decode(&hex_seed)
            .map_err(|_| "BLEEP_EXECUTOR_KEY must be valid hex-encoded SPHINCS+ key bundle")?;
        ClassicalKeyPair::from_bytes(&bytes)?
    } else {
        let kp = ClassicalKeyPair::generate();
        info!("🔑 Generated ephemeral keypair (set BLEEP_EXECUTOR_KEY to persist)");
        kp
    };

    let pub_hex = hex::encode(keypair.public_key_bytes());
    info!("🔑 Executor public key: {}…", &pub_hex[..16]);
    let executor_addr = UniversalAddress::new(ChainId::BLEEP, pub_hex.clone());

    // ── Destination executor (real EVM execution, §8) ─────────────────────────
    // Without BLEEP_EXECUTOR_PRIVATE_KEY we cannot broadcast anything;
    // the node then runs poll-only and refuses to bid rather than
    // simulating execution or fabricating transaction hashes.
    let executor_private_key = std::env::var("BLEEP_EXECUTOR_PRIVATE_KEY")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let can_operate = executor_private_key.is_some();

    let node = ExecutorNode::new(
        executor_addr.clone(),
        ExecutorTier::Standard,
        keypair,
        ExecutionStrategy::Competitive,
        risk,
    );

    let node = if let Some(pk_hex) = &executor_private_key {
        let signer = PrivateKeySigner::from_hex_str(pk_hex)
            .map_err(|e| format!("BLEEP_EXECUTOR_PRIVATE_KEY invalid: {e}"))?;
        let rpc_url = std::env::var("BLEEP_EXECUTOR_RPC_URL")
            .unwrap_or_else(|_| "https://rpc.sepolia.org".to_string());
        let chain_id = env_u64("BLEEP_EXECUTOR_CHAIN_ID", 11_155_111);
        let finality = env_u64("BLEEP_EXECUTOR_FINALITY", 12);
        let config = EvmExecutorConfig {
            rpc_url,
            eip155_chain_id: chain_id,
            finality_blocks: finality,
            ..EvmExecutorConfig::default()
        };
        let dest = EvmDestinationExecutor::new(config, Arc::new(signer));
        info!(
            "⛓️  Destination executor configured (EVM chain {}, {} confirmations)",
            chain_id, finality
        );
        node.with_destination_executor(Arc::new(dest))
    } else {
        error!(
            "⛔ BLEEP_EXECUTOR_PRIVATE_KEY is not set: refusing to bid or execute \
             (no simulated execution). Set it (plus BLEEP_EXECUTOR_RPC_URL) to \
             participate in the auction market."
        );
        node
    };
    let executor = Arc::new(node);

    // Deposit capital
    executor
        .deposit_capital(ChainId::BLEEP, capital_bleep)
        .await;
    executor
        .deposit_capital(ChainId::Ethereum, capital_eth)
        .await;
    info!(
        "💰 Capital: {} µBLEEP + {} wei ETH deposited",
        capital_bleep, capital_eth
    );

    // ── HTTP client ───────────────────────────────────────────────────────────
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;
    let intents_url = format!(
        "{}/rpc/connect/intents/pending",
        rpc_base.trim_end_matches('/')
    );
    let bid_url = format!("{}/rpc/connect/bid", rpc_base.trim_end_matches('/'));
    let proof_url = format!(
        "{}/rpc/connect/execution-proof",
        rpc_base.trim_end_matches('/')
    );
    let register_url = format!(
        "{}/rpc/connect/executor/register",
        rpc_base.trim_end_matches('/')
    );
    let authed = |req: reqwest::RequestBuilder| match &rpc_token {
        Some(token) => req.bearer_auth(token),
        None => req,
    };

    // Register executor profile on the node (retried in-loop until success).
    let mut registered = false;

    // ── Metrics state ─────────────────────────────────────────────────────────
    let mut total_bids = 0u64;
    let mut total_executions = 0u64;
    let mut last_metrics = std::time::Instant::now();

    info!("🔄 Polling {} every {}ms …", intents_url, poll_ms);
    if !can_operate {
        info!("👀 Poll-only mode (no BLEEP_EXECUTOR_PRIVATE_KEY): observing intents, not bidding");
    }

    loop {
        // 0. Ensure node-side registration (needed for bid qualification).
        if can_operate && !registered {
            let body = serde_json::json!({
                "chain": "bleep",
                "address": pub_hex,
                "tier": "standard",
                "total_staked": capital_bleep.to_string(),
                "available_liquidity": capital_eth.to_string(),
            });
            match authed(http.post(&register_url).json(&body)).send().await {
                Ok(resp) if resp.status().is_success() => {
                    registered = true;
                    info!("✅ Executor profile registered on node");
                }
                Ok(resp) => {
                    debug!("executor/register → HTTP {} (will retry)", resp.status())
                }
                Err(e) => debug!("executor/register unreachable: {} (will retry)", e),
            }
        }

        // 1. Fetch pending intents
        let pending: PendingIntentsResp = match http.get(&intents_url).send().await {
            Ok(resp) if resp.status().is_success() => {
                resp.json::<PendingIntentsResp>().await.unwrap_or_default()
            }
            Ok(resp) => {
                debug!("GET intents/pending → HTTP {}", resp.status());
                PendingIntentsResp::default()
            }
            Err(e) => {
                debug!("RPC unreachable: {}", e);
                PendingIntentsResp::default()
            }
        };

        // 2. Bid → wait for auction win → execute for real → submit proof
        for raw in pending.intents {
            let intent = match build_intent(&raw) {
                Ok(i) => i,
                Err(e) => {
                    debug!("Intent parse error: {}", e);
                    continue;
                }
            };

            if !can_operate {
                debug!(
                    "Skipping intent {} (poll-only: no destination executor configured)",
                    hex::encode(&intent.intent_id[..4])
                );
                continue;
            }

            let bid = match executor.build_bid(&intent).await {
                Ok(Some(bid)) => bid,
                Ok(None) => continue, // risk/liquidity/adapter check
                Err(e) => {
                    warn!("bid build error: {}", e);
                    continue;
                }
            };

            let bid_body = serde_json::json!({
                "intent_id": hex::encode(bid.intent_id),
                "executor_chain": bid.executor_address.chain.canonical_name(),
                "executor_address": bid.executor_address.address,
                "executor_tier": tier_name(bid.executor_tier),
                "bid_reward_bps": bid.bid_reward_bps,
                "estimated_time_ms": bid.estimated_time_ms,
                "placed_at": bid.placed_at,
                "signature_hex": hex::encode(&bid.signature),
            });
            let bid_ok = match authed(http.post(&bid_url).json(&bid_body)).send().await {
                Ok(resp) if resp.status().is_success() => true,
                Ok(resp) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    debug!("POST /bid → HTTP {} {}", status, text);
                    false
                }
                Err(e) => {
                    debug!("POST /bid unreachable: {}", e);
                    false
                }
            };
            if !bid_ok {
                continue;
            }
            total_bids += 1;
            info!(
                "📋 Bid placed on intent {} at {} bps",
                hex::encode(&bid.intent_id[..4]),
                bid.bid_reward_bps
            );

            // Wait to be awarded the auction on the node.
            let won = wait_for_win(&http, &rpc_base, &rpc_token, &intent, &pub_hex).await;
            if !won {
                debug!(
                    "Auction for {} not won by this executor (or expired)",
                    hex::encode(&intent.intent_id[..4])
                );
                continue;
            }

            // Real destination execution (§8) — signed, broadcast,
            // receipt- and finality-monitored by EvmDestinationExecutor.
            match executor.execute_remote(&intent).await {
                Ok(proof) => {
                    let proof_body = serde_json::json!({
                        "intent_id": hex::encode(proof.intent_id),
                        "executor_chain": proof.executor.chain.canonical_name(),
                        "executor_address": proof.executor.address,
                        "dest_tx_hash": proof.dest_tx_hash,
                        "dest_amount_delivered": proof.dest_amount_delivered.to_string(),
                        "completed_at": proof.completed_at,
                        "execution_time_ms": proof.execution_time_ms,
                        "executor_signature_hex": hex::encode(&proof.executor_signature),
                    });
                    match authed(http.post(&proof_url).json(&proof_body)).send().await {
                        Ok(resp) if resp.status().is_success() => {
                            total_executions += 1;
                            info!(
                                "✅ Executed {} → {} (dest_tx={})",
                                intent.source_chain.canonical_name(),
                                intent.dest_chain.canonical_name(),
                                &proof.dest_tx_hash[..18.min(proof.dest_tx_hash.len())]
                            );
                        }
                        Ok(resp) => {
                            let status = resp.status();
                            let text = resp.text().await.unwrap_or_default();
                            warn!(
                                "❌ Node rejected execution proof (HTTP {}): {}",
                                status, text
                            );
                        }
                        Err(e) => warn!("❌ Proof submission unreachable: {}", e),
                    }
                }
                Err(e) => warn!("❌ Execute failed: {}", e),
            }
        }

        // 3. Metrics every 60 s
        if last_metrics.elapsed() > Duration::from_secs(60) {
            let total_cap = executor.total_capital().await;
            info!(
                "📊 bids={} executions={} capital={} µBLEEP registered={}",
                total_bids, total_executions, total_cap, registered
            );
            last_metrics = std::time::Instant::now();
        }

        sleep(Duration::from_millis(poll_ms)).await;
    }
}

/// Poll the node's intent status until this executor is awarded the
/// auction (`ExecutionStarted` with our address), the intent expires,
/// or a bounded wait elapses.
async fn wait_for_win(
    http: &reqwest::Client,
    rpc_base: &str,
    rpc_token: &Option<String>,
    intent: &InstantIntent,
    pub_hex: &str,
) -> bool {
    let url = format!(
        "{}/rpc/connect/intent/{}",
        rpc_base.trim_end_matches('/'),
        hex::encode(intent.intent_id)
    );
    let expected_id = hex::encode(intent.intent_id);
    let expected_executor = format!("{}:{}", ChainId::BLEEP.canonical_name(), pub_hex);
    let deadline = std::time::Instant::now() + Duration::from_secs(300);
    loop {
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now_secs > intent.expires_at || std::time::Instant::now() > deadline {
            return false;
        }
        let mut req = http.get(&url);
        if let Some(token) = rpc_token {
            req = req.bearer_auth(token);
        }
        if let Ok(resp) = req.send().await {
            if resp.status().is_success() {
                if let Ok(v) = resp.json::<serde_json::Value>().await {
                    if v["intent_id"].as_str() != Some(expected_id.as_str()) {
                        warn!("ignoring auction status for a different intent ID");
                        return false;
                    }
                    let status = v["status"].as_str().unwrap_or("");
                    if status == "ExecutionStarted" {
                        let executor = v["detail"]["executor"].as_str().unwrap_or("");
                        return executor == expected_executor.as_str();
                    }
                    // BidAccepted is a transient auction-closing state. The
                    // settlement gate requires ExecutionStarted, so never
                    // execute merely because this state was observed.
                    if matches!(
                        status,
                        "Settled" | "Failed" | "Expired" | "Refunded" | "ExecutionCompleted"
                    ) {
                        return false;
                    }
                }
            }
        }
        sleep(Duration::from_secs(2)).await;
    }
}

// ── Response types ────────────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
struct PendingIntentsResp {
    #[serde(default)]
    intents: Vec<serde_json::Value>,
}

fn build_intent(raw: &serde_json::Value) -> Result<InstantIntent, Box<dyn std::error::Error>> {
    // The flat compatibility fields are not a complete intent encoding: they
    // omit assets, slippage, the user signature, and escrow evidence. Never
    // fill those fields with defaults and then execute the reconstructed
    // transfer. Older nodes must be upgraded before remote execution.
    let complete = raw
        .get("intent")
        .filter(|value| value.is_object())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "pending intent response has no complete canonical intent object",
            )
        })?;
    let intent = serde_json::from_value::<InstantIntent>(complete.clone())?;
    let calculated = intent.calculate_id();
    let expected_id = hex::encode(calculated);
    if intent.intent_id != calculated {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "pending intent cached ID does not match its canonical ID",
        )
        .into());
    }
    if raw["intent_id"].as_str() != Some(expected_id.as_str()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "pending intent response ID does not match its complete intent",
        )
        .into());
    }
    Ok(intent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bleep_interop::types::AssetId;

    fn complete_intent() -> InstantIntent {
        let mut intent = InstantIntent {
            intent_id: [0; 32],
            created_at: 100,
            expires_at: 400,
            source_chain: ChainId::BLEEP,
            dest_chain: ChainId::Ethereum,
            source_asset: AssetId::native(ChainId::BLEEP),
            dest_asset: AssetId::native(ChainId::Ethereum),
            source_amount: u128::MAX,
            min_dest_amount: u128::MAX - 1,
            sender: UniversalAddress::new(ChainId::BLEEP, "sender".into()),
            recipient: UniversalAddress::new(
                ChainId::Ethereum,
                "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into(),
            ),
            max_solver_reward_bps: 50,
            slippage_tolerance_bps: 100,
            nonce: 7,
            signature: vec![1, 2, 3],
            escrow_tx_hash: "0xescrow".into(),
            escrow_proof: vec![4, 5, 6],
        };
        intent.intent_id = intent.calculate_id();
        intent
    }

    fn response(intent: &InstantIntent) -> serde_json::Value {
        serde_json::json!({
            "intent_id": hex::encode(intent.calculate_id()),
            "intent": intent,
        })
    }

    #[test]
    fn pending_intent_requires_the_complete_canonical_object() {
        let intent = complete_intent();
        let decoded = build_intent(&response(&intent)).unwrap();
        assert_eq!(decoded.intent_id, intent.intent_id);
        assert_eq!(decoded.source_amount, u128::MAX);
        assert_eq!(decoded.min_dest_amount, u128::MAX - 1);
        assert_eq!(decoded.source_asset, intent.source_asset);
        assert_eq!(decoded.signature, intent.signature);
        assert_eq!(decoded.escrow_proof, intent.escrow_proof);

        let flat_only = serde_json::json!({
            "intent_id": hex::encode(intent.intent_id),
            "source_chain": "bleep",
            "dest_chain": "ethereum",
            "source_amount": "1000",
            "min_dest_amount": "950",
        });
        assert!(build_intent(&flat_only).is_err());
    }

    #[test]
    fn pending_intent_rejects_cached_or_response_id_mismatch() {
        let intent = complete_intent();
        let mut cached_mismatch = response(&intent);
        let mut wrong_cached_id = intent.intent_id;
        wrong_cached_id[0] ^= 1;
        cached_mismatch["intent"]["intent_id"] = serde_json::json!(wrong_cached_id);
        assert!(build_intent(&cached_mismatch).is_err());

        let mut response_mismatch = response(&intent);
        response_mismatch["intent_id"] = serde_json::json!(hex::encode(wrong_cached_id));
        assert!(build_intent(&response_mismatch).is_err());
    }
}
