use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bleep_interop::commitment_chain::{CommitmentChain, Validator};
use bleep_interop::core::store::ConnectLayer4StateStore;
use bleep_interop::core::RocksDbConnectStore;
use bleep_interop::crypto::{sha256, ClassicalKeyPair};
use bleep_interop::layer4::{
    EscrowVerifier, ExecutionProof, ExecutorBid, Layer4Instant, NullifierSet, VerifiedEscrow,
};
use bleep_interop::types::{
    AssetId, ChainId, ExecutorProfile, ExecutorTier, InstantIntent, TransferStatus,
    UniversalAddress,
};
use bleep_interop::GlobalNullifierSet;

const CHILD_ENV: &str = "BLEEP_L4_CRASH_CHILD";
const DIR_ENV: &str = "BLEEP_L4_CRASH_DIR";
const KEY_ENV: &str = "BLEEP_L4_CRASH_KEY";
const CRASH_EXIT: i32 = 86;

struct TestEscrowVerifier;

#[async_trait]
impl EscrowVerifier for TestEscrowVerifier {
    async fn verify_escrow(&self, intent: &InstantIntent) -> Result<VerifiedEscrow, String> {
        Ok(VerifiedEscrow {
            amount: intent.source_amount,
            recipient: intent.recipient.address.clone(),
        })
    }
}

/// Exits only after GlobalNullifierSet::spend has completed its synchronous
/// commit. Layer4's default checked method delegates to this boolean method,
/// so this is the exact crash window between the pending snapshot and Settled.
struct CrashAfterSpend {
    inner: GlobalNullifierSet,
}

impl NullifierSet for CrashAfterSpend {
    fn try_spend(&self, nullifier: [u8; 32]) -> bool {
        match self.inner.spend(nullifier) {
            Ok(()) => std::process::exit(CRASH_EXIT),
            Err(_) => false,
        }
    }

    fn is_spent(&self, nullifier: &[u8; 32]) -> bool {
        self.inner.is_spent(nullifier)
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn open_engine(
    dir: &Path,
    key_bytes: &[u8],
    nullifiers: Arc<dyn NullifierSet>,
) -> (
    Arc<Layer4Instant>,
    Arc<RocksDbConnectStore>,
    Arc<CommitmentChain>,
) {
    let store = Arc::new(
        RocksDbConnectStore::open(&dir.join("connect_store"))
            .expect("open persistent Layer 4 snapshot store"),
    );
    let chain_key = ClassicalKeyPair::from_bytes(key_bytes).expect("parse chain key");
    let chain = Arc::new(
        CommitmentChain::new(
            &dir.join("commitment_chain"),
            chain_key,
            vec![Validator::new(
                ClassicalKeyPair::from_bytes(key_bytes)
                    .unwrap()
                    .public_key_bytes(),
                1_000_000,
            )],
        )
        .expect("open commitment chain"),
    );
    let engine = Arc::new(
        Layer4Instant::new_with_verifier_nullifiers_and_store(
            chain.clone(),
            Some(Arc::new(TestEscrowVerifier)),
            Some(nullifiers),
            Arc::new(ConnectLayer4StateStore::new(store.clone())),
        )
        .expect("load persistent Layer 4 state"),
    );
    (engine, store, chain)
}

fn intent_fixture() -> InstantIntent {
    let timestamp = now();
    InstantIntent {
        intent_id: [0; 32],
        created_at: timestamp,
        expires_at: timestamp + 300,
        source_chain: ChainId::BLEEP,
        dest_chain: ChainId::Ethereum,
        source_asset: AssetId::native(ChainId::BLEEP),
        dest_asset: AssetId::native(ChainId::Ethereum),
        source_amount: 1_000_000_000,
        min_dest_amount: 950_000_000,
        sender: UniversalAddress::new(ChainId::BLEEP, "crash-sender".into()),
        recipient: UniversalAddress::ethereum("0xdeadbeef"),
        max_solver_reward_bps: 50,
        slippage_tolerance_bps: 100,
        nonce: 1,
        signature: vec![1],
        escrow_tx_hash: "0xcrash-escrow".into(),
        escrow_proof: vec![0xA5, 0x5A],
    }
}

fn profile_fixture() -> ExecutorProfile {
    let timestamp = now();
    ExecutorProfile {
        address: UniversalAddress::new(ChainId::BLEEP, "crash-executor".into()),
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
        registered_at: timestamp,
        last_execution_at: timestamp,
    }
}

async fn start_execution(
    engine: &Arc<Layer4Instant>,
    keypair: &ClassicalKeyPair,
) -> ([u8; 32], InstantIntent) {
    let intent = intent_fixture();
    let id = engine.submit_intent(intent.clone()).await.unwrap();
    let profile = profile_fixture();
    let executor_address = profile.address.clone();
    engine
        .register_executor_with_key(profile, keypair.public_key_bytes())
        .unwrap();
    engine
        .place_bid(ExecutorBid {
            intent_id: id,
            executor_address,
            executor_tier: ExecutorTier::Standard,
            bid_reward_bps: 10,
            estimated_time_ms: 300,
            placed_at: now(),
            signature: vec![],
        })
        .unwrap();
    engine.close_auction(id).await.unwrap();
    (id, intent)
}

fn proof_fixture(keypair: &ClassicalKeyPair, intent: &InstantIntent) -> ExecutionProof {
    let intent_id = intent.calculate_id();
    let dest_tx = "0xcrash-settlement";
    let mut data = intent_id.to_vec();
    data.extend_from_slice(dest_tx.as_bytes());
    data.extend_from_slice(&intent.min_dest_amount.to_be_bytes());
    ExecutionProof {
        intent_id,
        executor: profile_fixture().address,
        dest_tx_hash: dest_tx.into(),
        dest_amount_delivered: intent.min_dest_amount,
        completed_at: now(),
        execution_time_ms: 250,
        executor_signature: keypair.sign(&sha256(&data)),
    }
}

/// Child mode: prepare an intent, persist the pending proof, then die after
/// the nullifier's synchronous RocksDB commit.
#[tokio::test]
async fn crash_after_spend_child() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let dir = std::env::var_os(DIR_ENV).expect("child directory");
    let dir = Path::new(&dir);
    let key_bytes = hex::decode(std::env::var(KEY_ENV).expect("child key")).unwrap();
    let keypair = ClassicalKeyPair::from_bytes(&key_bytes).unwrap();
    let persistent =
        Arc::new(GlobalNullifierSet::open(dir.join("nullifiers")).expect("open child nullifiers"));
    let crashing: Arc<dyn NullifierSet> = Arc::new(CrashAfterSpend {
        inner: (*persistent).clone(),
    });
    let (engine, _store, _chain) = open_engine(dir, &key_bytes, crashing);
    let (id, intent) = start_execution(&engine, &keypair).await;
    let proof = proof_fixture(&keypair, &intent);
    std::fs::write(dir.join("intent_id"), hex::encode(id)).unwrap();
    std::fs::write(
        dir.join("proof.json"),
        serde_json::to_vec(&proof).expect("serialize proof"),
    )
    .unwrap();

    let _ = engine.submit_execution_proof(proof).await;
    // Reaching this point means the crash injection did not fire.
    std::process::exit(97);
}

/// Parent mode: reopen the real durable stores after the child crash and
/// verify exactly-once recovery and replay rejection.
#[tokio::test]
async fn crash_after_spend_recovers_on_reopen() {
    if std::env::var_os(CHILD_ENV).is_some() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let keypair = ClassicalKeyPair::generate();
    let key_bytes = keypair.to_bytes();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_after_spend_child", "--nocapture"])
        .env(CHILD_ENV, "1")
        .env(DIR_ENV, dir.path())
        .env(KEY_ENV, hex::encode(&key_bytes))
        .output()
        .expect("run crash child");
    assert_eq!(
        output.status.code(),
        Some(CRASH_EXIT),
        "child stdout: {}\nchild stderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let id_bytes = hex::decode(
        std::fs::read_to_string(dir.path().join("intent_id")).expect("read child intent id"),
    )
    .unwrap();
    let id: [u8; 32] = id_bytes.try_into().unwrap();
    let proof: ExecutionProof = serde_json::from_slice(
        &std::fs::read(dir.path().join("proof.json")).expect("read child proof"),
    )
    .unwrap();
    let nullifiers = Arc::new(
        GlobalNullifierSet::open(dir.path().join("nullifiers")).expect("reopen nullifiers"),
    );
    let (engine, _store, _chain) = open_engine(dir.path(), &key_bytes, nullifiers.clone());
    engine.set_require_execution_signatures(true);

    assert_eq!(engine.recover_pending_settlements().await.unwrap(), 1);
    assert!(matches!(
        engine.get_status(&id),
        Some(TransferStatus::Settled { .. })
    ));
    assert!(nullifiers.is_spent(&bleep_interop::layer4::settlement_nullifier(&id)));
    assert_eq!(nullifiers.len(), 1);
    let history = engine.get_status_history(&id);
    assert_eq!(
        history
            .iter()
            .filter(|status| matches!(status, TransferStatus::ExecutionCompleted { .. }))
            .count(),
        1
    );
    assert_eq!(
        history
            .iter()
            .filter(|status| matches!(status, TransferStatus::Settled { .. }))
            .count(),
        1
    );

    assert!(engine.submit_execution_proof(proof).await.is_err());
    assert_eq!(engine.recover_pending_settlements().await.unwrap(), 0);
    assert_eq!(nullifiers.len(), 1);
}
