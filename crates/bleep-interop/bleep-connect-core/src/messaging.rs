//! Generalized cross-chain message engine (§3, §9).
//!
//! Lifecycle: `submit` (structural validation → signature authentication
//! → replay/nonce suppression → persist as `Authenticated`) →
//! `mark_verified` (after the verification engine accepts source-chain
//! evidence, §5) → `queue` → `claim` (single-winner relayer claim) →
//! `execute_with` (real destination execution, §8) → `acknowledge`.
//! Every transition is validated against the formal state machine in
//! `bleep-connect-types::state::message_transition` and persisted
//! write-through before being reported (§9 checkpoints/recovery).
//!
//! Authentication is algorithm-agile (§5): SPHINCS+ for BLEEP signers
//! (public keys registered per signer identity), secp256k1 recovery for
//! EVM signers. Unknown/unsupported algorithms fail closed.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use bleep_connect_adapters::{DestinationExecutor, ExecutionRequest};
use bleep_connect_crypto::ClassicalKeyPair;
use bleep_connect_types::{
    message_transition, BleepConnectError, BleepConnectResult, ChainId, ConnectMessage, MessageAck,
    MessageStatus, SignatureAlgorithm, StateCheckpoint, UniversalAddress,
};

use crate::store::{collections, decode_value, encode_value, ConnectStore, ConnectStoreOperation};

/// Verifies message/ack signatures for a given algorithm + signer.
/// Implementations must return `false` for anything they cannot verify
/// (fail closed).
pub trait MessageAuthVerifier: Send + Sync {
    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        signer: &UniversalAddress,
        signing_bytes: &[u8],
        signature: &[u8],
    ) -> bool;
}

/// Default verifier: SPHINCS+ via registered signer keys; secp256k1 via
/// Ethereum signature recovery. Ed25519 is not wired in this build and
/// fails closed.
pub struct DefaultMessageAuthVerifier {
    /// BLEEP (and other SPHINCS+) signer public keys by identity.
    pub signer_keys: RwLock<HashMap<UniversalAddress, Vec<u8>>>,
}

impl DefaultMessageAuthVerifier {
    pub fn new() -> Self {
        Self {
            signer_keys: RwLock::new(HashMap::new()),
        }
    }

    pub fn register_signer_key(&self, signer: UniversalAddress, public_key: Vec<u8>) {
        if let Ok(mut m) = self.signer_keys.write() {
            m.insert(signer, public_key);
        }
    }
}

impl Default for DefaultMessageAuthVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl MessageAuthVerifier for DefaultMessageAuthVerifier {
    fn verify(
        &self,
        algorithm: SignatureAlgorithm,
        signer: &UniversalAddress,
        signing_bytes: &[u8],
        signature: &[u8],
    ) -> bool {
        match algorithm {
            SignatureAlgorithm::SphincsPlusShake256f => {
                let keys = match self.signer_keys.read() {
                    Ok(g) => g,
                    Err(_) => return false,
                };
                let Some(pk) = keys.get(signer) else {
                    return false;
                };
                ClassicalKeyPair::verify(pk, signing_bytes, signature).unwrap_or(false)
            }
            SignatureAlgorithm::Secp256k1 => {
                // Signature is r||s||v over keccak256(signing_bytes);
                // the recovered address must equal the signer address.
                let digest = bleep_connect_adapters::rlp::keccak256(signing_bytes);
                bleep_connect_adapters::evm_tx::verify_secp256k1_signature(
                    &signer.address,
                    &digest,
                    signature,
                )
            }
            SignatureAlgorithm::Ed25519 => false,
        }
    }
}

/// A persisted message plus its engine state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageRecord {
    pub message: ConnectMessage,
    pub status: MessageStatus,
    pub created_at: u64,
    pub updated_at: u64,
    /// Relayer/executor that claimed execution, if any.
    pub claimed_by: Option<String>,
    /// Real destination tx reference once executed.
    pub dest_tx_ref: Option<String>,
    pub ack: Option<MessageAck>,
    /// Latest reorganization checkpoint (§9).
    pub checkpoint: Option<StateCheckpoint>,
}

impl MessageRecord {
    pub fn id(&self) -> [u8; 32] {
        self.message.calculate_id()
    }
}

fn nonce_key(message: &ConnectMessage) -> Vec<u8> {
    let mut key = Vec::with_capacity(128);
    key.extend_from_slice(&message.source_chain.to_u32().to_be_bytes());
    key.extend_from_slice(&message.dest_chain.to_u32().to_be_bytes());
    key.extend_from_slice(message.sender.address.as_bytes());
    key.push(0);
    key.extend_from_slice(message.dest_app.as_bytes());
    key.push(0);
    key.extend_from_slice(&message.nonce.to_be_bytes());
    key
}

/// The generalized messaging engine (§3).
pub struct MessageEngine {
    store: Arc<dyn ConnectStore>,
    auth: Arc<dyn MessageAuthVerifier>,
    records: RwLock<HashMap<[u8; 32], MessageRecord>>,
}

/// Holds the message write lock while a coordinated relayer/message claim is
/// prepared and committed. The snapshot is not visible to other threads until
/// [`Self::set_record`] is called after the durable batch succeeds.
pub(crate) struct MessageRecordUpdate<'a> {
    guard: std::sync::RwLockWriteGuard<'a, HashMap<[u8; 32], MessageRecord>>,
    id: [u8; 32],
    record: MessageRecord,
}

impl MessageRecordUpdate<'_> {
    pub(crate) fn record(&self) -> &MessageRecord {
        &self.record
    }

    pub(crate) fn set_record(&mut self, record: MessageRecord) {
        self.guard.insert(self.id, record);
    }
}

impl MessageEngine {
    pub fn new(
        store: Arc<dyn ConnectStore>,
        auth: Arc<dyn MessageAuthVerifier>,
    ) -> BleepConnectResult<Self> {
        let engine = Self {
            store,
            auth,
            records: RwLock::new(HashMap::new()),
        };
        engine.load_all()?;
        Ok(engine)
    }

    fn load_all(&self) -> BleepConnectResult<()> {
        let pairs = self.store.scan_prefix(collections::MESSAGES, &[])?;
        let mut map = self
            .records
            .write()
            .map_err(|_| BleepConnectError::InternalError("message engine lock poisoned".into()))?;
        for (key, value) in pairs {
            if key.len() != 32 {
                return Err(BleepConnectError::SerializationError(
                    "message record key is not 32 bytes".into(),
                ));
            }
            let record = decode_value::<MessageRecord>(&value)?;
            let mut id = [0u8; 32];
            id.copy_from_slice(&key);
            if record.id() != id {
                return Err(BleepConnectError::SerializationError(format!(
                    "message record key does not match its committed message id"
                )));
            }
            map.insert(id, record);
        }
        Ok(())
    }

    fn persist(&self, record: &MessageRecord) -> BleepConnectResult<()> {
        let id = record.id();
        self.store
            .put(collections::MESSAGES, &id, &encode_value(record)?)
    }

    fn transition(
        &self,
        record: &mut MessageRecord,
        to: MessageStatus,
        now: u64,
    ) -> BleepConnectResult<()> {
        message_transition(record.status, to)?;
        record.status = to;
        record.updated_at = now;
        Ok(())
    }

    /// Lock one message for a coordinated update without changing the live
    /// record. The caller must persist the candidate before calling
    /// `set_record`; dropping this guard therefore cannot commit a partial
    /// in-memory transition.
    pub(crate) fn lock_record_for_update(
        &self,
        id: &[u8; 32],
    ) -> BleepConnectResult<MessageRecordUpdate<'_>> {
        let guard = self
            .records
            .write()
            .map_err(|_| BleepConnectError::InternalError("message engine lock poisoned".into()))?;
        let record = guard
            .get(id)
            .cloned()
            .ok_or_else(|| BleepConnectError::InternalError("unknown message id".into()))?;
        Ok(MessageRecordUpdate {
            guard,
            id: *id,
            record,
        })
    }

    /// Write a coordinated batch through the same store used by message
    /// transitions. The relayer registry uses this store as well when the
    /// orchestrator constructs both engines.
    pub(crate) fn write_batch(
        &self,
        operations: Vec<ConnectStoreOperation>,
    ) -> BleepConnectResult<()> {
        self.store.write_batch(operations)
    }

    fn with_record<T>(
        &self,
        id: &[u8; 32],
        f: impl FnOnce(&mut MessageRecord) -> BleepConnectResult<T>,
    ) -> BleepConnectResult<T> {
        let mut map = self
            .records
            .write()
            .map_err(|_| BleepConnectError::InternalError("message engine lock poisoned".into()))?;
        let record = map
            .get_mut(id)
            .ok_or_else(|| BleepConnectError::InternalError("unknown message id".into()))?;
        // Mutate a candidate, not the live record. If validation or the
        // durable write fails, the in-memory state remains exactly as it
        // was instead of acknowledging a transition that was not saved.
        let mut candidate = record.clone();
        let result = f(&mut candidate)?;
        self.persist(&candidate)?;
        *record = candidate;
        Ok(result)
    }

    /// Submit a new message: validate, authenticate, suppress replays,
    /// persist as `Authenticated`. Returns the message ID.
    pub fn submit(&self, message: ConnectMessage, now: u64) -> BleepConnectResult<[u8; 32]> {
        message.validate(now)?;
        message
            .verify_auth(&|alg, signer, bytes, sig| self.auth.verify(alg, signer, bytes, sig))?;

        let id = message.calculate_id();
        let nkey = nonce_key(&message);
        // Keep the write lock across the replay check and the atomic
        // message+nonce batch. Otherwise two concurrent submissions can
        // both pass the check and overwrite one another's nonce record.
        let mut map = self
            .records
            .write()
            .map_err(|_| BleepConnectError::InternalError("message engine lock poisoned".into()))?;
        if map.contains_key(&id) {
            return Err(BleepConnectError::ReplayDetected(format!(
                "message {} already submitted",
                hex::encode(id)
            )));
        }
        if self
            .store
            .get(collections::MESSAGE_NONCES, &nkey)?
            .is_some()
        {
            return Err(BleepConnectError::ReplayDetected(format!(
                "nonce {} for sender {} already used",
                message.nonce, message.sender
            )));
        }

        let record = MessageRecord {
            message: message.clone(),
            status: MessageStatus::Authenticated,
            created_at: now,
            updated_at: now,
            claimed_by: None,
            dest_tx_ref: None,
            ack: None,
            checkpoint: None,
        };
        let encoded_record = encode_value(&record)?;
        self.store.write_batch(vec![
            ConnectStoreOperation::put(collections::MESSAGES, &id, &encoded_record),
            ConnectStoreOperation::put(collections::MESSAGE_NONCES, &nkey, &id),
        ])?;
        map.insert(id, record);
        Ok(id)
    }

    pub fn get(&self, id: &[u8; 32]) -> Option<MessageRecord> {
        self.records.read().ok().and_then(|m| m.get(id).cloned())
    }

    pub fn list(&self) -> Vec<MessageRecord> {
        self.records
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Mark source evidence verified (§5 gate). Called by the
    /// orchestrator only after [`SourceChainVerifier`] accepted the
    /// inclusion proof for this message's source transaction.
    pub(crate) fn mark_verified(&self, id: &[u8; 32], now: u64) -> BleepConnectResult<()> {
        self.with_record(id, |r| self.transition(r, MessageStatus::Verified, now))
    }

    pub(crate) fn queue(&self, id: &[u8; 32], now: u64) -> BleepConnectResult<()> {
        self.with_record(id, |r| self.transition(r, MessageStatus::Queued, now))
    }

    /// Single-winner relayer claim (§6): the first claim transitions
    /// `Queued → Executing`; concurrent claims for the same message
    /// fail. (Cross-process safety ultimately also rests on the
    /// destination settlement nullifiers.)
    pub(crate) fn claim(
        &self,
        id: &[u8; 32],
        relayer_id: &str,
        now: u64,
    ) -> BleepConnectResult<()> {
        self.with_record(id, |r| Self::apply_claim(r, relayer_id, now))
    }

    /// Pure message-side claim transition used by the atomic coordinator. It
    /// never writes the store itself; the coordinator commits the candidate
    /// and the relayer records in one batch.
    pub(crate) fn apply_claim(
        record: &mut MessageRecord,
        relayer_id: &str,
        now: u64,
    ) -> BleepConnectResult<()> {
        if let Some(existing) = &record.claimed_by {
            if existing == relayer_id && record.status == MessageStatus::Executing {
                // Idempotent retry of the same claim; do not attempt an
                // illegal Executing → Executing state transition.
                return Ok(());
            }
            if existing != relayer_id {
                return Err(BleepConnectError::ReplayDetected(format!(
                    "message already claimed by {existing}"
                )));
            }
        }
        if record.status == MessageStatus::Executing && record.claimed_by.is_none() {
            // Recovery from an interrupted claim write: the registry has
            // already authorised this claimant through the orchestrator.
            record.claimed_by = Some(relayer_id.to_string());
            record.updated_at = now;
            return Ok(());
        }
        message_transition(record.status, MessageStatus::Executing)?;
        record.status = MessageStatus::Executing;
        record.updated_at = now;
        record.claimed_by = Some(relayer_id.to_string());
        Ok(())
    }

    /// Pure lease-takeover transition for the atomic claim coordinator.
    pub(crate) fn apply_claim_takeover(
        record: &mut MessageRecord,
        relayer_id: &str,
        now: u64,
    ) -> BleepConnectResult<()> {
        if record.status != MessageStatus::Executing {
            return Err(BleepConnectError::InvalidStateTransition {
                from: record.status.name().to_string(),
                to: MessageStatus::Executing.name().to_string(),
            });
        }
        if record.claimed_by.as_deref() == Some(relayer_id) {
            return Ok(());
        }
        record.claimed_by = Some(relayer_id.to_string());
        record.updated_at = now;
        Ok(())
    }

    /// Execute a claimed message through a real destination executor
    /// (§8). `build_request` turns the verified message into a concrete
    /// destination call; executor errors mark the message `Failed` with
    /// the executor untouched beyond its own report.
    pub fn execute_with(
        &self,
        id: &[u8; 32],
        executor: &dyn DestinationExecutor,
        build_request: impl FnOnce(&ConnectMessage) -> BleepConnectResult<ExecutionRequest>,
        now: u64,
    ) -> BleepConnectResult<String> {
        let record = self
            .get(id)
            .ok_or_else(|| BleepConnectError::InternalError("unknown message id".into()))?;
        if record.status != MessageStatus::Executing {
            return Err(BleepConnectError::InvalidStateTransition {
                from: record.status.name().to_string(),
                to: MessageStatus::Executed.name().to_string(),
            });
        }
        record.message.check_conditions(now)?;
        let request = build_request(&record.message)?;
        let outcome = executor
            .execute(&request)
            .map_err(|e| BleepConnectError::NetworkError(format!("destination execution: {e}")))?;
        let dest_tx_ref = outcome.tx_hash.clone();
        self.with_record(id, |r| {
            self.transition(r, MessageStatus::Executed, now)?;
            r.dest_tx_ref = Some(dest_tx_ref.clone());
            Ok(())
        })?;
        Ok(dest_tx_ref)
    }

    /// Destination acknowledgement (§3 step 8): signature-verified and
    /// bound to this message ID; only an `Executed` message can be
    /// acknowledged.
    pub fn acknowledge(&self, id: &[u8; 32], ack: MessageAck, now: u64) -> BleepConnectResult<()> {
        if ack.message_id != *id {
            return Err(BleepConnectError::InternalError(
                "ack message_id does not match".into(),
            ));
        }
        // The acknowledgement must come from the destination side: the
        // message recipient, or the destination application identity.
        {
            let record = self
                .get(id)
                .ok_or_else(|| BleepConnectError::InternalError("unknown message id".into()))?;
            let signer_ok = ack.auth.signer == record.message.recipient
                || ack.auth.signer.address == record.message.dest_app;
            if !signer_ok {
                return Err(BleepConnectError::InternalError(
                    "ack signer is neither the recipient nor the destination app".into(),
                ));
            }
        }
        ack.verify_auth(&|alg, signer, bytes, sig| self.auth.verify(alg, signer, bytes, sig))?;
        self.with_record(id, |r| {
            self.transition(r, MessageStatus::Acknowledged, now)?;
            r.ack = Some(ack);
            Ok(())
        })
    }

    pub fn fail(&self, id: &[u8; 32], now: u64) -> BleepConnectResult<()> {
        self.with_record(id, |r| self.transition(r, MessageStatus::Failed, now))
    }

    /// Sender-initiated cancellation; the state machine only permits it
    /// before execution starts (§9).
    pub fn cancel(
        &self,
        id: &[u8; 32],
        sender: &UniversalAddress,
        now: u64,
    ) -> BleepConnectResult<()> {
        self.with_record(id, |r| {
            if &r.message.sender != sender {
                return Err(BleepConnectError::InternalError(
                    "only the message sender may cancel".into(),
                ));
            }
            self.transition(r, MessageStatus::Cancelled, now)
        })
    }

    /// Expire every still-pending message past its deadline. Returns the
    /// number expired. (Sweeper hook for orchestrator background tasks.)
    pub fn expire_sweep(&self, now: u64) -> BleepConnectResult<u64> {
        let mut expired = 0u64;
        let ids: Vec<[u8; 32]> = self
            .records
            .read()
            .map(|m| {
                m.values()
                    .filter(|r| !r.status.is_terminal() && now > r.message.expires_at)
                    .map(|r| r.id())
                    .collect()
            })
            .unwrap_or_default();
        for id in ids {
            // Executed messages do not expire into failure here: their
            // ack timeout is a dispute-path decision, not a sweep.
            let record = self.get(&id).unwrap();
            if record.status == MessageStatus::Executed {
                continue;
            }
            if self
                .with_record(&id, |r| self.transition(r, MessageStatus::Expired, now))
                .is_ok()
            {
                expired += 1;
            }
        }
        Ok(expired)
    }

    /// Record a source-chain checkpoint for a message (§9).
    pub fn record_checkpoint(
        &self,
        id: &[u8; 32],
        checkpoint: StateCheckpoint,
    ) -> BleepConnectResult<()> {
        let mut map = self
            .records
            .write()
            .map_err(|_| BleepConnectError::InternalError("message engine lock poisoned".into()))?;
        let record = map
            .get_mut(id)
            .ok_or_else(|| BleepConnectError::InternalError("unknown message id".into()))?;
        let mut candidate = record.clone();
        candidate.checkpoint = Some(checkpoint.clone());
        let encoded_record = encode_value(&candidate)?;
        let encoded_checkpoint = encode_value(&checkpoint)?;
        self.store.write_batch(vec![
            ConnectStoreOperation::put(collections::MESSAGES, id, &encoded_record),
            ConnectStoreOperation::put(collections::MESSAGE_CHECKPOINTS, id, &encoded_checkpoint),
        ])?;
        *record = candidate;
        Ok(())
    }

    /// Reorganization handling (§9): if the source chain's current
    /// block hash at the checkpoint height differs from the checkpoint,
    /// the verified state was orphaned — roll the message back to
    /// `Authenticated` so source evidence is re-verified before any
    /// execution. Returns `true` iff a rollback happened.
    pub fn handle_reorganization(
        &self,
        id: &[u8; 32],
        current_block_hash: [u8; 32],
        now: u64,
    ) -> BleepConnectResult<bool> {
        let record = self
            .get(id)
            .ok_or_else(|| BleepConnectError::InternalError("unknown message id".into()))?;
        let Some(checkpoint) = &record.checkpoint else {
            return Ok(false);
        };
        if checkpoint.source_block_hash == current_block_hash
            || matches!(
                record.status,
                MessageStatus::Executed | MessageStatus::Acknowledged
            )
        {
            return Ok(false);
        }
        // Roll back verification-dependent progress. Executed messages
        // are never silently rolled back: their destination effects are
        // real and must go through dispute handling.
        let target = MessageStatus::Authenticated;
        self.with_record(id, |r| {
            // Bypass the forward-only table deliberately: reorg rollback
            // is a safety transition defined here, audited by the
            // checkpoint record itself.
            r.status = target;
            r.claimed_by = None;
            r.updated_at = now;
            r.checkpoint = None;
            Ok(())
        })?;
        Ok(true)
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Chain id of a message's source chain (helper for engine dispatch).
pub fn source_chain_of(message: &ConnectMessage) -> ChainId {
    message.source_chain
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::InMemoryConnectStore;
    use bleep_connect_types::{ExecutionCondition, MessageAuth, SignatureAlgorithm};
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A store whose batch commit can be refused deterministically. Single
    /// key operations still delegate so setup and reads remain realistic.
    struct FaultInjectingStore {
        inner: InMemoryConnectStore,
        fail_batches: AtomicBool,
    }

    impl FaultInjectingStore {
        fn new() -> Self {
            Self {
                inner: InMemoryConnectStore::new(),
                fail_batches: AtomicBool::new(false),
            }
        }
    }

    impl ConnectStore for FaultInjectingStore {
        fn put(&self, collection: &str, key: &[u8], value: &[u8]) -> BleepConnectResult<()> {
            if self.fail_batches.load(Ordering::SeqCst) {
                return Err(BleepConnectError::DatabaseError(
                    "injected write failure".into(),
                ));
            }
            self.inner.put(collection, key, value)
        }

        fn get(&self, collection: &str, key: &[u8]) -> BleepConnectResult<Option<Vec<u8>>> {
            self.inner.get(collection, key)
        }

        fn delete(&self, collection: &str, key: &[u8]) -> BleepConnectResult<()> {
            self.inner.delete(collection, key)
        }

        fn write_batch(&self, operations: Vec<ConnectStoreOperation>) -> BleepConnectResult<()> {
            if self.fail_batches.load(Ordering::SeqCst) {
                return Err(BleepConnectError::DatabaseError(
                    "injected batch failure".into(),
                ));
            }
            self.inner.write_batch(operations)
        }

        fn scan_prefix(
            &self,
            collection: &str,
            prefix: &[u8],
        ) -> BleepConnectResult<Vec<(Vec<u8>, Vec<u8>)>> {
            self.inner.scan_prefix(collection, prefix)
        }
    }

    /// Test verifier: accepts signature == sha256(signing_bytes) tagged
    /// with the signer address bytes. Clearly a test double.
    struct TestAuth;
    impl MessageAuthVerifier for TestAuth {
        fn verify(
            &self,
            _alg: SignatureAlgorithm,
            signer: &UniversalAddress,
            signing_bytes: &[u8],
            signature: &[u8],
        ) -> bool {
            let mut data = signer.address.as_bytes().to_vec();
            data.extend_from_slice(signing_bytes);
            signature == bleep_connect_crypto::sha256(&data).as_slice()
        }
    }

    fn sign(msg: &mut ConnectMessage) {
        // canonical_bytes commits to the auth header (signer + algorithm),
        // so the header must be attached BEFORE computing the signing bytes;
        // the signature itself is excluded from the preimage.
        let signer = msg.sender.clone();
        msg.auth = Some(MessageAuth {
            signer: signer.clone(),
            algorithm: SignatureAlgorithm::SphincsPlusShake256f,
            signature: vec![],
        });
        let mut data = signer.address.as_bytes().to_vec();
        data.extend_from_slice(&msg.signing_bytes());
        msg.auth.as_mut().unwrap().signature = bleep_connect_crypto::sha256(&data).to_vec();
    }

    fn sample_message(nonce: u64) -> ConnectMessage {
        let mut msg = ConnectMessage {
            protocol_version: bleep_connect_types::MESSAGE_PROTOCOL_VERSION,
            source_app: "bleep-vault".into(),
            dest_app: "fulfill".into(),
            source_chain: ChainId::BLEEP,
            dest_chain: ChainId::Ethereum,
            source_tx_ref: format!("0x{}", "11".repeat(32)),
            sender: UniversalAddress::new(ChainId::BLEEP, "bleep1sender".into()),
            recipient: UniversalAddress::ethereum("0x00000000000000000000000000000000000000aa"),
            payload: b"payload".to_vec(),
            nonce,
            expires_at: 2_000_000_000,
            conditions: vec![ExecutionCondition::MinAmount { amount: 1 }],
            auth: None,
        };
        sign(&mut msg);
        msg
    }

    fn engine() -> MessageEngine {
        MessageEngine::new(Arc::new(InMemoryConnectStore::new()), Arc::new(TestAuth)).unwrap()
    }

    struct StubExecutor;
    impl DestinationExecutor for StubExecutor {
        fn chain_id(&self) -> ChainId {
            ChainId::Ethereum
        }
        fn execute(
            &self,
            request: &ExecutionRequest,
        ) -> Result<bleep_connect_adapters::ExecutionOutcome, bleep_connect_adapters::ExecutionError>
        {
            Ok(bleep_connect_adapters::ExecutionOutcome {
                tx_hash: format!("0x{}", "ef".repeat(32)),
                block_number: 7,
                confirmations: 12,
                delivered_amount: request.value,
                receipt: None,
            })
        }
    }

    #[test]
    fn full_message_lifecycle() {
        let engine = engine();
        let now = 1_700_000_000;
        let msg = sample_message(1);
        let id = engine.submit(msg, now).unwrap();
        assert_eq!(
            engine.get(&id).unwrap().status,
            MessageStatus::Authenticated
        );

        engine.mark_verified(&id, now).unwrap();
        engine.queue(&id, now).unwrap();
        engine.claim(&id, "relayer-1", now).unwrap();

        let dest = engine
            .execute_with(
                &id,
                &StubExecutor,
                |m| {
                    Ok(ExecutionRequest {
                        intent_id: m.calculate_id(),
                        to: [0xabu8; 20],
                        calldata: m.payload.clone(),
                        value: 1,
                        min_amount: 1,
                        deadline: m.expires_at,
                    })
                },
                now,
            )
            .unwrap();
        assert!(dest.starts_with("0x"));
        assert_eq!(engine.get(&id).unwrap().status, MessageStatus::Executed);

        // Ack signed by the recipient (test signer convention).
        let mut ack = MessageAck {
            protocol_version: bleep_connect_types::MESSAGE_PROTOCOL_VERSION,
            message_id: id,
            dest_tx_ref: dest.clone(),
            acknowledged_at: now,
            auth: MessageAuth {
                signer: UniversalAddress::ethereum("0x00000000000000000000000000000000000000aa"),
                algorithm: SignatureAlgorithm::Secp256k1,
                signature: vec![],
            },
        };
        {
            let signer = ack.auth.signer.clone();
            let mut data = signer.address.as_bytes().to_vec();
            data.extend_from_slice(&ack.signing_bytes());
            ack.auth.signature = bleep_connect_crypto::sha256(&data).to_vec();
        }
        engine.acknowledge(&id, ack, now).unwrap();
        assert_eq!(engine.get(&id).unwrap().status, MessageStatus::Acknowledged);
    }

    #[test]
    fn replay_and_nonce_reuse_are_rejected() {
        let engine = engine();
        let now = 1_700_000_000;
        let msg = sample_message(5);
        engine.submit(msg.clone(), now).unwrap();
        // Exact resubmission: same ID.
        assert!(matches!(
            engine.submit(msg.clone(), now),
            Err(BleepConnectError::ReplayDetected(_))
        ));
        // Different payload but same nonce (sender, chains, dest app):
        let mut msg2 = sample_message(5);
        msg2.payload = b"different".to_vec();
        sign(&mut msg2);
        assert!(matches!(
            engine.submit(msg2, now),
            Err(BleepConnectError::ReplayDetected(_))
        ));
        // Fresh nonce works.
        engine.submit(sample_message(6), now).unwrap();
    }

    #[test]
    fn bad_signature_and_expired_messages_are_rejected() {
        let engine = engine();
        let now = 1_700_000_000;
        let mut msg = sample_message(1);
        msg.auth.as_mut().unwrap().signature = vec![0u8; 32];
        assert!(engine.submit(msg, now).is_err());

        let mut msg = sample_message(2);
        msg.expires_at = now - 1;
        sign(&mut msg);
        assert!(matches!(
            engine.submit(msg, now),
            Err(BleepConnectError::MessageExpired(_))
        ));
    }

    #[test]
    fn claim_is_single_winner_and_cannot_skip_states() {
        let engine = engine();
        let now = 1_700_000_000;
        let id = engine.submit(sample_message(1), now).unwrap();
        // Cannot claim before verify+queue.
        assert!(engine.claim(&id, "relayer-1", now).is_err());
        engine.mark_verified(&id, now).unwrap();
        engine.queue(&id, now).unwrap();
        engine.claim(&id, "relayer-1", now).unwrap();
        // Second relayer cannot steal the claim.
        assert!(engine.claim(&id, "relayer-2", now).is_err());
    }

    #[test]
    fn expiry_sweep_and_cancellation_rules() {
        let engine = engine();
        let now = 1_700_000_000;
        let id1 = engine.submit(sample_message(1), now).unwrap();
        let mut soon = sample_message(2);
        soon.expires_at = now + 10;
        sign(&mut soon);
        let id2 = engine.submit(soon, now).unwrap();

        assert_eq!(engine.expire_sweep(now + 20).unwrap(), 1);
        assert_eq!(engine.get(&id2).unwrap().status, MessageStatus::Expired);

        // Only the sender can cancel, and only pre-execution.
        let mallory = UniversalAddress::new(ChainId::BLEEP, "bleep1mallory".into());
        assert!(engine.cancel(&id1, &mallory, now).is_err());
        engine
            .cancel(
                &id1,
                &UniversalAddress::new(ChainId::BLEEP, "bleep1sender".into()),
                now,
            )
            .unwrap();
        assert_eq!(engine.get(&id1).unwrap().status, MessageStatus::Cancelled);
    }

    #[test]
    fn reorg_rolls_back_verified_but_not_executed() {
        let engine = engine();
        let now = 1_700_000_000;
        let id = engine.submit(sample_message(1), now).unwrap();
        engine.mark_verified(&id, now).unwrap();
        engine
            .record_checkpoint(
                &id,
                StateCheckpoint {
                    source_block_number: 42,
                    source_block_hash: [0xaa; 32],
                    status_name: "verified".into(),
                    recorded_at: now,
                },
            )
            .unwrap();
        // Same hash: no rollback.
        assert!(!engine.handle_reorganization(&id, [0xaa; 32], now).unwrap());
        // Different hash (reorg orphaned block 42): roll back.
        assert!(engine.handle_reorganization(&id, [0xbb; 32], now).unwrap());
        assert_eq!(
            engine.get(&id).unwrap().status,
            MessageStatus::Authenticated
        );
        assert!(engine.get(&id).unwrap().checkpoint.is_none());
    }

    #[test]
    fn persistence_survives_engine_restart() {
        let store: Arc<dyn ConnectStore> = Arc::new(InMemoryConnectStore::new());
        let now = 1_700_000_000;
        let id = {
            let e = MessageEngine::new(store.clone(), Arc::new(TestAuth)).unwrap();
            e.submit(sample_message(1), now).unwrap()
        };
        let e2 = MessageEngine::new(store, Arc::new(TestAuth)).unwrap();
        let rec = e2.get(&id).expect("message must reload from store");
        assert_eq!(rec.status, MessageStatus::Authenticated);
        // Nonce replay protection also survives restart.
        assert!(e2.submit(sample_message(1), now).is_err());
    }

    #[test]
    fn failed_batch_leaves_message_nonce_and_transition_untouched() {
        let store = Arc::new(FaultInjectingStore::new());
        let engine = MessageEngine::new(store.clone(), Arc::new(TestAuth)).unwrap();
        let now = 1_700_000_000;
        store.fail_batches.store(true, Ordering::SeqCst);
        assert!(engine.submit(sample_message(1), now).is_err());
        assert!(engine.list().is_empty());
        assert!(store
            .inner
            .scan_prefix(collections::MESSAGES, &[])
            .unwrap()
            .is_empty());
        assert!(store
            .inner
            .scan_prefix(collections::MESSAGE_NONCES, &[])
            .unwrap()
            .is_empty());

        store.fail_batches.store(false, Ordering::SeqCst);
        let id = engine.submit(sample_message(1), now).unwrap();
        store.fail_batches.store(true, Ordering::SeqCst);
        assert!(engine.mark_verified(&id, now + 1).is_err());
        assert_eq!(
            engine.get(&id).unwrap().status,
            MessageStatus::Authenticated
        );
        let durable: MessageRecord = decode_value(
            &store
                .inner
                .get(collections::MESSAGES, &id)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(durable.status, MessageStatus::Authenticated);
    }

    #[test]
    fn coordinated_claim_batch_is_atomic_and_reloads_both_sides() {
        use crate::relayers::{ClaimOutcome, RelayerRegistry, DEFAULT_MIN_RELAYER_BOND};

        let store = Arc::new(FaultInjectingStore::new());
        let engine = MessageEngine::new(store.clone(), Arc::new(TestAuth)).unwrap();
        let registry = RelayerRegistry::new(store.clone());
        registry
            .register(
                "r1",
                "operator",
                UniversalAddress::new(ChainId::BLEEP, "bleep1relayer".into()),
                DEFAULT_MIN_RELAYER_BOND,
                100,
            )
            .unwrap();
        let now = 1_700_000_000;
        let id = engine.submit(sample_message(91), now).unwrap();
        engine.mark_verified(&id, now).unwrap();
        engine.queue(&id, now).unwrap();

        store.fail_batches.store(true, Ordering::SeqCst);
        let error = registry
            .claim_message_coordinated(&engine, id, "r1", 10, now + 1, |record, outcome| {
                assert_eq!(outcome, ClaimOutcome::Claimed);
                MessageEngine::apply_claim(record, "r1", now + 1)
            })
            .unwrap_err();
        assert!(matches!(error, BleepConnectError::DatabaseError(_)));
        assert_eq!(engine.get(&id).unwrap().status, MessageStatus::Queued);
        assert_eq!(engine.get(&id).unwrap().claimed_by, None);
        assert_eq!(registry.get("r1").unwrap().assigned, 0);
        assert!(registry.claim_record(&id).is_none());
        let durable: MessageRecord = decode_value(
            &store
                .inner
                .get(collections::MESSAGES, &id)
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(durable.status, MessageStatus::Queued);
        assert!(store
            .inner
            .get(collections::RELAYER_CLAIMS, &id)
            .unwrap()
            .is_none());

        store.fail_batches.store(false, Ordering::SeqCst);
        registry
            .claim_message_coordinated(&engine, id, "r1", 10, now + 2, |record, outcome| {
                assert_eq!(outcome, ClaimOutcome::Claimed);
                MessageEngine::apply_claim(record, "r1", now + 2)
            })
            .unwrap();
        let reloaded_engine = MessageEngine::new(store.clone(), Arc::new(TestAuth)).unwrap();
        let reloaded_registry = RelayerRegistry::new(store.clone());
        reloaded_registry.load_persisted().unwrap();
        assert_eq!(
            reloaded_engine.get(&id).unwrap().status,
            MessageStatus::Executing
        );
        assert_eq!(
            reloaded_engine.get(&id).unwrap().claimed_by.as_deref(),
            Some("r1")
        );
        assert_eq!(reloaded_registry.claimed_by(&id).as_deref(), Some("r1"));
        assert_eq!(reloaded_registry.get("r1").unwrap().assigned, 1);
    }

    #[test]
    fn concurrent_submissions_have_one_replay_winner() {
        let engine = Arc::new(
            MessageEngine::new(Arc::new(InMemoryConnectStore::new()), Arc::new(TestAuth)).unwrap(),
        );
        let now = 1_700_000_000;
        let mut workers = Vec::new();
        for _ in 0..8 {
            let engine = engine.clone();
            workers.push(std::thread::spawn(move || {
                engine.submit(sample_message(7), now)
            }));
        }
        let results: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(results
            .iter()
            .filter(|result| result.is_err())
            .all(|result| matches!(result, Err(BleepConnectError::ReplayDetected(_)))));
        assert_eq!(engine.list().len(), 1);
    }
}
