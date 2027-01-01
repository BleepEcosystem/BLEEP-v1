//! Decentralized relayer network (§6).
//!
//! Relayers transport authenticated messages and execute destination
//! operations; they never decide validity — verification does (§5).
//! Any single relayer is replaceable: claims are single-winner,
//! heartbeats expose liveness, and a stalled claim can be taken over
//! after its lease expires.
//!
//! Economic security is deliberately conservative (§6): slashing is
//! applied **only** for objectively provable faults (invalid proof
//! submitted, double-execution claim, forged receipt), each with an
//! evidence hash, a dispute/appeal window, and an explicit uphold step.
//! There is no slashing for being slow, offline, or unpopular — those
//! are availability/reputation matters, handled by lease expiry and
//! reputation scoring, not bond destruction.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};

use bleep_connect_types::{BleepConnectError, BleepConnectResult, UniversalAddress};

use crate::store::{collections, decode_value, encode_value, ConnectStore, ConnectStoreOperation};

/// Default minimum relayer bond (base units of the bond asset).
pub const DEFAULT_MIN_RELAYER_BOND: u128 = 10_000_000_000;
/// Heartbeat freshness window: older than this, a relayer is `Degraded`.
pub const RELAYER_HEARTBEAT_STALE_SECS: u64 = 300;
/// Default dispute/appeal window before a fault bond may be slashed.
pub const DEFAULT_DISPUTE_WINDOW_SECS: u64 = 3_600;
/// Default execution-claim lease. Heartbeats renew active leases; expiry
/// permits another eligible relayer to take over the claim.
pub const DEFAULT_RELAYER_CLAIM_LEASE_SECS: u64 = 300;

/// Durable claim and its lease boundary. `generation` changes on takeover so
/// stale rollback/release operations cannot remove a newer claimant's record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayerClaim {
    pub relayer_id: String,
    pub lease_expires_at: u64,
    pub generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimOutcome {
    Claimed,
    Renewed,
    Takeover,
}

/// Snapshots needed to undo a coordinated registry/message claim. The
/// installed claim generation is the compare-and-swap token; the profile
/// snapshots prevent a failed message update from leaving `assigned` (or a
/// takeover statistic) committed on only one side.
#[derive(Debug, Clone)]
pub(crate) struct ClaimMutation {
    pub message_id: [u8; 32],
    pub relayer_id: String,
    pub outcome: ClaimOutcome,
    pub installed: RelayerClaim,
    pub previous: Option<RelayerClaim>,
    pub previous_profile: Option<RelayerProfile>,
    pub installed_profile: Option<RelayerProfile>,
}

/// A registry claim prepared without changing either durable or in-memory
/// state. The coordinator can append the message operation and commit both
/// sides with one `ConnectStore::write_batch` call.
pub(crate) struct PreparedClaimMutation {
    pub mutation: ClaimMutation,
    pub operations: Vec<ConnectStoreOperation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayerStatus {
    Active,
    Degraded,
    Suspended,
}

impl RelayerStatus {
    pub fn name(&self) -> &'static str {
        match self {
            RelayerStatus::Active => "active",
            RelayerStatus::Degraded => "degraded",
            RelayerStatus::Suspended => "suspended",
        }
    }
}

/// A registered relayer operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayerProfile {
    pub relayer_id: String,
    pub operator: String,
    pub address: UniversalAddress,
    /// Bond currently locked (base units).
    pub bond_amount: u128,
    pub status: RelayerStatus,
    pub registered_at: u64,
    pub last_heartbeat_at: u64,
    pub assigned: u64,
    pub delivered: u64,
    pub failed: u64,
    pub invalid_proofs: u64,
    /// Reputation 0..=10_000 bps, EMA-updated on outcomes.
    pub reputation_bps: u16,
}

impl RelayerProfile {
    /// Effective status at `now`: heartbeat staleness degrades (but does
    /// not suspend) an otherwise active relayer.
    pub fn effective_status(&self, now: u64) -> RelayerStatus {
        if self.status == RelayerStatus::Suspended {
            return RelayerStatus::Suspended;
        }
        if now.saturating_sub(self.last_heartbeat_at) > RELAYER_HEARTBEAT_STALE_SECS {
            RelayerStatus::Degraded
        } else {
            self.status
        }
    }
}

/// Objectively provable relayer faults (§6). Only these may ever slash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvableFault {
    /// Submitted a proof/receipt that the verification engine rejects
    /// (evidence: the rejected proof hash).
    InvalidProofSubmitted,
    /// Attempted to claim/execute a message already claimed by another
    /// relayer (evidence: both claim records).
    DoubleExecutionClaim,
    /// Presented a forged destination receipt (evidence: receipt hash
    /// that does not match any committed receipt root).
    ForgedReceipt,
}

impl ProvableFault {
    /// Fraction of bond slashed when the fault is upheld (bps).
    pub fn slash_bps(&self) -> u16 {
        match self {
            ProvableFault::InvalidProofSubmitted => 5_000, // 50%
            ProvableFault::DoubleExecutionClaim => 2_500,  // 25%
            ProvableFault::ForgedReceipt => 10_000,        // 100%
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            ProvableFault::InvalidProofSubmitted => "invalid_proof_submitted",
            ProvableFault::DoubleExecutionClaim => "double_execution_claim",
            ProvableFault::ForgedReceipt => "forged_receipt",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisputeStatus {
    /// Reported; relayer suspended pending evidence review/appeal.
    Pending,
    /// Fault proven after the window; bond slashed.
    Upheld,
    /// Report dismissed (appeal succeeded / evidence insufficient).
    Dismissed,
}

/// A fault report with evidence (§6 dispute mechanism).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaultReport {
    pub evidence_hash: [u8; 32],
    pub relayer_id: String,
    pub fault: ProvableFault,
    pub reporter: String,
    pub reported_at: u64,
    pub dispute_until: u64,
    pub status: DisputeStatus,
    pub slashed_amount: u128,
}

pub struct RelayerRegistry {
    store: Arc<dyn ConnectStore>,
    /// Serialises registry mutations within this process. The store batch
    /// makes the durable profile/claim update atomic; this lock also keeps
    /// the in-memory maps in the same order.
    mutation_lock: Mutex<()>,
    relayers: RwLock<HashMap<String, RelayerProfile>>,
    /// message_id -> durable single-winner claim and lease
    claims: RwLock<HashMap<[u8; 32], RelayerClaim>>,
    /// evidence_hash -> report
    faults: RwLock<HashMap<[u8; 32], FaultReport>>,
    min_bond: RwLock<u128>,
    pub dispute_window_secs: u64,
}

impl RelayerRegistry {
    pub fn new(store: Arc<dyn ConnectStore>) -> Self {
        Self {
            store,
            mutation_lock: Mutex::new(()),
            relayers: RwLock::new(HashMap::new()),
            claims: RwLock::new(HashMap::new()),
            faults: RwLock::new(HashMap::new()),
            min_bond: RwLock::new(DEFAULT_MIN_RELAYER_BOND),
            dispute_window_secs: DEFAULT_DISPUTE_WINDOW_SECS,
        }
    }

    /// Current minimum bond requirement.
    pub fn min_bond(&self) -> u128 {
        self.min_bond
            .read()
            .map(|v| *v)
            .unwrap_or(DEFAULT_MIN_RELAYER_BOND)
    }

    /// Update the minimum bond (governance-applied, §12).
    pub fn set_min_bond(&self, amount: u128) -> BleepConnectResult<()> {
        let _mutation = self.mutation_guard()?;
        *self.min_bond.write().map_err(|_| lock_err("min_bond"))? = amount;
        Ok(())
    }

    pub fn load_persisted(&self) -> BleepConnectResult<()> {
        let pairs = self.store.scan_prefix(collections::RELAYERS, &[])?;
        let mut profiles = self.relayers.write().map_err(|_| lock_err("relayers"))?;
        for (key, value) in pairs {
            let profile = decode_value::<RelayerProfile>(&value)?;
            if key != profile.relayer_id.as_bytes() {
                return Err(BleepConnectError::SerializationError(
                    "relayer profile key does not match its identity".into(),
                ));
            }
            profiles.insert(profile.relayer_id.clone(), profile);
        }
        drop(profiles);

        let pairs = self.store.scan_prefix(collections::RELAYER_CLAIMS, &[])?;
        let mut claims = self.claims.write().map_err(|_| lock_err("claims"))?;
        for (key, value) in pairs {
            if key.len() != 32 {
                return Err(BleepConnectError::SerializationError(
                    "relayer claim key is not 32 bytes".into(),
                ));
            }
            let mut id = [0u8; 32];
            id.copy_from_slice(&key);
            // Claims written before leases used a bare String. Load those with
            // an already-expired lease so a new claimant can take over instead
            // of losing the old record; malformed values remain hard errors.
            match decode_value::<RelayerClaim>(&value) {
                Ok(claim) => {
                    claims.insert(id, claim);
                }
                Err(claim_error) => match decode_value::<String>(&value) {
                    Ok(relayer) => {
                        claims.insert(
                            id,
                            RelayerClaim {
                                relayer_id: relayer,
                                lease_expires_at: 0,
                                generation: 0,
                            },
                        );
                    }
                    Err(_) => return Err(claim_error),
                },
            }
        }
        drop(claims);

        let pairs = self.store.scan_prefix(collections::RELAYER_FAULTS, &[])?;
        let mut faults = self.faults.write().map_err(|_| lock_err("faults"))?;
        for (key, value) in pairs {
            if key.len() != 32 {
                return Err(BleepConnectError::SerializationError(
                    "relayer fault key is not 32 bytes".into(),
                ));
            }
            let report = decode_value::<FaultReport>(&value)?;
            if key != report.evidence_hash.as_slice() {
                return Err(BleepConnectError::SerializationError(
                    "relayer fault key does not match its evidence hash".into(),
                ));
            }
            faults.insert(report.evidence_hash, report);
        }
        Ok(())
    }

    fn fault_operation(report: &FaultReport) -> BleepConnectResult<ConnectStoreOperation> {
        Ok(ConnectStoreOperation::put(
            collections::RELAYER_FAULTS,
            &report.evidence_hash,
            &encode_value(report)?,
        ))
    }

    fn mutation_guard(&self) -> BleepConnectResult<std::sync::MutexGuard<'_, ()>> {
        self.mutation_lock
            .lock()
            .map_err(|_| lock_err("registry mutation"))
    }

    fn profile_operation(profile: &RelayerProfile) -> BleepConnectResult<ConnectStoreOperation> {
        Ok(ConnectStoreOperation::put(
            collections::RELAYERS,
            profile.relayer_id.as_bytes(),
            &encode_value(profile)?,
        ))
    }

    fn claim_operation(
        message_id: &[u8; 32],
        claim: &RelayerClaim,
    ) -> BleepConnectResult<ConnectStoreOperation> {
        Ok(ConnectStoreOperation::put(
            collections::RELAYER_CLAIMS,
            message_id,
            &encode_value(claim)?,
        ))
    }

    /// Register a relayer. Bond must meet `min_bond`; underbonded
    /// registrations are rejected rather than silently accepted.
    pub fn register(
        &self,
        relayer_id: &str,
        operator: &str,
        address: UniversalAddress,
        bond_amount: u128,
        now: u64,
    ) -> BleepConnectResult<RelayerProfile> {
        address.chain.ensure_supported()?;
        if relayer_id.trim().is_empty() {
            return Err(BleepConnectError::InternalError(
                "relayer_id must not be empty".into(),
            ));
        }
        let min_bond = self.min_bond();
        if bond_amount < min_bond {
            return Err(BleepConnectError::InsufficientBond {
                required: min_bond,
                provided: bond_amount,
            });
        }
        let profile = RelayerProfile {
            relayer_id: relayer_id.to_string(),
            operator: operator.to_string(),
            address,
            bond_amount,
            status: RelayerStatus::Active,
            registered_at: now,
            last_heartbeat_at: now,
            assigned: 0,
            delivered: 0,
            failed: 0,
            invalid_proofs: 0,
            reputation_bps: 5_000,
        };
        let _mutation = self.mutation_guard()?;
        if self
            .relayers
            .read()
            .map_err(|_| lock_err("relayers"))?
            .contains_key(relayer_id)
        {
            return Err(BleepConnectError::ReplayDetected(format!(
                "relayer {relayer_id} is already registered"
            )));
        }
        self.store
            .write_batch(vec![Self::profile_operation(&profile)?])?;
        self.relayers
            .write()
            .map_err(|_| lock_err("relayers"))?
            .insert(relayer_id.to_string(), profile.clone());
        Ok(profile)
    }

    pub fn get(&self, relayer_id: &str) -> Option<RelayerProfile> {
        self.relayers
            .read()
            .ok()
            .and_then(|m| m.get(relayer_id).cloned())
    }

    pub fn list(&self, now: u64) -> Vec<RelayerProfile> {
        let mut out: Vec<RelayerProfile> = self
            .relayers
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        for p in &mut out {
            p.status = p.effective_status(now);
        }
        out.sort_by(|a, b| a.relayer_id.cmp(&b.relayer_id));
        out
    }

    pub fn heartbeat(&self, relayer_id: &str, now: u64) -> BleepConnectResult<()> {
        let _mutation = self.mutation_guard()?;
        let mut claims = self.claims.write().map_err(|_| lock_err("claims"))?;
        let mut relayers = self.relayers.write().map_err(|_| lock_err("relayers"))?;
        let mut profile = relayers
            .get(relayer_id)
            .cloned()
            .ok_or_else(|| BleepConnectError::InternalError("unknown relayer".into()))?;
        if now < profile.last_heartbeat_at {
            return Err(BleepConnectError::InternalError(
                "heartbeat timestamp regresses".into(),
            ));
        }
        profile.last_heartbeat_at = now;
        if profile.status == RelayerStatus::Degraded {
            profile.status = RelayerStatus::Active;
        }

        // Renew only claims that are still owned by this relayer and still
        // active. The write lock is held until the generation-checked batch
        // is committed, so a takeover cannot be overwritten by this snapshot.
        let owned_ids: Vec<[u8; 32]> = claims
            .iter()
            .filter(|(_, claim)| claim.relayer_id == relayer_id && now < claim.lease_expires_at)
            .map(|(id, _)| *id)
            .collect();
        let mut renewals = Vec::with_capacity(owned_ids.len());
        let mut operations = Vec::with_capacity(owned_ids.len() + 1);
        operations.push(Self::profile_operation(&profile)?);
        for id in owned_ids {
            let previous = claims.get(&id).cloned().ok_or_else(|| {
                BleepConnectError::InternalError("claim disappeared during heartbeat".into())
            })?;
            let mut renewed = previous;
            renewed.lease_expires_at = now
                .checked_add(DEFAULT_RELAYER_CLAIM_LEASE_SECS)
                .ok_or_else(|| BleepConnectError::AmountOverflow)?;
            // Every write gets a new generation, including renewal. A stale
            // rollback therefore cannot delete a lease just extended by a
            // concurrent heartbeat.
            renewed.generation = renewed.generation.saturating_add(1);
            operations.push(Self::claim_operation(&id, &renewed)?);
            renewals.push((id, renewed));
        }
        self.store.write_batch(operations)?;
        relayers.insert(relayer_id.to_string(), profile);
        for (id, claim) in renewals {
            claims.insert(id, claim);
        }
        Ok(())
    }

    /// Claim a message for execution using the default lease duration.
    /// Re-claiming by the same relayer is idempotent and renews its lease.
    pub fn claim_message(
        &self,
        message_id: [u8; 32],
        relayer_id: &str,
        now: u64,
    ) -> BleepConnectResult<()> {
        self.claim_message_with_lease(
            message_id,
            relayer_id,
            DEFAULT_RELAYER_CLAIM_LEASE_SECS,
            now,
        )
        .map(|_| ())
    }

    /// Lease-aware claim operation. A different relayer may take over only
    /// after the current lease has expired. The return value tells the RPC
    /// layer whether the message engine must replace its claimant.
    pub fn claim_message_with_lease(
        &self,
        message_id: [u8; 32],
        relayer_id: &str,
        lease_secs: u64,
        now: u64,
    ) -> BleepConnectResult<ClaimOutcome> {
        self.claim_message_with_lease_record_full(message_id, relayer_id, lease_secs, now)
            .map(|mutation| mutation.outcome)
    }

    /// Claim and return both the exact durable record and the profile
    /// snapshots needed for coordinated rollback.
    pub(crate) fn claim_message_with_lease_record_full(
        &self,
        message_id: [u8; 32],
        relayer_id: &str,
        lease_secs: u64,
        now: u64,
    ) -> BleepConnectResult<ClaimMutation> {
        let _mutation = self.mutation_guard()?;
        self.claim_message_with_lease_record_full_locked(message_id, relayer_id, lease_secs, now)
    }

    fn claim_message_with_lease_record_full_locked(
        &self,
        message_id: [u8; 32],
        relayer_id: &str,
        lease_secs: u64,
        now: u64,
    ) -> BleepConnectResult<ClaimMutation> {
        let prepared = self.prepare_claim_message_with_lease_record_full_locked(
            message_id, relayer_id, lease_secs, now,
        )?;
        let PreparedClaimMutation {
            mutation,
            operations,
        } = prepared;
        self.store.write_batch(operations)?;
        self.commit_claim_mutation(mutation.clone())?;
        Ok(mutation)
    }

    /// Prepare a registry mutation without writing or changing either map.
    /// The caller holds `mutation_lock`, so no other registry writer can
    /// invalidate the snapshots before the coordinated batch is committed.
    fn prepare_claim_message_with_lease_record_full_locked(
        &self,
        message_id: [u8; 32],
        relayer_id: &str,
        lease_secs: u64,
        now: u64,
    ) -> BleepConnectResult<PreparedClaimMutation> {
        if lease_secs == 0 {
            return Err(BleepConnectError::InternalError(
                "claim lease must be positive".into(),
            ));
        }
        let claims = self.claims.read().map_err(|_| lock_err("claims"))?;
        let relayers = self.relayers.read().map_err(|_| lock_err("relayers"))?;
        let profile = relayers
            .get(relayer_id)
            .cloned()
            .ok_or_else(|| BleepConnectError::InternalError("unknown relayer".into()))?;
        if profile.effective_status(now) == RelayerStatus::Suspended {
            return Err(BleepConnectError::ExecutorNotQualified(format!(
                "relayer {relayer_id} is suspended"
            )));
        }

        let existing = claims.get(&message_id).cloned();
        let active = existing
            .as_ref()
            .map(|claim| now < claim.lease_expires_at)
            .unwrap_or(false);
        let outcome = match &existing {
            Some(claim) if claim.relayer_id == relayer_id => ClaimOutcome::Renewed,
            Some(claim) if active => {
                return Err(BleepConnectError::ReplayDetected(format!(
                    "message {} already claimed by {} until {}",
                    hex::encode(message_id),
                    claim.relayer_id,
                    claim.lease_expires_at
                )))
            }
            Some(_) => ClaimOutcome::Takeover,
            None => ClaimOutcome::Claimed,
        };
        let generation = existing
            .as_ref()
            .map(|claim| claim.generation.saturating_add(1))
            .unwrap_or(0);
        let claim = RelayerClaim {
            relayer_id: relayer_id.to_string(),
            lease_expires_at: now
                .checked_add(lease_secs)
                .ok_or_else(|| BleepConnectError::AmountOverflow)?,
            generation,
        };
        let changes_profile = matches!(outcome, ClaimOutcome::Claimed | ClaimOutcome::Takeover);
        let previous_profile = changes_profile.then(|| profile.clone());
        let mut profile = profile;
        let mut operations = vec![Self::claim_operation(&message_id, &claim)?];
        if changes_profile {
            profile.assigned = profile.assigned.saturating_add(1);
            operations.push(Self::profile_operation(&profile)?);
        }
        let installed_profile = if changes_profile { Some(profile) } else { None };
        Ok(PreparedClaimMutation {
            mutation: ClaimMutation {
                message_id,
                relayer_id: relayer_id.to_string(),
                outcome,
                installed: claim,
                previous: existing,
                previous_profile,
                installed_profile,
            },
            operations,
        })
    }

    /// Install an already-durable prepared claim. The mutation lock must still
    /// be held; the compare checks reject a stale snapshot rather than
    /// overwriting a newer lease or profile.
    fn commit_claim_mutation(&self, mutation: ClaimMutation) -> BleepConnectResult<()> {
        let ClaimMutation {
            message_id,
            relayer_id,
            previous,
            previous_profile,
            installed,
            installed_profile,
            ..
        } = mutation;
        let mut claims = self.claims.write().map_err(|_| lock_err("claims"))?;
        let mut relayers = self.relayers.write().map_err(|_| lock_err("relayers"))?;
        if claims.get(&message_id) != previous.as_ref() {
            return Err(BleepConnectError::ReplayDetected(format!(
                "message {} claim changed before commit",
                hex::encode(message_id)
            )));
        }
        if let Some(previous_profile) = previous_profile.as_ref() {
            if relayers.get(&relayer_id) != Some(previous_profile) {
                return Err(BleepConnectError::ReplayDetected(format!(
                    "relayer {relayer_id} profile changed before commit"
                )));
            }
        }
        claims.insert(message_id, installed);
        if let Some(profile) = installed_profile {
            relayers.insert(relayer_id, profile);
        }
        Ok(())
    }

    /// Atomically persist a relayer claim/profile update and its message
    /// transition. Both engines must use the orchestrator's shared store.
    /// The message write lock is held until the batch and both in-memory maps
    /// are installed, so a crash cannot leave only one durable side behind.
    pub(crate) fn claim_message_coordinated<F>(
        &self,
        messages: &crate::messaging::MessageEngine,
        message_id: [u8; 32],
        relayer_id: &str,
        lease_secs: u64,
        now: u64,
        update_message: F,
    ) -> BleepConnectResult<ClaimOutcome>
    where
        F: FnOnce(&mut crate::messaging::MessageRecord, ClaimOutcome) -> BleepConnectResult<()>,
    {
        let _mutation = self.mutation_guard()?;
        let mut message_update = messages.lock_record_for_update(&message_id)?;
        let prepared = self.prepare_claim_message_with_lease_record_full_locked(
            message_id, relayer_id, lease_secs, now,
        )?;
        let outcome = prepared.mutation.outcome;
        let mut candidate = message_update.record().clone();

        // A durable lease and the message claimant must describe the same
        // execution. A missing claimant is accepted only as the legacy
        // interrupted-write recovery shape; a different claimant is never
        // overwritten silently.
        if let Some(previous) = prepared.mutation.previous.as_ref() {
            if let Some(current) = candidate.claimed_by.as_deref() {
                if current != previous.relayer_id {
                    return Err(BleepConnectError::ReplayDetected(format!(
                        "message claimant {current} does not match durable lease holder {}",
                        previous.relayer_id
                    )));
                }
            }
        } else if let Some(current) = candidate.claimed_by.as_deref() {
            if current != relayer_id {
                return Err(BleepConnectError::ReplayDetected(format!(
                    "message already has claimant {current} without a matching lease"
                )));
            }
        }
        update_message(&mut candidate, outcome)?;
        if candidate.claimed_by.as_deref() != Some(relayer_id) {
            return Err(BleepConnectError::InternalError(
                "message claim transition did not install the authorised claimant".into(),
            ));
        }

        let mut operations = prepared.operations;
        operations.push(ConnectStoreOperation::put(
            collections::MESSAGES,
            &message_id,
            &encode_value(&candidate)?,
        ));
        messages.write_batch(operations)?;
        message_update.set_record(candidate);
        self.commit_claim_mutation(prepared.mutation)?;
        Ok(outcome)
    }

    pub fn claimed_by(&self, message_id: &[u8; 32]) -> Option<String> {
        self.claims
            .read()
            .ok()
            .and_then(|m| m.get(message_id).map(|claim| claim.relayer_id.clone()))
    }

    /// Raw durable claim record, including its lease and generation.
    pub fn claim_record(&self, message_id: &[u8; 32]) -> Option<RelayerClaim> {
        self.claims
            .read()
            .ok()
            .and_then(|m| m.get(message_id).cloned())
    }

    /// Checked release used by administrative callers. Prefer
    /// [`Self::release_claim_for_generation`] for settlement rollback: a
    /// relayer name alone cannot distinguish a renewal from an older lease.
    pub fn release_claim_for(
        &self,
        message_id: &[u8; 32],
        relayer_id: &str,
    ) -> BleepConnectResult<()> {
        let _mutation = self.mutation_guard()?;
        let mut claims = self.claims.write().map_err(|_| lock_err("claims"))?;
        if let Some(existing) = claims.get(message_id) {
            if existing.relayer_id != relayer_id {
                return Err(BleepConnectError::ReplayDetected(format!(
                    "message {} is claimed by {}",
                    hex::encode(message_id),
                    existing.relayer_id
                )));
            }
        }
        self.store.write_batch(vec![ConnectStoreOperation::delete(
            collections::RELAYER_CLAIMS,
            message_id,
        )])?;
        claims.remove(message_id);
        Ok(())
    }

    /// Release exactly the claim generation installed by a coordinated
    /// operation. A heartbeat, takeover, or another release makes the expected
    /// value differ and the operation fails without touching the new claim.
    pub fn release_claim_for_generation(
        &self,
        message_id: &[u8; 32],
        expected: &RelayerClaim,
    ) -> BleepConnectResult<()> {
        let _mutation = self.mutation_guard()?;
        let mut claims = self.claims.write().map_err(|_| lock_err("claims"))?;
        if claims.get(message_id) != Some(expected) {
            return Err(BleepConnectError::ReplayDetected(format!(
                "message {} claim generation changed",
                hex::encode(message_id)
            )));
        }
        self.store.write_batch(vec![ConnectStoreOperation::delete(
            collections::RELAYER_CLAIMS,
            message_id,
        )])?;
        claims.remove(message_id);
        Ok(())
    }

    /// Restore the complete registry side of a coordinated claim. Both the
    /// claim and the relayer profile are written in one batch. A heartbeat,
    /// outcome update, takeover, or another release invalidates the token and
    /// is never overwritten by stale rollback state.
    #[cfg(test)]
    pub(crate) fn restore_claim_mutation(
        &self,
        mutation: &ClaimMutation,
    ) -> BleepConnectResult<()> {
        let _mutation = self.mutation_guard()?;
        self.restore_claim_mutation_locked(mutation)
    }

    fn restore_claim_mutation_locked(&self, mutation: &ClaimMutation) -> BleepConnectResult<()> {
        let mut claims = self.claims.write().map_err(|_| lock_err("claims"))?;
        let mut relayers = self.relayers.write().map_err(|_| lock_err("relayers"))?;
        if claims.get(&mutation.message_id) != Some(&mutation.installed) {
            return Err(BleepConnectError::ReplayDetected(format!(
                "message {} claim generation changed during rollback",
                hex::encode(mutation.message_id)
            )));
        }

        let mut operations = Vec::with_capacity(2);
        if let Some(previous_profile) = &mutation.previous_profile {
            let installed_profile = mutation.installed_profile.as_ref().ok_or_else(|| {
                BleepConnectError::InternalError("missing installed profile snapshot".into())
            })?;
            if relayers.get(&mutation.relayer_id) != Some(installed_profile) {
                return Err(BleepConnectError::ReplayDetected(format!(
                    "relayer {} profile changed during claim rollback",
                    mutation.relayer_id
                )));
            }
            operations.push(Self::profile_operation(previous_profile)?);
        }
        match &mutation.previous {
            Some(claim) => operations.push(Self::claim_operation(&mutation.message_id, claim)?),
            None => operations.push(ConnectStoreOperation::delete(
                collections::RELAYER_CLAIMS,
                &mutation.message_id,
            )),
        }
        self.store.write_batch(operations)?;

        if let Some(previous_profile) = mutation.previous_profile.clone() {
            relayers.insert(mutation.relayer_id.clone(), previous_profile);
        }
        match mutation.previous.clone() {
            Some(claim) => {
                claims.insert(mutation.message_id, claim);
            }
            None => {
                claims.remove(&mutation.message_id);
            }
        }
        Ok(())
    }

    /// Record an execution outcome for reputation/performance (§6).
    pub fn record_outcome(&self, relayer_id: &str, success: bool) -> BleepConnectResult<()> {
        let _mutation = self.mutation_guard()?;
        let mut map = self.relayers.write().map_err(|_| lock_err("relayers"))?;
        let previous = map
            .get(relayer_id)
            .cloned()
            .ok_or_else(|| BleepConnectError::InternalError("unknown relayer".into()))?;
        let mut profile = previous;
        if success {
            profile.delivered = profile.delivered.saturating_add(1);
            // EMA toward 100%: rep = (9*rep + 10000)/10
            profile.reputation_bps = ((profile.reputation_bps as u32 * 9 + 10_000) / 10) as u16;
        } else {
            profile.failed = profile.failed.saturating_add(1);
            // EMA toward 0%: rep = (9*rep)/10 — reputation only.
            // Failures never slash bonds (§6: fault != unavailability).
            profile.reputation_bps = ((profile.reputation_bps as u32 * 9) / 10) as u16;
        }
        self.store
            .write_batch(vec![Self::profile_operation(&profile)?])?;
        map.insert(relayer_id.to_string(), profile);
        Ok(())
    }

    /// Report an objectively provable fault (§6). The relayer is
    /// suspended immediately (protective), but NO bond is slashed until
    /// the dispute window passes and the fault is upheld — that window
    /// is the appeal process.
    pub fn report_fault(
        &self,
        fault: ProvableFault,
        relayer_id: &str,
        evidence_hash: [u8; 32],
        reporter: &str,
        now: u64,
    ) -> BleepConnectResult<FaultReport> {
        let dispute_until = now
            .checked_add(self.dispute_window_secs)
            .ok_or(BleepConnectError::AmountOverflow)?;
        let report = FaultReport {
            evidence_hash,
            relayer_id: relayer_id.to_string(),
            fault,
            reporter: reporter.to_string(),
            reported_at: now,
            dispute_until,
            status: DisputeStatus::Pending,
            slashed_amount: 0,
        };
        let _mutation = self.mutation_guard()?;
        let mut relayers = self.relayers.write().map_err(|_| lock_err("relayers"))?;
        let previous = relayers
            .get(relayer_id)
            .cloned()
            .ok_or_else(|| BleepConnectError::InternalError("unknown relayer".into()))?;
        let mut faults = self.faults.write().map_err(|_| lock_err("faults"))?;
        if faults.contains_key(&evidence_hash) {
            return Err(BleepConnectError::ReplayDetected(format!(
                "fault evidence {evidence_hash:?} is already reported"
            )));
        }
        let mut profile = previous;
        profile.status = RelayerStatus::Suspended;
        if matches!(fault, ProvableFault::InvalidProofSubmitted) {
            profile.invalid_proofs = profile.invalid_proofs.saturating_add(1);
        }
        self.store.write_batch(vec![
            Self::fault_operation(&report)?,
            Self::profile_operation(&profile)?,
        ])?;
        faults.insert(evidence_hash, report.clone());
        relayers.insert(relayer_id.to_string(), profile);
        Ok(report)
    }

    pub fn get_fault(&self, evidence_hash: &[u8; 32]) -> Option<FaultReport> {
        self.faults
            .read()
            .ok()
            .and_then(|m| m.get(evidence_hash).cloned())
    }

    pub fn list_faults(&self) -> Vec<FaultReport> {
        let mut out: Vec<FaultReport> = self
            .faults
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default();
        out.sort_by_key(|r| r.reported_at);
        out
    }

    /// Uphold a proven fault after the dispute window: slash the
    /// fault-defined fraction of the relayer's bond. Returns the amount
    /// slashed. Calling this early (inside the appeal window) is an
    /// error — slashing without appeal is precisely what §6 forbids.
    pub fn uphold_fault(&self, evidence_hash: &[u8; 32], now: u64) -> BleepConnectResult<u128> {
        let _mutation = self.mutation_guard()?;
        let mut relayers = self.relayers.write().map_err(|_| lock_err("relayers"))?;
        let mut faults = self.faults.write().map_err(|_| lock_err("faults"))?;
        let report = faults
            .get(evidence_hash)
            .cloned()
            .ok_or_else(|| BleepConnectError::InternalError("unknown fault report".into()))?;
        if report.status != DisputeStatus::Pending {
            return Err(BleepConnectError::InternalError(format!(
                "fault dispute already {:?}",
                report.status
            )));
        }
        if now < report.dispute_until {
            return Err(BleepConnectError::InternalError(format!(
                "dispute window still open until {} (appeal period)",
                report.dispute_until
            )));
        }
        let previous_profile = relayers
            .get(&report.relayer_id)
            .cloned()
            .ok_or_else(|| BleepConnectError::InternalError("relayer not found".into()))?;
        let mut profile = previous_profile;
        let slashed = profile
            .bond_amount
            .checked_mul(report.fault.slash_bps() as u128)
            .ok_or(BleepConnectError::AmountOverflow)?
            / 10_000;
        profile.bond_amount = profile.bond_amount.saturating_sub(slashed);
        // Keep the relayer suspended after upheld faults; it must
        // re-bond/top-up and register again to resume.
        let mut report = report;
        report.status = DisputeStatus::Upheld;
        report.slashed_amount = slashed;
        self.store.write_batch(vec![
            Self::profile_operation(&profile)?,
            Self::fault_operation(&report)?,
        ])?;
        relayers.insert(report.relayer_id.clone(), profile);
        faults.insert(*evidence_hash, report);
        Ok(slashed)
    }

    /// Dismiss a fault report (appeal succeeded / insufficient evidence):
    /// the relayer is reinstated unless other pending faults remain.
    pub fn dismiss_fault(&self, evidence_hash: &[u8; 32]) -> BleepConnectResult<()> {
        let _mutation = self.mutation_guard()?;
        let mut relayers = self.relayers.write().map_err(|_| lock_err("relayers"))?;
        let mut faults = self.faults.write().map_err(|_| lock_err("faults"))?;
        let report = faults
            .get(evidence_hash)
            .cloned()
            .ok_or_else(|| BleepConnectError::InternalError("unknown fault report".into()))?;
        if report.status != DisputeStatus::Pending {
            return Err(BleepConnectError::InternalError(
                "fault dispute already decided".into(),
            ));
        }
        let still_pending = faults.values().any(|candidate| {
            candidate.evidence_hash != *evidence_hash
                && candidate.relayer_id == report.relayer_id
                && candidate.status == DisputeStatus::Pending
        });
        let previous_profile = relayers
            .get(&report.relayer_id)
            .cloned()
            .ok_or_else(|| BleepConnectError::InternalError("relayer not found".into()))?;
        let mut profile = previous_profile;
        if !still_pending {
            profile.status = RelayerStatus::Active;
        }
        let mut report = report;
        report.status = DisputeStatus::Dismissed;
        let mut operations = vec![Self::fault_operation(&report)?];
        if !still_pending {
            operations.push(Self::profile_operation(&profile)?);
        }
        self.store.write_batch(operations)?;
        faults.insert(*evidence_hash, report.clone());
        if !still_pending {
            relayers.insert(report.relayer_id.clone(), profile);
        }
        Ok(())
    }
}

fn lock_err(what: &str) -> BleepConnectError {
    BleepConnectError::InternalError(format!("relayer registry lock poisoned: {what}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::InMemoryConnectStore;
    use bleep_connect_types::ChainId;

    fn registry() -> RelayerRegistry {
        RelayerRegistry::new(Arc::new(InMemoryConnectStore::new()))
    }

    fn addr() -> UniversalAddress {
        UniversalAddress::new(ChainId::BLEEP, "bleep1relayer".into())
    }

    #[test]
    fn registration_requires_minimum_bond() {
        let r = registry();
        assert!(r
            .register("r1", "op", addr(), DEFAULT_MIN_RELAYER_BOND - 1, 100)
            .is_err());
        let p = r
            .register("r1", "op", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        assert_eq!(p.status, RelayerStatus::Active);
        assert_eq!(r.get("r1").unwrap().bond_amount, DEFAULT_MIN_RELAYER_BOND);
    }

    #[test]
    fn claims_are_single_winner_and_durable() {
        let r = registry();
        r.register("r1", "op1", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        r.register("r2", "op2", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        let msg = [7u8; 32];
        r.claim_message(msg, "r1", 110).unwrap();
        // Idempotent for the owner.
        r.claim_message(msg, "r1", 115).unwrap();
        assert_eq!(r.get("r1").unwrap().assigned, 1);
        // Another relayer cannot steal it.
        assert!(r.claim_message(msg, "r2", 120).is_err());
        assert_eq!(r.claimed_by(&msg).as_deref(), Some("r1"));
        // Checked release frees it for takeover (lease expiry path).
        r.release_claim_for(&msg, "r1").unwrap();
        r.claim_message(msg, "r2", 130).unwrap();
        assert_eq!(r.claimed_by(&msg).as_deref(), Some("r2"));
    }

    #[test]
    fn expired_claim_can_be_taken_over_and_stale_release_is_rejected() {
        let store = Arc::new(InMemoryConnectStore::new());
        let r = RelayerRegistry::new(store.clone());
        r.register("r1", "op1", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        r.register("r2", "op2", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        let msg = [8u8; 32];
        assert_eq!(
            r.claim_message_with_lease(msg, "r1", 10, 110).unwrap(),
            ClaimOutcome::Claimed
        );
        assert_eq!(r.claim_record(&msg).unwrap().lease_expires_at, 120);
        assert!(r.claim_message_with_lease(msg, "r2", 10, 119).is_err());
        assert_eq!(
            r.claim_message_with_lease(msg, "r2", 10, 120).unwrap(),
            ClaimOutcome::Takeover
        );
        assert_eq!(r.claim_record(&msg).unwrap().generation, 1);
        assert!(r.release_claim_for(&msg, "r1").is_err());
        assert_eq!(r.claimed_by(&msg).as_deref(), Some("r2"));

        let reloaded = RelayerRegistry::new(store);
        reloaded.load_persisted().unwrap();
        assert_eq!(reloaded.claimed_by(&msg).as_deref(), Some("r2"));
        assert_eq!(reloaded.claim_record(&msg).unwrap().generation, 1);
    }

    #[test]
    fn coordinated_rollback_restores_profile_and_rejects_stale_token() {
        let store = Arc::new(InMemoryConnectStore::new());
        let r = RelayerRegistry::new(store);
        r.register("r1", "op1", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        let msg = [0x41u8; 32];
        let mutation = r
            .claim_message_with_lease_record_full(msg, "r1", 10, 110)
            .unwrap();
        assert_eq!(r.get("r1").unwrap().assigned, 1);
        r.restore_claim_mutation(&mutation).unwrap();
        assert_eq!(r.get("r1").unwrap().assigned, 0);
        assert!(r.claim_record(&msg).is_none());

        let stale = r
            .claim_message_with_lease_record_full(msg, "r1", 10, 200)
            .unwrap();
        r.heartbeat("r1", 201).unwrap();
        assert!(r.restore_claim_mutation(&stale).is_err());
        assert_eq!(r.claimed_by(&msg).as_deref(), Some("r1"));
        assert!(r.claim_record(&msg).unwrap().lease_expires_at > 210);
    }

    #[test]
    fn heartbeat_renews_only_active_claim_leases() {
        let r = registry();
        r.register("r1", "op1", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        r.register("r2", "op2", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        let msg = [9u8; 32];
        r.claim_message_with_lease(msg, "r1", 10, 110).unwrap();
        r.heartbeat("r1", 115).unwrap();
        assert_eq!(r.claim_record(&msg).unwrap().lease_expires_at, 415);
        assert!(r.claim_message_with_lease(msg, "r2", 10, 120).is_err());
        assert_eq!(
            r.claim_message_with_lease(msg, "r2", 10, 415).unwrap(),
            ClaimOutcome::Takeover
        );
        // A late heartbeat from the old owner cannot resurrect its claim.
        r.heartbeat("r1", 416).unwrap();
        assert_eq!(r.claimed_by(&msg).as_deref(), Some("r2"));
    }

    #[test]
    fn heartbeat_staleness_degrades_status() {
        let r = registry();
        r.register("r1", "op", addr(), DEFAULT_MIN_RELAYER_BOND, 1_000)
            .unwrap();
        assert_eq!(r.list(1_100)[0].status, RelayerStatus::Active);
        assert_eq!(
            r.list(1_000 + RELAYER_HEARTBEAT_STALE_SECS + 1)[0].status,
            RelayerStatus::Degraded
        );
        r.heartbeat("r1", 5_000).unwrap();
        assert_eq!(r.get("r1").unwrap().last_heartbeat_at, 5_000);
        assert_eq!(r.list(5_100)[0].status, RelayerStatus::Active);
    }

    #[test]
    fn outcomes_move_reputation_but_never_slash() {
        let r = registry();
        r.register("r1", "op", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        let bond_before = r.get("r1").unwrap().bond_amount;
        r.record_outcome("r1", true).unwrap();
        let p = r.get("r1").unwrap();
        assert!(p.reputation_bps > 5_000);
        assert_eq!(p.delivered, 1);
        r.record_outcome("r1", false).unwrap();
        let p = r.get("r1").unwrap();
        assert_eq!(p.failed, 1);
        assert_eq!(p.bond_amount, bond_before);
    }

    #[test]
    fn fault_slashing_requires_window_and_appeal_path() {
        let r = registry();
        r.register("r1", "op", addr(), 100_000_000_000, 100)
            .unwrap();
        let evidence = [0xabu8; 32];
        let report = r
            .report_fault(
                ProvableFault::InvalidProofSubmitted,
                "r1",
                evidence,
                "monitor",
                200,
            )
            .unwrap();
        assert_eq!(report.status, DisputeStatus::Pending);
        // Suspended immediately (protective), bond untouched.
        assert_eq!(r.get("r1").unwrap().status, RelayerStatus::Suspended);
        assert_eq!(r.get("r1").unwrap().bond_amount, 100_000_000_000);
        assert_eq!(r.get("r1").unwrap().invalid_proofs, 1);
        // Cannot slash inside the appeal window.
        assert!(r.uphold_fault(&evidence, 201).is_err());
        assert_eq!(r.get("r1").unwrap().bond_amount, 100_000_000_000);
        // After the window: 50% of bond slashed for InvalidProofSubmitted.
        let window_end = 200 + r.dispute_window_secs;
        let slashed = r.uphold_fault(&evidence, window_end + 1).unwrap();
        assert_eq!(slashed, 50_000_000_000);
        assert_eq!(r.get("r1").unwrap().bond_amount, 50_000_000_000);
        assert_eq!(
            r.get_fault(&evidence).unwrap().status,
            DisputeStatus::Upheld
        );
        // Double-uphold rejected.
        assert!(r.uphold_fault(&evidence, window_end + 2).is_err());
    }

    #[test]
    fn dismissed_fault_reinstates_relayer() {
        let r = registry();
        r.register("r1", "op", addr(), 100_000_000_000, 100)
            .unwrap();
        let evidence = [0xbbu8; 32];
        r.report_fault(
            ProvableFault::DoubleExecutionClaim,
            "r1",
            evidence,
            "monitor",
            200,
        )
        .unwrap();
        assert_eq!(r.get("r1").unwrap().status, RelayerStatus::Suspended);
        r.dismiss_fault(&evidence).unwrap();
        assert_eq!(r.get("r1").unwrap().status, RelayerStatus::Active);
        assert_eq!(r.get("r1").unwrap().bond_amount, 100_000_000_000);
        assert_eq!(
            r.get_fault(&evidence).unwrap().status,
            DisputeStatus::Dismissed
        );
    }

    #[test]
    fn suspended_relayer_cannot_claim() {
        let r = registry();
        r.register("r1", "op", addr(), DEFAULT_MIN_RELAYER_BOND, 100)
            .unwrap();
        r.report_fault(
            ProvableFault::ForgedReceipt,
            "r1",
            [0xcc; 32],
            "monitor",
            200,
        )
        .unwrap();
        assert!(r.claim_message([1u8; 32], "r1", 210).is_err());
    }
}
