//! Verification engine (§5): dispatches source-proof checks to the
//! per-chain [`SourceChainVerifier`] implementations and records
//! security events on failure (§10 monitoring, §13 security explorer).
//!
//! The engine owns the verifier registry. Governance (§12) can replace
//! a chain's verifier implementation only through a timelocked proposal
//! (see `governance.rs`); there is deliberately no silent hot-swap API
//! that bypasses the audit log — `register_verifier` is the low-level
//! primitive and the orchestrator's governance path is the authorised
//! caller in production deployments.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use bleep_connect_adapters::verification::{
    BleepSourceVerifier, ChainHeader, EvmChainConfig, EvmCheckpoint, EvmSourceVerifier,
    FailClosedVerifier, SourceChainVerifier, TxInclusionProof, VerificationError,
};
use bleep_connect_adapters::{BitcoinChainConfig, BitcoinCheckpoint, BitcoinSourceVerifier};
use bleep_connect_types::{BleepConnectError, BleepConnectResult, ChainId};

use crate::explorer::{SecurityEventKind, SecurityMonitor};

/// All chain identities the protocol knows about, for default registry
/// construction.
pub const KNOWN_CHAINS: &[ChainId] = bleep_connect_types::NAMED_CHAIN_IDS;

pub struct VerificationEngine {
    verifiers: RwLock<HashMap<u32, Arc<dyn SourceChainVerifier>>>,
    monitor: Arc<SecurityMonitor>,
}

impl VerificationEngine {
    pub fn new(monitor: Arc<SecurityMonitor>) -> Self {
        Self {
            verifiers: RwLock::new(HashMap::new()),
            monitor,
        }
    }

    /// Default registry: real verifiers where implemented (EVM family),
    /// explicit fail-closed verifiers everywhere else, and BLEEP only
    /// when a committee snapshot is supplied via `with_bleep_committee`
    /// (a BLEEP verifier without a pinned committee would be meaningless,
    /// so BLEEP is *absent* — not fail-closed-with-fake-data — until the
    /// operator pins the epoch committee).
    pub fn with_defaults(monitor: Arc<SecurityMonitor>) -> Self {
        let engine = Self::new(monitor);
        for chain in KNOWN_CHAINS {
            if *chain == ChainId::BLEEP {
                continue;
            }
            if let Some(config) = EvmChainConfig::for_chain(*chain) {
                engine.register_verifier(Arc::new(EvmSourceVerifier::new(config)));
            } else {
                engine.register_verifier(Arc::new(FailClosedVerifier {
                    chain: *chain,
                    reason: "no native source verifier implemented for this chain yet",
                }));
            }
        }
        engine
    }

    /// Install an EVM verifier bound to an explicit weak-subjectivity
    /// checkpoint. The chain's finality policy remains per-network config.
    pub fn with_evm_config(
        self: &Arc<Self>,
        config: EvmChainConfig,
        checkpoint: EvmCheckpoint,
        finalized_checkpoint: EvmCheckpoint,
    ) -> Result<(), VerificationError> {
        if config.finality_blocks == 0 {
            return Err(VerificationError::InsufficientFinality {
                required: 1,
                actual: 0,
            });
        }
        self.register_verifier(Arc::new(EvmSourceVerifier::with_checkpoints(
            config,
            checkpoint,
            finalized_checkpoint,
        )));
        Ok(())
    }

    /// Configure the standard network parameters for `chain` with a trusted
    /// checkpoint. Sepolia/custom EIP-155 parameters can use
    /// [`Self::with_evm_config`] instead.
    pub fn with_evm_checkpoint(
        self: &Arc<Self>,
        chain: ChainId,
        checkpoint: EvmCheckpoint,
        finalized_checkpoint: EvmCheckpoint,
    ) -> Result<(), VerificationError> {
        let config =
            EvmChainConfig::for_chain(chain).ok_or(VerificationError::UnsupportedChain(chain))?;
        self.with_evm_config(config, checkpoint, finalized_checkpoint)
    }

    /// Pin the BLEEP committee snapshot for an epoch and register the
    /// BLEEP verifier. Call again (via governance) on epoch transitions.
    pub fn with_bleep_committee(
        self: &Arc<Self>,
        committee: bleep_connect_adapters::verification::BleepCommitteeSnapshot,
    ) -> Result<(), VerificationError> {
        committee.validate()?;
        self.register_verifier(Arc::new(BleepSourceVerifier::new(committee)));
        Ok(())
    }

    /// Install Bitcoin SPV only with an explicit trusted checkpoint and
    /// confirmation policy. The default registry deliberately contains a
    /// fail-closed placeholder until one of these methods is called.
    pub fn with_bitcoin_config(
        self: &Arc<Self>,
        config: BitcoinChainConfig,
    ) -> Result<(), VerificationError> {
        config.validate()?;
        self.register_verifier(Arc::new(BitcoinSourceVerifier::new(config)));
        Ok(())
    }

    /// Mainnet convenience wrapper for [`Self::with_bitcoin_config`]. Both
    /// the sync checkpoint and the independent trusted head are required.
    pub fn with_bitcoin_checkpoint(
        self: &Arc<Self>,
        checkpoint: BitcoinCheckpoint,
        trusted_head: BitcoinCheckpoint,
    ) -> Result<(), VerificationError> {
        self.with_bitcoin_config(
            BitcoinChainConfig::mainnet(checkpoint).with_trusted_head(trusted_head),
        )
    }

    /// Admission policy for a live orchestrator. Static support alone is not
    /// enough: Bitcoin needs a checkpoint and BLEEP needs an epoch committee.
    /// Unsupported implementations return `UnsupportedChain`; a supported but
    /// unconfigured verifier fails with `ProofVerificationFailed`.
    pub fn ensure_admitted(&self, chain: ChainId, now: u64) -> BleepConnectResult<()> {
        chain.ensure_supported()?;
        match self.verifier(chain) {
            Some(verifier) if verifier.is_configured() && !verifier.is_fail_closed() => Ok(()),
            _ => Err(self.no_verifier(chain, now, "admission")),
        }
    }

    pub fn register_verifier(&self, verifier: Arc<dyn SourceChainVerifier>) {
        if let Ok(mut map) = self.verifiers.write() {
            map.insert(verifier.chain_id().to_u32(), verifier);
        }
    }

    pub fn verifier(&self, chain: ChainId) -> Option<Arc<dyn SourceChainVerifier>> {
        self.verifiers
            .read()
            .ok()
            .and_then(|m| m.get(&chain.to_u32()).cloned())
    }

    pub fn supported_chains(&self) -> Vec<ChainId> {
        self.verifiers
            .read()
            .map(|m| {
                let present: std::collections::HashSet<u32> = m.keys().copied().collect();
                KNOWN_CHAINS
                    .iter()
                    .filter(|c| present.contains(&c.to_u32()))
                    .copied()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Chains with a real, configured verifier (fail-closed entries excluded).
    /// This does not probe finality with synthetic block numbers: Bitcoin's
    /// confirmation-depth rule legitimately rejects `(0, 0)` even when its
    /// SPV verifier is fully configured.
    pub fn verifiable_chains(&self) -> Vec<ChainId> {
        self.supported_chains()
            .into_iter()
            .filter(|c| {
                self.verifier(*c)
                    .map(|v| v.is_configured() && !v.is_fail_closed())
                    .unwrap_or(false)
            })
            .collect()
    }

    /// Named chains for which this build has no real verifier implementation.
    /// These are rejected at admission with `UnsupportedChain`.
    pub fn unsupported_chains(&self) -> Vec<ChainId> {
        KNOWN_CHAINS
            .iter()
            .filter(|chain| !chain.is_supported())
            .copied()
            .collect()
    }

    pub fn security_assumptions(&self, chain: ChainId) -> Option<&'static str> {
        self.verifier(chain).map(|v| v.security_assumptions())
    }

    /// Fail-closed error for a chain with no registered verifier. The
    /// refusal is recorded as a security event so unsupported-chain
    /// attempts are visible to monitoring, not silently dropped.
    fn no_verifier(&self, chain: ChainId, now: u64, context: &str) -> BleepConnectError {
        self.monitor.record(
            SecurityEventKind::VerificationFailure,
            now,
            format!("{context} on {chain:?}: no verifier registered"),
            None,
        );
        if chain.is_supported() {
            BleepConnectError::ProofVerificationFailed(format!(
                "no configured verifier for supported chain {chain:?}"
            ))
        } else {
            BleepConnectError::UnsupportedChain(chain)
        }
    }

    fn map_err(
        &self,
        chain: ChainId,
        now: u64,
        context: &str,
        err: VerificationError,
    ) -> BleepConnectError {
        let kind = match &err {
            VerificationError::InclusionProofFailed(_) => SecurityEventKind::InvalidProofAttempt,
            _ => SecurityEventKind::VerificationFailure,
        };
        self.monitor
            .record(kind, now, format!("{context} on {chain:?}: {err}"), None);
        if let VerificationError::UnsupportedChain(unsupported) = &err {
            BleepConnectError::UnsupportedChain(*unsupported)
        } else {
            BleepConnectError::ProofVerificationFailed(format!("{context}: {err}"))
        }
    }

    pub fn verify_tx_inclusion(
        &self,
        chain: ChainId,
        proof: &TxInclusionProof,
        now: u64,
    ) -> BleepConnectResult<()> {
        let verifier = self
            .verifier(chain)
            .ok_or_else(|| self.no_verifier(chain, now, "tx inclusion"))?;
        verifier
            .verify_tx_inclusion(proof)
            .map_err(|e| self.map_err(chain, now, "tx inclusion", e))
    }

    pub fn verify_header_chain(
        &self,
        chain: ChainId,
        headers: &[ChainHeader],
        now: u64,
    ) -> BleepConnectResult<()> {
        let verifier = self
            .verifier(chain)
            .ok_or_else(|| self.no_verifier(chain, now, "header chain"))?;
        verifier
            .verify_header_chain(headers)
            .map_err(|e| self.map_err(chain, now, "header chain", e))
    }

    pub fn verify_finality(
        &self,
        chain: ChainId,
        block_number: u64,
        head_number: u64,
        now: u64,
    ) -> BleepConnectResult<()> {
        let verifier = self
            .verifier(chain)
            .ok_or_else(|| self.no_verifier(chain, now, "finality"))?;
        verifier
            .verify_finality(block_number, head_number)
            .map_err(|e| self.map_err(chain, now, "finality", e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::explorer::SecurityMonitor;
    use bleep_connect_adapters::verification::{EvmBlockHeader, TxInclusionProof};

    fn header(number: u64, parent: [u8; 32]) -> EvmBlockHeader {
        EvmBlockHeader {
            parent_hash: parent,
            sha3_uncles: [0x1du8; 32],
            coinbase: [0x22u8; 20],
            state_root: [0x33u8; 32],
            transactions_root: [0x56u8; 32],
            receipts_root: [0x55u8; 32],
            logs_bloom: [0u8; 256],
            difficulty: 0,
            number,
            gas_limit: 30_000_000,
            gas_used: 21_000,
            timestamp: 1_700_000_000 + number * 12,
            extra_data: vec![],
            mix_hash: [0x66u8; 32],
            nonce: [0x77u8; 8],
            base_fee_per_gas: Some(1_000_000_000),
        }
    }

    #[test]
    fn defaults_cover_evm_and_fail_closed_elsewhere() {
        let monitor = Arc::new(SecurityMonitor::new());
        let engine = Arc::new(VerificationEngine::with_defaults(monitor.clone()));
        let supported = engine.supported_chains();
        // BLEEP absent until committee pinned; Custom chains absent.
        assert!(!supported.contains(&ChainId::BLEEP));
        assert!(supported.contains(&ChainId::Ethereum));
        assert!(supported.contains(&ChainId::Polygon));
        assert!(supported.contains(&ChainId::Solana)); // fail-closed registered

        let verifiable = engine.verifiable_chains();
        // An implementation is not trust configuration: EVM needs a checkpoint.
        assert!(!verifiable.contains(&ChainId::Ethereum));
        assert!(!verifiable.contains(&ChainId::Solana));
        engine
            .with_evm_checkpoint(
                ChainId::Ethereum,
                EvmCheckpoint {
                    number: 0,
                    block_hash: [7; 32],
                },
                EvmCheckpoint {
                    number: 12,
                    block_hash: [8; 32],
                },
            )
            .unwrap();
        assert!(engine.verifiable_chains().contains(&ChainId::Ethereum));

        // Fail-closed chain rejects finality checks loudly.
        let now = 1_700_000_000;
        assert!(engine
            .verify_finality(ChainId::Solana, 1, 100, now)
            .is_err());
        // Unknown chain (no verifier) rejects too.
        assert!(engine.verify_finality(ChainId::BLEEP, 1, 100, now).is_err());
        // Security events were recorded for both failures.
        assert_eq!(monitor.events().len(), 2);
    }

    #[test]
    fn header_chain_dispatch_and_height_only_finality_fails_closed() {
        let monitor = Arc::new(SecurityMonitor::new());
        let engine = Arc::new(VerificationEngine::with_defaults(monitor));
        let now = 1_700_000_000;
        let h0 = header(100, [0u8; 32]);
        let h1 = header(101, h0.hash());
        engine
            .with_evm_checkpoint(
                ChainId::Ethereum,
                EvmCheckpoint {
                    number: h0.number,
                    block_hash: h0.hash(),
                },
                EvmCheckpoint {
                    number: h1.number,
                    block_hash: h1.hash(),
                },
            )
            .unwrap();
        let headers = vec![
            ChainHeader::Evm(Box::new(h0)),
            ChainHeader::Evm(Box::new(h1)),
        ];
        assert!(engine
            .verify_header_chain(ChainId::Ethereum, &headers, now)
            .is_ok());
        // A pair of heights is not finality evidence, even with a configured
        // verifier. Anchored inclusion is the only live finality path.
        assert!(engine
            .verify_finality(ChainId::Ethereum, 100, 111, now)
            .is_err());
        assert!(engine
            .verify_finality(ChainId::Ethereum, 100, 105, now)
            .is_err());
    }

    #[test]
    fn inclusion_failure_records_invalid_proof_event() {
        let monitor = Arc::new(SecurityMonitor::new());
        let engine = Arc::new(VerificationEngine::with_defaults(monitor.clone()));
        let now = 1_700_000_000;
        let inclusion = header(100, [0u8; 32]);
        let mut headers = vec![inclusion.clone()];
        for index in 1..12 {
            let previous = headers.last().unwrap().hash();
            headers.push(header(100 + index, previous));
        }
        let finalized = headers.last().unwrap().clone();
        engine
            .with_evm_checkpoint(
                ChainId::Ethereum,
                EvmCheckpoint {
                    number: inclusion.number,
                    block_hash: inclusion.hash(),
                },
                EvmCheckpoint {
                    number: finalized.number,
                    block_hash: finalized.hash(),
                },
            )
            .unwrap();
        let proof = TxInclusionProof::EvmAnchored {
            header: inclusion,
            headers,
            header_index: 0,
            tx_index: 0,
            tx_rlp: vec![0xaa],
            proof_nodes: vec![vec![0xbb]],
        };
        assert!(engine
            .verify_tx_inclusion(ChainId::Ethereum, &proof, now)
            .is_err());
        let events = monitor.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, SecurityEventKind::InvalidProofAttempt);
    }

    #[test]
    fn bitcoin_spv_is_activated_only_with_a_checkpoint() {
        let monitor = Arc::new(SecurityMonitor::new());
        let engine = Arc::new(VerificationEngine::with_defaults(monitor));
        assert!(engine
            .verifier(ChainId::Bitcoin)
            .expect("default Bitcoin placeholder")
            .is_fail_closed());

        engine
            .with_bitcoin_checkpoint(
                BitcoinCheckpoint {
                    height: 1,
                    block_hash: [7; 32],
                },
                BitcoinCheckpoint {
                    height: 7,
                    block_hash: [8; 32],
                },
            )
            .unwrap();
        let verifier = engine.verifier(ChainId::Bitcoin).unwrap();
        assert!(!verifier.is_fail_closed());
        assert!(verifier.verify_finality(100, 104).is_err());
        assert!(verifier.verify_finality(100, 105).is_err());
        assert!(engine.verifiable_chains().contains(&ChainId::Bitcoin));
    }

    #[test]
    fn assumptions_are_documented() {
        let monitor = Arc::new(SecurityMonitor::new());
        let engine = VerificationEngine::with_defaults(monitor);
        let a = engine.security_assumptions(ChainId::Ethereum).unwrap();
        assert!(a.contains("finality") || a.contains("weak subjectivity"));
        let s = engine.security_assumptions(ChainId::Solana).unwrap();
        assert!(s.contains("NONE"));
    }
}
