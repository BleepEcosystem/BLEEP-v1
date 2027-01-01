//! Bitcoin SPV verification.
//!
//! Bitcoin has no account state to prove against and no BFT certificate to
//! check; the evidence is proof-of-work. This module verifies, without trusting
//! the relayer:
//!
//! * **Header proof-of-work** — the 80-byte header serialises deterministically,
//!   its hash is `SHA256d`, and that hash (interpreted big-endian) must be at or
//!   below the target decoded from the header's own `bits` field.
//! * **Header linkage** — each header's `prev_block` must equal the previous
//!   header's hash, and timestamps must strictly increase.
//! * **Checkpoint anchoring** — a header chain is only meaningful relative to a
//!   block the verifier already trusts, so [`BitcoinSourceVerifier`] requires an
//!   operator-supplied [`BitcoinCheckpoint`] and refuses a chain that does not
//!   begin exactly at it. Without an anchor, a peer can serve a valid but
//!   unrelated low-difficulty chain.
//! * **Transaction inclusion** — a Merkle branch of `SHA256d` pairs that hashes
//!   up to the header's `merkle_root`, with the leaf's position fixed by its
//!   index.
//! * **Confirmation depth** — settlement waits for `min_confirmations`.
//!
//! ## Limits, stated plainly
//!
//! * Difficulty *retargeting* is not re-derived; the header's `bits` is checked
//!   against its own target, and chain work is not accumulated. A regtest-style
//!   header with a trivial target would pass, which is why the checkpoint is
//!   mandatory and must be a real mainnet/testnet block.
//! * Neither `nBits` policy limits nor the BIP9/BIP8 signalling rules are
//!   enforced. Operators must anchor at a height they have independently
//!   verified, and keep the anchor recent (see
//!   `docs/bleep-connect-architecture.md`).
//! * Witness commitment (`witness_root`) is not checked against the coinbase;
//!   inclusion is proven for the transaction id, which is what settlement needs.

use sha2::{Digest, Sha256};

use bleep_connect_types::ChainId;

use crate::verification::{
    ChainHeader, SourceChainVerifier, TxInclusionProof, VerificationError, VerificationResult,
};

/// Bitcoin network a verifier is bound to (used for diagnostics only; the
/// checkpoint is what binds trust).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum BitcoinNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl BitcoinNetwork {
    pub fn name(self) -> &'static str {
        match self {
            BitcoinNetwork::Mainnet => "bitcoin-mainnet",
            BitcoinNetwork::Testnet => "bitcoin-testnet",
            BitcoinNetwork::Signet => "bitcoin-signet",
            BitcoinNetwork::Regtest => "bitcoin-regtest",
        }
    }
}

/// A block the verifier already trusts, and from which header chains must start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BitcoinCheckpoint {
    pub height: u64,
    /// Header hash in internal (little-endian) byte order, i.e. `SHA256d` of the
    /// 80-byte header as produced by [`BitcoinHeader::hash`].
    pub block_hash: [u8; 32],
}

/// Verifier configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BitcoinChainConfig {
    pub network: BitcoinNetwork,
    /// Blocks that must be buried on top of the settlement block.
    pub min_confirmations: u64,
    /// Operator-trusted sync checkpoint at the start of the proof.
    pub checkpoint: BitcoinCheckpoint,
    /// Operator-trusted head at the end of the proof. Without it the verifier
    /// is intentionally unconfigured and all live inclusion proofs fail.
    pub trusted_head: Option<BitcoinCheckpoint>,
}

impl BitcoinChainConfig {
    /// Validate the operator trust policy before installing this verifier.
    pub fn validate(&self) -> VerificationResult<()> {
        if self.min_confirmations == 0 {
            return Err(VerificationError::InsufficientFinality {
                required: 1,
                actual: 0,
            });
        }
        let head = self.trusted_head.ok_or_else(|| {
            VerificationError::InvalidFinalityCertificate(
                "Bitcoin SPV requires an operator-trusted head checkpoint".into(),
            )
        })?;
        if head.height < self.checkpoint.height {
            return Err(VerificationError::InvalidFinalityCertificate(
                "Bitcoin trusted head predates the sync checkpoint".into(),
            ));
        }
        Ok(())
    }

    /// Add the independent trusted head required for a live SPV proof.
    pub fn with_trusted_head(mut self, head: BitcoinCheckpoint) -> Self {
        self.trusted_head = Some(head);
        self
    }

    /// Mainnet default: six confirmations, anchored at the given checkpoint.
    pub fn mainnet(checkpoint: BitcoinCheckpoint) -> Self {
        Self {
            network: BitcoinNetwork::Mainnet,
            min_confirmations: 6,
            checkpoint,
            trusted_head: None,
        }
    }

    /// Testnet/signet/regtest also use six confirmations by convention.
    pub fn with_confirmations(
        network: BitcoinNetwork,
        checkpoint: BitcoinCheckpoint,
        n: u64,
    ) -> Self {
        Self {
            network,
            min_confirmations: n,
            checkpoint,
            trusted_head: None,
        }
    }
}

/// A Bitcoin block header (the 80-byte serialisation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BitcoinHeader {
    pub version: i32,
    pub prev_block: [u8; 32],
    pub merkle_root: [u8; 32],
    pub time: u32,
    pub bits: u32,
    pub nonce: u32,
}

impl BitcoinHeader {
    /// The canonical 80-byte serialisation hashed by the network.
    pub fn serialize(&self) -> [u8; 80] {
        let mut out = [0u8; 80];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..36].copy_from_slice(&self.prev_block);
        out[36..68].copy_from_slice(&self.merkle_root);
        out[68..72].copy_from_slice(&self.time.to_le_bytes());
        out[72..76].copy_from_slice(&self.bits.to_le_bytes());
        out[76..80].copy_from_slice(&self.nonce.to_le_bytes());
        out
    }

    /// `SHA256d` of the serialised header, in internal byte order.
    pub fn hash(&self) -> [u8; 32] {
        sha256d(&self.serialize())
    }

    /// The proof-of-work target decoded from `bits`, big-endian.
    pub fn target(&self) -> Result<[u8; 32], VerificationError> {
        decode_compact_target(self.bits)
    }

    /// Whether the hash meets the target in `bits`.
    ///
    /// The hash is compared as a big-endian 256-bit integer, which means
    /// reversing the internal byte order.
    pub fn has_valid_pow(&self) -> bool {
        let Ok(target) = self.target() else {
            return false;
        };
        if target == [0u8; 32] {
            return false;
        }
        let mut hash_be = self.hash();
        hash_be.reverse();
        hash_be <= target
    }
}

/// `SHA256d` (`SHA256(SHA256(x))`).
pub fn sha256d(data: &[u8]) -> [u8; 32] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut out = [0u8; 32];
    out.copy_from_slice(&second);
    out
}

/// Decode Bitcoin's compact `nBits` encoding into a big-endian 256-bit target.
pub fn decode_compact_target(bits: u32) -> Result<[u8; 32], VerificationError> {
    let exponent = (bits >> 24) as usize;
    let mantissa = bits & 0x007f_ffff;
    if exp_is_negative(bits) {
        return Err(VerificationError::Malformed(format!(
            "negative nBits target 0x{bits:08x}"
        )));
    }
    if mantissa == 0 || exponent > 32 {
        return Err(VerificationError::Malformed(format!(
            "invalid nBits target 0x{bits:08x}"
        )));
    }
    let mut target = [0u8; 32];
    if exponent <= 3 {
        let shifted = mantissa >> (8 * (3 - exponent));
        target[29..32].copy_from_slice(&shifted.to_be_bytes()[1..4]);
    } else {
        let start = 32 - exponent;
        let bytes = [
            (mantissa >> 16) as u8,
            (mantissa >> 8) as u8,
            mantissa as u8,
        ];
        match start + 3 {
            n if n <= 32 => target[start..start + 3].copy_from_slice(&bytes),
            33 => target[start..].copy_from_slice(&bytes[1..]),
            _ => {
                return Err(VerificationError::Malformed(format!(
                    "nBits target 0x{bits:08x} overflows 256 bits"
                )))
            }
        }
    }
    Ok(target)
}

/// Bitcoin's compact encoding reserves the sign bit in the mantissa.
fn exp_is_negative(bits: u32) -> bool {
    (bits & 0x0080_0000) != 0
}

/// Build the Merkle root of `txids` (internal byte order) using `SHA256d`.
pub fn merkle_root(txids: &[[u8; 32]]) -> Result<[u8; 32], VerificationError> {
    if txids.is_empty() {
        return Err(VerificationError::Malformed(
            "cannot build a Merkle root over zero transactions".into(),
        ));
    }
    let mut level: Vec<[u8; 32]> = txids.to_vec();
    while level.len() > 1 {
        if !level.len().is_multiple_of(2) {
            let last = *level.last().expect("non-empty");
            level.push(last);
        }
        level = level
            .chunks(2)
            .map(|pair| {
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(&pair[0]);
                buf[32..].copy_from_slice(&pair[1]);
                sha256d(&buf)
            })
            .collect();
    }
    Ok(level[0])
}

/// Verify a Merkle branch for `txid` at `index` against `root`.
pub fn verify_merkle_branch(
    txid: [u8; 32],
    index: u32,
    branch: &[[u8; 32]],
    root: [u8; 32],
) -> Result<(), VerificationError> {
    if branch.len() > 32 {
        return Err(VerificationError::Malformed(format!(
            "Merkle branch of {} nodes is implausibly deep",
            branch.len()
        )));
    }
    let mut current = txid;
    let mut position = index;
    for sibling in branch {
        let mut buf = [0u8; 64];
        if position.is_multiple_of(2) {
            buf[..32].copy_from_slice(&current);
            buf[32..].copy_from_slice(sibling);
        } else {
            buf[..32].copy_from_slice(sibling);
            buf[32..].copy_from_slice(&current);
        }
        current = sha256d(&buf);
        position /= 2;
    }
    if position != 0 {
        return Err(VerificationError::InclusionProofFailed(format!(
            "tx index {index} is out of range for a {} node branch",
            branch.len()
        )));
    }
    if current == root {
        Ok(())
    } else {
        Err(VerificationError::InclusionProofFailed(
            "computed Merkle root does not match the header".into(),
        ))
    }
}

/// Bitcoin source verifier (SPV).
#[derive(Debug, Clone)]
pub struct BitcoinSourceVerifier {
    pub config: BitcoinChainConfig,
}

impl BitcoinSourceVerifier {
    pub fn new(config: BitcoinChainConfig) -> Self {
        Self { config }
    }

    /// Verify linkage and proof-of-work across `headers` without anchoring them
    /// to the checkpoint.
    ///
    /// Only use this for a window whose first header the caller has already
    /// validated some other way (for example against a previously verified
    /// chain); the trait implementation is the anchored path.
    pub fn verify_linkage_and_pow(&self, headers: &[BitcoinHeader]) -> VerificationResult<()> {
        if headers.is_empty() {
            return Err(VerificationError::Malformed("empty header chain".into()));
        }
        for (position, header) in headers.iter().enumerate() {
            if !header.has_valid_pow() {
                return Err(VerificationError::BrokenHeaderChain(format!(
                    "header {position} does not meet its proof-of-work target (bits=0x{:08x})",
                    header.bits
                )));
            }
            if let Some(previous) = position.checked_sub(1).map(|i| headers[i]) {
                if header.prev_block != previous.hash() {
                    return Err(VerificationError::BrokenHeaderChain(format!(
                        "header {position} does not link to its predecessor"
                    )));
                }
                if header.time <= previous.time {
                    return Err(VerificationError::BrokenHeaderChain(format!(
                        "header {position} timestamp {} is not after {}",
                        header.time, previous.time
                    )));
                }
            }
        }
        Ok(())
    }

    /// Verify an anchored header chain. The first header must hash to the
    /// operator-supplied checkpoint; linkage and proof-of-work alone are not
    /// enough to establish trust in a foreign chain.
    fn verify_anchored_headers(&self, headers: &[BitcoinHeader]) -> VerificationResult<()> {
        self.config.validate()?;
        let head = self.config.trusted_head.ok_or_else(|| {
            VerificationError::InvalidFinalityCertificate(
                "Bitcoin SPV requires an operator-trusted head checkpoint".into(),
            )
        })?;
        let first = headers
            .first()
            .ok_or_else(|| VerificationError::Malformed("empty header chain".into()))?;
        let last = headers
            .last()
            .ok_or_else(|| VerificationError::Malformed("empty header chain".into()))?;
        if first.hash() != self.config.checkpoint.block_hash {
            return Err(VerificationError::BrokenHeaderChain(format!(
                "header chain does not start at the configured {} checkpoint (height {})",
                self.config.network.name(),
                self.config.checkpoint.height
            )));
        }
        if last.hash() != head.block_hash {
            return Err(VerificationError::BrokenHeaderChain(
                "header chain does not end at the operator-trusted head checkpoint".into(),
            ));
        }
        let expected_len = head
            .height
            .checked_sub(self.config.checkpoint.height)
            .and_then(|distance| distance.checked_add(1))
            .ok_or_else(|| {
                VerificationError::BrokenHeaderChain("Bitcoin checkpoint height overflow".into())
            })?;
        let actual_len = u64::try_from(headers.len()).map_err(|_| {
            VerificationError::BrokenHeaderChain("Bitcoin header chain is too long".into())
        })?;
        if actual_len != expected_len {
            return Err(VerificationError::BrokenHeaderChain(format!(
                "Bitcoin header chain length {} does not match checkpoint distance {expected_len}",
                actual_len
            )));
        }
        self.verify_linkage_and_pow(headers)
    }

    /// Verify transaction inclusion and confirmation finality against one
    /// anchored chain. `headers` starts at the trusted checkpoint and ends at
    /// the observed head; `header_index` selects the transaction's block.
    /// Consequently the number of headers after (and including) that block is
    /// the confirmation count, and a caller cannot substitute an unrelated
    /// head height or an unanchored header.
    pub fn verify_inclusion(
        &self,
        headers: &[BitcoinHeader],
        header_index: usize,
        txid: [u8; 32],
        index: u32,
        branch: &[[u8; 32]],
    ) -> VerificationResult<()> {
        self.config.validate()?;
        self.verify_anchored_headers(headers)?;
        let header = headers.get(header_index).ok_or_else(|| {
            VerificationError::Malformed("inclusion header index is outside the chain".into())
        })?;
        if !header.has_valid_pow() {
            return Err(VerificationError::BrokenHeaderChain(
                "inclusion header does not meet its proof-of-work target".into(),
            ));
        }
        let confirmations = headers.len() - header_index;
        if confirmations < self.config.min_confirmations as usize {
            return Err(VerificationError::InsufficientFinality {
                required: self.config.min_confirmations,
                actual: confirmations as u64,
            });
        }
        verify_merkle_branch(txid, index, branch, header.merkle_root)
    }
}

impl SourceChainVerifier for BitcoinSourceVerifier {
    fn chain_id(&self) -> ChainId {
        ChainId::Bitcoin
    }

    fn is_configured(&self) -> bool {
        self.config.trusted_head.is_some()
    }

    fn security_assumptions(&self) -> &'static str {
        "Proof-of-work SPV anchored at an operator-supplied checkpoint: \
         settlement assumes the checkpoint block is honest, that no attacker \
         controls more than half the network hashrate after it, and that \
         confirmation depth is respected. Difficulty retargeting and chain work \
         are not re-derived; the checkpoint must therefore be recent and \
         independently verified."
    }

    fn verify_header_chain(&self, headers: &[ChainHeader]) -> VerificationResult<()> {
        let mut bitcoin_headers = Vec::with_capacity(headers.len());
        for header in headers {
            match header {
                ChainHeader::Bitcoin(header) => bitcoin_headers.push(**header),
                ChainHeader::Evm(_) => {
                    return Err(VerificationError::Malformed(
                        "EVM header passed to Bitcoin verifier".into(),
                    ))
                }
                ChainHeader::Bleep(_) => {
                    return Err(VerificationError::Malformed(
                        "BLEEP header passed to Bitcoin verifier".into(),
                    ))
                }
            }
        }
        self.verify_anchored_headers(&bitcoin_headers)
    }

    fn verify_tx_inclusion(&self, proof: &TxInclusionProof) -> VerificationResult<()> {
        match proof {
            TxInclusionProof::Bitcoin {
                headers,
                header_index,
                txid,
                tx_index,
                branch,
            } => self.verify_inclusion(headers, *header_index, *txid, *tx_index, branch),
            TxInclusionProof::Evm { .. } | TxInclusionProof::EvmAnchored { .. } => {
                Err(VerificationError::Malformed(
                    "EVM inclusion proof passed to Bitcoin verifier".into(),
                ))
            }
            TxInclusionProof::Bleep { .. } => Err(VerificationError::Malformed(
                "BLEEP inclusion proof passed to Bitcoin verifier".into(),
            )),
        }
    }

    fn verify_finality(&self, _block_number: u64, _head_number: u64) -> VerificationResult<()> {
        Err(VerificationError::InvalidFinalityCertificate(
            "Bitcoin finality requires an anchored proof ending at a trusted head checkpoint; height/depth alone is insufficient"
                .into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regtest target: trivially mineable, so tests can produce real headers.
    const REGTEST_BITS: u32 = 0x207f_ffff;

    fn mine(prev_block: [u8; 32], merkle_root: [u8; 32], time: u32) -> BitcoinHeader {
        let mut header = BitcoinHeader {
            version: 0x2000_0000,
            prev_block,
            merkle_root,
            time,
            bits: REGTEST_BITS,
            nonce: 0,
        };
        while !header.has_valid_pow() {
            header.nonce = header.nonce.wrapping_add(1);
        }
        header
    }

    fn txids() -> Vec<[u8; 32]> {
        (0u8..4).map(|i| sha256d(&[i; 8])).collect()
    }

    /// Branch for `index` over a power-of-two number of leaves.
    fn branch_for(txids: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
        let mut branch = Vec::new();
        let mut level: Vec<[u8; 32]> = txids.to_vec();
        let mut position = index;
        while level.len() > 1 {
            if !level.len().is_multiple_of(2) {
                let last = *level.last().unwrap();
                level.push(last);
            }
            branch.push(level[position ^ 1]);
            level = level
                .chunks(2)
                .map(|pair| {
                    let mut buf = [0u8; 64];
                    buf[..32].copy_from_slice(&pair[0]);
                    buf[32..].copy_from_slice(&pair[1]);
                    sha256d(&buf)
                })
                .collect();
            position /= 2;
        }
        branch
    }

    fn verifier_with_chain() -> (BitcoinSourceVerifier, Vec<BitcoinHeader>) {
        let ids = txids();
        let root = merkle_root(&ids).unwrap();
        let genesis = mine([0u8; 32], root, 1_700_000_000);
        let b1 = mine(genesis.hash(), root, 1_700_000_600);
        let b2 = mine(b1.hash(), root, 1_700_001_200);
        let config = BitcoinChainConfig::with_confirmations(
            BitcoinNetwork::Regtest,
            BitcoinCheckpoint {
                height: 100,
                block_hash: genesis.hash(),
            },
            3,
        )
        .with_trusted_head(BitcoinCheckpoint {
            height: 102,
            block_hash: b2.hash(),
        });
        (BitcoinSourceVerifier::new(config), vec![genesis, b1, b2])
    }

    #[test]
    fn compact_target_matches_known_values() {
        // Mainnet genesis target.
        let target = decode_compact_target(0x1d00_ffff).unwrap();
        assert_eq!(target[..3], [0x00, 0x00, 0x00]);
        assert_eq!(target[3..5], [0x00, 0xff]);
        assert_eq!(target[31], 0x00);
        // Regtest target: 0x7fffff << 8*(0x20-3).
        let regtest = decode_compact_target(REGTEST_BITS).unwrap();
        assert_eq!(&regtest[..3], &[0x7f, 0xff, 0xff]);
        assert!(regtest[3..].iter().all(|b| *b == 0));
        // Negative and absurd encodings are rejected.
        assert!(decode_compact_target(0x1d80_ffff).is_err());
        assert!(decode_compact_target(0x0000_0000).is_err());
    }

    #[test]
    fn mined_headers_meet_their_target() {
        let (_, chain) = verifier_with_chain();
        for header in &chain {
            assert!(header.has_valid_pow());
        }
        let mut tampered = chain[0];
        tampered.nonce = tampered.nonce.wrapping_add(1);
        assert!(!tampered.has_valid_pow() || tampered.nonce == chain[0].nonce);
    }

    #[test]
    fn anchored_chain_verifies_and_unlinked_chain_does_not() {
        let (verifier, chain) = verifier_with_chain();
        let headers: Vec<ChainHeader> = chain
            .iter()
            .map(|h| ChainHeader::Bitcoin(Box::new(*h)))
            .collect();
        verifier.verify_header_chain(&headers).unwrap();

        // Chain that does not start at the checkpoint.
        let headers: Vec<ChainHeader> = chain[1..]
            .iter()
            .map(|h| ChainHeader::Bitcoin(Box::new(*h)))
            .collect();
        assert!(matches!(
            verifier.verify_header_chain(&headers),
            Err(VerificationError::BrokenHeaderChain(_))
        ));

        // Broken linkage inside the chain.
        let mut broken = chain.clone();
        broken[2].prev_block = [0x42u8; 32];
        while !broken[2].has_valid_pow() {
            broken[2].nonce = broken[2].nonce.wrapping_add(1);
        }
        let headers: Vec<ChainHeader> = broken
            .iter()
            .map(|h| ChainHeader::Bitcoin(Box::new(*h)))
            .collect();
        assert!(matches!(
            verifier.verify_header_chain(&headers),
            Err(VerificationError::BrokenHeaderChain(_))
        ));
    }

    #[test]
    fn timestamp_regression_is_rejected() {
        let (verifier, chain) = verifier_with_chain();
        let mut regression = chain.clone();
        regression[1].time = regression[0].time;
        while !regression[1].has_valid_pow() {
            regression[1].nonce = regression[1].nonce.wrapping_add(1);
        }
        assert!(matches!(
            verifier.verify_linkage_and_pow(&regression),
            Err(VerificationError::BrokenHeaderChain(_))
        ));
    }

    #[test]
    fn merkle_inclusion_requires_an_anchored_final_chain() {
        let ids = txids();
        let (verifier, chain) = verifier_with_chain();

        for index in 0..ids.len() {
            let branch = branch_for(&ids, index);
            verifier
                .verify_inclusion(&chain, 0, ids[index], index as u32, &branch)
                .unwrap();
        }

        // A valid branch under an unrelated header is not enough: the chain
        // must begin at the configured checkpoint.
        let unrelated = mine([0u8; 32], merkle_root(&ids).unwrap(), 1_700_000_001);
        assert!(matches!(
            verifier.verify_inclusion(&[unrelated], 0, ids[0], 0, &branch_for(&ids, 0)),
            Err(VerificationError::BrokenHeaderChain(_))
        ));

        // Wrong leaf.
        let branch = branch_for(&ids, 1);
        assert!(matches!(
            verifier.verify_inclusion(&chain, 0, ids[2], 1, &branch),
            Err(VerificationError::InclusionProofFailed(_))
        ));
        // Wrong index (sibling order flips).
        assert!(matches!(
            verifier.verify_inclusion(&chain, 0, ids[1], 0, &branch_for(&ids, 1)),
            Err(VerificationError::InclusionProofFailed(_))
        ));
        // Tampered branch.
        let mut branch = branch_for(&ids, 2);
        branch[0] = [0x99u8; 32];
        assert!(matches!(
            verifier.verify_inclusion(&chain, 0, ids[2], 2, &branch),
            Err(VerificationError::InclusionProofFailed(_))
        ));
        // The inclusion block must have the configured number of confirmations.
        assert!(matches!(
            verifier.verify_inclusion(&chain, 2, ids[0], 0, &branch_for(&ids, 0)),
            Err(VerificationError::InsufficientFinality { .. })
        ));
        assert!(verifier
            .verify_inclusion(&chain[..2], 1, ids[0], 0, &branch_for(&ids, 0))
            .is_err());
    }

    #[test]
    fn inclusion_proof_variant_is_routed_and_mismatches_fail_closed() {
        let ids = txids();
        let (verifier, chain) = verifier_with_chain();
        let proof = TxInclusionProof::Bitcoin {
            headers: chain,
            header_index: 0,
            txid: ids[1],
            tx_index: 1,
            branch: branch_for(&ids, 1),
        };
        verifier.verify_tx_inclusion(&proof).unwrap();

        let unanchored = TxInclusionProof::Bitcoin {
            headers: vec![mine([0u8; 32], merkle_root(&ids).unwrap(), 1_700_000_000)],
            header_index: 0,
            txid: ids[1],
            tx_index: 1,
            branch: branch_for(&ids, 1),
        };
        assert!(verifier.verify_tx_inclusion(&unanchored).is_err());
    }

    #[test]
    fn height_only_finality_is_not_accepted() {
        let (verifier, _) = verifier_with_chain(); // min_confirmations = 3
                                                   // Confirmation depth is enforced inside the anchored inclusion proof;
                                                   // a pair of caller-supplied heights is not finality evidence.
        assert!(verifier.verify_finality(105, 107).is_err());
        assert!(verifier.verify_finality(105, 106).is_err());
        assert!(verifier.verify_finality(200, 100).is_err());
    }

    #[test]
    fn fabricated_suffix_cannot_replace_the_trusted_head() {
        let (verifier, chain) = verifier_with_chain();
        let ids = txids();
        let root = merkle_root(&ids).unwrap();
        let mut forged = chain.clone();
        forged[2] = mine(chain[1].hash(), root, chain[2].time + 1);
        assert!(forged[2].has_valid_pow());
        let proof = TxInclusionProof::Bitcoin {
            headers: forged,
            header_index: 0,
            txid: ids[0],
            tx_index: 0,
            branch: branch_for(&ids, 0),
        };
        assert!(matches!(
            verifier.verify_tx_inclusion(&proof),
            Err(VerificationError::BrokenHeaderChain(_))
        ));
    }

    #[test]
    fn empty_chain_and_empty_merkle_inputs_are_errors() {
        let (verifier, _) = verifier_with_chain();
        assert!(verifier.verify_header_chain(&[]).is_err());
        assert!(merkle_root(&[]).is_err());
    }
}
