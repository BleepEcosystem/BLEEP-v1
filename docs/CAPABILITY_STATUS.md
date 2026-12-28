---
title: BLEEP Capability Status Register
document_id: BLEEP-CAP-001
version: 1.0.0
status: Draft
category: Capability Register
owner: unassigned
reviewers: []
created: 2026-12-19
last_updated: 2026-12-27
implementation_status: In Progress
---

# BLEEP Capability Status Register

## Assessment basis

- **Source commit:** `429ebd483ce796d2033f1c8a19ca214df4b38b3a`.
- **Last source review:** 2026-12-27 (wallet and Connect rows updated after the KDF-header, custody-seam and Bitcoin-SPV work) (rows added for the local-network evidence tooling and the production-readiness program; the 2026-12-27 audit-remediation rows are unchanged).
- **Working-tree caveat:** pre-existing uncommitted changes were present and preserved. This register is a documentation audit, not a clean-build or security certification.
- **Status meaning:** “Implemented” means a source path was mapped during this review. It does not mean tested, audited, deployed, or production-ready. Test evidence is listed separately and was not rerun for this documentation-only change.

## Capability register

| Capability | Status | Source | Specification | Tests / evidence | Limitations | Owner | Last verified |
|---|---|---|---|---|---|---|---|
| RPC exposure controls (loopback default, public-bind opt-in, CORS allow-list, chain-gated faucet/mint) | Implemented | `src/node/mod.rs` (`enforce_rpc_bind_policy`), `crates/bleep-rpc/src/lib.rs` (`parse_cors_policy`, `is_production_chain`) | [Environment reference](07-operations/environment-reference.md) | Unit tests for the policy parsers and the production-chain gate (`crates/bleep-rpc/src/tests_sprint8.rs`); not rerun for this register | A node behind a TLS proxy still needs operator-supplied authentication; the register does not certify deployments | Unassigned | 2026-12-27 |
| Block acceptance invariants (timestamp drift, duplicate transaction hashes, body size cap, height continuity, parent monotonicity) | Implemented | `crates/bleep-core/src/block_validation.rs`, `blockchain.rs` | [Consensus](02-protocol/consensus.md) | Unit tests in `block_validation.rs` and `mod height_continuity_tests`; not rerun for this register | Rules are enforced on the local validation pipeline only; a peer running an older build will disagree and be rejected | Unassigned | 2026-12-27 |
| Extended-proof signer binding (`sk_seed_hash` derived from the validator public key, verified by `Block::verify_zkp`) | Implemented | `crates/bleep-zkp/src/batch_sig_prover.rs`, `crates/bleep-core/src/block.rs` | [Architecture](codebase-architecture.md) | `signer_key_commitment` and tamper tests in `batch_sig_prover.rs`; not rerun | Protocol 5 blocks keep the old, unverifiable commitment so historical chains still load | Unassigned | 2026-12-27 |
| Shard state projection (typed `ShardTransfer`, `u128` micro-BLEEP, staged commits, snapshot v2) | Partially Implemented | `crates/bleep-state/src/state_storage.rs`, `shard_manager.rs`, `ai.rs` | [State management](02-protocol/state-management.md) | Crate unit tests for transfers, overflow, root stability and the anomaly detector; not rerun | The projection is not the full `StateManager`; snapshot v1 files are rejected rather than migrated | Unassigned | 2026-12-27 |
| Multi-validator local network orchestration and cross-node agreement evidence | Implemented | `scripts/devnet/localnet.sh`, `scripts/devnet/verify_localnet.py` | [Local network](07-operations/localnet.md) | Exercised in the authoring environment (`up`/`status`/agreement pass/disagreement fail/unreachable fail/`down`/`reset`) against a mock node harness, not a compiled node; the CI job that runs it against a real build is still open | Loopback only; the harness proves process-level agreement, not multi-host timing | Unassigned | 2026-12-28 |
| Orphan-source gate and `archive/` retirement policy | Implemented | `scripts/check_no_orphan_sources.sh`, `archive/README.md` | [Architecture](codebase-architecture.md) | Gate self-tests in `scripts/tests/test_gates.sh`, run in CI | The gate proves reachability from a module root, not that the reachable code is correct | Unassigned | 2026-12-27 |
| Cargo workspace and pinned Rust toolchain | Implemented | `Cargo.toml`, `rust-toolchain.toml` | [Build guide](08-developers/build-from-source.md) | Source inspection; existing CI definitions in `.github/workflows/` | Pre-existing working-tree changes were not rebuilt | Unassigned | 2026-12-19 |
| PBFT and PoS consensus modules | Partially Implemented | `crates/bleep-consensus/src/pbft_engine.rs`, `pos_engine.rs`, `finality.rs`, `block_producer.rs`; `crates/bleep-p2p/src/{gossip_protocol,message_protocol}.rs` | [Consensus](02-protocol/consensus.md) | Source inspection plus local `cargo test -p bleep-consensus --lib pbft` (32 pass) and a four-validator local network (`scripts/devnet/localnet.sh`), 2026-12-27 | Stalled-commit retransmission (F2) is fixed and covered, fault tolerance is now exercised at N=4 and N=7 with Byzantine validators in unit tests, and the missing-ML-KEM-session gossip drop that stalled a four-validator network is repaired at the transport layer. Still unproven: sustained multi-hour liveness, validator-set rotation under load, and view change beyond one round on a real network | Unassigned | 2026-12-27 |
| Sparse Merkle state and RocksDB persistence | Implemented | `crates/bleep-state/src/state_merkle.rs`, `state_storage.rs`, `state_manager.rs` | [State management](02-protocol/state-management.md) | Source inspection; existing crate tests identified but not rerun | Migration and recovery behavior require operational validation | Unassigned | 2026-12-19 |
| Cross-shard 2PC and recovery | Partially Implemented | `crates/bleep-state/src/cross_shard_2pc.rs`, `cross_shard_recovery.rs`, `self_healing_orchestrator.rs` | [State management](02-protocol/state-management.md) | Source modules and `docs/shard_recovery.md`; not rerun | No sustained independent-host recovery evidence | Unassigned | 2026-12-19 |
| Bounded metadata Winterfell STARK | Implemented | `crates/bleep-zkp/src/extended_air.rs`, `batch_sig_prover.rs`; `crates/bleep-core/src/block.rs` | [Zero-knowledge proofs](03-cryptography/zero-knowledge-proofs.md) | Source mapping and `crates/bleep-zkp/README.md`; not rerun | Proves bounded metadata only; not signatures, root derivation, or execution validity | Unassigned | 2026-12-19 |
| Execution-validity STARK | Planned | No complete execution-validity circuit mapped | [Zero-knowledge proofs](03-cryptography/zero-knowledge-proofs.md) | No implementation evidence in this audit | Must not be claimed as implemented | Unassigned | 2026-12-19 |
| SPHINCS+ and ML-KEM algorithm APIs | Implemented | `crates/bleep-crypto/src/`, `crates/bleep-wallet-core/src/` | [Post-quantum cryptography](03-cryptography/post-quantum-cryptography.md) | Source and dependency inspection; tests not rerun | FIPS implementation conformance is not claimed; PQClean lifecycle is a risk | Unassigned | 2026-12-19 |
| Wallet and key management | Partially Implemented | `crates/bleep-wallet-core/src/` (`wallet.rs`, `keystore.rs`), `crates/bleep-auth/src/` | [Key management](03-cryptography/key-management.md) | Source inspection plus local `cargo test -p bleep-wallet-core`: 34 pass (2026-12-27, rustc 1.88 filter) | Argon2id costs now travel in the `BWK3` header with a floor/ceiling and a fail-closed KDF id, and `keystore::KeyBackend` is the custody seam with a fail-closed `BLEEP_WALLET_REQUIRE_HARDWARE_CUSTODY` policy. **No HSM/PKCS#11 backend is implemented** — that needs a vendor module and FIPS-validated hardware; no key ceremony or external review exists | Unassigned | 2026-12-27 |
| Deterministic AI advisory | Implemented | `crates/bleep-ai/src/deterministic_inference.rs`, `ai_attestation.rs`, `governance_integration.rs` | [Protocol architecture](02-protocol/architecture.md) | Source mapping and crate README; not rerun | Advisory only; not autonomous execution or a security guarantee | Unassigned | 2026-12-19 |
| BLEEP Connect EVM verification and execution | Partially Implemented | `crates/bleep-interop/bleep-connect-adapters/src/verification.rs`, `execution.rs`, `bitcoin.rs`, `lib.rs` (registry) | [BLEEP Connect](04-interoperability/bleep-connect.md) | Source inspection plus local `cargo test -p bleep-connect-adapters` (47 pass) and `-p bleep-connect-core` (48 pass), 2026-12-27 | Two real verifiers: EVM (8 chains, header chain + MPT + finality depth) and Bitcoin SPV (proof-of-work, `prev_block` linkage, SHA256d Merkle branch, depth, mandatory checkpoint). The other nine chain ids are classical placeholders that fail closed, listed by `verifier_class()`. No live-chain conformance run, no relayer liveness evidence, and the SPV verifier does not re-derive difficulty retargeting or chain work | Unassigned | 2026-12-27 |
| BleepFulfill contract | Experimental | `crates/bleep-interop/contracts/src/BleepFulfill.sol` | [BLEEP Connect](04-interoperability/bleep-connect.md) | Contract source present; no deployment or compilation evidence in this audit | No verified deployed address or independent contract audit | Unassigned | 2026-12-19 |
| Public testnet and genesis | Planned | `ROADMAP.md`, `docs/DEPLOYMENT.md` | [Node deployment](07-operations/node-deployment.md) | Roadmap records release gates | Public registry, genesis ceremony, admission, and sustained run remain open | Unassigned | 2026-12-19 |
| Independent security audit | Planned | `SECURITY.md`, `ROADMAP.md` | [Audit status](06-security/audit-status.md) | Existing documents describe internal review only | No independent third-party audit is evidenced | Unassigned | 2026-12-19 |
| Benchmark harness and local measurements | Implemented | `src/bin/bleep-loadgen.rs`, `test_tps.sh`, `benchmark.md` | [Benchmark methodology](09-research/benchmark-methodology.md) | Source and historical local measurements inspected; not rerun | Local/single-host results do not establish network capacity or finality throughput | Unassigned | 2026-12-19 |
| BIP documentation process | Partially Implemented | `docs/10-protocol-governance/` | [Improvement proposals](10-protocol-governance/improvement-proposals.md) | Draft process and templates added | Maintainer approval and real reviewer assignments remain pending | Unassigned | 2026-12-19 |
| Documentation checks | Partially Implemented | `tools/docs/check_docs.py`, `.github/workflows/docs.yml` | [BPDS](BPDS.md) | Local checker result recorded in the change summary; workflow not run here | External links, spelling, examples, and technical claims need separate review | Unassigned | 2026-12-19 |
| Documentation website | Planned | No verified deployment configuration | [Documentation index](README.md) | No deployment evidence in this audit | Domain ownership and hosting readiness are unverified | Unassigned | 2026-12-19 |

## Required next evidence

1. Reconcile this register with a clean checkout containing the intended source changes.
2. Run and record the relevant test commands against an identified commit and build profile.
3. Review cryptographic algorithms, parameters, dependencies, and lifecycle claims with the assigned technical owner.
4. Publish independent audit scope and findings before describing the project as independently audited.
5. Replace Draft overviews with accepted specifications only after technical review.
