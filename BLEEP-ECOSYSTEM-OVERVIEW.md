# BLEEP Ecosystem — Full Picture

**Snapshot:** `main` @ `58d1b35` (contains merge commit `20256a09` of PR #19) · **Date:** 2026-12-28
**Method:** direct code inspection of the repository at that commit, plus the in-repo registers
`docs/CAPABILITY_STATUS.md`, `docs/06-security/known-limitations.md`, `ROADMAP.md`, and the CI results of PR #19.
**Rule applied throughout:** a capability is called *implemented* only where a source path exists and CI compiles/lints/tests it. Anything unvalidated at network scale is labelled as such.

---

## 1. Executive summary

BLEEP is a **post-quantum-first Layer-1 blockchain written from scratch in Rust**. It is not a fork of Substrate, Cosmos SDK, or geth; it is a self-contained stack of 31 crates, ~151,000 lines of Rust, one node binary (`bleep`) and five auxiliary binaries.

Its architectural bets, all made at design time rather than retrofitted:

1. **Post-quantum cryptography is the default** — every transaction is signed with SPHINCS+-SHAKE-256f; peer transport uses an ML-KEM-1024 + AES-256-GCM hybrid.
2. **A Signature Availability Layer** makes PQ signatures economically viable on a block chain: ~24.3 MB of raw signatures per block is compressed into ~320 KB of propagated data.
3. **One intent-driven router over three isolated VMs** — EVM (`revm`), WASM (`wasmer`), and Groth16/BN254 ZK — sharing one gas model and one atomic `StateDiff` commit path.
4. **AI is deterministic, attested, and advisory only** — no weights, no autonomy; recommendations must pass governance to take effect.
5. **Sharding with real recovery semantics** — 10 shards, cross-shard two-phase commit, rollback, healing, and safety-invariant modules enforced in CI.
6. **Interop as a market** — intents, relayers and executors with their own registration, heartbeats and governance, over 18 defined chain IDs.

**Maturity: pre-testnet.** The code compiles clean, lints clean under `-D warnings`, passes 1,855 tests, and passes a fault-injection ("Complete Resilience Gate") suite in CI. There is no public network, no genesis ceremony, no independent audit, and no demonstrated multi-host finality. Those are the four things standing between this and a launchable chain.

---

## 2. What BLEEP is trying to be

A single chain that answers four questions at once:

| Question | Industry default | BLEEP's answer |
|---|---|---|
| What happens when quantum computers break ECDSA? | Migrate later, or accept risk | Sign everything with SPHINCS+ from block zero |
| How do application developers get more than one execution model? | One VM per chain, bridges between chains | One intent router, three engines, one state commit path |
| How does AI improve a protocol without becoming a centralisation risk? | "Autonomous agent" claims, or nothing | Deterministic advisory engine, cryptographically attested, governance-gated |
| How do chains talk to each other safely? | Bridge contracts with shared custody risk | Native intent/relayer/executor market with header and inclusion verification |

---

## 3. System map

### 3.1 Components

| Layer | Crate | Size | Responsibility |
|---|---|---:|---|
| Consensus | `bleep-consensus` | 19,225 LOC | PBFT (3,681 LOC), PoS, PoW engines; finality gadget; epoch, view change; slashing; safety invariants; chaos engine; self-healing orchestrator; validator identity; incident detector |
| State | `bleep-state` | 18,136 LOC | Sparse Merkle state; RocksDB persistence; 10-shard manager; cross-shard 2PC, locking, recovery; rollback engine; shard healing/lifecycle/isolation; snapshot engine; fault detection |
| Core | `bleep-core` | 13,222 LOC | Blocks, transactions (u128 ledger money), mempool, transaction pool, block validation, blockchain state, adversarial test suite |
| Interop | `bleep-interop` (10 crates) | 18,658 LOC | BLEEP Connect: chain types, verifiers, intents, relayers, executors, governance, 4 execution layers |
| Governance | `bleep-governance` | 12,855 LOC | Proposals, voting, execution, delegation, AI reputation decay |
| VM | `bleep-vm` | 9,099 LOC | Intent router; EVM/WASM/ZK engines; sandbox; gas model; state transition |
| RPC | `bleep-rpc` | 9,642 LOC | ~101 route families (~90 endpoints), auth middleware, explorer, faucet, metrics |
| AI | `bleep-ai` | 7,765 LOC | Deterministic feature extraction, attested inference, governance integration |
| P2P | `bleep-p2p` | 5,960 LOC | Node, peer manager, gossip, Kademlia DHT, onion/dark/multi-hop routing, AI security scoring |
| Economics | `bleep-economics` | 4,735 LOC | Fee market, supply/emission, distribution, vesting |
| Crypto | `bleep-crypto` | 3,495 LOC | SPHINCS+, ML-KEM-1024, hybrid AEAD, Merkle commitments, BIP-39, tx signer |
| Auth | `bleep-auth` | 3,466 LOC | JWT sessions, JTI deny-list, RBAC, rate limiting, validator binding, audit store |
| PAT | `bleep-pat` | 3,070 LOC | Protocol-native programmable assets with compliance rulesets |
| ZK | `bleep-zkp` | 2,388 LOC | Winterfell STARK, 48-column AIR, batch signature prover |
| CLI | `bleep-cli` | 2,257 LOC | Operator commands |
| Indexer | `bleep-indexer` | 1,954 LOC | Block/transaction/address indexing |
| SAL | `bleep-sig-availability` | 1,830 LOC | Signature availability layer v2 |
| Wallet | `bleep-wallet-core` | 1,500 LOC | Keys, HD derivation, custody |
| Scheduler | `bleep-scheduler` | 1,484 LOC | Deterministic work scheduling |
| Telemetry | `bleep-telemetry` | 243 LOC | Metrics hooks |
| Root node | `src/` (`bleep_node` lib + `src/bin/*`) | 6,821 LOC | Wiring, boot, 16-phase startup, admin/executor/loadgen/keygen binaries |

### 3.2 Repository statistics

| Metric | Value |
|---|---|
| Workspace members | 31 |
| Rust files (excluding `archive/`) | 376 |
| Rust lines | 151,217 |
| Tests (`#[test]` / `#[tokio::test]`) | 1,855 |
| Markdown documents | 70 under `docs/` |
| CI workflows | 11 |
| Gate scripts | `check_no_orphan_sources.sh`, `check_no_stub_verifiers.sh`, `check_rpc_auth_coverage.sh` |
| Binaries | `bleep`, `bleep_admin`, `bleep-validator-keygen`, `bleep-executor`, `bleep-loadgen`, `bleep-admin-sign` |

---

## 4. Capabilities in detail

### 4.1 Consensus and finality

- **PBFT engine** with proposer rotation, 2/3 quorum, view change, and a separate finality module.
- **PoS engine** with staking, unstaking, evidence submission, and a slashing engine (`MIN_SLASHING_AMOUNT` = 0.01 BLEEP).
- **Block acceptance invariants** enforced on the local pipeline: timestamp drift, duplicate transaction hashes, body-size cap, height continuity, parent monotonicity.
- **Safety invariant modules** (`safety_invariants`, `cross_shard_safety_invariants`, `phase2/phase4_safety_invariants`) that CI runs as tests.
- **Chaos engine + recovery controller + incident detector** for fault injection and self-healing.
- Block cadence constant: 3,000 ms; up to 4,096 transactions per block; target 10,000 TPS (a target, not a measurement).

**Status: partially implemented.** No evidence of sustained finality across independent hosts; single-host tests only.

### 4.2 Execution: the intent-driven multi-VM

Seven-tier design, as implemented in `crates/bleep-vm`:

| Tier | Function | Notable properties |
|---|---|---|
| 1 | Intent layer | `TransferIntent`, `ContractCallIntent`, `DeployIntent`, `CrossChainIntent`, `ZkVerifyIntent` — typed declarations, no raw bytecode at the API |
| 2 | Router | SPHINCS+ verification on every external intent; magic-byte VM detection; 30M default gas cap; per-engine circuit breaker (5 failures → 30 s); per-chain overrides; routing metrics |
| 3 | Engines | `revm` (Berlin/London/Shanghai EVM), `wasmer` 7.4.2 with Cranelift JIT, Groth16 on BN254 via `ark-groth16` — isolated from each other |
| 4 | Sandbox | Bytecode validation, 256 WASM pages (16 MB) cap, 1,024-frame call-depth cap, host-API allow-list, no filesystem/network/randomness |
| 5 | State transition | VM never writes state: `StateDiff { storage, balances, events, code }` with a commitment hash, plus `simulate()` for dry runs |
| 6 | Gas model | All engines normalise to BLEEP gas |
| 7 | Commit | `bleep-state` commits the diff atomically |

**Status: implemented** (EVM and WASM paths; ZK engine present and wired). Not validated against adversarial contract workloads at scale.

### 4.3 Cryptography

| Primitive | Choice | Where |
|---|---|---|
| Transaction signatures | **SPHINCS+-SHAKE-256f-simple** | Every `ZKPTransaction`; signature carries the public key; bound to sender via `sk_seed_hash` |
| Key encapsulation | **ML-KEM-1024 (Kyber1024)** — pk 1,568 B, sk 3,168 B, ct 1,568 B | P2P handshake |
| Hybrid AEAD | ML-KEM secret → HKDF-SHA256 (`BLEEP/KyberAESHybrid/AES-256-GCM/v1`) → **AES-256-GCM** | Transport encryption |
| Hashing | SHA3-256 (domain-separated), SHA-256 where required | Commitments, IDs, Merkle trees |
| Proofs | Winterfell STARK, 48-column AIR for bounded block metadata | `bleep-zkp` |

Design decisions worth noting:

- **Signer binding.** The extended proof binds `sk_seed_hash` to the validator's public key, so a batch signature cannot be replayed under a different identity. Historical (protocol 5) blocks retain the old commitment so old chains still load.
- **Honest ZK scope.** The STARK proves *bounded metadata relationships* — not transaction signatures, not Merkle-root derivation, and not execution validity. Conventional validation still does the heavy lifting. An execution-validity circuit is **planned, not implemented**.
- **Amount safety.** Ledger money is `u128`; the wire format stays `u64` and widens losslessly (`u128::from`), never with `as`. Amounts beyond `u64::MAX` get a deterministic `out_of_range_transaction_hash` and are rejected at admission.

### 4.4 The Signature Availability Layer (SAL)

The single most distinctive piece of engineering in the repository.

The problem: one block of ~4,096 SPHINCS+ signatures is roughly **24.3 MB** of raw signature data. Broadcasting that per block would collapse propagation.

The solution: SAL gossips a **signature commitment** (a domain-separated Merkle root anchored into the STARK) plus **one `BatchBlockAttestation` per validator per block** — a `TxBitmap` of what that validator can produce — instead of one message per transaction. Validators fetch the underlying signatures on demand from whoever attested. Result: **~320 KB** of block-propagation data, a ~76× reduction.

Modules: `types` (wire types), `availability` (controller), `merkle` (commitment tree), `store` (epoch-scoped, one attestation per validator-block, merged bitmaps), `gossip`.

### 4.5 State and sharding

- **Sparse Merkle state** with RocksDB persistence and root stability tests.
- **10 shards** with address routing, shard registry, validator assignment, and per-shard slashing.
- **Cross-shard 2PC**: prepare/commit with locking, a rollback engine, and a cross-shard recovery path; committed transfers stage their update on a clone so a rejection leaves the projection untouched.
- **Self-healing**: fault detection, shard healing, lifecycle and isolation controls, checkpointing, and a self-healing orchestrator.
- **Snapshot v2** with magic/version header; v1 snapshots are rejected rather than silently migrated.

**Status: partially implemented.** The shard projection is not the full `StateManager`; no independent-host recovery evidence.

### 4.6 Interop: BLEEP Connect

- **18 chain IDs defined:** Ethereum, Bitcoin, Solana, Polygon, Arbitrum, Optimism, Base, Avalanche, BSC, Cosmos, Near, Polkadot, zkSync, StarkNet, Filecoin, Celestia, Sui, Aptos — plus BLEEP.
- **Verification:** EVM header-chain verification, transaction-inclusion proofs, receipt-inclusion proofs, and `BleepFulfill` event verification are implemented; a `SourceChainVerifier` trait defines the contract and **non-EVM verifiers fail closed** rather than guessing.
- **Messaging:** intents → queue → claim → acknowledge, with relayer registration and heartbeats, executor registration, execution proofs, and reconciliation views.
- **Governance over the bridge:** proposals, votes and execution for Connect parameters, exposed through RPC.
- **Smart contract:** `BleepFulfill.sol` source exists; no deployed address, no compilation evidence in-repo, no independent review.

**Status: partially implemented (EVM path); experimental (contract).**

### 4.7 Economics

| Parameter | Value |
|---|---|
| Total supply | 200,000,000 BLEEP (8 decimals) |
| Allocation | Validator rewards 60M · Ecosystem 50M · Community 30M · Foundation 30M · Core contributors 20M · Strategic reserve 10M |
| Launch unlocks | Validators 10M · Community 5M · Ecosystem 5M · Foundation 5M |
| Vesting | Core 4 y (1 y cliff) · Foundation 6 y · Ecosystem 10 y |
| Fee split | 25% burned · 50% validators · 25% treasury |
| Base fee | `MIN_BASE_FEE` 1,000 (0.00001 BLEEP) → `MAX_BASE_FEE` 10 BLEEP |
| Congestion | Target utilisation 50%; multiplier 1,000 per-mille at target, 10,000 at 75%, hard cap 100,000 |
| Inflation cap | 5.00% (500 bps) |
| Min slash | 0.01 BLEEP |

**Status: implemented** as logic and tested constants; no market has ever run on it.

### 4.8 Governance

On-chain proposals with deposit, voting, quorum, execution and audit trails; delegation; reputation-based weighting with per-epoch integer decay; separate "Connect governance" for the bridge; and a governance demo tool. Self-amending governance exists but is archived as orphaned code pending a decision.

**Status: implemented at the module level; partially implemented as a process** (BIP templates exist, no maintainer-approved process).

### 4.9 AI subsystem

Deliberately *not* an LLM and *not* autonomous:

- **Deterministic** feature extraction from on-chain telemetry → feature vectors → recommendations.
- **Attested**: each recommendation is produced with a cryptographic attestation so validators can verify it was generated by the agreed rules, not a hidden model.
- **Advisory**: recommendations surface through governance; the AI cannot mutate state, change parameters, or execute transactions.
- Integrated with consensus management, shard recovery, and protocol-evolution proposals.

**Status: implemented (advisory).** This is a defensible design choice and should be marketed as *"reproducible AI advice"*, never as *"AI running the chain"*.

### 4.10 Operations, auth and observability

- **RPC bind policy:** default `127.0.0.1:8545`; a non-loopback bind requires `BLEEP_RPC_ALLOW_PUBLIC_BIND=1`; refusal exits with code 2.
- **Auth:** HS256 JWT with a mandatory `BLEEP_JWT_SECRET` (ephemeral only on development networks), JTI deny-list revocation, RBAC, rate limiting, operator and dapp registration, token rotation with confirmation, validator binding, and an audit store with an audit endpoint.
- **CORS:** `BLEEP_RPC_ALLOWED_ORIGINS` comma list or `*`; malformed entries are logged and skipped, never panic. (Warp's zero-origin `cors()` means "allow any", so a disabled policy adds no layer at all.)
- **Feature gating:** faucet and mint are chain-gated — off on production chains regardless of configuration.
- **Observability:** `/rpc/health`, `/rpc/metrics`, `/rpc/telemetry`, `/metrics`, chaos status, ceremony status, benchmark latest, and an HTML explorer page.

### 4.11 Developer surface

- ~101 RPC route families covering transactions (submit, batch, binary, anonymous, receipt, status, history, nonce), state and proofs, blocks, explorer views, shards/2PC, validators (stake, unstake, list, evidence), PAT lifecycle, oracle registration and price updates, governance, AI assessment, BLEEP Connect (intents, messages, relayers, executors, governance), indexer, blescan reconciliation.
- CLI (`bleep-cli`) plus operator binaries for keygen, admin signing, execution and load generation.
- `bleep-loadgen` + `test_tps.sh` benchmark harness producing rejection rates and nearest-rank p50/p99 inclusion latency across 10 → 1,000 offered TPS.

### 4.12 Assurance engineering (the unglamorous differentiator)

| Gate | What it proves |
|---|---|
| `check_no_stub_verifiers.sh` | No verifier in the tree is a placeholder that returns "true" |
| `check_rpc_auth_coverage.sh` | Every mutating RPC route is behind authentication or explicitly documented as public |
| `check_no_orphan_sources.sh` | Every source file is reachable from a module root (33 orphans were retired to `archive/`) |
| `tools/docs/check_docs.py` | Front-matter schema, document IDs, and relative links (124 docs / 53 BPDS / 373 links) |
| Safety-invariant suites | Cross-shard and consensus invariants hold under generated scenarios |
| Complete Resilience Gate | Fault-injection/chaos suite fails the build on regression |
| CodeQL, `cargo-deny`, `cargo-audit` | Static security, licence and advisory hygiene |
| `scripts/offline_typecheck/` | Type-checks critical modules without registry access |

---

## 5. What has actually been verified

From the merged PR #19 CI run on commit `a745ef7`:

| Check | Result |
|---|---|
| Rustfmt | pass |
| Clippy (`-D warnings`, all targets, all features) | pass |
| Build (debug) / Build (release) | pass |
| Workspace Tests (1,855 tests) | pass |
| Integration Tests | pass |
| Constitutional Invariants | pass |
| Complete Resilience Gate (chaos) | pass |
| PQ Cryptography Smoke Test | pass |
| Fuzz critical inputs | pass |
| Criterion Benchmarks | pass |
| CodeQL Analysis | pass (after fixing a cleartext-logging finding) |
| Cargo Deny ×2, Cargo Audit, Security Audit, Supply Chain, Dependency Review | pass |
| Documentation checks, Stub verifier gate, Rustfmt | pass |

Not verified anywhere yet: multi-host finality, network throughput, adversarial contract execution at scale, bridge behaviour against a live foreign chain, key-management operations, disaster recovery.

---

## 6. Honest maturity scorecard

| Capability | Status | Blocks what |
|---|---|---|
| Block acceptance invariants | Implemented | — |
| RPC exposure/auth controls | Implemented | External review of deployment topology |
| PBFT / PoS consensus | Partially implemented | Public testnet |
| Cross-shard 2PC + recovery | Partially implemented | Sharded production use |
| Shard state projection | Partially implemented | Full-state sharding |
| Sparse Merkle + RocksDB | Implemented | Operational recovery validation |
| SPHINCS+ / ML-KEM APIs | Implemented | FIPS conformance claim, dependency lifecycle review |
| Signature availability layer | Implemented | Independent-host propagation test |
| Multi-VM intent router | Implemented | Adversarial contract corpus |
| Bounded metadata STARK | Implemented | Nothing — it is honest about scope |
| **Execution-validity STARK** | **Planned** | Any "ZK execution" claim |
| BLEEP Connect EVM path | Partially implemented | Live-chain integration tests |
| Non-EVM verifiers | **Fail closed** | Multi-chain interop claims |
| `BleepFulfill.sol` | Experimental | Any deployment claim |
| Deterministic AI advisory | Implemented | — |
| Economics / fee market | Implemented | Live market |
| Governance | Partially implemented | Process ratification |
| Public testnet & genesis | Planned | Everything user-facing |
| Independent security audit | Planned | Any production recommendation |
| Benchmarks | Implemented (single-host) | Network capacity claims |

---

## 7. Known limitations (verbatim posture)

From `docs/06-security/known-limitations.md` — the project's own disclosure rule:

> Do not use "quantum-proof", "unhackable", "fully self-healing", "production-ready", or similar claims without a precise, defensible basis.

Concretely:

- Pre-testnet: public genesis, validator admission and sustained multi-host operation remain roadmap gates.
- No independent third-party audit is evidenced.
- The STARK proves bounded metadata, not execution validity.
- PQ conformance and dependency lifecycle (PQClean lineage) require review.
- Non-EVM Connect verifiers fail closed by design.
- Local benchmarks do not establish network throughput or resilience.
- Documentation contains overlapping historical claims (partially corrected; owner review outstanding).

---

## 8. How it compares

| Dimension | BLEEP | Ethereum | Solana | Cosmos SDK | Polkadot | Zcash / Aztec |
|---|---|---|---|---|---|---|
| PQ transaction signatures | **SPHINCS+ native** | No (roadmap) | No | No | No | Zcash: optional shielded |
| PQ transport | **ML-KEM-1024 hybrid** | No | No | No | No | No |
| Signature-size mitigation | **SAL: 24.3 MB → ~320 KB** | n/a | n/a | n/a | n/a | n/a |
| Multiple VMs, one router | **EVM + WASM + ZK, isolated** | EVM only | SVM only | App-specific | Parachain-specific | Domain-specific |
| AI in the protocol | **Deterministic, attested, advisory** | None | None | None | None | None |
| Cross-chain model | **Native intent/relayer/executor market** | Bridge contracts | Wormhole et al. | IBC (homogeneous) | XCM (ecosystem) | Bridge-dependent |
| Sharding | **10 shards + 2PC + self-healing** | Rollups, not sharded | No | Zones | Parachains | n/a |
| Zero-knowledge scope | Bounded metadata only | Validity rollups | None | App-level | App-level | Full privacy / validity |
| Governance | On-chain + AI reputation | Off-chain signalling | On-chain | On-chain (per chain) | On-chain | Varies |
| Language of implementation | Rust, ground-up | Go/C++ clients | Rust | Go | Rust | C++/Rust |
| Maturity | **Pre-testnet, no audit** | ~9 years | ~5 years | ~6 years | ~5 years | 8+ years |

**Reading of the table:** BLEEP's columns are all *architectural bets made early*; its weakness is the mirror image — none has been validated at network scale, and the ZK story in particular is far narrower than "ZK rollup" language implies.

---

## 9. Who this is for

- **Cryptography and protocol researchers** — a working, compiling reference for PQ signature aggregation at block scale (SAL) and hybrid PQ transport.
- **Cross-chain engineers** — an opinionated alternative to custodial bridges: intents, relayers with heartbeats, executors with receipts, fail-closed verifiers.
- **Enterprise/government pilots** where "quantum transition" is a procurement requirement — but only with a caveat sheet attached.
- **Auditors and reviewers** — an unusually legible codebase with gates that make claims falsifiable.

Not yet for: production value transfer, DeFi deployments, or anyone who needs a functioning public network this quarter.

---

## 10. Due-diligence checklist

**Questions that matter more than any feature list**

1. Can PBFT finality be sustained across ≥4 independent hosts with network partitions?
2. Can the non-EVM verifiers be implemented and tested against live chains (and what does fail-closed cost users)?
3. Who funds an external audit of the SPHINCS+/ML-KEM and 2PC paths, and when?
4. What is the plan for the *planned* execution-validity STARK, and what should not be claimed until it exists?
5. What is the operational key-management story for validators (HSM? offline signing?)?
6. What happens on shard-snapshot corruption in a real deployment — is the recovery path exercised outside unit tests?
7. Which licence applies to what: `bleep-vm` is **BSL-1.1** (auto-converting to Apache-2.0 on 2028-07-13), the rest is MIT/Apache-2.0.

**Commands a reviewer should run themselves**

```bash
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo test -p bleep-root --lib
make gates          # orphan, stub-verifier, RPC-auth, docs
make typecheck-offline
bash test_tps.sh    # single-host load generator
```

---

## 11. Appendix

### 11.1 Key protocol constants

| Constant | Value |
|---|---|
| `BLOCK_INTERVAL_MS` | 3,000 |
| `MAX_TXS_PER_BLOCK` | 4,096 |
| `MAX_TXS_PER_SHARD_BLOCK` | 4,096 |
| `NUM_SHARDS` | 10 |
| `CROSS_SHARD_CONCURRENT_TARGET` | 1,000 |
| `TARGET_TPS` | 10,000 (target) |
| `GENESIS_PROTOCOL_VERSION` | 2 |
| `FEE_TRANSACTION_PROTOCOL_VERSION` / `SK_SEED_BINDING_PROTOCOL_VERSION` | 6 |
| `extended_air::MAX_BLOCK_TRANSACTIONS` | 4,096 |
| `SHARD_SNAPSHOT_VERSION` | 2 |
| `MAX_TRANSACTION_AMOUNT` | `u64::MAX as u128` (ledger ceiling) |
| Default RPC bind | `127.0.0.1:8545` |

### 11.2 Genesis identities

| Network | Chain ID | Blocks per epoch |
|---|---|---|
| Mainnet | `BLEEP-Mainnet` | 1,000 |
| Testnet | `BLEEP-Testnet` | 100 |

### 11.3 Environment variables an operator must know

| Variable | Purpose |
|---|---|
| `BLEEP_NETWORK_MODE` | `mainnet` / `pretestnet` / dev — pins feature-gated behaviour |
| `BLEEP_JWT_SECRET` | Mandatory ≥32-byte secret for RPC auth |
| `BLEEP_RPC_ALLOW_PUBLIC_BIND` | `1` to allow a non-loopback RPC bind |
| `BLEEP_RPC_ALLOWED_ORIGINS` | CORS allow-list, comma separated or `*` |
| `BLEEP_TPS_*` | Load generator tuning (senders, duration, sweep, observer RPC) |

### 11.4 Document map

| Path | Contents |
|---|---|
| `docs/CAPABILITY_STATUS.md` | The authoritative capability register (read this first) |
| `docs/06-security/known-limitations.md` | Explicit non-claims and disclosure rules |
| `docs/02-protocol/` | Consensus, execution engine, networking, state management |
| `docs/03-cryptography/` | PQ crypto, ZK proofs, key management, security assumptions |
| `docs/04-interoperability/` | BLEEP Connect, cross-chain architecture, messaging protocol |
| `docs/05-economics-governance/` | Tokenomics, validator economics, governance |
| `docs/07-operations/` | Deployment, environment reference, monitoring, validator guide |
| `docs/BPDS.md` | Documentation standard every managed doc follows |
| `ROADMAP.md`, `CHANGELOG.md`, `DEVLOG.md` | Release gates and change history |

---

## 12. Bottom line

BLEEP is a **research-grade post-quantum L1 that has done the unglamorous work**: it compiles, lints, fuzzes, passes 1,855 tests and a chaos suite, retires orphans instead of leaving them, refuses to ship stub verifiers, and documents its own capability gaps rather than papering over them. Its cryptography, sharding, VM and interop paths are real code with real tests.

It is **not yet a network**. The gap between here and a launchable chain is specific and small enough to name: independent-host finality evidence, non-EVM verifier implementations, an external audit, a genesis ceremony, and a decision about how far the ZK claim is allowed to reach.

Judge it on those five items — not on the feature list.
