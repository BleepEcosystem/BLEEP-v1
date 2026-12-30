# bleep-state

**State Management, Sharding & Self-Healing — BLEEP Quantum Trust Network**

`bleep-state` owns the canonical ledger state of the BLEEP blockchain: a 256-level Sparse Merkle Trie backed by RocksDB, shard lifecycle management, cross-shard two-phase commit, deterministic snapshot and rollback, and a self-healing orchestrator that transitions protocol health through Healthy → Degraded → Critical → Recovering states.

---

## License

Licensed under **Apache 2.0**.
Copyright © 2026 Muhammad Attahir.

---

## Architecture

```
bleep-state
├── state_manager              — Primary interface for all state reads and writes
├── state_merkle               — 256-level Sparse Merkle Trie (SHA3-256); fixed 8,192-byte proofs
├── state_storage              — Per-shard account projection (u128 micro-BLEEP, typed errors)
├── value                      — Canonical u128 value and checked wire/compatibility conversions
├── ai                         — Deterministic state-anomaly detector (no model, no randomness)
│
├── Sharding (10 shards)
│   ├── shard_manager          — ShardManager: shard CRUD and routing
│   ├── shard_registry         — Global DashMap shard registry
│   ├── shard_lifecycle        — Shard create, activate, deactivate
│   ├── shard_epoch_binding    — Shard/epoch synchronisation
│   ├── shard_checkpoint       — Per-shard snapshot engine
│   ├── shard_rollback         — Shard-level rollback to checkpoint
│   ├── shard_isolation        — Fault containment boundaries
│   ├── shard_fault_detection  — AI-assisted anomaly detection per shard
│   ├── shard_healing          — Automated per-shard recovery
│   ├── shard_validator_assignment — Validator-to-shard mapping
│   └── shard_ai_extension     — AI advisory hooks for shard lifecycle decisions
│
├── Cross-Shard
│   ├── cross_shard_transaction      — CrossShardTx type
│   ├── cross_shard_2pc              — TwoPhaseCommitCoordinator
│   ├── cross_shard_locking          — Account-level distributed locks
│   ├── cross_shard_recovery         — 2PC abort and compensation
│   ├── cross_shard_safety_invariants — Cross-shard safety proofs
│   └── cross_shard_ai_hooks         — AI routing recommendations
│
└── Recovery & Healing
    ├── rollback_engine              — Full-chain rollback to epoch snapshot
    ├── snapshot_engine              — Epoch-boundary state snapshots
    ├── self_healing_orchestrator    — Fault response pipeline coordinator
    ├── advanced_fault_detector      — Multi-signal anomaly classification
    └── phase4_recovery_orchestrator — Phase 4 advanced recovery
```

---

## State Model

Each account is stored in the Sparse Merkle Trie as:

```rust
struct AccountState {
    balance:      u128,           // microBLEEP
    nonce:        u64,            // anti-replay
    code_hash:    Option<[u8; 32]>, // SHA3-256 of deployed contract code
    storage_root: [u8; 32],       // root of per-account storage trie
}
```

The global state root is SPHINCS+-signed by the block producer and verified by all validators before vote broadcast.

**Merkle proof properties:**
- Membership and non-membership proofs are both supported
- Proof size is fixed at 8,192 bytes regardless of account count
- Root appears in every block header

---

## StateManager — Primary Interface

```rust
use bleep_state::state_manager::StateManager;

let manager = StateManager::new("/var/bleep/state")?;

// Read operations
let balance = manager.balance(&address)?;
let nonce   = manager.nonce(&address)?;
let proof   = manager.merkle_proof(&address)?;   // 8,192 bytes

// Write — via StateDiff from bleep-vm (never direct writes)
manager.apply(state_diff)?;   // atomic WriteBatch, sync=true
```

---

## Shard State Projection (`state_storage.rs`)

The shard path is a **projection/cache** of one shard's accounts, not a second
authoritative ledger. `StateManager` remains the sole owner of value. The
projection exists so a shard can be evaluated in isolation while a 2PC prepare
is in flight, and it has deliberately narrow, panic-free semantics:

```rust
pub struct ShardTransfer {
    pub from: String,
    pub to: String,
    pub amount: u128,   // micro-BLEEP
    pub fee: u128,      // burned, never credited
}

pub enum StateUpdateError {
    InsufficientBalance,
    AmountOverflow,
    BalanceOverflow,
    Anomaly(StateAnomaly),
}
```

- Balances are `value::Value` (`u128` micro-BLEEP, 8 decimals, matching
  `tokenomics.decimals`), so no shard accounting runs in a narrower unit than
  the ledger. Compact wire `u64` amounts are widened losslessly; the legacy
  core `u64` balance view narrows only through the checked compatibility
  conversion and rejects overflow.
- `update_state` stages a clone of the shard state, sorts the touched accounts
  and only then swaps it in. A rejected transfer therefore leaves the shard
  exactly as it was — no partial credit, no half-applied fee.
- Every failure mode is a typed error; nothing here panics on adversarial input.
  Arithmetic overflow is checked on both the sender and the receiver side.
- The state root is `state_merkle::calculate_merkle_root` over the sorted
  account keys, so the same accounts always produce the same root regardless of
  insertion order.

`shard_manager` commits through this projection and serialises snapshots with
the `BLEEPSH1` magic. **Snapshot version 2** is current; version 1 snapshots
(with the legacy `u64` balance layout) and unknown versions are rejected instead
of being misread. The RocksDB snapshot manifest has its own independent version
(1), and unsupported manifest versions are refused on restore.

`ShardManager::reconcile_state_for_shard` is the read-only reconciliation
boundary between the projection and authoritative `StateManager`. It compares
accounts routed to the shard, treats absent and zero balances as equivalent,
and rejects mismatches or accounts stored in the wrong shard. It never silently
copies state from either side; callers must fail closed and resync on divergence.

`ai::anomaly_detector::detect_state_anomalies` is a deterministic detector (no
model, no randomness): it reports balances above the shared protocol supply cap,
empty or padded account names, and a root/balance-presence mismatch. It does not
reconcile the projection with `StateManager`; that separate boundary is described
above. Same input, same output, every node.

---

## Cross-Shard Two-Phase Commit

Transactions touching multiple shards use `TwoPhaseCommitCoordinator`:

```
Phase 1 (Prepare):
  Coordinator sends Prepare to all affected ShardManagers
  Each shard acquires locks and returns PrepareReceipt

Phase 2 (Commit or Abort):
  If all shards returned PrepareReceipt → Commit all
  If any shard failed or timed out → Abort all; release locks
```

Coordinator assignment is derived deterministically from the transaction hash — no privileged coordinator election. Stalled coordinators are force-aborted by `cross_shard_timeout_sweep` every 60 seconds.

---

## Self-Healing Pipeline

```
AdvancedFaultDetector classifies anomaly
      ↓
SelfHealingOrchestrator activates
      ↓
  ShardFaultDetection isolates affected shard
      ↓
  RollbackEngine restores last epoch snapshot
      ↓
  ShardHealing replays validated blocks
      ↓
  Shard re-joins the active validator set
```

State transitions (Healthy → Degraded → Critical → Recovering) are deterministic. All recovery actions are logged to the tamper-evident audit log.

---

## RocksDB Column Families

Three column families have security-critical write semantics (`sync=true`, `WriteBatch`):

| Column Family | Purpose |
|---|---|
| `audit_log` | Tamper-evident Merkle-chained security event log |
| `audit_meta` | Audit log chain tip and sequence counter |
| `nullifier_store` | Double-spend prevention for ZKP cross-chain transfers |

---

## Fuzz Targets (CI-integrated)

```bash
cargo +nightly fuzz run fuzz_merkle_insert    # Sparse Merkle Trie insertion
cargo +nightly fuzz run fuzz_state_apply_tx   # State transition under malformed inputs
```

---

## Testing

```bash
cargo test -p bleep-state
```

Phase 2 and Phase 4 suites: `phase2_integration_tests.rs`, `phase4_integration_tests.rs`, plus property-based supply-invariant tests in `state_manager.rs`.

---

*Part of the [BLEEP Quantum Trust Network](https://github.com/BleepEcosystem/BLEEP-v1) · Protocol Version 6*
*© 2026 Muhammad Attahir — Apache 2.0 Licence*
