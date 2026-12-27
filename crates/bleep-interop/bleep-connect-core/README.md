# bleep-connect-core

**Orchestrator and node-facing integration surface for BLEEP Connect**

Wires the layered protocol crates into one engine that a BLEEP node embeds. If
you are integrating BLEEP Connect, this is the crate you call; the layer crates
below it are implementation detail unless you are extending a layer.

---

## What it wires together

| Layer | Provided by |
|---|---|
| 1 — Connectivity | `bleep-connect-adapters` (`ChainAdapter`, `AdapterRegistry`, EVM destination executor): real signed broadcast plus receipt/finality monitoring, never simulated. |
| 2 — Messaging & intents | `MessageEngine` (authenticated, replay-suppressed, persisted messages) and the Layer-4 instant-intent auction. |
| 3 — Verification | `VerificationEngine` dispatching to per-chain source verifiers: header chains, Merkle-Patricia inclusion proofs, BLEEP finality certificates. **Fail-closed** where a verifier is unimplemented. |
| 4 — Relayers & executors | `RelayerRegistry` (bonded, claim-disciplined, with a fault/dispute model) and the executor node crate. |
| Settlement | `AssetLedger`: lock / mint / burn / release accounting with supply reconciliation. |
| Security & views | `SecurityMonitor` event log and BleepScan read views (`blescan()`). |
| Governance | Timelocked proposals with a durable audit log; emergency pause is the only fast path. |

Supporting modules: `assets`, `explorer`, `governance`, `messaging`, `relayers`,
`store`, `verification`.

## Entry points

`BleepConnectConfig`, `BleepConnectBuilder`, `BleepConnectOrchestrator`,
`BleepConnectMetrics`, `BleepConnectCommitment`, `RoutingResult`,
`native_symbol`, `canonical_asset_id_for`.

```rust
use bleep_connect_core::{BleepConnectBuilder, BleepConnectConfig};

let engine = BleepConnectBuilder::new(BleepConnectConfig::default()).build()?;
```

## Security posture

- A Layer-3 PQ attestation binds a completed transfer but **never substitutes**
  for Layer-1/3 source verification; source-chain truth is established by
  `verification` (headers, inclusion proofs, finality certificates).
- Unimplemented verifiers fail closed rather than returning "verified".
- Settlement accounting reconciles minted supply against burned and locked
  amounts; a mismatch is an error, not a rounding adjustment.

---

## Test coverage

48 tests, including `lock_mint_burn_release_keeps_solvency`,
`duplicate_settlement_is_rejected`, `unbacked_mint_is_detected_as_insolvent`,
`overflow_is_rejected_not_wrapped`, and the governance timelock/quorum test.

```bash
cargo test -p bleep-connect-core
```

## Documentation

- [BLEEP Connect architecture map](../../../docs/bleep-connect-architecture.md)
- [Cross-chain architecture](../../../docs/04-interoperability/cross-chain-architecture.md)
- [Security architecture](../../../docs/06-security/security-architecture.md)

---

## License

Licensed under **MIT OR Apache-2.0**.
