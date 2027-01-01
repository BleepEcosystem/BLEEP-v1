# bleep-connect-layer4-instant

**Optimistic, intent-based execution — the fast path**

Users submit an intent ("send X of asset A to address B on chain C"); bonded
executors race to fill it, fronting their own funds on the destination chain.
This is the optimistic fast path, secured economically: an executor's bond
must exceed the value at risk, so cheating costs more than it earns. No fixed
latency or destination-finality guarantee is implied.

---

## Contents

| Item | Role |
|---|---|
| `IntentPool` | Live intents awaiting a fill. |
| `ExecutorBid`, `ExecutorRegistry`, `AuctionEngine` | Bidding, ordering and winner selection. |
| `ExecutionProof`, `VerifiedEscrow`, `EscrowVerifier` | Evidence that the destination side was actually paid. |
| `NullifierSet`, `InMemoryNullifierSet`, `settlement_nullifier` | Settlement replay protection: one fill per intent, permanently. |
| `Layer4Instant` | Facade used by the orchestrator. |

## Invariants

- **One settlement per intent.** The nullifier set is the authority; replaying a
  settlement is rejected even if the executor presents a valid proof again.
- **Canonical identity.** Submission, durable restore, execution, settlement,
  and recovery validate the complete intent encoding against both the map key
  and the derived `intent_id` cache.
- **Bond over value.** An intent whose value exceeds the executor's available
  bond is not matched to that executor.
- **No unverified fills.** A claimed fill without an `ExecutionProof` that the
  escrow verifier accepts does not settle. Interrupted settlements retain a
  validated pending proof and recover without a second nullifier spend.
- **Fail-closed snapshots.** The initial version-1 opaque snapshot container
  rejects unsupported versions and inconsistent IDs, statuses, or proofs;
  there is no implicit migration of unknown layouts.

## What this layer does not do

It does not make the destination chain final. Latency here is a UX and capital
efficiency property; final settlement evidence still comes from the verification
framework, and disputes escalate to Layer 2.

---

## Test coverage

The focused local `cargo test -p bleep-connect-layer4-instant --lib` suite passed
28/28 on 2026-12-27. Coverage includes auction ordering and single-winner races,
double-settlement rejection, nullifier replay/I/O behavior, escrow and signature
gates, durable auction/settlement recovery, malformed pending proofs, canonical
ID/cache tampering at submission, bidding, and auction closing, and unsupported
snapshot versions. These are engineering tests, not an independent security
audit or live-chain conformance evidence.

---

## Documentation

- [BLEEP Connect architecture map](../../../docs/bleep-connect-architecture.md)
- [BLEEP Connect overview](../../../docs/04-interoperability/bleep-connect.md)
- [`bleep-connect-executor`](../bleep-connect-executor/README.md)

---

## License

Licensed under **MIT OR Apache-2.0**.
