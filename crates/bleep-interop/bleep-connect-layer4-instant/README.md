# bleep-connect-layer4-instant

**Optimistic, intent-based execution — the fast path**

Users submit an intent ("send X of asset A to address B on chain C"); bonded
executors race to fill it, fronting their own funds on the destination chain.
The overwhelming majority of transfers complete here in roughly 200 ms to 1 s,
secured economically: an executor's bond must exceed the value at risk, so
cheating costs more than it earns.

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
- **Bond over value.** An intent whose value exceeds the executor's available
  bond is not matched to that executor.
- **No unverified fills.** A claimed fill without an `ExecutionProof` that the
  escrow verifier accepts does not settle.

## What this layer does not do

It does not make the destination chain final. Latency here is a UX and capital
efficiency property; final settlement evidence still comes from the verification
framework, and disputes escalate to Layer 2.

---

## Test coverage

**No unit tests yet.** Auction ordering, nullifier replay rejection and escrow
verification are the invariants that matter most in this crate and none of them
have direct unit coverage today. They are listed as follow-up work in
[`ROADMAP.md`](../../../ROADMAP.md) rather than described as tested.

---

## Documentation

- [BLEEP Connect architecture map](../../../docs/bleep-connect-architecture.md)
- [BLEEP Connect overview](../../../docs/04-interoperability/bleep-connect.md)
- [`bleep-connect-executor`](../bleep-connect-executor/README.md)

---

## License

Licensed under **MIT OR Apache-2.0**.
