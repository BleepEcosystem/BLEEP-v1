# bleep-connect-executor

**Executor node for the optimistic (Layer-4) path**

Executors are the competitive, bonded actors that fill cross-chain intents. This
crate is the node-side implementation: it monitors the intent pool, prices and
bids on intents, executes on the destination chain, and manages its own capital
and risk. Users get speed because an executor fronts the funds; the protocol
gets safety because the executor's bond exceeds the value at risk.

---

## Contents

| Item | Role |
|---|---|
| `ExecutorNode` | Long-running node: intent intake, bid submission, execution, settlement. |
| `RiskEngine`, `RiskTolerance` | Capital and exposure limits; decides which intents to bid on and at what price. |
| `CapitalManager` | Tracks available vs. locked capital per chain and asset. |
| `ExecutionStrategy` | Translates an intent into destination-chain operations. |

## Operating assumptions

- An executor is **economically** trusted only up to its bond; the protocol's
  safety argument is that cheating costs more than it earns.
- Destination execution goes through the chain adapters, so an executor cannot
  invent its own signing or broadcast path.
- Capital accounting is conservative: funds reserved for an in-flight execution
  are not counted as available for a second one.

---

## Test coverage

**No unit tests yet.** Bid selection and capital accounting are exercised only
end-to-end through `bleep-connect-core`. Tracked in
[`ROADMAP.md`](../../../ROADMAP.md).

---

## Documentation

- [BLEEP Connect architecture map](../../../docs/bleep-connect-architecture.md)
- [BLEEP Connect overview](../../../docs/04-interoperability/bleep-connect.md)
- [`bleep-connect-layer4-instant`](../bleep-connect-layer4-instant/README.md)

---

## License

Licensed under **MIT OR Apache-2.0**.
