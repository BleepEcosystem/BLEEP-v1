# bleep-connect-layer2-fullnode

**Independent full-node verification for high-value transfers and disputes**

For transfers large enough that a single verifier's word is not enough, Layer 2
asks multiple independent full nodes — ideally running different client
implementations — to query real on-chain state and report. Their reports must
agree to a 90% threshold before the transfer is considered verified.

---

## Contents

| Item | Role |
|---|---|
| `VerifierNode` | A verifier's identity, its configured full node, and its report. |
| `VerificationRequest` | What is being checked: chain, block, inclusion evidence, expected effect. |
| `VerifierNetwork` | Collects reports, enforces the agreement threshold, produces a verdict. |
| `Layer2FullNode` | Facade used by the orchestrator. |

## Why 90%

Independent full nodes disagreeing is a signal that something is wrong with the
claim or with a client implementation. A 90% threshold tolerates one divergent
node while refusing to settle a transfer on a contested state.

## Limitations

- Agreement is only as independent as the operators; a set of nodes sharing one
  client and one provider is not independent, and the crate cannot detect that.
- This layer answers questions about **source-chain state**; it does not execute
  anything on the destination chain.

---

## Test coverage

**No unit tests yet.** Threshold arithmetic at 90% and disagreement handling are
not covered by unit tests today. Tracked in [`ROADMAP.md`](../../../ROADMAP.md).

---

## Documentation

- [BLEEP Connect architecture map](../../../docs/bleep-connect-architecture.md)
- [Cross-chain architecture](../../../docs/04-interoperability/cross-chain-architecture.md)

---

## License

Licensed under **MIT OR Apache-2.0**.
