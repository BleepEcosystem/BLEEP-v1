# bleep-connect-commitment-chain

**Minimal BFT chain that anchors cross-chain state commitments**

Every BLEEP Connect layer produces state commitments. This crate gives them an
ordered, consensus-anchored home: validators produce blocks of `StateCommitment`
values, and a block is only produced when at least two thirds of validator stake
signs it.

---

## Contents

| Item | Role |
|---|---|
| `Validator` | Validator identity, stake and signing key. |
| `BlockProducer` | Collects commitments into a candidate block. |
| `ConsensusEngine` | Two-thirds-stake BFT signature check before a block is accepted. |
| `ChainStorage` | Durable storage for blocks and commitments. |
| `CommitmentChain` | The composed interface used by the layer crates. |

## Invariants

- A block without a two-thirds stake quorum is rejected — no "provisional"
  acceptance path.
- Commitments are ordered; a layer cannot rewrite history by resubmitting an
  older commitment for the same slot.
- Storage writes are the authority: an in-memory block that failed to persist is
  not reported as committed.

This is a commitment-ordering chain, not a general smart-contract chain: it has
no VM and no token transfer semantics.

---

## Test coverage

**No unit tests yet.** Two-thirds quorum arithmetic and commitment replay
rejection are currently exercised only through `bleep-connect-core`'s
integration tests, so a regression in the boundary cases (exactly two thirds, one
signature short, a duplicate signer counted twice) would not be caught here.
Adding these as unit tests is tracked in [`ROADMAP.md`](../../../ROADMAP.md).

---

## Documentation

- [BLEEP Connect architecture map](../../../docs/bleep-connect-architecture.md)
- [Cross-chain architecture](../../../docs/04-interoperability/cross-chain-architecture.md)

---

## License

Licensed under **MIT OR Apache-2.0**.
