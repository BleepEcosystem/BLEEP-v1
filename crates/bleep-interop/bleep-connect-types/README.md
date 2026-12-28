# bleep-connect-types

**Shared type vocabulary for the BLEEP Connect protocol**

The crate every other `bleep-connect-*` crate depends on. It holds no I/O, no
cryptography and no networking: only the types, canonical encodings and formal
state machines that the protocol specification defines. Because it sits at the
bottom of the dependency graph, a change here is a protocol change for every
layer above it.

---

## Modules

| Module | Contents |
|---|---|
| `asset` | Canonical asset identity across chains (one identity per asset, one representation per chain), decimal conversion and the fee schedule (§7, §11). |
| `intent` | Generalized cross-chain intents (§4): an intent describes an outcome — an asset transfer, a contract call, a batch — not a fixed transaction shape. |
| `message` | The authenticated, replay-protected message format (§3) that carries intents between chains. |
| `state` | Formal state machines (§9) for intents, transfers and proofs; cross-chain execution is asynchronous, so each side's progress is modelled explicitly. |
| `constants` | Protocol-wide constants and tier thresholds. |

## Selected public types

`ChainId`, `UniversalAddress`, `AssetId`, `AssetType`, `InstantIntent`,
`ExecutorTier`, `ExecutorCommitment`, `ExecutorProfile`, `TransferStatus`,
`FailureReason`, `ZKProof`, `ProofType`.

Two naming notes for readers joining from the specification:

- `ZKProof` / `ProofType` keep their historical names. Layer-3 objects are
  SPHINCS+-signed **attestations** over a transfer transcript, not
  zero-knowledge validity proofs — see
  [`bleep-connect-layer3-zkproof`](../bleep-connect-layer3-zkproof/README.md).
- `InstantIntent` belongs to the Layer-4 optimistic path; it is not a
  commitment that the transfer has settled.

---

## Test coverage

24 unit tests covering decimal conversion boundaries (dust loss, overflow), fee
splits, asset-registry round trips, intent validation, and commitment hashing
(`commitment_block_hash_commits_to_every_commitment_field`).

```bash
cargo test -p bleep-connect-types
```

## Documentation

- [BLEEP Connect architecture map](../../../docs/bleep-connect-architecture.md)
- [BLEEP Connect overview](../../../docs/04-interoperability/bleep-connect.md)
- [Messaging protocol](../../../docs/04-interoperability/messaging-protocol.md)

---

## License

Licensed under **MIT OR Apache-2.0**.
