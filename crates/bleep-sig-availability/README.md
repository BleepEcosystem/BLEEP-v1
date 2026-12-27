# bleep-sig-availability

**Signature Availability Layer (SAL) v2 — batch attestation**

Validators must be able to obtain every signature that backs a block's STARK
proof, but shipping ~24.3 MB of raw signatures per block is untenable. SAL
gossips a **signature commitment** instead and serves the underlying data on
demand. v2 attests **per block, per validator** — one `BatchBlockAttestation`
per validator per block rather than one message per transaction — which takes
block propagation to roughly 320 KB.

---

## Modules

| Module | Responsibility |
|---|---|
| `types` | Wire and internal types: `BatchBlockAttestation`, `TxBitmap`, epoch identifiers. |
| `availability` | Main controller: receive attestations, track who has attested what, serve missing data. |
| `merkle` | Signature commitment Merkle tree with a domain-separated hash strategy. |
| `store` | Epoch-scoped availability store; keeps one attestation per `(validator, block)` and maintains a merged per-block `TxBitmap` (the union of all validator bitmaps). |
| `gossip` | Gossip interface used to broadcast attestations and requests. |

---

## What an attestation means

An attestation says *"I hold the signatures whose commitment is C for block B"*.
It is evidence about **data availability**, not about block validity and not a
vote: consensus weight comes only from the consensus engine's own votes.
Combining a merged bitmap with the commitment root is what lets a node decide
whether a full signature set can be recovered before it commits.

The merged `TxBitmap` is the union of all received validator bitmaps, so a
single transaction's signatures are known-available as soon as one reliable
validator attests to it — that is the property the store exists to track.

---

## Test coverage

15 unit tests, including `partial_bitmap_union_across_validators`,
`duplicate_validator_attestation_ignored`, `tampered_sig_hash_fails_root_check`,
`tampered_proof_fails_verify` and `proof_rejects_wrong_leaf_position`.

```bash
cargo test -p bleep-sig-availability
```

## Documentation

- [Codebase architecture](../../docs/codebase-architecture.md#signature-availability-layer-sal)
- [Protocol overview](../../docs/02-protocol/protocol-overview.md)

---

## License

Licensed under **Apache 2.0**.
