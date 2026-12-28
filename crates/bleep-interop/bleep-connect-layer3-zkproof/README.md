# bleep-connect-layer3-zkproof

**Post-quantum attestation layer for completed cross-chain transfers**

> **Honest security statement.** Objects produced here are SPHINCS+-signed
> attestations binding a transfer's public inputs (intent, source root,
> destination transaction, amounts, nonce, escrow preimage hash). They are
> **not** zero-knowledge validity proofs. A signature over a prover-supplied
> transcript proves only that the holder of the Layer-3 attestation key signed
> those inputs; it does **not** establish source-chain finality or inclusion.
>
> Source-chain truth is established exclusively by
> [`bleep-connect-adapters::verification`](../bleep-connect-adapters/README.md).
> The type names `ZKProof` / `ProofGenerator` are retained for API compatibility
> — read them as "attestation proof" in the sense above.

The genuinely succinct, trust-minimised evidence in the protocol is the
header-root inclusion proof, whose security reduces to hash-collision resistance
plus the source chain's own consensus assumptions.

---

## Contents

| Item | Role |
|---|---|
| `ProofInput` | The public inputs an attestation binds. |
| `ProofGenerator` / `ProofVerifier` | Produce and check the PQ attestation over those inputs. |
| `ProofCache` | Avoids recomputing attestations for repeated inputs. |
| `BatchAggregator` | Aggregates several transfer attestations into one object. |
| `Layer3ZKProof` | Facade used by the orchestrator. |

The crate depends on `winterfell` and `bleep-crypto` for its proof and signature
primitives.

---

## Test coverage

**No unit tests yet.** The negative cases are the important ones here — an
attestation whose bound inputs (amounts, nonce, source root) were altered must
fail verification — and they are not yet covered by unit tests. Tracked in
[`ROADMAP.md`](../../../ROADMAP.md).

---

## Documentation

- [BLEEP Connect architecture map](../../../docs/bleep-connect-architecture.md)
- [Security architecture](../../../docs/06-security/security-architecture.md)
- [Cross-chain architecture](../../../docs/04-interoperability/cross-chain-architecture.md)

---

## License

Licensed under **MIT OR Apache-2.0**.
