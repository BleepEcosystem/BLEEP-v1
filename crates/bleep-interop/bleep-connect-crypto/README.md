# bleep-connect-crypto

**Cryptographic primitives used by BLEEP Connect**

A thin, auditable surface over the workspace's post-quantum primitives plus the
classical hash and key operations the protocol needs. It exists so bridge code
never reaches into `bleep-crypto` internals or picks its own parameters.

---

## Contents

| Area | Items |
|---|---|
| Post-quantum signatures | `QuantumKeyPair`, `QuantumSignature`, `QuantumVerifier` (SPHINCS+ via `bleep-crypto`) |
| Confidential payloads | `EncryptedPayload` |
| Classical keys/signatures | `ClassicalKeyPair`, `ClassicalSignature` |
| Hashes | `sha256`, `sha3_256`, `blake2b_32`, `blake3_hash`, `merkle_root` |
| Errors | `CryptoError`, `CryptoResult` — every failure is typed, nothing panics on adversarial input |

## Design notes

- **One algorithm per job.** Callers get named functions and types rather than a
  trait object over algorithms; swapping an algorithm is a visible change here.
- **No key material in `Debug`/serde output.** Key types deliberately do not
  derive `Debug` with secret fields, and secret material is zeroized on drop by
  the underlying `bleep-crypto` types.
- **Deterministic hashing.** Commitment and Merkle helpers are domain-separated
  and deterministic across platforms; consensus code depends on that.

---

## Test coverage

**No unit tests yet.** Hash and signature helpers are exercised indirectly by the
adapters' tests, but nothing in this crate asserts the properties the protocol
relies on (deterministic domain separation, rejected malformed keys). Tracked in
[`ROADMAP.md`](../../../ROADMAP.md).

---

## Documentation

- [BLEEP Connect architecture map](../../../docs/bleep-connect-architecture.md)
- [Cryptographic model](../../../docs/03-cryptography/) *(see the cryptography index)*
- [`bleep-crypto` README](../../bleep-crypto/README.md)

---

## License

Licensed under **MIT OR Apache-2.0**.
