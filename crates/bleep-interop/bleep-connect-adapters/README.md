# bleep-connect-adapters

**Chain-specific adapters: encode, verify, finalize**

Each supported chain gets one adapter behind the `ChainAdapter` trait, so the
layers above never contain chain-specific branching:

- `encode_transfer` — serialise an intent into that chain's calldata / message.
- `verify_execution` — validate an execution proof against that chain's rules.
- `finalize` — decide whether the transfer is final under that chain's finality
  model.

---

## Modules

| Module | Responsibility |
|---|---|
| `verification` | Source-chain truth: header chains, Merkle-Patricia inclusion proofs (EVM), BLEEP finality certificates. **Fail-closed** where a verifier is not implemented. |
| `execution` | Destination execution and receipt/finality monitoring. |
| `evm_tx` | EVM transaction construction and signing. |
| `rlp`, `mpt` | RLP encoding and Merkle-Patricia trie proof verification used by EVM inclusion proofs. |

## Adapters

`EthereumAdapter`, `BitcoinAdapter`, `SolanaAdapter`, `CosmosAdapter`,
`BleepAdapter`, registered through `AdapterRegistry`. Sepolia relay helpers
(`SepoliaRelay`, `SepoliaRelayTx`, `RelayStatus`, `get_sepolia_fulfill_address`)
support testnet deployments.

## Security posture

- Inclusion proofs are verified against a header chain rooted in the chain's own
  consensus, never against a prover-supplied root.
- Unimplemented verifiers return an error. They never return "verified" by
  default, and no adapter trusts an unanchored payload.
- Decoding is bounds-checked; malformed RLP/MPT input produces `Err`, not a
  panic.

---

## Test coverage

36 unit tests, including EIP-155 canonical vectors, low-S and key-recovery
checks, executor broadcast/revert/mismatch handling, and per-chain adapter tests.

```bash
cargo test -p bleep-connect-adapters
```

## Documentation

- [BLEEP Connect architecture map](../../../docs/bleep-connect-architecture.md)
- [Cross-chain architecture](../../../docs/04-interoperability/cross-chain-architecture.md)

---

## License

Licensed under **MIT OR Apache-2.0**.
