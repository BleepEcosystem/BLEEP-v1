# Offline type-check harness

`cargo check` needs the crates.io index. On a checkout with no network and no
`vendor/` tree, dependency resolution fails on the first third-party crate
(`bincode`), and nothing downstream of it can be checked.

This directory is the fallback: it compiles the two files that own transaction
money — `crates/bleep-core/src/transaction.rs` and
`crates/bleep-core/src/mempool.rs` — against hand-written stubs of the APIs they
touch, so a real `rustc` still type-checks them.

```bash
scripts/offline_typecheck/run.sh                     # type-check only
scripts/offline_typecheck/run.sh --test              # ... and run the unit tests
scripts/offline_typecheck/run.sh --test /path/to/rustc
```

`--test` builds a real test binary. Only plain `#[test]` functions run: the
`#[tokio::test]` stub attribute leaves those items as ordinary `async fn`s, so
they compile but never execute. The crypto stubs accept every signature, so any
test whose outcome depends on real signature verification will *not* be
meaningful here.

## What a pass proves

- The files compile: field types, conversions, trait bounds, borrow and async
  shapes, and the `u128`/`u64` money boundaries.
- Every stub signature was copied from the crate in this repository, so a changed
  real signature shows up as a mismatch here.

A `--test` pass currently runs five tests: the four money-width tests in
`transaction.rs` (`payload_money` bounds, domain-separated out-of-range ids,
checked ledger→block-body narrowing, integer round trip) and
`mempool::tests::transaction_id_matches_the_hash_used_by_blocks`.

## What a pass does not prove

- Nothing about the rest of the workspace: `block.rs`, `block_producer.rs`,
  `bleep-rpc`, `bleep-cli` and the node library are **not** covered.
- Nothing about trait-generic downstream code, which can only be checked by a
  real build.
- Nothing about behaviour: no test is executed. A pass is not a green test suite.

It is a floor, not a replacement. Run `cargo check --workspace --all-targets`
wherever a registry is reachable.

## Layout

| Path | Purpose |
|---|---|
| `run.sh` | Builds the stubs into a temp dir, copies the real sources next to `harness_root.rs`, compiles the lot |
| `harness_root.rs` | Crate root: the `block` stub plus `#[path]` modules pointing at the copied sources |
| `stub_derive.rs` | No-code `#[derive(Serialize, Deserialize)]` so `serde` attributes parse |
| `stubs/` | One stub crate per dependency: `bleep_crypto`, `bleep_state`, `chrono`, `serde`, `sha3`, `hex`, `log`, `bincode`, `parking_lot`, `tokio`, `tokio_macros` |

Two stump caveats that matter when reading a result:

- `stubs/sha3.rs` is **not** SHA3-256. It is a deterministic non-cryptographic
  accumulator: distinct byte streams still yield distinct digests, so
  domain-separation and field-ordering bugs still surface, but no concrete digest
  value is meaningful.
- `stubs/hex.rs` is a real hex codec, so length and encoding assertions hold.

When you add a dependency to `transaction.rs` or `mempool.rs`, add its stub here —
otherwise the harness fails on an unresolved crate, which is the intended signal.
