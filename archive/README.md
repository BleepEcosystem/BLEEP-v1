# `archive/` — retired code, kept for reference

This directory holds source files that are **not part of any build**. Nothing
here is compiled, linted, or counted as live code, and nothing here is deleted:
the repository's standing policy is that no orphan or AI-authored file is
removed outright, only retired with an explicit disposition.

## Layout

```
archive/
  orphans/<crate>/src/...   # files that were unreachable from the crate's module tree
```

`archive/orphans/bleep-p2p/src/peer_manager/gossip_protocol.rs` was previously
`crates/bleep-p2p/src/peer_manager/gossip_protocol.rs`. The path below
`src/` is preserved so the original location is always recoverable.

## Why these files are here

Every file here was, at the time of retirement, unreachable from its crate's
module roots (`lib.rs`, `main.rs`, a declared `[[bin]]` path, or an inline
`mod name { .. }` block). Unreachable files are invisible to `rustc` but
visible to readers and to every grep-based rule in `scripts/`, so they rot
silently: three of the files retired here (`bleep-governance/src/off_chain_voting.rs`,
`bleep-governance/src/self_amending.rs`, `bleep-rpc/src/rpc.rs`) had stopped
parsing long before, and nobody noticed because the compiler never read them.

Common reasons a file ended up here:

- **Stale duplicate of `lib.rs`** — `crates/<crate>/src/mod.rs` copies written
  when the crate still used `mod.rs`-style roots. Editors and `grep` see two
  module lists; only `lib.rs` is real.
- **Superseded module** — e.g. `bleep-crypto/src/pq_crypto_old.rs`,
  `bleep-p2p/src/p2p_network.rs` (replaced by `network/`), `bleep-p2p/src/P2PNode.rs`
  (non-snake-case name, never declared).
- **Deferred test suites** — `crates/*/src/tests.rs` files that were never
  wired into `#[cfg(test)] mod tests;`, so their tests never ran. They are kept
  as a to-do list for future test work; wiring one back in means moving the
  file back under `src/`, declaring it, and making it compile.

## Bringing something back

1. `git mv archive/orphans/<crate>/src/<file>.rs crates/<crate>/src/<file>.rs`
2. Declare it from the right parent module (`lib.rs` for `src/foo.rs`).
3. Make it compile and add tests.

## The gate that keeps this honest

`scripts/check_no_orphan_sources.sh` (run in CI and from `make check`) fails
when any `.rs` file under `crates/*/src/` is not reachable from a module root,
so new orphans cannot accumulate. If a file is genuinely dead, retire it here
rather than leaving it inside a crate.

Full historical dispositions, including files that were integrated instead of
retired, are recorded in [`ORPHAN_DISPOSITIONS.md`](../ORPHAN_DISPOSITIONS.md).
