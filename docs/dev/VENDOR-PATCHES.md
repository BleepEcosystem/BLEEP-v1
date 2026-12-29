# Vendored-crate shims for a rustc 1.88 toolchain

This repository pins a newer toolchain than `rustc 1.88` (CI runs Rustfmt and
Clippy with `1.98.1`; see `.github/workflows/ci.yml`). When a sandbox only has
`1.88` available, eight crates in the offline vendor bundle fail to compile
because they use language or standard-library features that `1.88` does not
have. This document records the shims applied to the *local vendor copy* so the
patching is reproducible and reviewable.

**These shims are a local-development workaround, not a repository change.** The
vendored sources live outside the git tree (`/tmp/vendx` by default), the
patched copies are not committed, and CI on `1.98.1` remains the authoritative
build. Nothing here weakens a runtime invariant: every edit is either a
syntactic substitution with identical semantics or a hand-rolled equivalent of a
standard-library macro.

Run `scripts/dev/bootstrap-offline-toolchain.sh` to reproduce the toolchain,
vendor restore and shim application end to end.

## Prerequisites the shims assume

* `BINDGEN_EXTRA_CLANG_ARGS="-isystem /usr/lib/gcc/x86_64-linux-gnu/12/include"`
  — the only `stdbool.h` on the image lives under the GCC include directory, and
  bindgen (used by `librocksdb-sys`, `aws-lc-sys`) cannot find it otherwise.
* `LIBCLANG_PATH` pointing at any `libclang.so` (a pip `libclang` wheel works).
* `cmake` on `PATH` (also available from pip).
* Always pass `--offline --ignore-rust-version`: the lockfile declares an MSRV
  above `1.88`, so the version check has to be waived deliberately.

## The eight shims

All paths are relative to the vendor root. After editing any crate, its
`.cargo-checksum.json` `files` map must be rewritten for the changed files, or
Cargo refuses the vendored source.

| # | Crate | File | Feature missing in 1.88 | Shim |
|---|-------|------|-------------------------|------|
| 1 | `wasmtime-internal-core` | `src/runtime/vm/array.rs` | `MaybeUninit::as_mut` on arrays | Replaced with `core::slice::from_raw_parts_mut(result.as_mut_ptr().cast::<MaybeUninit<T>>(), N)` |
| 2 | `wasmtime-internal-core` | same | crate is `no_std` | Use `core::`, never `std::` (a first attempt used `std::` and failed with `E0433`) |
| 3 | `wasmer-vm` | `src/lib.rs` | `cfg_select!` (unstable std macro) used at `probestack/mod.rs:23`, `trap/traphandlers.rs:173/255/444/518/760/777`, `libcalls/eh/mod.rs:7` | Injected a portable `macro_rules! cfg_select` (adapted from `zlib-rs`) before the first item in `lib.rs` |
| 4 | `wasmer-compiler` | `src/lib.rs` | `cfg_select!` | Same macro injection |
| 5 | `wasmer` | `src/lib.rs` | `cfg_select!` in `backend/sys/*` | Same macro injection |
| 6 | `cranelift-codegen` | `src/dominator_tree.rs` | `debug_closure_helpers` / `fmt::from_fn` | `fmt_block` rewritten to return `alloc::string::String` (crate is `no_std`) |
| 7 | `cranelift-codegen` | `src/ir/ranges.rs`, `src/isa/x64/lower/isle.rs`, `src/isa/aarch64/lower/isle.rs` | `slice::array_windows` | `.array_windows()` → `.windows(2)` with indexed access (`w[0]`, `w[1]`) |
| 8 | `wasmer-types` (`module_hash.rs`), `ruint` (`bytes.rs`), `cranelift-isle` (`serialize.rs`), `libwild` (`grouping.rs`, `layout.rs`, `gdb_index.rs`) | — | assorted `1.88` incompatibilities | Const-reverse and iterator substitutions described inline in each file |

### Injecting `cfg_select!` correctly

Insert the macro **before the first `mod`/`use`/`macro_rules!` item**, not after
the leading attributes: an insertion inside a `#![warn(...)]` or `#![doc(...)]`
attribute produces `expected one of '(' , ','` at parse time. Keep a pristine
`lib.rs` copy (for example in `/tmp/fixup`) so a bad injection can be redone
without re-extracting the vendor tarball.

## Verifying the result

```bash
cargo check -p bleep-consensus --offline --ignore-rust-version
cargo test  -p bleep-consensus --lib pbft --offline --ignore-rust-version
cargo check -p bleep-state   --offline --ignore-rust-version   # needs the env above
```

Expected on a successful bootstrap: `bleep-consensus` checks in under a minute
and its `pbft` tests pass; the RocksDB-backed crates take several minutes and
need a few GB of free disk in the target directory (each `librocksdb-sys` build
directory is ~1.7 GB, and stale ones are worth pruning).
