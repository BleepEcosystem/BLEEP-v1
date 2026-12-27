#!/usr/bin/env bash
# Type-check — and, with --test, run — the ledger money path without a registry.
#
# `cargo check` needs the crates.io index. When this checkout has no network and
# no vendor tree, this script still gives you a *real* rustc type-check of the
# two files that own transaction money (`transaction.rs` and `mempool.rs`), by
# compiling them against hand-written stubs of the APIs they touch.
#
# Without --test it proves the files compile: field types, conversions, trait
# bounds, borrow and async shapes, and the u128/u64 boundaries.
#
# With --test it also builds a test binary and runs it. Only plain `#[test]`
# functions execute; `#[tokio::test]` items compile (the stub attribute leaves
# them as ordinary async functions) but do not run, and the stub crypto accepts
# every signature, so signature/behaviour tests must not be trusted here.
#
# Usage:  scripts/offline_typecheck/run.sh [--test] [path-to-rustc]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
here="$repo_root/scripts/offline_typecheck"

run_tests=0
toolchain=""
for arg in "$@"; do
    case "$arg" in
        --test) run_tests=1 ;;
        *) toolchain="$arg" ;;
    esac
done
toolchain="${toolchain:-${RUSTC:-rustc}}"

if ! command -v "$toolchain" >/dev/null 2>&1; then
    echo "error: rustc not found (pass its path as the last argument)" >&2
    exit 127
fi

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT
lib="$workdir/lib"
mkdir -p "$lib"

# 1. Proc-macro stand-ins, then the crate stubs.
"$toolchain" --edition 2021 --crate-type proc-macro --crate-name serde_derive_stub \
    "$here/stub_derive.rs" --out-dir "$lib"
"$toolchain" --edition 2021 --crate-type proc-macro --crate-name tokio_macros_stub \
    "$here/stubs/tokio_macros.rs" --out-dir "$lib"
for stub in "$here"/stubs/*.rs; do
    name="$(basename "$stub" .rs)"
    case "$name" in
        serde)
            "$toolchain" --edition 2021 --crate-type lib --crate-name serde "$stub" \
                --extern serde_derive_stub="$lib/libserde_derive_stub.so" --out-dir "$lib"
            ;;
        tokio)
            "$toolchain" --edition 2021 --crate-type lib --crate-name tokio "$stub" \
                --extern tokio_macros_stub="$lib/libtokio_macros_stub.so" --out-dir "$lib"
            ;;
        tokio_macros) ;;
        *)
            "$toolchain" --edition 2021 --crate-type lib --crate-name "$name" "$stub" --out-dir "$lib"
            ;;
    esac
done

# 2. Copy the real sources next to the harness root and compile them.
cp "$repo_root/crates/bleep-core/src/transaction.rs" "$workdir/transaction.rs"
cp "$repo_root/crates/bleep-core/src/mempool.rs" "$workdir/mempool.rs"
cp "$here/harness_root.rs" "$workdir/lib.rs"

externs=()
for name in bleep_crypto bleep_state chrono serde sha3 hex log bincode parking_lot tokio; do
    externs+=(--extern "$name=$lib/lib$name.rlib")
done

"$toolchain" --edition 2021 --crate-type lib --crate-name bleep_money_typecheck \
    --emit=metadata -o "$workdir/out.rmeta" -L "$lib" "${externs[@]}" "$workdir/lib.rs"
echo "typecheck OK: crates/bleep-core/src/{transaction,mempool}.rs compile against stubs"

if [ "$run_tests" -eq 1 ]; then
    "$toolchain" --edition 2021 --test --crate-name bleep_money_tests \
        -L "$lib" "${externs[@]}" -o "$workdir/money_tests" "$workdir/lib.rs"
    "$workdir/money_tests"
fi
