#!/usr/bin/env bash
# Build a working Rust toolchain + dependency tree inside a sandbox that cannot
# reach static.rust-lang.org or crates.io.
#
# What it does
#   1. Installs a stable Rust toolchain from the prebuilt npm packages published
#      by `@rustbin` (registry.npmjs.org is reachable in restricted sandboxes).
#   2. Rebuilds the `cargo vendor` bundle that lives on the `arena/offline-vendor`
#      branch and points `~/.cargo/config.toml` at it.
#   3. Installs `cmake` and `libclang` from PyPI, which is what `librocksdb-sys`
#      needs (there is no apt access), and points bindgen at the GCC builtin
#      headers so `stdbool.h` and friends resolve.
#
# The toolchain that npm carries is Rust 1.88 while the workspace pins 1.98.1, so
# a handful of dependencies have to be shimmed for the older compiler. Those edits
# live only in the extracted vendor directory ($VENDOR_DIR) and never in the repo;
# CI, which runs the pinned toolchain, is still the authority on what actually
# builds. Keep that in mind before trusting a local `cargo check` over CI.
#
# Usage:  scripts/dev/bootstrap-offline-toolchain.sh [--toolchain-only]
set -euo pipefail

RUST_VERSION="${RUST_VERSION:-1.88.0}"
RUST_HOME="${RUST_HOME:-$HOME/rust}"
VENDOR_DIR="${VENDOR_DIR:-/tmp/vendx}"
WORK="${WORK:-/tmp/toolchain-bootstrap}"

echo "== 1/4 rust $RUST_VERSION from @rustbin (npm) =="
mkdir -p "$WORK/npm" "$RUST_HOME"
for crate in rustc rust-std cargo rustfmt clippy; do
  url=$(curl -s "https://registry.npmjs.org/@rustbin%2F${crate}-${RUST_VERSION}-x86_64-unknown-linux-gnu" |
    python3 -c 'import json,sys;d=json.load(sys.stdin);v=d["dist-tags"]["latest"];print(d["versions"][v]["dist"]["tarball"])')
  file="$WORK/npm/${crate}.tgz"
  [ -f "$file" ] || curl -s -o "$file" "$url"
  mkdir -p "$WORK/npm/${crate}" && tar xzf "$file" -C "$WORK/npm/${crate}"
  ( cd "$WORK/npm/${crate}/package" && sh ./install.sh --prefix="$RUST_HOME" --disable-ldconfig >/dev/null )
done
export PATH="$RUST_HOME/bin:$HOME/.local/bin:$PATH"
rustc --version && cargo --version

echo "== 2/4 vendor bundle from arena/offline-vendor =="
if [ ! -d "$VENDOR_DIR" ]; then
  git -C "$(dirname "$0")/../.." fetch origin arena/offline-vendor --depth 1
  mkdir -p "$WORK/ov" && git -C "$(dirname "$0")/../.." archive FETCH_HEAD | tar -x -C "$WORK/ov"
  cat "$WORK/ov"/.vendor-chunks/.vendor-chunk-* > "$WORK/vendor.tar.gz"
  mkdir -p "$VENDOR_DIR" && tar xzf "$WORK/vendor.tar.gz" -C "$VENDOR_DIR"
fi
mkdir -p "$HOME/.cargo"
cat > "$HOME/.cargo/config.toml" <<CFG
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "$VENDOR_DIR"

[net]
offline = true
CFG

echo "== 3/4 vendor shims for rustc $RUST_VERSION =="
if [ -x "$(dirname "$0")/apply-vendor-shims-1.88.py" ]; then
  python3 "$(dirname "$0")/apply-vendor-shims-1.88.py" --vendor "$VENDOR_DIR" || true
  echo "See docs/dev/VENDOR-PATCHES.md: the remaining hand edits must be present"
  echo "in the vendor copy for the wasm/cranelift tree to compile on $RUST_VERSION."
fi

echo "== 4/4 cmake + libclang from PyPI =="
python3 -m pip install --user --break-system-packages --quiet cmake libclang
python3 -m pip install --break-system-packages --target "$WORK/pylibs" --quiet libclang
export LIBCLANG_PATH="$WORK/pylibs/clang/native"
export BINDGEN_EXTRA_CLANG_ARGS="-isystem /usr/lib/gcc/x86_64-linux-gnu/12/include"

cat <<DONE

Toolchain ready. Use it with:

  export PATH="$RUST_HOME/bin:\$HOME/.local/bin:\$PATH"
  export CARGO_TARGET_DIR=/tmp/target
  export LIBCLANG_PATH=$WORK/pylibs/clang/native
  export BINDGEN_EXTRA_CLANG_ARGS="-isystem /usr/lib/gcc/x86_64-linux-gnu/12/include"
  cargo check -p bleep-consensus --offline --ignore-rust-version

Uses of --ignore-rust-version are expected: several dependencies declare an MSRV
newer than the npm toolchain, and $VENDOR_DIR carries the local shims for the
handful of them that genuinely use newer library features.
DONE
