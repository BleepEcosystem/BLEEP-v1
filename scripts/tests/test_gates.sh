#!/usr/bin/env bash
# Self-tests for the repository gates in `scripts/`.
#
# A grep-based gate is only worth its runtime if it actually fires. These cases
# pin both directions: every fixture under `cases/<gate>/bad/` must fail the
# gate, and every fixture under `cases/<gate>/good/` must pass it. Run from the
# repository root:
#
#   bash scripts/tests/test_gates.sh
set -uo pipefail

cd "$(dirname "$0")/../.." || exit 1
failures=0

pass() { printf '  ok   %s\n' "$1"; }
fail() { printf '  FAIL %s\n' "$1"; failures=$((failures + 1)); }

echo "check_no_stub_verifiers.sh"

for case in scripts/tests/cases/no_stub/bad/*.rs; do
	name=$(basename "$case" .rs)
	if BLEEP_STUB_SCAN_ROOT="$(dirname "$case")" bash scripts/check_no_stub_verifiers.sh >/dev/null 2>&1; then
		fail "stub gate accepted a bad fixture: $name"
	else
		pass "stub gate rejects $name"
	fi
done

for case in scripts/tests/cases/no_stub/good/*.rs; do
	name=$(basename "$case" .rs)
	if BLEEP_STUB_SCAN_ROOT="$(dirname "$case")" bash scripts/check_no_stub_verifiers.sh >/dev/null 2>&1; then
		pass "stub gate accepts $name"
	else
		fail "stub gate rejected a good fixture: $name"
	fi
done

echo "check_rpc_auth_coverage.sh"

for case in scripts/tests/cases/rpc_auth/bad/*.rs; do
	name=$(basename "$case" .rs)
	if BLEEP_RPC_SOURCE="$case" bash scripts/check_rpc_auth_coverage.sh >/dev/null 2>&1; then
		fail "rpc auth gate accepted a bad fixture: $name"
	else
		pass "rpc auth gate rejects $name"
	fi
done

for case in scripts/tests/cases/rpc_auth/good/*.rs; do
	name=$(basename "$case" .rs)
	if BLEEP_RPC_SOURCE="$case" bash scripts/check_rpc_auth_coverage.sh >/dev/null 2>&1; then
		pass "rpc auth gate accepts $name"
	else
		fail "rpc auth gate rejected a good fixture: $name"
	fi
done

echo "check_no_orphan_sources.sh"
# The orphan gate walks `crates/`, so the fixtures live in a throwaway tree that
# mirrors a crate layout: lib.rs declaring one module, plus an undeclared file.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/crates/fixture/src/nested"

cat >"$tmp/crates/fixture/Cargo.toml" <<'EOF'
[package]
name = "fixture"
version = "0.0.0"
edition = "2021"
EOF

cat >"$tmp/crates/fixture/src/lib.rs" <<'EOF'
pub mod declared;

pub mod inline_block {
    pub mod child;
}
EOF

echo 'pub fn live() {}' >"$tmp/crates/fixture/src/declared.rs"
mkdir -p "$tmp/crates/fixture/src/inline_block"
echo 'pub fn live() {}' >"$tmp/crates/fixture/src/inline_block/child.rs"

if (cd "$tmp" && bash "$OLDPWD/scripts/check_no_orphan_sources.sh" >/dev/null 2>&1); then
	pass "orphan gate accepts a fully declared crate"
else
	fail "orphan gate rejected a fully declared crate"
fi

echo 'pub fn dead() {}' >"$tmp/crates/fixture/src/nested/orphan.rs"
if (cd "$tmp" && bash "$OLDPWD/scripts/check_no_orphan_sources.sh" >/dev/null 2>&1); then
	fail "orphan gate accepted src/nested/orphan.rs"
else
	pass "orphan gate rejects an undeclared file"
fi

rm -f "$tmp/crates/fixture/src/nested/orphan.rs"
echo 'pub fn dead() {}' >"$tmp/crates/fixture/src/nested.rs"
if (cd "$tmp" && bash "$OLDPWD/scripts/check_no_orphan_sources.sh" >/dev/null 2>&1); then
	fail "orphan gate accepted an undeclared module file"
else
	pass "orphan gate rejects an undeclared module file"
fi

echo "devnet localnet dry run"

# `up --dry-run` on a fresh directory still runs the teardown path (`cmd_down`),
# which is where an unset counter under `set -u` aborted the script before it
# started anything. The stub binaries are never executed: a dry run starts
# nothing, and resolve_binaries only checks that they exist.
dry=$(mktemp -d)
printf '#!/bin/sh\nexit 0\n' >"$dry/bleep"
cp "$dry/bleep" "$dry/bleep-validator-keygen"
chmod +x "$dry/bleep" "$dry/bleep-validator-keygen"
if scripts/devnet/localnet.sh up --validators 4 --dry-run --binary "$dry/bleep" --base-dir "$dry/net" >"$dry/out.txt" 2>&1; then
	pass "up --dry-run completes on a fresh directory"
else
	fail "up --dry-run aborted: $(tail -n 1 "$dry/out.txt")"
fi
rm -rf "$dry"

echo "devnet chaos scenario"

if python3 scripts/tests/test_devnet_chaos.py >/dev/null 2>&1; then
	pass "chaos scenario accepts a re-syncing restart and rejects stale, forked or stalled networks"
else
	fail "chaos scenario self-test"
fi

if [ "$failures" -ne 0 ]; then
	printf '\n%d gate self-test(s) failed\n' "$failures" >&2
	exit 1
fi

printf '\nAll gate self-tests passed\n'
