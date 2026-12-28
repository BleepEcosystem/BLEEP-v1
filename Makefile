# Developer entry points. Everything CI enforces is reachable from here, so a
# green `make check && make test` locally means the same thing it means in CI.
#
# Parallelism: cargo defaults to the number of logical cores. CI pins
# `CARGO_BUILD_JOBS=1` because the runners have limited RAM for linking
# RocksDB-heavy binaries; locally you want the default. Override with e.g.
#   make test CARGO_JOBS=2
CARGO_JOBS ?=
CARGO_JOBS_ARG = $(if $(CARGO_JOBS),--jobs $(CARGO_JOBS),)

# Crate to scope `make test-crate` / `make check-crate` to.
CRATE ?= bleep-core

.PHONY: all build test test-crate test-nextest clean fmt fmt-fix clippy check \
        check-crate gates docs lint-bash localnet localnet-down typecheck-offline help chaos-baseline \
        chaos-complete benchmark-host benchmark

# Default target
all: check test

chaos-baseline:
	bash tools/chaos/run.sh fast

chaos-complete:
	bash tools/chaos/run.sh complete

benchmark-host:
	bash tools/bench/collect-host-info.sh benchmark-results/host-info.txt

benchmark:
	bash tools/bench/benchmark.sh

# Build the project
build:
	cargo build --release --locked

# Run the whole workspace suite. Tests run in parallel; the suite needs deep
# stacks for nested warp/auth/crypto frames, hence RUST_MIN_STACK.
test:
	RUST_MIN_STACK=$${RUST_MIN_STACK:-67108864} \
		cargo test --locked --workspace --all-features --no-fail-fast $(CARGO_JOBS_ARG)

# Scope the suite to one crate: make test-crate CRATE=bleep-state
test-crate:
	RUST_MIN_STACK=$${RUST_MIN_STACK:-67108864} \
		cargo test --locked -p $(CRATE) --all-features $(CARGO_JOBS_ARG)

# Faster runner when installed (cargo install cargo-nextest). Falls back with a
# clear message instead of a cryptic "no such subcommand".
test-nextest:
	@command -v cargo-nextest >/dev/null 2>&1 || { \
		echo "cargo-nextest not installed: cargo install cargo-nextest --locked"; exit 1; }
	RUST_MIN_STACK=$${RUST_MIN_STACK:-67108864} cargo nextest run --locked --workspace --all-features

clean:
	cargo clean

fmt:
	cargo fmt --all --check

fmt-fix:
	cargo fmt --all

clippy:
	cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

# Repository gates that do not need a full build (seconds, not minutes).
gates:
	bash scripts/check_no_stub_verifiers.sh
	bash scripts/check_no_orphan_sources.sh
	bash scripts/check_rpc_auth_coverage.sh
	bash scripts/tests/test_gates.sh
	python3 tools/docs/check_docs.py

docs:
	python3 tools/docs/check_docs.py

# Fallback for machines with no registry access: a real rustc type-check of the
# transaction money path against stubs. See scripts/offline_typecheck/README.md.
typecheck-offline:
	bash scripts/offline_typecheck/run.sh --test

# Bring up a real N-validator network on loopback, assert agreement, tear down.
# Needs release binaries: `cargo build --release --bin bleep --bin bleep-validator-keygen`.
localnet:
	@test -x target/release/bleep -a -x target/release/bleep-validator-keygen || \
		{ echo "build first: cargo build --release --bin bleep --bin bleep-validator-keygen" >&2; exit 1; }
	scripts/devnet/localnet.sh up --validators $${VALIDATORS:-4} --fresh
	scripts/devnet/localnet.sh verify
	-scripts/devnet/localnet.sh down

# Stop and delete a local network started by `make localnet`.
localnet-down:
	scripts/devnet/localnet.sh down

lint-bash:
	@for script in scripts/*.sh scripts/**/*.sh tools/**/*.sh; do \
		[ -f "$$script" ] || continue; \
		bash -n "$$script" || { echo "syntax error in $$script" >&2; exit 1; }; \
	done
	@echo "shell scripts parse cleanly"

# Fast pre-commit style check: formatting, lints, repo gates, type check.
check: gates
	cargo check --locked --workspace --all-targets --all-features

# Type-check a single crate while iterating: make check-crate CRATE=bleep-p2p
check-crate:
	cargo check --locked -p $(CRATE) --all-targets --all-features

# What CI runs. Mirrors .github/workflows/ci.yml; keep the two in sync.
ci: fmt clippy check test

help:
	@echo "Available targets:"
	@echo "  build        - Build the workspace in release mode"
	@echo "  test         - Run the workspace test suite"
	@echo "  test-crate   - Run one crate's tests (CRATE=bleep-core)"
	@echo "  test-nextest - Run the suite with cargo-nextest, if installed"
	@echo "  check        - Repo gates + cargo check --all-targets --all-features"
	@echo "  check-crate  - Type-check one crate (CRATE=bleep-p2p)"
	@echo "  gates        - Stub-verifier, orphan-source and docs gates only"
	@echo "  typecheck-offline - Type-check + unit-test transaction money, no registry needed"
	@echo "  localnet     - Multi-validator loopback network: up, verify, down"
	@echo "  localnet-down- Stop and delete a network started by 'make localnet'"
	@echo "  fmt/fmt-fix  - Check / apply rustfmt"
	@echo "  clippy       - Lints with -D warnings for the whole workspace"
	@echo "  clean        - Remove build artifacts"
	@echo "  ci           - fmt + clippy + check + test (what CI runs)"
	@echo "  help         - Show this help message"
