#!/usr/bin/env bash
# Reject proof-verification stubs, placeholder keys, and "verified" answers that
# are produced without checking anything.
#
# This gate is deliberately blunt: it fails the build on shapes that have no
# legitimate use in consensus, cryptography, or bridge code. When adding a rule,
# make sure it cannot match a real implementation (see the negative tests in
# `scripts/tests/check_no_stub_verifiers_cases/`).
set -euo pipefail

python3 - <<'PY'
from pathlib import Path
import os
import re
import sys

# Scan root. Overridable only so `scripts/tests/test_gates.sh` can point the
# rules at fixture files; CI never sets it.
SCAN_ROOT = Path(os.environ.get("BLEEP_STUB_SCAN_ROOT", "crates"))

# Functions whose name implies verification but whose body cannot fail.
VERIFIER_NAME = r"(?:verify|validate|check|is_valid|attest)[A-Za-z0-9_]*"

checks = {
    "unconditional-true proof verifier": re.compile(
        r"\bfn\s+" + VERIFIER_NAME + r"\s*\([^{}]*?\)[^{}]*"
        r"\{\s*(?:return\s+)?(?:Ok\s*\(\s*true\s*\)|true)\s*;?\s*\}",
        re.DOTALL,
    ),
    # A body made only of log statements and a final `true`: nothing was checked.
    # Deliberately anchored so a body containing `if`, `return`, `match` or `?`
    # (i.e. an actual check) cannot match.
    "verifier body that only logs and returns true": re.compile(
        r"\bfn\s+" + VERIFIER_NAME + r"\s*\([^{}]*?\)[^{}]*\{\s*"
        r"(?:(?:log|tracing|info|debug|warn)!\([^;]*\);\s*)+\)?"
        r"(?:Ok\s*\(\s*true\s*\)|true)\s*;?\s*\}",
        re.DOTALL,
    ),
    "placeholder ZKP key material": re.compile(
        r"dummy_proving_key|dummy_verifying_key"
    ),
    "placeholder ZKP constructor": re.compile(r"BLEEPZKPModule::new\s*\("),
    "placeholder ZKP key saver": re.compile(r"\bfn\s+save_keys\b"),
    "AI-local ZKP stub": re.compile(r"pub\s+struct\s+BLEEPZKPModule\s*;"),
    "state zk_snarks stub": re.compile(r"\bpub\s+mod\s+zk_snarks\b"),
    "metadata-only batch verifier": re.compile(r"\bfn\s+verify_batch_proof\b"),
    "false batch-verification success log": re.compile(r"Batch STARK proof verified"),
    "sleep-as-proof": re.compile(
        r"std::thread::sleep\s*\([^)]*\)\s*;\s*(?:Ok\s*\(\s*true\s*\)|true)"
    ),
    "hard-coded verification result": re.compile(
        r"\blet\s+(?:is_)?valid\s*(?::\s*bool\s*)?=\s*true\s*;"
        r"(?:[^;}]*;){0,3}\s*return\s+(?:Ok\s*\(\s*)?(?:is_)?valid\s*\)?"
    ),
    "attestation accepted without a signature check": re.compile(
        r"//\s*(?:TODO|FIXME|XXX)[^\n]*\b(?:skip|skipping|bypass)[^\n]*\b"
        r"(?:verif|signature|proof)",
        re.IGNORECASE,
    ),
}

failed = False
for source in SCAN_ROOT.rglob("*.rs"):
    text = source.read_text(encoding="utf-8")
    for description, pattern in checks.items():
        match = pattern.search(text)
        if match:
            line = text.count("\n", 0, match.start()) + 1
            print(f"FATAL: {description} found in {source}:{line}", file=sys.stderr)
            failed = True

if failed:
    print(
        "\nThese shapes answer 'verified' without checking anything. Implement the\n"
        "check, or fail closed with a typed error — never return success.",
        file=sys.stderr,
    )
    sys.exit(1)

print("Stub verifier check passed: no verification stubs or placeholder keys.")
PY
