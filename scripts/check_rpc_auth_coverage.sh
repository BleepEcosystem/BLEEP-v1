#!/usr/bin/env bash
# Fail when a mutating JSON-RPC route is registered without an authorization
# filter.
#
# The RPC router composes route groups, and each mutating route applies
# `auth_filter_with_permission(...)` individually — a structure where forgetting
# the filter on one new route silently publishes an unauthenticated write
# endpoint. This gate makes that omission a build failure instead of a review
# question.
#
# Routes that are intentionally public are listed in `ALLOWLIST` with the reason.
#
# Run from the repository root: bash scripts/check_rpc_auth_coverage.sh
set -euo pipefail

python3 - <<'PY'
import os
import re
import sys
from pathlib import Path

# Overridable only so `scripts/tests/test_gates.sh` can point the gate at
# fixtures; CI never sets it.
SOURCE = Path(os.environ.get("BLEEP_RPC_SOURCE", "crates/bleep-rpc/src/lib.rs"))

# Mutating routes that are public on purpose. Keep this list short and justified.
ALLOWLIST = {
    "layer3_intent_submit": (
        "submitting a cross-chain intent is a signed user request; the executor "
        "bond, not the API, is what makes it safe to accept (see the crate README)"
    ),
    "faucet_drip": (
        "a faucet exists to hand out test funds to unauthenticated callers; it is "
        "gated by chain ID, disabled while consensus is active, and rate limited "
        "per address and per peer address"
    ),
    "auth_admin_challenge": (
        "issuing a login challenge must work before the caller holds a token"
    ),
    "auth_login": (
        "the login endpoint is how a caller obtains a token; it authenticates by "
        "password or admin signature inside the handler"
    ),
}

ROUTE_START = re.compile(r"^\s*let\s+([a-z0-9_]+)\s*=\s*warp::path!", re.M)
# A new statement at the route-group body's indentation ends the current route.
STATEMENT_END = re.compile(r"\n    (?:let|return|Ok\()")
MUTATING = re.compile(r"\bwarp::(?:post|put|delete|patch)\s*\(")
# NOTE: no trailing `\b` — the real helper is `auth_filter_with_permission`.
AUTHORIZED = re.compile(r"\bauth_filter")


FUNCTION_START = re.compile(r"^fn\s+([a-z0-9_]+)\s*\(", re.M)


def route_blocks(text: str):
    """Yield (name, body, line) for every route definition in the file.

    Two shapes are covered, because the router uses both:

    * `let name = warp::path!(...)` inside a route-group function;
    * `fn name_route(...) -> impl Filter<...> { warp::path!(...) }`.

    A route's body ends at the next route, at the next statement at the
    route-group body's indentation, or at the next function, so a later route's
    `warp::post()` can never make an earlier read-only route look mutating.
    """
    starts = [(match.start(), match.group(1)) for match in ROUTE_START.finditer(text)]
    for index, (position, name) in enumerate(starts):
        limit = starts[index + 1][0] if index + 1 < len(starts) else len(text)
        boundary = STATEMENT_END.search(text, position + 1, limit)
        end = boundary.start() if boundary else limit
        yield name, text[position:end], text.count("\n", 0, position) + 1

    function_starts = [
        (match.start(), match.group(1)) for match in FUNCTION_START.finditer(text)
    ]
    for index, (position, name) in enumerate(function_starts):
        end = (
            function_starts[index + 1][0]
            if index + 1 < len(function_starts)
            else len(text)
        )
        body = text[position:end]
        # Only single-route functions are treated as one route; a function that
        # composes several routes is covered by its `let` statements instead.
        if body.count("warp::path!") != 1:
            continue
        yield name, body, text.count("\n", 0, position) + 1


def main() -> int:
    if not SOURCE.is_file():
        print(f"FATAL: {SOURCE} not found; run from the repository root", file=sys.stderr)
        return 1

    text = SOURCE.read_text(encoding="utf-8")
    violations = []
    checked = 0

    for name, body, line in route_blocks(text):
        if not MUTATING.search(body):
            continue
        checked += 1
        if AUTHORIZED.search(body):
            continue
        if name in ALLOWLIST:
            continue
        violations.append((name, line))

    if violations:
        print("FATAL: mutating RPC routes without an authorization filter:", file=sys.stderr)
        for name, line in violations:
            print(f"  {SOURCE}:{line}  route `{name}` accepts a write without auth_filter", file=sys.stderr)
        print(
            "\nAdd `.and(auth_filter_with_permission(...))` with the narrowest permission that\n"
            "works, or add the route to ALLOWLIST in this script with a written reason.",
            file=sys.stderr,
        )
        return 1

    print(
        f"RPC auth coverage passed: {checked} mutating routes, "
        f"{len(ALLOWLIST)} documented public exception(s)."
    )
    return 0


sys.exit(main())
PY
