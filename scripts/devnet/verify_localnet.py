#!/usr/bin/env python3
"""Assert that a BLEEP local multi-validator network is actually working.

This is the evidence step for the localnet: liveness, peer-mesh formation, block
production, and — the important one — agreement across independent validator
processes on the hash of the same block height. A network that is merely
"healthy" per node is not a network; a network where every node reports the same
hash for the same height is.

Exit codes: 0 all checks passed, 1 a check failed, 2 bad invocation.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

TIMEOUT_SECS = 3.0


def fetch(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=TIMEOUT_SECS) as response:  # noqa: S310 - loopback only
        payload = response.read().decode("utf-8", errors="replace")
    return json.loads(payload)


def rpc(port: int, path: str) -> dict:
    return fetch(f"http://127.0.0.1:{port}/{path.lstrip('/')}")


def wait_until_ready(args: argparse.Namespace) -> dict[int, dict]:
    """Poll until every node produces blocks and sees the rest of the mesh.

    A snapshot taken the instant `up` returns is not evidence: the RPC answers
    before the P2P mesh forms and the first block is committed, so on a slow or
    freshly-booted host every count is still zero. Poll first, then assert, so a
    failure means the network stayed broken rather than that it needed a second.
    """
    deadline = time.monotonic() + max(args.wait, 0.0)
    health: dict[int, dict] = {}
    while True:
        health = {}
        for index in range(1, args.validators + 1):
            try:
                health[index] = rpc(args.rpc_base + index - 1, "rpc/health")
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
                continue
        ready = len(health) == args.validators and all(
            int(state.get("height", 0)) >= max(args.min_height, 1)
            and int(state.get("peers", 0)) >= args.validators - 1
            for state in health.values()
        )
        if ready or time.monotonic() >= deadline:
            return health
        time.sleep(2.0)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-dir", required=True, help="localnet run directory")
    parser.add_argument("--validators", type=int, required=True, help="expected validator count")
    parser.add_argument("--rpc-base", type=int, required=True, help="first RPC port")
    parser.add_argument(
        "--min-height",
        type=int,
        default=2,
        help="blocks that must exist beyond genesis before agreement is checked (default 2)",
    )
    parser.add_argument(
        "--allow-partial-mesh",
        action="store_true",
        help="warn instead of failing when a node has fewer than N-1 peers",
    )
    parser.add_argument(
        "--wait",
        type=float,
        default=120.0,
        help="seconds to wait for block production and the peer mesh before asserting (default 120)",
    )
    args = parser.parse_args(argv)

    health = wait_until_ready(args)
    failures: list[str] = []
    warnings: list[str] = []
    missing = [index for index in range(1, args.validators + 1) if index not in health]
    if missing:
        for index in missing:
            failures.append(f"node-{index} (rpc {args.rpc_base + index - 1}) is unreachable")
        for failure in failures:
            print(f"FAIL  {failure}", file=sys.stderr)
        return 1

    # 1. Block production: every node must be past genesis.
    heights = {index: int(state.get("height", 0)) for index, state in health.items()}
    for index, height in heights.items():
        if height < args.min_height:
            failures.append(
                f"node-{index} height {height} is below the required {args.min_height}: "
                "blocks are not being produced"
            )

    # 2. Peer mesh: each node must see the others.
    for index, state in health.items():
        peers = int(state.get("peers", 0))
        if peers < args.validators - 1:
            message = f"node-{index} sees {peers} peer(s), expected at least {args.validators - 1}"
            (warnings if args.allow_partial_mesh else failures).append(message)

    # 3. Agreement: the same height must have the same hash on every node.
    agreed_height = min(heights.values()) if heights else 0
    hashes: dict[int, str] = {}
    if not failures and agreed_height >= 1:
        for index in range(1, args.validators + 1):
            port = args.rpc_base + index - 1
            try:
                block = rpc(port, f"rpc/block/{agreed_height}")
            except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as error:
                failures.append(f"node-{index} could not serve block {agreed_height}: {error}")
                continue
            block_hash = str(block.get("hash", "")).strip()
            if not block_hash:
                failures.append(f"node-{index} returned an empty hash for block {agreed_height}")
                continue
            # Guard against an endpoint that echoes the path segment back instead of
            # resolving it: builds before the lookup fix returned the height as the hash.
            if block_hash == str(agreed_height):
                failures.append(
                    f"node-{index} returned the requested height as the block hash "
                    f"({block_hash!r}) — /rpc/block/{{id}} did not resolve the block"
                )
                continue
            hashes[index] = block_hash

    if hashes:
        distinct = set(hashes.values())
        if len(distinct) > 1:
            rendered = ", ".join(f"node-{index}={value[:16]}" for index, value in sorted(hashes.items()))
            failures.append(f"nodes disagree on block {agreed_height}: {rendered}")

    print(f"{'NODE':<8}{'HEIGHT':<9}{'PEERS':<7}{'TIP_AGE':<9}{'STATUS':<10}BLOCK_HASH")
    for index in range(1, args.validators + 1):
        state = health[index]
        block_hash = hashes.get(index, "-")
        print(
            f"node-{index:<3}{heights.get(index, '-'):<9}{state.get('peers', '-'):<7}"
            f"{state.get('tip_age_secs', '-'):<9}{state.get('status', '-'):<10}{block_hash[:24]}"
        )

    for warning in warnings:
        print(f"WARN  {warning}", file=sys.stderr)
    for failure in failures:
        print(f"FAIL  {failure}", file=sys.stderr)

    if failures:
        print(f"\nverification FAILED ({len(failures)} problem(s))", file=sys.stderr)
        return 1

    print(
        f"\nverified: {args.validators} validators, height >= {agreed_height}, "
        f"identical block hash at height {agreed_height}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
