#!/usr/bin/env python3
"""Write a finality report for a running BLEEP localnet.

The report is the artefact a capability row can cite instead of a paragraph:
it records what each validator reported, over a short sampling window, plus
the consensus events visible in its log.

Collected per validator:

* height at the start and at the end of the sampling window, and the observed
  block rate;
* peer count and tip age from `/rpc/health`;
* the block hash at the common height, so agreement is a fact rather than an
  impression;
* from the log: committed blocks (`COMMITTED and finalized`), view changes,
  and the two stranded-validator signatures that must not appear.

Exit codes: 0 the report was written, 1 the network is not usable (no
agreement, no progress), 2 bad invocation.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

TIMEOUT_SECS = 3.0

LOG_MARKERS = {
    "committed_blocks": "COMMITTED and finalized",
    "prepared_blocks": "reached PREPARED state",
    "view_changes": "view change",
    "prepare_lock_conflicts": "certificate conflicts with the local prepare lock",
    "unknown_block_votes": "unknown block at height",
    "session_repairs": "session repaired",
    "failed_sessions": "session repair failed",
}


def fetch(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=TIMEOUT_SECS) as response:  # noqa: S310 - loopback only
        return json.loads(response.read().decode("utf-8", errors="replace"))


def health(rpc_base: int, index: int) -> dict | None:
    try:
        return fetch(f"http://127.0.0.1:{rpc_base + index - 1}/rpc/health")
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None


def block_hash(rpc_base: int, index: int, height: int) -> str | None:
    try:
        block = fetch(f"http://127.0.0.1:{rpc_base + index - 1}/rpc/block/{height}")
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None
    value = str(block.get("hash", "")).strip()
    if not value or value == str(height):
        return None
    return value


def scan_log(path: Path) -> dict[str, int]:
    if not path.is_file():
        return {marker: 0 for marker in LOG_MARKERS}
    text = path.read_text(errors="replace")
    return {name: text.count(fragment) for name, fragment in LOG_MARKERS.items()}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-dir", required=True, help="localnet run directory")
    parser.add_argument("--validators", type=int, required=True, help="validator count")
    parser.add_argument("--rpc-base", type=int, required=True, help="first RPC port")
    parser.add_argument("--out", required=True, help="where to write the JSON report")
    parser.add_argument(
        "--sample-secs",
        type=float,
        default=10.0,
        help="sampling window used to measure block rate (default 10s)",
    )
    args = parser.parse_args(argv)

    validators = list(range(1, args.validators + 1))
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

    first: dict[int, dict] = {}
    for index in validators:
        state = health(args.rpc_base, index)
        if state is not None:
            first[index] = state
    if len(first) != len(validators):
        missing = sorted(set(validators) - set(first))
        print(f"FAIL  validators not answering /rpc/health: {missing}", file=sys.stderr)
        return 1

    start_heights = {index: int(state.get("height", 0)) for index, state in first.items()}
    time.sleep(args.sample_secs)
    end_heights: dict[int, int] = {}
    end_states: dict[int, dict] = {}
    for index in validators:
        state = health(args.rpc_base, index)
        if state is not None:
            end_states[index] = state
            end_heights[index] = int(state.get("height", 0))

    report: dict[str, object] = {
        "generated_at": started_at,
        "base_dir": args.base_dir,
        "validators": args.validators,
        "sample_secs": args.sample_secs,
        "start_heights": start_heights,
        "end_heights": end_heights,
        "nodes": {},
        "problems": [],
    }
    problems: list[str] = report["problems"]  # type: ignore[assignment]

    nodes: dict[str, object] = report["nodes"]  # type: ignore[assignment]
    for index in validators:
        log_name = f"node-{index}"
        log_path = Path(args.base_dir) / log_name / "bleep.log"
        state = end_states.get(index, {})
        gained = end_heights.get(index, 0) - start_heights.get(index, 0)
        nodes[log_name] = {
            "height": end_heights.get(index),
            "heights_gained": gained,
            "blocks_per_sec": round(gained / args.sample_secs, 3) if args.sample_secs else None,
            "peers": state.get("peers"),
            "tip_age_secs": state.get("tip_age_secs"),
            "status": state.get("status"),
            "log": scan_log(log_path),
        }

    # Agreement at the common height.
    agreed_height = min(end_heights.values()) if len(end_heights) == len(validators) else 0
    report["agreed_height"] = agreed_height
    if agreed_height >= 1:
        hashes = {index: block_hash(args.rpc_base, index, agreed_height) for index in validators}
        distinct = {value for value in hashes.values() if value}
        report["agreement"] = {
            "height": agreed_height,
            "hashes": {f"node-{index}": value for index, value in hashes.items()},
            "distinct": len(distinct),
        }
        if len(distinct) != 1:
            problems.append(f"validators disagree at height {agreed_height}")
    else:
        problems.append("no common height: not every validator was reachable")

    for index, values in end_heights.items():
        if values - start_heights.get(index, 0) <= 0:
            problems.append(f"node-{index} produced no blocks in the {args.sample_secs:.0f}s window")
    stalled = [index for index, state in end_states.items() if int(state.get("peers", 0)) < args.validators - 1]
    if stalled:
        problems.append(f"validators with an incomplete peer mesh: {stalled}")

    conflicts = sum(
        int(node["log"]["prepare_lock_conflicts"])  # type: ignore[index]
        for node in nodes.values()  # type: ignore[union-attr]
    )
    unknown = sum(
        int(node["log"]["unknown_block_votes"])  # type: ignore[index]
        for node in nodes.values()  # type: ignore[union-attr]
    )
    if conflicts:
        problems.append(f"{conflicts} prepare-lock conflict(s) logged")
    if unknown:
        problems.append(f"{unknown} vote(s) for an unknown block logged")

    report["passed"] = not problems
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    print(f"{'NODE':<8}{'HEIGHT':<9}{'GAINED':<8}{'B/S':<7}{'PEERS':<7}{'TIP_AGE':<9}{'COMMITS':<9}{'VIEWCHG':<9}STATUS")
    for log_name, node in nodes.items():  # type: ignore[union-attr]
        print(
            f"{log_name:<8}{str(node['height']):<9}{str(node['heights_gained']):<8}"
            f"{str(node['blocks_per_sec']):<7}{str(node['peers']):<7}{str(node['tip_age_secs']):<9}"
            f"{node['log']['committed_blocks']:<9}{node['log']['view_changes']:<9}{node['status']}"
        )
    agreement = report.get("agreement") or {}
    if agreement:
        rendered = str(next(iter(agreement["hashes"].values()), ""))[:24]
        print(f"\nheight {agreement['height']} hash on every validator: {rendered}")
    print(f"report written to {out}")

    if problems:
        for problem in problems:
            print(f"FAIL  {problem}", file=sys.stderr)
        print(f"\nfinality report FAILED ({len(problems)} problem(s))", file=sys.stderr)
        return 1

    print("\nfinality report passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
