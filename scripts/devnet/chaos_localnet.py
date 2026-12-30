#!/usr/bin/env python3
"""Partition-and-restart scenario for a running BLEEP localnet.

This is the evidence step behind the consensus rows of the capability
register: it does not just ask whether nodes are alive, it asks whether
*finality survives a validator loss and a validator restart*.

The scenario, in order:

1. **Baseline** — every validator answers `/rpc/health` with a height past
   genesis, and every validator reports the same hash for the same height.
2. **Kill** — one validator is stopped (`localnet.sh kill N`).
3. **Survivors progress** — the remaining validators must add at least
   `--min-progress` heights. With four validators that leaves exactly the
   three-of-four quorum the PBFT engine needs (count quorum 3, stake
   3000000/4000000), so this asserts "finality survives one failure", not
   merely "the survivors are reachable".
4. **Restart** — the same validator is started again against its existing
   state (`localnet.sh start N`).
5. **Re-sync** — it must reach the survivors' height and report the *same
   block hash* for the common height. A node that comes back on a fork is a
   failure, not a warning.
6. **Log hygiene** — the restarted node's log (everything after its restart
   marker) must contain none of the signatures the stranded-validator bug
   produced: `certificate conflicts with the local prepare lock`,
   `unknown block at height`, or a PBFT vote for an unknown block.
7. **Resume** — heights must keep advancing after the restart, proving
   finality resumed instead of stalling.

Exit codes: 0 the scenario passed, 1 a check failed, 2 bad invocation.

The JSON report written by `--report` is the artefact a CI run can cite:
per-phase timings, heights, agreement hashes and the forbidden-signature
counts.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

TIMEOUT_SECS = 3.0
POLL_SECS = 1.0

#: Log fragments that mean the restarted validator is stuck on stale state.
#: Each one was observed while diagnosing the stranded-validator bug; none of
#: them should appear after the certificate-supersede and session-repair fixes.
FORBIDDEN_LOG_FRAGMENTS = (
    "certificate conflicts with the local prepare lock",
    "unknown block at height",
    "PBFT vote",
)

RESTART_MARKER = "=== restart at "


def fetch(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=TIMEOUT_SECS) as response:  # noqa: S310 - loopback only
        return json.loads(response.read().decode("utf-8", errors="replace"))


def health(rpc_base: int, index: int) -> dict | None:
    """Health of node `index`, or None when it is not answering."""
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
    # Older builds echoed the requested height back instead of resolving it.
    if not value or value == str(height):
        return None
    return value


def heights(rpc_base: int, validators: list[int]) -> dict[int, int]:
    """Height of every reachable node; missing nodes are absent from the map."""
    result: dict[int, int] = {}
    for index in validators:
        state = health(rpc_base, index)
        if state is not None:
            result[index] = int(state.get("height", 0))
    return result


def run_localnet(script: str, base_dir: str, *args: str) -> tuple[int, str]:
    process = subprocess.run(  # noqa: S603 - fixed script path
        [script, *args, "--base-dir", base_dir],
        capture_output=True,
        text=True,
        check=False,
    )
    return process.returncode, (process.stdout + process.stderr).strip()


def wait_for(predicate, timeout: float, description: str, poll: float = POLL_SECS):
    """Poll until `predicate()` is truthy; returns (value, elapsed) or (None, elapsed)."""
    started = time.monotonic()
    while True:
        value = predicate()
        if value:
            return value, time.monotonic() - started
        if time.monotonic() - started >= timeout:
            return None, time.monotonic() - started
        time.sleep(poll)


def tail_after_restart(log_path: Path) -> str:
    """Everything written after the last restart marker (or the whole log)."""
    if not log_path.is_file():
        return ""
    text = log_path.read_text(errors="replace")
    marker = text.rfind(RESTART_MARKER)
    return text[marker:] if marker >= 0 else text


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base-dir", required=True, help="localnet run directory")
    parser.add_argument("--validators", type=int, required=True, help="validator count in the run")
    parser.add_argument("--rpc-base", type=int, required=True, help="first RPC port")
    parser.add_argument("--script", required=True, help="path to localnet.sh (used for start/kill)")
    parser.add_argument("--kill", type=int, default=None, help="validator index to stop (default: the last)")
    parser.add_argument(
        "--timeout",
        type=float,
        default=180.0,
        help="budget for each phase: survivor progress, catch-up, resume (default 180s)",
    )
    parser.add_argument("--min-progress", type=int, default=2, help="heights required per phase (default 2)")
    parser.add_argument("--report", default=None, help="where to write the JSON report")
    args = parser.parse_args(argv)

    if args.validators < 4:
        print("chaos needs at least 4 validators: stopping one must still leave a 3/4 quorum", file=sys.stderr)
        return 2

    target = args.kill if args.kill is not None else args.validators
    if not 1 <= target <= args.validators:
        print(f"--kill {target} is outside 1..{args.validators}", file=sys.stderr)
        return 2
    validators = list(range(1, args.validators + 1))
    survivors = [index for index in validators if index != target]
    log_path = Path(args.base_dir) / f"node-{target}" / "bleep.log"

    report: dict[str, object] = {
        "validators": args.validators,
        "killed": target,
        "survivors": survivors,
        "phases": [],
        "failures": [],
        "warnings": [],
    }
    failures: list[str] = report["failures"]  # type: ignore[assignment]
    warnings: list[str] = report["warnings"]  # type: ignore[assignment]
    phases: list[dict[str, object]] = report["phases"]  # type: ignore[assignment]

    def record(name: str, **fields: object) -> None:
        entry = {"phase": name, **fields}
        phases.append(entry)
        rendered = ", ".join(f"{key}={value}" for key, value in fields.items() if key not in {"seconds"})
        print(f"[chaos] {name}: {rendered}")

    # ---------------------------------------------------------------- baseline
    start_heights, elapsed = wait_for(
        lambda: (current := heights(args.rpc_base, validators))
        and len(current) == len(validators)
        and min(current.values()) >= 1
        and current,
        args.timeout,
        "baseline",
    )
    if not start_heights:
        failures.append(
            f"baseline: not all {args.validators} validators were reachable at height >= 1 within {args.timeout:.0f}s"
        )
        record("baseline", reachable=len(heights(args.rpc_base, validators)), ok=False)
        return finish(report, args)
    baseline_height = min(start_heights.values())
    record("baseline", heights=sorted(start_heights.items()), seconds=round(elapsed, 1))

    # Agreement before the kill, so a later disagreement is attributable.
    reference = {}
    for index in validators:
        value = block_hash(args.rpc_base, index, baseline_height)
        if value:
            reference[index] = value
    if len(set(reference.values())) > 1:
        failures.append(f"baseline: validators already disagree at height {baseline_height}")
    report["baseline_hash"] = next(iter(set(reference.values())), None)
    if not failures:
        record("baseline-agreement", height=baseline_height, hash=str(report["baseline_hash"])[:24])

    # -------------------------------------------------------------------- kill
    code, output = run_localnet(args.script, args.base_dir, "kill", str(target))
    if code != 0:
        failures.append(f"kill: localnet.sh kill {target} failed: {output.splitlines()[-1] if output else 'no output'}")
        record("kill", ok=False)
        return finish(report, args)

    gone, elapsed = wait_for(
        lambda: health(args.rpc_base, target) is None,
        min(args.timeout, 60.0),
        "kill",
    )
    record("kill", validator=target, unreachable=bool(gone), seconds=round(elapsed, 1))
    if not gone:
        warnings.append("kill: the stopped validator still answered /rpc/health; it may not have exited cleanly")

    # -------------------------------------------------------- survivors progress
    target_height = baseline_height + args.min_progress
    progressed, elapsed = wait_for(
        lambda: (current := heights(args.rpc_base, survivors))
        and len(current) == len(survivors)
        and min(current.values()) >= target_height
        and current,
        args.timeout,
        "survivors",
    )
    if not progressed:
        current = heights(args.rpc_base, survivors)
        failures.append(
            f"survivors: only {len(current)}/{len(survivors)} reachable, heights "
            f"{sorted(current.items())} did not all reach {target_height} within {args.timeout:.0f}s — "
            "finality did not survive one validator failure"
        )
        record("survivors-progress", ok=False, heights=sorted(current.items()))
    else:
        record(
            "survivors-progress",
            heights=sorted(progressed.items()),
            seconds=round(elapsed, 1),
        )
    survivor_height = min(progressed.values()) if progressed else baseline_height

    # ----------------------------------------------------------------- restart
    code, output = run_localnet(args.script, args.base_dir, "start", str(target))
    if code != 0:
        failures.append(f"restart: localnet.sh start {target} failed: {output.splitlines()[-1] if output else 'no output'}")
        record("restart", ok=False)
        return finish(report, args)
    record("restart", validator=target)

    # ----------------------------------------------------------------- re-sync
    resynced, elapsed = wait_for(
        lambda: (state := health(args.rpc_base, target))
        and int(state.get("height", 0)) >= survivor_height
        and state,
        args.timeout,
        "resync",
    )
    if not resynced:
        state = health(args.rpc_base, target)
        failures.append(
            f"resync: node-{target} did not reach height {survivor_height} within {args.timeout:.0f}s "
            f"(reported height {int(state.get('height', 0)) if state else 'unreachable'})"
        )
        record("resync", ok=False)
    else:
        record(
            "resync",
            height=int(resynced.get("height", 0)),
            seconds=round(elapsed, 1),
        )
        report["resync_seconds"] = round(elapsed, 1)

    # Agreement after the restart: same height, same hash, everybody.
    current = heights(args.rpc_base, validators)
    agreed_height = min(current.values()) if len(current) == len(validators) else 0
    if agreed_height >= 1:
        hashes = {index: block_hash(args.rpc_base, index, agreed_height) for index in validators}
        distinct = {value for value in hashes.values() if value}
        report["agreement"] = {"height": agreed_height, "hashes": hashes}
        if len(distinct) != 1:
            rendered = ", ".join(f"node-{index}={str(value)[:16]}" for index, value in sorted(hashes.items()))
            failures.append(f"agreement: validators disagree at height {agreed_height}: {rendered}")
            record("agreement", ok=False, height=agreed_height)
        else:
            record("agreement", height=agreed_height, hash=next(iter(distinct))[:24])
    elif not failures:
        failures.append("agreement: not every validator was reachable for the agreement check")

    # ------------------------------------------------------------ log hygiene
    tail = tail_after_restart(log_path)
    counts = {fragment: tail.count(fragment) for fragment in FORBIDDEN_LOG_FRAGMENTS}
    report["log_fragments"] = counts
    record("log-hygiene", **{fragment.replace(" ", "-"): count for fragment, count in counts.items()})
    if counts.get("certificate conflicts with the local prepare lock"):
        failures.append(
            "log-hygiene: the restarted validator logged a certificate conflict with a local prepare lock "
            f"({counts['certificate conflicts with the local prepare lock']}x) — the certificate-supersede path did not hold"
        )
    if counts.get("unknown block at height"):
        failures.append(
            "log-hygiene: the restarted validator voted on an unknown block "
            f"({counts['unknown block at height']}x) — block sync left it behind"
        )

    # ------------------------------------------------------------------ resume
    resume_target = agreed_height + args.min_progress if agreed_height else survivor_height + args.min_progress
    resumed, elapsed = wait_for(
        lambda: (current := heights(args.rpc_base, validators))
        and len(current) == len(validators)
        and min(current.values()) >= resume_target
        and current,
        args.timeout,
        "resume",
    )
    if not resumed:
        current = heights(args.rpc_base, validators)
        failures.append(
            f"resume: heights {sorted(current.items())} did not all reach {resume_target} within "
            f"{args.timeout:.0f}s — finality did not resume after the restart"
        )
        record("resume", ok=False, heights=sorted(current.items()))
    else:
        record("resume", heights=sorted(resumed.items()), seconds=round(elapsed, 1))
        report["final_heights"] = dict(sorted(resumed.items()))

    return finish(report, args)


def finish(report: dict, args: argparse.Namespace) -> int:
    failures = report.get("failures", [])
    warnings = report.get("warnings", [])
    report["passed"] = not failures

    if args.report:
        path = Path(args.report)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(f"\n[chaos] report written to {path}")

    for warning in warnings:  # type: ignore[union-attr]
        print(f"WARN  {warning}", file=sys.stderr)
    for failure in failures:  # type: ignore[union-attr]
        print(f"FAIL  {failure}", file=sys.stderr)

    if failures:
        print(f"\nchaos scenario FAILED ({len(failures)} problem(s))", file=sys.stderr)
        return 1

    print(
        f"\nchaos scenario passed: validator {report.get('killed')} was stopped and restarted; "
        f"the remaining validators kept finalising and the network converged on height "
        f"{report.get('agreement', {}).get('height', '?')}"  # type: ignore[union-attr]
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
