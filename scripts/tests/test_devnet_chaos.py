#!/usr/bin/env python3
"""Self-test for `scripts/devnet/chaos_localnet.py`, using a mock network.

The real scenario needs four node processes and a built binary. This test
pins the *logic* of the scenario — what it accepts and, more importantly,
what it refuses — against a mock that speaks the same two RPC endpoints and
is driven through a stand-in `localnet.sh`.

Both directions are tested, in the same spirit as `scripts/tests/test_gates.sh`:

* `healthy`            the restarted validator re-syncs → the scenario passes;
* `survivors-stall`    the survivors stop advancing after the kill → fails;
* `fork-after-restart` the restarted validator comes back on another hash → fails;
* `stale-log`          the restarted validator logs a prepare-lock conflict → fails.

Run from the repository root:

    python3 scripts/tests/test_devnet_chaos.py
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
CHAOS = REPO_ROOT / "scripts" / "devnet" / "chaos_localnet.py"

BLOCK_INTERVAL_SECS = 0.2
VALIDATORS = 4
KILLED = 4


class MockNetwork:
    """Four loopback RPC servers whose height and hashes are scripted."""

    def __init__(self, base_dir: Path, scenario: str, rpc_base: int) -> None:
        self.base_dir = base_dir
        self.scenario = scenario
        self.rpc_base = rpc_base
        self.heights = {index: 3 for index in range(1, VALIDATORS + 1)}
        self.running = {index: True for index in range(1, VALIDATORS + 1)}
        self.servers: list[ThreadingHTTPServer] = []
        self.stopped = threading.Event()
        self.killed_at: float | None = None
        for index in range(1, VALIDATORS + 1):
            node_dir = base_dir / f"node-{index}"
            node_dir.mkdir(parents=True, exist_ok=True)
            (node_dir / "bleep.pid").write_text(str(1000 + index))
            (node_dir / "bleep.log").write_text(
                "PBFT: Block 3 COMMITTED and finalized (3 votes, count quorum=3, stake=3000000/4000000)\n"
            )
            server = ThreadingHTTPServer(("127.0.0.1", rpc_base + index - 1), self._handler(index))
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.servers.append(server)
        threading.Thread(target=self._tick, daemon=True).start()

    # -- state ---------------------------------------------------------------
    def block_hash(self, index: int, height: int) -> str:
        salt = "chain"
        if self.scenario == "fork-after-restart" and index == KILLED and self.killed_at is not None:
            salt = "forked-chain"
        return hashlib.sha256(f"{salt}-{height}".encode()).hexdigest()

    def _tick(self) -> None:
        while not self.stopped.is_set():
            time.sleep(BLOCK_INTERVAL_SECS)
            for index in range(1, VALIDATORS + 1):
                if not self.running[index]:
                    continue
                if self.scenario == "survivors-stall" and index != KILLED and self.killed_at is not None:
                    continue
                self.heights[index] += 1

    # -- RPC -----------------------------------------------------------------
    def _handler(self, index: int):
        network = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: object) -> None:  # silence request logging
                pass

            def do_GET(self) -> None:  # noqa: N802 - http.server API
                if not network.running[index]:
                    self.send_error(503, "node stopped")
                    return
                if self.path.rstrip("/") == "/rpc/health":
                    payload = {
                        "status": "ok",
                        "height": network.heights[index],
                        "peers": VALIDATORS - 1,
                        "tip_age_secs": 1,
                    }
                elif self.path.startswith("/rpc/block/"):
                    height = int(self.path.rsplit("/", 1)[-1])
                    payload = {"height": height, "hash": network.block_hash(index, height)}
                else:
                    self.send_error(404)
                    return
                body = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return Handler

    # -- control used by the stand-in localnet.sh -----------------------------
    def kill(self, index: int) -> None:
        self.running[index] = False
        self.killed_at = time.monotonic()
        if self.scenario == "stale-log":
            log = self.base_dir / f"node-{index}" / "bleep.log"
            with log.open("a") as handle:
                handle.write("=== restart at 2026-12-29T00:00:00Z ===\n")
                handle.write(
                    "Block sync certificate rejected at height 9: PBFT certificate conflicts "
                    "with the local prepare lock at height 9\n"
                )

    def start(self, index: int) -> None:
        self.running[index] = True

    def close(self) -> None:
        self.stopped.set()
        for server in self.servers:
            server.shutdown()
            server.server_close()


STAND_IN_SCRIPT = """#!/usr/bin/env bash
# Stand-in for localnet.sh: chaos_localnet.py only calls `kill N` and `start N`.
set -euo pipefail
action=$1; target=$2; shift 2
base_dir=""
while (($#)); do
  case "$1" in
    --base-dir) base_dir=$2; shift 2 ;;
    *) shift ;;
  esac
done
printf '%s %s\\n' "$action" "$target" >> "$base_dir/control.log"
case "$action" in
  kill)  touch "$base_dir/control.kill-$target" ;;
  start) touch "$base_dir/control.start-$target" ;;
esac
"""


def run_scenario(scenario: str, rpc_base: int) -> tuple[int, dict, str]:
    base_dir = Path(tempfile.mkdtemp(prefix=f"devnet-chaos-{scenario}-"))
    network = MockNetwork(base_dir, scenario, rpc_base)
    script = base_dir / "localnet.sh"
    script.write_text(STAND_IN_SCRIPT)
    script.chmod(0o755)

    control_stop = threading.Event()

    def watch_control() -> None:
        # The stand-in cannot reach into this process, so it leaves marker files
        # and this watcher applies them to the mock.
        seen: set[str] = set()
        while not control_stop.is_set():
            for marker in base_dir.glob("control.*-*"):
                if marker.name in seen or marker.name == "control.log":
                    continue
                seen.add(marker.name)
                action, target = marker.name.split("-", 1)[0].split(".", 1)[1], int(marker.name.rsplit("-", 1)[1])
                if action == "kill":
                    network.kill(target)
                else:
                    network.start(target)
            time.sleep(0.05)

    threading.Thread(target=watch_control, daemon=True).start()

    try:
        process = subprocess.run(  # noqa: S603 - fixed script path
            [
                sys.executable,
                str(CHAOS),
                "--base-dir",
                str(base_dir),
                "--validators",
                str(VALIDATORS),
                "--rpc-base",
                str(rpc_base),
                "--script",
                str(script),
                "--kill",
                str(KILLED),
                "--timeout",
                "6",
                "--min-progress",
                "2",
                "--report",
                str(base_dir / "chaos-report.json"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        report = json.loads((base_dir / "chaos-report.json").read_text())
        return process.returncode, report, process.stdout + process.stderr
    finally:
        control_stop.set()
        network.close()


CASES = [
    ("healthy", 0, "the restarted validator re-syncs and finality resumes"),
    ("survivors-stall", 1, "the survivors stop advancing after the kill"),
    ("fork-after-restart", 1, "the restarted validator returns on a different hash"),
    ("stale-log", 1, "the restarted validator logs a prepare-lock conflict"),
]


def main() -> int:
    rpc_base = int(os.environ.get("BLEEP_TEST_RPC_BASE", "19100"))
    failures = 0
    print("chaos_localnet.py scenarios")
    for scenario, expected, description in CASES:
        code, report, output = run_scenario(scenario, rpc_base)
        ok = code == expected
        status = "ok  " if ok else "FAIL"
        print(f"  {status} {scenario:<20} exit={code} (expected {expected}) — {description}")
        if not ok:
            failures += 1
            print("\n".join("       " + line for line in output.strip().splitlines()[-12:]))
        elif report.get("passed") != (expected == 0):
            failures += 1
            print(f"       report.passed={report.get('passed')} contradicts exit code {code}")
        rpc_base += 10

    if failures:
        print(f"\nchaos self-test: {failures} case(s) failed", file=sys.stderr)
        return 1
    print("\nchaos self-test passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
