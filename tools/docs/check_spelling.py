#!/usr/bin/env python3
"""Opt-in spelling check for the documentation set.

Runs `codespell` over the Markdown files (and the Rust sources, when asked) and
fails only on words that are not in the project's accepted list.

Why this is opt-in: `codespell` is not a repository dependency and the build
network may not allow installing it. When the module is missing the checker
prints a notice and exits 0, so a CI job can call it without adding a hard
requirement. Install it with `pip install codespell`.

The accepted list exists because clean runs are noisy otherwise:

* ``tge``        — token generation event, used in ROADMAP.md and README.md
* ``pease``      — Marshall Pease, co-author of the Byzantine generals paper
* ``fulfilment`` — British spelling, used consistently in the connection docs
* ``statics``    — the Rust item kind, used in DEAD_CODE_DISPOSITIONS.md
* ``inout``      — the VRF in-out pair returned by `vrf_sign`
* ``implementors`` — established spelling in Rust API docs
* ``ser``        — `ser`/`de` shorthand in the serialization tests
* ``re-used``    — hyphenated form; not a misspelling

Usage:
    python3 tools/docs/check_spelling.py                # docs + README/ROADMAP
    python3 tools/docs/check_spelling.py --all-sources  # also scan src/ and crates/
    python3 tools/docs/check_spelling.py --quiet        # only report failures
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

#: Words that are correct in this repository's context.
ACCEPTED_WORDS = [
    "tge",
    "pease",
    "fulfilment",
    "statics",
    "inout",
    "implementors",
    "ser",
    "re-used",
]

#: Paths that never contain prose worth checking.
SKIPPED_DIRS = {".git", "target", "node_modules", ".arena", "vendor"}

DOC_SUFFIXES = {".md", ".mdx"}
SOURCE_SUFFIXES = {".rs", ".py", ".sh", ".yml", ".yaml", ".toml"}


def codespell_command() -> list[str] | None:
    """Return the interpreter command for codespell, if it is installed."""
    if shutil.which("codespell"):
        return ["codespell"]
    try:
        probe = subprocess.run(
            [sys.executable, "-m", "codespell_lib", "--version"],
            capture_output=True,
            text=True,
        )
    except OSError:
        return None
    if probe.returncode == 0:
        return [sys.executable, "-m", "codespell_lib"]
    return None


def collect_files(include_sources: bool) -> list[Path]:
    suffixes = DOC_SUFFIXES | (SOURCE_SUFFIXES if include_sources else set())
    files: list[Path] = []
    for path in REPO_ROOT.rglob("*"):
        if not path.is_file() or path.suffix not in suffixes:
            continue
        if any(part in SKIPPED_DIRS for part in path.parts):
            continue
        files.append(path)
    return sorted(files)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check documentation spelling")
    parser.add_argument(
        "--all-sources",
        action="store_true",
        help="also scan Rust, Python, shell and CI files",
    )
    parser.add_argument("--quiet", action="store_true", help="suppress the summary")
    args = parser.parse_args(argv)

    command = codespell_command()
    if command is None:
        if not args.quiet:
            print(
                "codespell is not installed; skipping the spelling check "
                "(install with `pip install codespell`)."
            )
        return 0

    files = collect_files(args.all_sources)
    if not files:
        print("No files to check.")
        return 0

    result = subprocess.run(
        [*command, "--ignore-words-list=" + ",".join(ACCEPTED_WORDS), *map(str, files)],
        capture_output=True,
        text=True,
    )
    output = (result.stdout + result.stderr).strip()
    findings = [line for line in output.splitlines() if line.strip()]

    if result.returncode != 0 and findings:
        print("Spelling check failed:")
        for line in findings:
            print("  " + line)
        return 1

    if not args.quiet:
        scope = "docs and sources" if args.all_sources else "docs"
        print(f"Spelling check passed: {len(files)} {scope} files clean.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
