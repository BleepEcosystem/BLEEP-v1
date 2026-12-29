#!/usr/bin/env python3
"""Check the external links referenced from the documentation.

`tools/docs/check_docs.py` validates metadata and *relative* links and runs in CI.
External links need network access, which the documentation workflow deliberately
does not rely on, so they are checked here instead: this script is meant to be run
by a maintainer before a release, or in a job that is allowed to reach the
internet.

    python3 tools/docs/check_external_links.py            # check every link
    python3 tools/docs/check_external_links.py --limit 20 # stop after 20 links
    python3 tools/docs/check_external_links.py --timeout 15

Exit status is 0 when every link answered with a 2xx/3xx (or a 401/403/405/429,
which usually means the site blocks automated clients rather than that the link
is dead) and 1 when at least one link failed.

Only the Python standard library is used, so there is nothing to install.
"""

from __future__ import annotations

import argparse
import re
import socket
import sys
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]

EXCLUDED_DIRS = {
    ".git",
    ".arena",
    ".cache",
    ".local",
    ".next",
    ".output",
    ".venv",
    "build",
    "dist",
    "node_modules",
    "target",
    "vendor",
}

LINK_RE = re.compile(r"\[[^\]]+\]\((https?://[^)\s]+)\)")
FENCE_RE = re.compile(r"```.*?```", re.DOTALL)
BARE_URL_RE = re.compile(r"(?<!\()(?<!\])(https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'*+,;=%]+)")
TRAILING_PUNCTUATION = ".,;:!?)]}>\"'"

USER_AGENT = "bleep-docs-link-check/1.0 (+https://github.com/darulfikr62-droid/BLEEP-v1)"

# Statuses that mean "the server answered but declined automated clients".
TOLERATED_STATUSES = {401, 403, 405, 429}


def markdown_files() -> list[Path]:
    files: list[Path] = []
    for path in ROOT.rglob("*.md"):
        if any(part in EXCLUDED_DIRS for part in path.parts):
            continue
        files.append(path)
    return sorted(files)


def collect_links(files: list[Path]) -> list[tuple[Path, str]]:
    links: list[tuple[Path, str]] = []
    seen: set[str] = set()
    for path in files:
        raw = path.read_text(encoding="utf-8", errors="ignore")
        # Fenced code blocks contain example URLs (placeholders like
        # https://your-sepolia-rpc-url), which are not links to check.
        text = FENCE_RE.sub("", raw)
        for match in LINK_RE.finditer(text):
            url = match.group(1).rstrip(TRAILING_PUNCTUATION)
            if url not in seen:
                seen.add(url)
                links.append((path, url))
        for match in BARE_URL_RE.finditer(text):
            url = match.group(1).rstrip(TRAILING_PUNCTUATION)
            if url not in seen:
                seen.add(url)
                links.append((path, url))
    return links


def check(url: str, timeout: float) -> tuple[bool, str]:
    """Return (ok, detail). HEAD first, GET as a fallback."""
    for method in ("HEAD", "GET"):
        request = urllib.request.Request(url, method=method, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return True, f"{response.status}"
        except urllib.error.HTTPError as error:
            if error.code in TOLERATED_STATUSES:
                return True, f"{error.code} (server declines automated clients)"
            if error.code in (400, 404, 410, 500, 502, 503):
                return False, f"HTTP {error.code}"
            if method == "HEAD":
                continue
            return False, f"HTTP {error.code}"
        except (urllib.error.URLError, socket.timeout, TimeoutError) as error:
            if method == "HEAD":
                continue
            return False, f"unreachable: {error}"
    return False, "no response"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=float, default=10.0, help="per-request timeout (s)")
    parser.add_argument("--limit", type=int, default=0, help="check at most N links (0 = all)")
    args = parser.parse_args()

    files = markdown_files()
    links = collect_links(files)
    if args.limit:
        links = links[: args.limit]

    hosts = sorted({urlsplit(url).netloc for _, url in links})
    print(f"{len(files)} Markdown files, {len(links)} unique external URLs, {len(hosts)} hosts")
    for host in hosts:
        print(f"  host: {host}")

    failures: list[tuple[Path, str, str]] = []
    for path, url in links:
        ok, detail = check(url, args.timeout)
        status = "ok  " if ok else "FAIL"
        print(f"[{status}] {url} ({detail}) — {path.relative_to(ROOT)}")
        if not ok:
            failures.append((path, url, detail))

    print()
    if failures:
        print(f"{len(failures)} external link(s) failed:")
        for path, url, detail in failures:
            print(f"  {url} ({detail}) — {path.relative_to(ROOT)}")
        return 1
    print("All external links responded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
