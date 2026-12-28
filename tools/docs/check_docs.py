#!/usr/bin/env python3
"""Validate BLEEP documentation metadata and relative Markdown links.

This intentionally uses only the Python standard library so the documentation
workflow does not need to download linters or fetch external links.
"""

from __future__ import annotations

import json
import re
import sys
from datetime import date
from pathlib import Path
from urllib.parse import unquote, urlsplit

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

MANAGED_FILES = {
    "INVESTOR_OVERVIEW.md",
    "docs/BPDS.md",
    "docs/README.md",
    "docs/CAPABILITY_STATUS.md",
    "docs/CONTRIBUTOR_OWNERSHIP.md",
    "docs/DOCUMENTATION_AUDIT.md",
}
MANAGED_DIRS = {
    "docs/01-overview",
    "docs/02-protocol",
    "docs/03-cryptography",
    "docs/04-interoperability",
    "docs/05-economics-governance",
    "docs/06-security",
    "docs/07-operations",
    "docs/08-developers",
    "docs/09-research",
    "docs/10-protocol-governance",
    "docs/templates",
}
REQUIRED_FIELDS = {
    "title",
    "document_id",
    "version",
    "status",
    "category",
    "owner",
    "reviewers",
    "created",
    "last_updated",
    "implementation_status",
}
ALLOWED_STATUSES = {"Draft", "Review", "Accepted", "Implemented", "Tested", "Deprecated"}
INLINE_LINK = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
REFERENCE_LINK = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(\S+)", re.MULTILINE)
FENCED_CODE = re.compile(r"(?ms)^\s*(```|~~~).*?^\s*\1\s*$")
INLINE_CODE = re.compile(r"`[^`\n]*`")
HTML_COMMENT = re.compile(r"(?s)<!--.*?-->")


def markdown_files() -> list[Path]:
    files: list[Path] = []
    for path in ROOT.rglob("*.md"):
        relative = path.relative_to(ROOT)
        if any(part in EXCLUDED_DIRS for part in relative.parts):
            continue
        files.append(path)
    return sorted(files)


def is_managed(path: Path) -> bool:
    relative = path.relative_to(ROOT).as_posix()
    if relative in MANAGED_FILES:
        return True
    return any(relative == directory or relative.startswith(directory + "/") for directory in MANAGED_DIRS)


def parse_scalar(value: str):
    value = value.strip()
    if value == "[]":
        return []
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [parse_scalar(part) for part in inner.split(",")]
    if value.startswith('"') and value.endswith('"'):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value[1:-1]
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1].replace("''", "'")
    return value


def parse_front_matter(path: Path) -> tuple[dict | None, list[str]]:
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        return None, []
    end = text.find("\n---\n", 4)
    if end < 0:
        return None, [f"{path.relative_to(ROOT)}: unterminated front matter"]
    lines = text[4:end].splitlines()
    result: dict[str, object] = {}
    errors: list[str] = []
    for line_number, line in enumerate(lines, start=2):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line[:1].isspace() or ":" not in line:
            errors.append(f"{path.relative_to(ROOT)}:{line_number}: unsupported front matter syntax")
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", key):
            errors.append(f"{path.relative_to(ROOT)}:{line_number}: invalid metadata key {key!r}")
            continue
        if key in result:
            errors.append(f"{path.relative_to(ROOT)}:{line_number}: duplicate metadata key {key!r}")
            continue
        result[key] = parse_scalar(value)
    return result, errors


def check_metadata(files: list[Path]) -> tuple[list[str], int]:
    errors: list[str] = []
    managed_count = 0
    identifiers: dict[str, Path] = {}
    for path in files:
        relative = path.relative_to(ROOT).as_posix()
        managed = is_managed(path)
        # GitHub issue templates also use --- delimiters, but are not BPDS
        # documents. Only managed documentation requires BPDS metadata.
        if not managed:
            continue
        metadata, parse_errors = parse_front_matter(path)
        errors.extend(parse_errors)
        if metadata is None:
            errors.append(f"{relative}: BPDS document is missing YAML front matter")
            continue
        managed_count += int(managed)
        missing = REQUIRED_FIELDS - metadata.keys()
        if missing:
            errors.append(f"{relative}: missing metadata fields: {', '.join(sorted(missing))}")
        status = metadata.get("status")
        if status not in ALLOWED_STATUSES:
            errors.append(f"{relative}: invalid status {status!r}")
        for field in ("created", "last_updated"):
            value = metadata.get(field)
            try:
                date.fromisoformat(str(value))
            except (TypeError, ValueError):
                errors.append(f"{relative}: {field} must be an ISO date (YYYY-MM-DD)")
        document_id = metadata.get("document_id")
        if isinstance(document_id, str) and document_id:
            if document_id in identifiers:
                errors.append(f"{relative}: duplicate document_id {document_id!r} (also {identifiers[document_id].relative_to(ROOT)})")
            else:
                identifiers[document_id] = path
        if status in {"Accepted", "Implemented", "Tested"}:
            if metadata.get("owner") in {None, "", "unassigned"}:
                errors.append(f"{relative}: approved document must have a verified owner")
            if metadata.get("reviewers") in {None, "", []}:
                errors.append(f"{relative}: approved document must list reviewers")
    return errors, managed_count


def without_code(text: str) -> str:
    text = FENCED_CODE.sub("", text)
    text = HTML_COMMENT.sub("", text)
    return INLINE_CODE.sub("", text)


def link_targets(text: str) -> list[str]:
    text = without_code(text)
    targets = [match.group(1) for match in INLINE_LINK.finditer(text)]
    targets.extend(match.group(1) for match in REFERENCE_LINK.finditer(text))
    return targets


def clean_target(target: str) -> str:
    target = target.strip()
    if target.startswith("<") and ">" in target:
        target = target[1 : target.index(">")]
    else:
        # Markdown optionally follows a destination with a title.
        target = target.split()[0] if target.split() else ""
    return unquote(target)


def check_links(files: list[Path]) -> tuple[list[str], int]:
    errors: list[str] = []
    checked = 0
    for path in files:
        relative = path.relative_to(ROOT)
        for raw_target in link_targets(path.read_text(encoding="utf-8", errors="replace")):
            target = clean_target(raw_target)
            if not target or target.startswith("#"):
                continue
            parsed = urlsplit(target)
            if parsed.scheme or target.startswith("//"):
                continue
            if parsed.path == "":
                continue
            checked += 1
            if parsed.path.startswith("/"):
                destination = ROOT / parsed.path.lstrip("/")
            else:
                destination = (path.parent / parsed.path).resolve()
            try:
                destination.relative_to(ROOT.resolve())
            except ValueError:
                errors.append(f"{relative}: link leaves repository: {raw_target}")
                continue
            if not destination.exists():
                errors.append(f"{relative}: broken relative link: {raw_target}")
    return errors, checked


def main() -> int:
    files = markdown_files()
    metadata_errors, managed_count = check_metadata(files)
    link_errors, link_count = check_links(files)
    errors = metadata_errors + link_errors
    if errors:
        print("Documentation checks failed:", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 1
    print(
        f"Documentation checks passed: {len(files)} Markdown files, "
        f"{managed_count} BPDS-managed documents, {link_count} relative links."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
