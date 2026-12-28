#!/usr/bin/env bash
# Fail when a Rust source file under a crate's `src/` tree is not reachable from
# that crate's module tree (lib.rs, main.rs, a declared `[[bin]]` path, or an
# inline `mod name { .. }` block).
#
# Why this gate exists: unreachable files are invisible to rustc but visible to
# readers and to the repository's grep-based rules, so they drift silently — an
# archived copy of a module that no longer compiles still "looks" like live code.
# Archived material belongs in `archive/`, not in `crates/`.
#
# Run from the repository root: bash scripts/check_no_orphan_sources.sh
set -euo pipefail

python3 - <<'PY'
from pathlib import Path
import re
import sys

ROOT = Path("crates")

MOD_DECL = re.compile(
    r"^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?mod[ \t]+([A-Za-z0-9_]+)[ \t]*(;)",
    re.M,
)
INLINE_MOD = re.compile(
    r"^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?mod[ \t]+([A-Za-z0-9_]+)[ \t]*\{",
    re.M,
)


def bin_targets(crate_dir):
    """Resolved paths declared as `[[bin]]` targets in the crate manifest."""
    manifest = crate_dir / "Cargo.toml"
    targets = set()
    if not manifest.is_file():
        return targets
    text = manifest.read_text(encoding="utf-8")
    for block in re.finditer(r"\[\[bin\]\][^\[]*", text):
        for match in re.finditer(r'path\s*=\s*"([^"]+)"', block.group(0)):
            candidate = crate_dir / match.group(1)
            if candidate.is_file():
                targets.add(candidate.resolve())
    return targets


def crate_sources(crate_dir):
    src = crate_dir / "src"
    if not src.is_dir():
        return []
    return [
        path
        for path in sorted(src.rglob("*.rs"))
        # Fuzz targets are separate crates with their own manifest.
        if "fuzz" not in path.relative_to(crate_dir).parts
    ]


def orphans(crate_dir):
    """Sources unreachable from the crate's module roots.

    Reachability is transitive: a declaration inside an unreachable file (say a
    stale `src/mod.rs` copy of `lib.rs`) does not make its target live.
    """
    sources = crate_sources(crate_dir)
    if not sources:
        return []

    roots = bin_targets(crate_dir)
    for candidate in [crate_dir / "src" / "lib.rs", crate_dir / "src" / "main.rs"]:
        if candidate.is_file():
            roots.add(candidate.resolve())
    if not roots:
        return []

    live = set(roots)
    changed = True
    while changed:
        changed = False
        for declaring in sorted(live):
            text = declaring.read_text(encoding="utf-8", errors="ignore")
            inline_names = {match.group(1) for match in INLINE_MOD.finditer(text)}
            # A module's children live beside it when it is `lib.rs`,
            # `main.rs` or `mod.rs`, and one directory deeper — `foo/mod.rs`
            # style — when the module is `foo.rs`. Both layouts are accepted
            # here so a declaration never has to match one exact convention;
            # inline blocks add a third base directory.
            bases = [declaring.parent]
            if declaring.name not in ("lib.rs", "main.rs", "mod.rs"):
                bases.append(declaring.parent / declaring.stem)
            for inline in inline_names:
                bases.append(declaring.parent / inline)
            for match in MOD_DECL.finditer(text):
                name = match.group(1)
                candidates = []
                for base in bases:
                    candidates.append(base / (name + ".rs"))
                    candidates.append(base / name / "mod.rs")
                for candidate in candidates:
                    if candidate.is_file():
                        resolved = candidate.resolve()
                        if resolved not in live:
                            live.add(resolved)
                            changed = True

    return [source for source in sources if source.resolve() not in live]


failures = []
for manifest in sorted(ROOT.rglob("Cargo.toml")):
    failures.extend(orphans(manifest.parent))

if failures:
    print("FATAL: Rust sources not reachable from any module root:", file=sys.stderr)
    for source in sorted(failures):
        print("  " + str(source), file=sys.stderr)
    print(
        "\nMove archived material to archive/ (see archive/README.md), or wire the\n"
        "module into its crate's module tree.",
        file=sys.stderr,
    )
    sys.exit(1)

print("Orphan source check passed: every crate source is reachable from a module root.")
PY
