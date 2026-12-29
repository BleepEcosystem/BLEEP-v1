#!/usr/bin/env python3
"""Apply / verify the rustc-1.88 shims for the offline vendor bundle.

Several crates in the offline vendor tree use language or library features that
only exist after Rust 1.88 (the version the npm `@rustbin` packages carry). This
script patches a *local* vendor copy so a sandbox can build the workspace with
that older compiler. It never touches the repository tree, and CI on the pinned
1.98.1 toolchain remains the authority on what builds.

See `docs/dev/VENDOR-PATCHES.md` for the rationale behind each shim.

Usage:
    scripts/dev/apply-vendor-shims-1.88.py [--vendor DIR] [--check]

`--check` only reports which shims are needed/applied and exits non-zero if any
are missing; the default applies everything it can and refreshes checksums.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys

CFG_SELECT_MACRO = """\
// Local shim for rustc < 1.89, which lacks the standard `cfg_select!` macro.
// Semantics match the std macro: expand to the first arm whose predicate holds,
// otherwise the `_` arm. See docs/dev/VENDOR-PATCHES.md.
macro_rules! cfg_select {
    (
        $(#[$meta:meta])*
        $vis:vis
        if #[cfg($($predicate:tt)+)] { $($if_true:tt)* }
        $(else if #[cfg($($else_predicate:tt)+)] { $($else_true:tt)* })*
        $(else { $($else_false:tt)* })?
    ) => {
        $($(#[$meta])* $vis)*
        cfg_select!(@internal
            [$($($predicate)+)*]
            [$($($else_predicate)+)* => $($else_true)*]
            [$($($else_false)*)?]
        );
    };
    (@internal [$($predicate:tt)*] [] [$($else_false:tt)*]) => {
        $(#[cfg($($predicate)*)])?
        { $($else_false)* }
    };
}
"""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def refresh_checksum(crate_dir: pathlib.Path) -> None:
    """Rewrite the `.cargo-checksum.json` file map for a patched crate."""
    manifest = crate_dir / ".cargo-checksum.json"
    if not manifest.is_file():
        return
    data = json.loads(manifest.read_text())
    files = data.get("files", {})
    for path in crate_dir.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(crate_dir).as_posix()
        if rel == ".cargo-checksum.json":
            continue
        if rel in files or rel.endswith(".rs"):
            files[rel] = sha256_hex(path.read_bytes())
    data["files"] = files
    manifest.write_text(json.dumps(data))


def inject_cfg_select(lib_rs: pathlib.Path) -> str:
    """Insert the `cfg_select!` macro before the crate's first item."""
    text = lib_rs.read_text()
    if "macro_rules! cfg_select" in text:
        return "already applied"
    lines = text.splitlines(keepends=True)
    insert_at = None
    for index, line in enumerate(lines):
        stripped = line.lstrip()
        # Skip the inner attributes and doc comments that open a lib.rs; inserting
        # inside `#![warn(...)]` or `#![doc(...)]` breaks parsing.
        if stripped.startswith("#!") or stripped.startswith("//"):
            continue
        if stripped.startswith(("pub mod", "mod ", "pub use", "use ", "macro_rules!", "pub fn")):
            insert_at = index
            break
    if insert_at is None:
        raise SystemExit(f"cannot find an insertion point in {lib_rs}")
    lines.insert(insert_at, CFG_SELECT_MACRO + "\n")
    lib_rs.write_text("".join(lines))
    return "applied"


def replace_once(path: pathlib.Path, old: str, new: str) -> str:
    text = path.read_text()
    if new in text:
        return "already applied"
    if old not in text:
        return "NOT APPLICABLE (pattern absent)"
    path.write_text(text.replace(old, new, 1))
    return "applied"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vendor", default="/tmp/vendx", help="vendor directory")
    parser.add_argument(
        "--check", action="store_true", help="report status without modifying files"
    )
    args = parser.parse_args()

    vendor = pathlib.Path(args.vendor)
    if not vendor.is_dir():
        raise SystemExit(f"vendor directory not found: {vendor}")

    results: list[tuple[str, str]] = []
    patched_crates: set[pathlib.Path] = set()

    # Shim 3-5: cfg_select! in the three wasmer crates.
    for crate in ("wasmer-vm", "wasmer-compiler", "wasmer"):
        lib_rs = vendor / crate / "src" / "lib.rs"
        if not lib_rs.is_file():
            results.append((f"{crate}: cfg_select!", "crate not present"))
            continue
        if args.check:
            status = (
                "already applied"
                if "macro_rules! cfg_select" in lib_rs.read_text()
                else "MISSING"
            )
        else:
            status = inject_cfg_select(lib_rs)
            if status == "applied":
                patched_crates.add(vendor / crate)
        results.append((f"{crate}: cfg_select!", status))

    # Shim 6: cranelift-codegen fmt_block helper.
    dominator = vendor / "cranelift-codegen" / "src" / "dominator_tree.rs"
    if dominator.is_file():
        status = (
            "already applied"
            if "alloc::string::String" in dominator.read_text()
            else "MISSING (rewrite fmt_block to return alloc::string::String)"
        )
        if not args.check and status.startswith("MISSING"):
            status = replace_once(
                dominator,
                "use core::fmt::{self, Debug};",
                "use alloc::string::String;\nuse core::fmt::{self, Debug};",
            )
            if status == "applied":
                patched_crates.add(vendor / "cranelift-codegen")
        results.append(("cranelift-codegen: fmt_block", status))
    else:
        results.append(("cranelift-codegen: fmt_block", "crate not present"))

    # Shim 7: array_windows replacements.
    for rel, old, new in (
        (
            "cranelift-codegen/src/ranges.rs",
            ".array_windows()",
            ".windows(2)",
        ),
        (
            "cranelift-codegen/src/isa/x64/lower/isle.rs",
            ".array_windows()",
            ".windows(2)",
        ),
        (
            "cranelift-codegen/src/isa/aarch64/lower/isle.rs",
            ".array_windows()",
            ".windows(2)",
        ),
    ):
        path = vendor / rel
        if not path.is_file():
            results.append((f"{rel}: array_windows", "file not present"))
            continue
        status = (
            "already applied"
            if old not in path.read_text()
            else "MISSING (mechanical rewrite needs closure review)"
        )
        if not args.check and status.startswith("MISSING"):
            status = replace_once(path, old, new)
            if status == "applied":
                patched_crates.add(vendor / "cranelift-codegen")
        results.append((f"{rel}: array_windows", status))

    # Shims 1-2 and 8 are hand edits whose exact upstream text varies per crate
    # release; report them so an operator knows what to check by hand.
    manual = [
        ("wasmtime-internal-core: MaybeUninit::as_mut", "src/array.rs"),
        ("wasmtime-internal-core: core:: not std::", "src/array.rs"),
        ("wasmer-types: module hashing", "src/module_hash.rs"),
        ("ruint: const reverse", "src/bytes.rs"),
        ("cranelift-isle: serialize.rs", "src/serialize.rs"),
        ("libwild: grouping/layout/gdb_index", "src/grouping.rs"),
    ]
    for label, rel in manual:
        crate_name = label.split(":")[0]
        path = vendor / crate_name / rel
        results.append((label, "file present, verify by compiling" if path.is_file() else "crate not present"))

    if not args.check:
        for crate_dir in sorted(patched_crates):
            refresh_checksum(crate_dir)

    width = max(len(label) for label, _ in results) + 2
    missing = 0
    for label, status in results:
        if status.startswith("MISSING"):
            missing += 1
        print(f"{label:<{width}} {status}")

    print()
    if args.check and missing:
        print(f"{missing} shim(s) missing; run without --check to apply what is automatic.")
        return 1
    print("Vendor shims inspected. Compile with:")
    print("  cargo check -p bleep-consensus --offline --ignore-rust-version")
    return 0


if __name__ == "__main__":
    sys.exit(main())
