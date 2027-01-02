#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain the complete HIA history source inside the root Cargo source package.

The canonical source stays under hia/native. Cargo excludes that nested crate,
so the Rust consumer reads a byte-identical root-crate fixture. --check refuses
drift; --write explicitly refreshes that copy. Neither mode builds an image or
executes HIA. --package-list additionally checks a real Cargo inventory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CANONICAL = "hia/native/request_history_page_v2.hepta"
PACKAGED = "src/mcp/runtime/fixtures/hia_request_history_page_v2/request_history_page_v2.hepta"
HISTORY_REQUIRED = frozenset((
    "src/mcp/runtime/request_history_native_v2.rs",
    "src/mcp/runtime/request_history_native_v2_pins.rs",
    "src/mcp/runtime/request_history_native_tests.rs",
    "src/mcp/runtime/request_history_consumer_tests.rs",
    "src/mcp/runtime/request_history_native_v2_tests.rs",
    "src/mcp/runtime/request_history_reference.rs",
    "src/mcp/runtime/request_history_page_v2_x86_64.bin",
    CANONICAL,
))


def read_regular(path: Path) -> bytes:
    if not stat.S_ISREG(path.lstat().st_mode) or path.resolve(strict=True) != path:
        raise ValueError("regular canonical package input required: " + str(path))
    return path.read_bytes()


def synchronize(root: Path = ROOT, *, write: bool = False) -> dict:
    root = Path(root).resolve(strict=True)
    source = read_regular(root / CANONICAL)
    destination = root / PACKAGED
    if destination.resolve(strict=False) != destination:
        raise ValueError("canonical history package destination required")
    before = read_regular(destination) if destination.exists() else None
    changed = before != source
    if changed and not write:
        raise ValueError("history package input drift: " + PACKAGED)
    if changed:
        destination.parent.mkdir(parents=True, exist_ok=True)
        descriptor, temporary = tempfile.mkstemp(prefix=".history-source-", dir=destination.parent)
        try:
            with os.fdopen(descriptor, "wb") as output:
                os.fchmod(output.fileno(), 0o644)
                output.write(source)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, destination)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    if read_regular(root / CANONICAL) != source or read_regular(destination) != source:
        raise ValueError("history package source changed during synchronization")
    return {
        "schema": "hepta.history.scoped-source-package.v2",
        "mode": "write" if write else "check",
        "changed": [PACKAGED] if changed else [],
        "binding": {"canonical_path": CANONICAL, "packaged_path": PACKAGED,
                    "bytes": len(source), "sha256": hashlib.sha256(source).hexdigest()},
        "native_executed": False,
        "whole_runtime_qualified": False,
    }


def packaged_history_paths(required=HISTORY_REQUIRED) -> set[str]:
    if set(required) != HISTORY_REQUIRED or len(required) != len(HISTORY_REQUIRED):
        raise ValueError("the complete eight history inputs are required")
    return {PACKAGED if name == CANONICAL else name for name in required}


def parse_inventory(raw: bytes) -> set[str]:
    if not raw.endswith(b"\n") or b"\r" in raw or b"\0" in raw:
        raise ValueError("invalid source crate inventory bytes")
    members = raw.decode("utf-8").splitlines()
    if not members or len(members) != len(set(members)):
        raise ValueError("empty or duplicate source crate inventory")
    for name in members:
        path = PurePosixPath(name)
        if not name or path.is_absolute() or ".." in path.parts or path.as_posix() != name:
            raise ValueError("invalid source crate inventory path")
    return set(members)


def verify_inventory(root: Path, raw: bytes) -> dict:
    root = Path(root).resolve(strict=True)
    members = parse_inventory(raw)
    required = packaged_history_paths()
    missing = sorted(required.difference(members))
    if missing:
        raise ValueError("history source package differs: " + repr(missing))
    synchronize(root)
    bindings = {}
    for name in sorted(HISTORY_REQUIRED):
        packaged = PACKAGED if name == CANONICAL else name
        source = read_regular(root / name)
        if read_regular(root / packaged) != source:
            raise ValueError("packaged history bytes differ: " + name)
        bindings[name] = {"packaged_path": packaged, "bytes": len(source),
                          "sha256": hashlib.sha256(source).hexdigest()}
    return {"source_crate_history_inventory": "PASS", "members": len(members),
            "inventory_sha256": hashlib.sha256(raw).hexdigest(),
            "history_component": sorted(HISTORY_REQUIRED),
            "packaged_history_component": sorted(required), "history_bindings": bindings,
            "native_executed": False, "whole_runtime_qualified": False}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true")
    action.add_argument("--check", action="store_true")
    parser.add_argument("--package-list", type=Path)
    args = parser.parse_args(argv)
    if args.write and args.package_list is not None:
        parser.error("--package-list requires --check; inventory verification never repairs source")
    try:
        if args.package_list is None:
            result = synchronize(write=args.write)
        else:
            result = verify_inventory(ROOT, read_regular(args.package_list.resolve(strict=True)))
    except (OSError, ValueError) as error:
        print("history package synchronization failed: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
