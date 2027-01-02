#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind the two canonical usage inputs to byte-identical root-crate files.

Cargo always omits the nested hia package. These copies retain the complete
source and its original author in the root source crate; they do not generate
an image, change native pins, or qualify an execution. Run --write after a
reviewed canonical change, and --check before building or listing the package.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = "src/mcp/runtime/fixtures/hia_request_usage_projection_v1/"
PACKAGE_INPUTS = {
    "hia/native/request_usage_projection_v1.hepta": FIXTURES + "request_usage_projection_v1.hepta",
    "hia/scripts/generate_hia_request_usage_projection_v1.py": FIXTURES + "generate_hia_request_usage_projection_v1.py",
}
# Keep all six original inputs. Only the two nested-package paths relocate.
USAGE_REQUIRED = frozenset((
    "src/mcp/runtime/request_usage_native.rs",
    "src/mcp/runtime/request_usage_projection_v1_x86_64.bin",
    "src/mcp/runtime/request_usage_native_tests.rs",
    "hia/scripts/generate_hia_request_usage_projection_v1.py",
    "src/mcp/runtime/request_usage_native_pins.rs",
    "hia/native/request_usage_projection_v1.hepta",
))


def read_regular(path: Path) -> bytes:
    if not stat.S_ISREG(path.lstat().st_mode) or path.resolve(strict=True) != path:
        raise ValueError("regular canonical package input required: " + str(path))
    return path.read_bytes()


def synchronize(root: Path = ROOT, *, write: bool = False) -> dict:
    root = Path(root).resolve(strict=True)
    # Read both canonical files before considering any output. A release copy
    # cannot substitute for a missing or altered canonical source directory.
    sources = {name: read_regular(root / name) for name in PACKAGE_INPUTS}
    previous = {}
    for name, relative in PACKAGE_INPUTS.items():
        destination = root / relative
        if destination.resolve(strict=False) != destination:
            raise ValueError("canonical package destination required: " + relative)
        previous[name] = read_regular(destination) if destination.exists() else None
    drift = [PACKAGE_INPUTS[name] for name, raw in sources.items() if previous[name] != raw]
    if drift and not write:
        raise ValueError("usage package input drift: " + ", ".join(drift))
    if write:
        for name, raw in sources.items():
            destination = root / PACKAGE_INPUTS[name]
            if previous[name] == raw:
                continue
            destination.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(prefix=".usage-source-", dir=destination.parent)
            try:
                with os.fdopen(descriptor, "wb") as output:
                    os.fchmod(output.fileno(), 0o644)
                    output.write(raw)
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(temporary, destination)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
    bindings = {}
    for name, raw in sources.items():
        packaged = PACKAGE_INPUTS[name]
        if read_regular(root / name) != raw or read_regular(root / packaged) != raw:
            raise ValueError("usage package source changed: " + name)
        bindings[name] = {"packaged_path": packaged, "bytes": len(raw),
                          "sha256": hashlib.sha256(raw).hexdigest()}
    return {"schema": "hepta.usage.source-package.v1", "mode": "write" if write else "check",
            "changed": drift if write else [], "bindings": bindings,
            "native_executed": False, "whole_runtime_qualified": False}


def packaged_usage_paths(required) -> set[str]:
    if set(required) != USAGE_REQUIRED or len(required) != len(USAGE_REQUIRED):
        raise ValueError("the complete original six usage inputs are required")
    return {PACKAGE_INPUTS.get(name, name) for name in required}


def package_bindings(root: Path, required) -> dict:
    packaged_usage_paths(required)
    root = Path(root).resolve(strict=True)
    synchronize(root)
    bindings = {}
    for name in sorted(required):
        packaged = PACKAGE_INPUTS.get(name, name)
        raw = read_regular(root / name)
        if read_regular(root / packaged) != raw:
            raise ValueError("packaged usage bytes differ: " + name)
        bindings[name] = {"packaged_path": packaged, "bytes": len(raw),
                          "sha256": hashlib.sha256(raw).hexdigest()}
    return bindings


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true")
    action.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    try:
        report = synchronize(write=args.write)
    except (OSError, ValueError) as error:
        print("usage package synchronization failed: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
