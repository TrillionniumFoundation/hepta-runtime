#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Materialize the explicitly retained author context for slot source replay.

The slot author still binds the original external author and its complete input
manifest. The current external-service helper has a different source owner.
This creates a separate 224-file historical context; it does not replace the
current helper, update any source pin, or qualify current/native/cold behavior.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import types

EXTERNAL = "scripts/public_hia_service_external.py"
MANIFEST = "native/public_hia_service_external_sources.json"
RETAINED_EXTERNAL = "authoring/current_service_source_a205_v1/retained/" + EXTERNAL
PINS = {
    EXTERNAL: {"bytes": 37414, "sha256": "b2eb4f96242570333eab0b9b44e4d4565aaef5501f993db85b8a1c61f34d7d46"},
    MANIFEST: {"bytes": 52671, "sha256": "e8b675a44e75db1fa2b4f57a9aa51da25fdb2576702bdbd07ff61df0865a46d5"},
}
SOURCE_FILES = 224


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def no_symlinks(path):
    require(not any(part.is_symlink() for part in (path, *path.parents)),
            "author context path traverses a symlink: " + str(path))


def read_pinned(path, expected):
    """Admit the frozen loader before executing any of its source bytes."""
    no_symlinks(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and stat.S_IMODE(before.st_mode) == 0o644
            and before.st_size == expected["bytes"],
            "frozen author input custody differs: " + str(path))
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    stamp = lambda value: tuple(getattr(value, field) for field in fields)
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(before), "frozen author changed before read")
        remaining, chunks = before.st_size + 1, []
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        require(stamp(os.fstat(descriptor)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), "frozen author changed during read")
        require(pin(raw) == expected, "complete frozen author input differs: " + str(path))
        return raw
    finally:
        os.close(descriptor)


def load_external(raw, path):
    module = types.ModuleType("_slot_historical_author_context")
    module.__file__ = str(path)
    module.__package__ = ""
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def materialize(runtime, output):
    runtime, output = Path(runtime).absolute(), Path(output).absolute()
    no_symlinks(runtime)
    no_symlinks(output)
    runtime = runtime.resolve(strict=True)
    output = output.parent.resolve(strict=True) / output.name
    require(runtime.is_dir(), "runtime source is not a directory")
    require(not output.is_relative_to(runtime), "author context must be outside runtime source")
    require(not output.exists(), "author context output already exists")

    external_raw = read_pinned(runtime / RETAINED_EXTERNAL, PINS[EXTERNAL])
    manifest_raw = read_pinned(runtime / MANIFEST, PINS[MANIFEST])
    external = load_external(external_raw, runtime / RETAINED_EXTERNAL)
    manifest = json.loads(manifest_raw, object_pairs_hook=external.unique)
    require(manifest["retained_prefix"] == external.UPSTREAM
            and len(manifest["files"]) == manifest["source_file_count"] == 215
            and len(manifest["runtime_files"]) == 7, "complete frozen input domain differs")
    # The original loader checks all upstream paths, file identities, modes,
    # complete hashes and the one required absent input before capture.
    for relative in manifest["runtime_files"]:
        no_symlinks(runtime / relative)
    captured = external.admit(runtime, manifest)
    files = {EXTERNAL: (external_raw, 0o644), MANIFEST: (manifest_raw, 0o644)}
    for relative, expected in manifest["files"].items():
        files[external.UPSTREAM + "/" + relative] = (captured[relative], expected["mode"])
    for relative, expected in manifest["runtime_files"].items():
        require(relative not in files, "frozen runtime input overlaps another source")
        files[relative] = (captured["runtime:" + relative], expected["mode"])
    require(len(files) == SOURCE_FILES, "complete historical context file count differs")

    output.mkdir(mode=0o700)
    context = output / "runtime"
    context.mkdir(mode=0o700)
    for relative, (raw, mode) in sorted(files.items()):
        path = context / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
            os.fchmod(stream.fileno(), mode)
    require(external.admit(context, manifest) == captured, "materialized original author inputs differ")
    for relative in (EXTERNAL, MANIFEST):
        require(read_pinned(context / relative, PINS[relative]) == files[relative][0],
                "materialized frozen loader or manifest differs")
    inventory = {path.relative_to(context).as_posix() for path in context.rglob("*") if path.is_file()}
    require(inventory == set(files), "historical context contains undeclared files")
    require(external.admit(runtime, manifest) == captured, "original author inputs changed during capture")
    require(read_pinned(runtime / RETAINED_EXTERNAL, PINS[EXTERNAL]) == external_raw
            and read_pinned(runtime / MANIFEST, PINS[MANIFEST]) == manifest_raw,
            "frozen loader or manifest changed during capture")
    receipt = {
        "schema": "hepta.runtime.slot-service-historical-author-context.v1",
        "status": "EXACT_HISTORICAL_AUTHOR_CONTEXT_MATERIALIZED",
        "scope": "Original complete author source replay; native execution requires its separate gates.",
        "runtime_source": str(runtime), "context": str(context),
        "retained_external_source": RETAINED_EXTERNAL,
        "external_author": PINS[EXTERNAL], "external_manifest": PINS[MANIFEST],
        "reviewed_upstream_source": manifest["reviewed_source"],
        "reviewed_upstream_tree": manifest["reviewed_source_tree"],
        "source_file_count": len(files),
        "files": {relative: {**pin(raw), "mode": mode}
                  for relative, (raw, mode) in sorted(files.items())},
        "absent_inputs": [external.UPSTREAM + "/" + name for name in manifest["absent_inputs"]],
        "original_source_inputs_unchanged": True,
        "current_external_helper_replaced": False,
        "current_service_source_qualified": False,
        "native_component_qualified": False,
        "cold_qualified": False,
        "public_route_qualified": False,
        "old_stack_removed": False,
    }
    (output / "AUTHOR_CONTEXT.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    receipt = materialize(args.runtime, args.output)
    print(json.dumps({key: receipt[key] for key in ("status", "context", "source_file_count",
                                                  "current_service_source_qualified", "cold_qualified")},
                     sort_keys=True))


if __name__ == "__main__":
    main()
