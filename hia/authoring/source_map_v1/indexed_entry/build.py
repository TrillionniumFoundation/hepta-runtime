#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build a separate HSRQ entry candidate without changing the frozen replay."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
STAGE = ROOT / "stage1_indexed"
MAX_FRAME = (64 << 20) + 128
IMAGE_HASH = "ce8ade43c9e1976675c22af5f498b23d67437d7f05d4801b17ee84f9e341456f"
COMPILER_HASH = "6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3"
PSEUDO_HASH = "35850ac05a3d11192bd9dfbbdf471191a1e422653faacf8b40fdb6d799a48fbf"
BUILDER_HASH = "51f0221814b7d13f883d92541632e664ccb3ca215daf8d8e1f60fbf0d533c0de"
COMPONENTS_HASH = "3811efba1bc45b0e0de37cba0c8a441739911256c219b9ee7ee37a75996150fd"


def require(test, message):
    if not test:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, digest):
    data = path.read_bytes()
    require(sha(data) == digest, f"input drift in {path.name}")
    return data


def components():
    return json.loads(pinned(ROOT / "three_stage/COMPONENTS.json", COMPONENTS_HASH))


def update(raw, old, new, count=1):
    require(raw.count(old) == count, f"unexpected match count for {old!r}")
    return raw.replace(old, new)


def candidate_files():
    stage = components()[1]
    source = pinned(STAGE / stage["source_file"], stage["source"]["sha256"])
    pseudo = pinned(STAGE / "stage1_indexed.pseudo", PSEUDO_HASH)
    probe = pinned(STAGE / stage["probe_file"], stage["probe_sha256"])
    guard = b'  v28:u64 = const() {"value":16777216}\n  v29:bool = compare.gt(v27,v28)\n'
    new_limit = str(MAX_FRAME).encode()
    source = update(source, guard, guard.replace(b"16777216", new_limit))
    pseudo = update(pseudo, b"length(s) > 16777216", b"length(s) > " + new_limit)
    # Only source may include the fixed HSRQ header above the raw JSON budget.
    # The output and workspace limits remain independently checked by the probe.
    probe = update(probe, b"16 << 20", b"(64 << 20) + 128", 2)
    probe = update(probe, b"0 <= size <= 64 << 20", b"0 <= size <= (64 << 20) + 128")
    return {stage["source_file"]: source, "stage1_indexed.pseudo": pseudo,
            stage["probe_file"]: probe}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("hepta", "compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode, "run with -I -B")
    output = args.output.resolve()
    require(not output.is_relative_to(ROOT), "use a separate build directory")
    builder = STAGE / "build_stage1_indexed.py"
    pinned(builder, BUILDER_HASH)
    pinned(args.compiler, COMPILER_HASH)
    stage = components()[1]
    baseline = pinned(STAGE / stage["image_file"], stage["image"]["sha256"])
    sources = candidate_files()
    output.mkdir(parents=True, exist_ok=False)
    for name, raw in sources.items():
        (output / name).write_bytes(raw)
    subprocess.run([sys.executable, "-I", "-B", builder, "--hepta", args.hepta.resolve(),
                    "--compiler", args.compiler.resolve(), "--source", output / stage["source_file"],
                    "--output", output / "native"], check=True)
    built = pinned(output / stage["image_file"], IMAGE_HASH)
    changes = [(i, x, y) for i, (x, y) in enumerate(zip(baseline, built)) if x != y]
    require(len(built) == len(baseline) and changes == [(17163, 0, 128), (17166, 1, 4)],
            "unexpected linked image changes")
    for name, raw in candidate_files().items():
        pinned(output / name, sha(raw))
    result = {"schema": "hepta.runtime.indexed-entry.build.v1", "image_sha256": sha(built),
              "frame_limit": MAX_FRAME, "changed_bytes": changes,
              "sources": {name: sha(raw) for name, raw in sources.items()}}
    (output / "candidate.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
