#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Materialize the exact c2daa writer qualification source without changing live code."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys

sys.dont_write_bytecode = True
PREFIX = "runtime_support/public_binary_write_c2daa"
PROFILE_SHA256 = "9b0b6745b464550797833cb7ab645774b5b8c812c40fc7c173586d55612defe7"
SCHEMA = "hepta.runtime.public-binary-write-c2daa-source-profile.v1"

def require(value, message):
    if not value:
        raise ValueError(message)

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": "100644"}

def relative(name):
    require(type(name) is str and bool(name), "empty source path")
    path = PurePosixPath(name)
    require(not path.is_absolute() and ".." not in path.parts and "." not in path.parts
            and path.as_posix() == name, "noncanonical source path")
    return path

def physical_root(path):
    path = Path(os.path.abspath(path))
    require(path.resolve(strict=True) == path and stat.S_ISDIR(path.lstat().st_mode),
            "physical directory required")
    return path

def signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

def read_owned(root, name):
    parts = relative(name).parts
    current = root
    for part in parts[:-1]:
        current = current / part
        require(stat.S_ISDIR(current.lstat().st_mode), "source parent is not a physical directory")
    path = current / parts[-1]
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o644,
            "source must be an ordinary 0644 file: " + name)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        opened = os.fstat(stream.fileno())
        require(signature(opened) == signature(before), "source changed before read: " + name)
        raw = stream.read()
        require(signature(os.fstat(stream.fileno())) == signature(before), "source changed during read: " + name)
    require(signature(path.lstat()) == signature(before), "source replaced during read: " + name)
    return raw, signature(before)

def regular_members(root):
    result = set()
    for parent, directories, files in os.walk(root, followlinks=False):
        parent = Path(parent)
        for name in directories:
            require(stat.S_ISDIR((parent / name).lstat().st_mode), "nonphysical source directory")
        for name in files:
            path = parent / name
            require(stat.S_ISREG(path.lstat().st_mode), "nonordinary source member")
            result.add(path.relative_to(root).as_posix())
    return result

def capture(root):
    root = physical_root(root)
    profile_name = PREFIX + "/PROFILE.json"
    profile_raw, profile_state = read_owned(root, profile_name)
    require(hashlib.sha256(profile_raw).hexdigest() == PROFILE_SHA256, "source profile changed")
    profile = json.loads(profile_raw)
    require(profile.get("schema") == SCHEMA, "source profile schema differs")
    rows = profile["files"]
    require(len(rows) == profile["expected_files"] == 99, "source file count differs")
    require(len({row["path"] for row in rows}) == len(rows), "duplicate projected source")
    retained = {row["path"] for row in rows if row["origin"] == "retained"}
    require(len(retained) == profile["retained_files"] == 15, "retained file count differs")
    retained_root = physical_root(root / PREFIX / "source")
    require(regular_members(retained_root) == retained, "retained source closure differs")
    captured = {}
    for row in rows:
        relative(row["path"])
        expected_source = PREFIX + "/source/" + row["path"] if row["origin"] == "retained" else row["path"]
        require(row["origin"] in ("retained", "repository") and row["source_path"] == expected_source,
                "source mapping differs")
        raw, observed = read_owned(root, row["source_path"])
        expected = {key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")}
        require(identity(raw) == expected, "source bytes differ: " + row["source_path"])
        captured[row["path"]] = (row, raw, observed)
    return root, profile, profile_raw, profile_state, captured

def recheck(snapshot):
    root, profile, profile_raw, profile_state, captured = snapshot
    now_raw, now_state = read_owned(root, PREFIX + "/PROFILE.json")
    require((now_raw, now_state) == (profile_raw, profile_state), "source profile changed during copy")
    require(regular_members(root / PREFIX / "source") ==
            {row["path"] for row in profile["files"] if row["origin"] == "retained"},
            "retained source closure changed during copy")
    for row, raw, observed in captured.values():
        current, current_state = read_owned(root, row["source_path"])
        require((current, current_state) == (raw, observed), "source changed during copy: " + row["source_path"])

def verify_source(root):
    snapshot = capture(root)
    recheck(snapshot)
    return {"schema": SCHEMA, "status": "SOURCE_ONLY_PASS",
            "source_commit": snapshot[1]["source_commit"],
            "profile": identity(snapshot[2]), "files": len(snapshot[4]),
            "retained_files": 15, "shared_files": 84, "qualification_executed": False,
            "historical_qualification_transferred_to_current_writer": False,
            "current_writer_replaced": False, "whole_runtime_replaced": False}

def materialize(root, destination):
    snapshot = capture(root)
    root, profile, profile_raw, profile_state, captured = snapshot
    destination = Path(os.path.abspath(destination))
    parent = physical_root(destination.parent)
    require(destination.parent == parent and not os.path.lexists(destination),
            "fresh physical destination required")
    require(not destination.is_relative_to(root) and not root.is_relative_to(destination),
            "source and output must be disjoint")
    destination.mkdir(mode=0o700)
    for name, (row, raw, observed) in captured.items():
        target = destination / relative(name)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
    require(regular_members(destination) == set(captured), "projected source closure differs")
    for name, (row, raw, observed) in captured.items():
        copied, _ = read_owned(destination, name)
        require(copied == raw, "projected bytes differ: " + name)
    recheck(snapshot)
    return {"schema": SCHEMA, "status": "SOURCE_PROJECTION_PASS",
            "source_commit": profile["source_commit"], "profile": identity(profile_raw),
            "output": str(destination), "files": len(captured), "retained_files": 15,
            "shared_files": 84, "source_before_after_equal": True,
            "all_projected_bytes_and_modes_equal": True, "qualification_executed": False,
            "historical_qualification_transferred_to_current_writer": False,
            "current_writer_replaced": False, "whole_runtime_replaced": False}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = verify_source(args.source) if args.check else materialize(args.source, args.output)
    sys.stdout.buffer.write(encoded(result))

if __name__ == "__main__":
    main()
