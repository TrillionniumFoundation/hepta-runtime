#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Copy the frozen pool startup source layout; this does not execute qualification."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def read_file(path):
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError("source must be a regular independent file: " + str(path))
    raw = path.read_bytes()
    identity = {name: getattr(st, name) for name in
        ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")}
    if len(raw) != st.st_size:
        raise ValueError("source size changed: " + str(path))
    return raw, identity

def relative(value):
    p = PurePosixPath(value)
    if p.is_absolute() or not p.parts or any(x in ("", ".", "..") for x in p.parts):
        raise ValueError("invalid relative path")
    return Path(*p.parts)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--layout", type=Path, default=Path(__file__).with_name("pool_startup_source_layout.json"))
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    if os.path.lexists(output):
        raise ValueError("output must not exist")
    layout_path = args.layout.resolve(strict=True)
    layout_raw, layout_identity = read_file(layout_path)
    self_path = Path(__file__).resolve(strict=True)
    self_raw, self_identity = read_file(self_path)
    layout = json.loads(layout_raw)
    if layout["schema"] != "hia.pool-startup.source-layout.v1" or layout["source_data_only"] is not True:
        raise ValueError("wrong source layout")
    pins = layout["files"]
    if len({x["path"] for x in pins}) != len(pins):
        raise ValueError("duplicate source")
    captured = {}
    for pin in pins:
        path = root / relative(pin["path"])
        if not path.resolve(strict=True).is_relative_to(root):
            raise ValueError("source escapes checkout")
        raw, identity = read_file(path)
        if len(raw) != pin["bytes"] or digest(raw) != pin["sha256"]:
            raise ValueError("source bytes differ: " + pin["path"])
        captured[pin["path"]] = (path, raw, identity)
    output.mkdir(mode=0o700)
    copied = []
    for group, rows in layout["groups"].items():
        group_path = relative(group)
        if len(group_path.parts) != 1:
            raise ValueError("nested group")
        destination = output / group_path
        destination.mkdir(mode=0o700)
        expected = set()
        for row in rows:
            name = relative(row["name"])
            if len(name.parts) != 1 or row["name"] in expected:
                raise ValueError("duplicate or nested output")
            expected.add(row["name"])
            source, raw, _ = captured[row["path"]]
            target = destination / name
            with target.open("xb") as handle:
                handle.write(raw)
            target.chmod(0o644)
            actual, identity = read_file(target)
            if actual != raw or identity["st_ino"] == captured[row["path"]][2]["st_ino"] and target.stat().st_dev == source.stat().st_dev:
                raise ValueError("copy differs or shares inode")
            copied.append({"group": group, "name": row["name"], "source": row["path"],
                "bytes": len(raw), "sha256": digest(raw), "path": str(target), "identity": identity})
        if {x.name for x in destination.iterdir()} != expected:
            raise ValueError("output set differs")
    for path, raw, identity in captured.values():
        if read_file(path) != (raw, identity):
            raise ValueError("input changed: " + str(path))
    if read_file(layout_path) != (layout_raw, layout_identity) or read_file(self_path) != (self_raw, self_identity):
        raise ValueError("layout preparer changed")
    for row in copied:
        raw, identity = read_file(Path(row["path"]))
        if len(raw) != row["bytes"] or digest(raw) != row["sha256"] or identity != row["identity"]:
            raise ValueError("output changed")
    result = {"schema": "hia.pool-startup.source-layout-preparation.v1", "status": "PASS",
        "source_data_only": True, "component_execution_qualified": False,
        "public_pool_qualified": False, "whole_runtime_qualified": False,
        "all_inputs_terminal_reread": True, "all_outputs_terminal_reread": True,
        "input_count": len(captured), "copy_count": len(copied),
        "groups": sorted(layout["groups"]), "copies": copied,
        "source_inputs": {name: {"path": str(v[0]), "bytes": len(v[1]),
            "sha256": digest(v[1]), "identity": v[2]} for name, v in captured.items()},
        "layout": {"path": str(layout_path), "bytes": len(layout_raw), "sha256": digest(layout_raw)},
        "preparer": {"path": str(self_path), "bytes": len(self_raw), "sha256": digest(self_raw)}}
    report = output / "RESULT.json"
    report.write_text(json.dumps(result, sort_keys=True, indent=2) + chr(10))
    print(json.dumps({"status": "PASS", "source_data_only": True, "groups": len(layout["groups"]),
        "inputs": len(captured), "copies": len(copied), "result": str(report)}))

if __name__ == "__main__":
    main()
