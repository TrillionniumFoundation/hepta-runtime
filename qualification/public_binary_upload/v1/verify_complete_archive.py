#!/usr/bin/env python3
"""Read every retained byte and independently restore the closed public207 tree."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import socket
import stat
import tarfile
import time

EXPECTED_ARCHIVE = {"bytes": 108272064, "sha256": "9ef329ed95d88abb2fa4ab1901557607ff535a67caca2b865c41ab69b2cf5f15"}
EXPECTED_INDEX = {"bytes": 6382767, "sha256": "cb4cac5f9c4aeab58272bcc379b38e34de7b3391123e5e840427522bfe3f9176"}


def digest(path):
    sha = hashlib.sha256()
    size = 0
    with path.open("rb") as stream:
        while part := stream.read(1048576):
            sha.update(part)
            size += len(part)
    return {"bytes": size, "sha256": sha.hexdigest()}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--archive", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args()
    started = time.monotonic()
    assert digest(a.archive) == EXPECTED_ARCHIVE
    a.output.mkdir(parents=True, exist_ok=False)
    cas = a.output / "objects"
    cas.mkdir()
    restored = a.output / "restored"
    restored.mkdir()
    names = set()
    objects = {}
    index = None
    with tarfile.open(a.archive, "r|xz") as archive:
        for member in archive:
            assert member.isfile() and member.name not in names
            names.add(member.name)
            source = archive.extractfile(member)
            assert source is not None
            if member.name == "INDEX.json":
                raw = source.read()
                assert {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()} == EXPECTED_INDEX
                index = json.loads(raw)
                (a.output / "INDEX.json").write_bytes(raw)
            else:
                pieces = member.name.split("/")
                assert len(pieces) == 2 and pieces[0] == "objects"
                sha = pieces[1]
                assert len(sha) == 64 and all(c in "0123456789abcdef" for c in sha)
                destination = cas / sha
                with destination.open("xb") as target:
                    shutil.copyfileobj(source, target, 1048576)
                got = digest(destination)
                assert got == {"bytes": member.size, "sha256": sha}
                objects[sha] = got
    assert index is not None and len(objects) == 6555
    rows = index["records"]
    assert len(rows) == 21047
    counts = collections.Counter(row["kind"] for row in rows)
    assert dict(counts) == {"directory": 2385, "file": 18629, "fifo": 13, "socket_inode": 10, "symlink": 10}
    assert sum(row.get("bytes", 0) for row in rows) == 1772670835
    assert {row["sha256"] for row in rows if row["kind"] == "file"} == set(objects)
    paths = {}
    for row in rows:
        path = PurePosixPath(row["path"])
        assert path.is_absolute() and ".." not in path.parts and str(path) == row["path"]
        destination = restored.joinpath(*path.parts[1:])
        assert row["path"] not in paths
        paths[row["path"]] = destination
        destination.parent.mkdir(parents=True, exist_ok=True)
        if row["kind"] == "directory":
            destination.mkdir(exist_ok=True)
    groups = {}
    original_group_counts = collections.Counter()
    for row in rows:
        kind = row["kind"]
        if kind == "directory":
            continue
        destination = paths[row["path"]]
        if kind == "file":
            assert objects[row["sha256"]] == {"bytes": row["bytes"], "sha256": row["sha256"]}
            key = (row["device"], row["inode"])
            original_group_counts[key] += 1
            if key in groups:
                prior, reference = groups[key]
                assert all(row[k] == reference[k] for k in ("bytes", "sha256", "mode", "mtime_ns"))
                os.link(prior, destination)
            else:
                shutil.copyfile(cas / row["sha256"], destination)
                groups[key] = (destination, row)
        elif kind == "symlink":
            os.symlink(row["target"], destination)
        elif kind == "fifo":
            os.mkfifo(destination, row["mode"])
        elif kind == "socket_inode":
            old = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.chdir(destination.parent)
                with socket.socket(socket.AF_UNIX) as carrier:
                    carrier.bind(destination.name)
            finally:
                os.fchdir(old)
                os.close(old)
        else:
            raise AssertionError(kind)
        if kind != "symlink":
            os.chmod(destination, row["mode"])
        os.utime(destination, ns=(row["mtime_ns"], row["mtime_ns"]), follow_symlinks=False)
    for row in sorted((r for r in rows if r["kind"] == "directory"), key=lambda r: -len(r["path"])):
        destination = paths[row["path"]]
        os.chmod(destination, row["mode"])
        os.utime(destination, ns=(row["mtime_ns"], row["mtime_ns"]), follow_symlinks=False)
    actual_groups = {}
    for row in rows:
        destination = paths[row["path"]]
        info = destination.lstat()
        assert stat.S_IMODE(info.st_mode) == row["mode"]
        assert info.st_mtime_ns == row["mtime_ns"]
        kind = row["kind"]
        checks = {"file": stat.S_ISREG, "directory": stat.S_ISDIR, "symlink": stat.S_ISLNK,
                  "fifo": stat.S_ISFIFO, "socket_inode": stat.S_ISSOCK}
        assert checks[kind](info.st_mode)
        if kind == "file":
            assert digest(destination) == {"bytes": row["bytes"], "sha256": row["sha256"]}
            oldkey = (row["device"], row["inode"])
            newkey = (info.st_dev, info.st_ino)
            assert actual_groups.setdefault(oldkey, newkey) == newkey
        elif kind == "symlink":
            assert os.readlink(destination) == row["target"]
    binding = next(r for r in rows if r["path"].endswith("runtime-native-health/native/runtime_mcp_sources.json"))
    binding_path = paths[binding["path"]]
    assert digest(binding_path)["sha256"] == "4de38951a2a0f70766ac8c65f147b26415db2e59744329031ce33ece01e1010c"
    bound = json.loads(binding_path.read_bytes())["sources"]
    assert len(bound) == 1420
    runtime = binding_path.parent.parent
    for relative, expected in bound.items():
        assert digest(runtime / relative) == expected
    assert digest(a.archive) == EXPECTED_ARCHIVE
    report = {"schema": "hepta.runtime.public207.remote-complete-readback.v1", "status": "PASS",
              "archive": {"path": str(a.archive), **EXPECTED_ARCHIVE}, "index": EXPECTED_INDEX,
              "records": len(rows), "kinds": dict(counts), "unique_objects": len(objects),
              "regular_bytes": sum(r.get("bytes", 0) for r in rows), "source_count": len(bound),
              "source_binding": digest(binding_path), "cas_all_objects_readback": True,
              "all_regular_files_materialized_and_readback": True, "all_modes_mtime_and_links_verified": True,
              "all_fifo_and_socket_inodes_recreated": True,
              "retained_hardlink_groups": sum(n > 1 for n in original_group_counts.values()),
              "retained_hardlink_identity_verified": True, "archive_second_full_hash_verified": True,
              "restored_root": str(restored), "seconds": time.monotonic() - started,
              "whole_runtime_replaced": False, "old_stack_removal_authorized": False}
    (a.output / "READBACK.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
