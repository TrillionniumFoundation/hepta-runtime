#!/usr/bin/env python3
"""Export and independently reread one complete current Git source object set.

This transports source bytes only. It invokes no runtime, compiler or gate and
imports no qualification from another commit. Parent history is not exported.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tempfile
import time


ENV = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0"}
MAX_BLOB = 32 << 20
MAX_PACK = 512 << 20


def require(condition, message):
    if not condition:
        raise ValueError(message)


def dump(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, separators=(",", ":"))
        stream.write("\n")


def identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
            info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def file_pin(path, *, blob=False):
    require(path.resolve(strict=True) == path, "file path crosses a symlink")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "expected one regular file")
    sha = hashlib.sha256()
    git_sha = hashlib.sha1(b"blob " + str(before.st_size).encode() + b"\0")
    count = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1 << 20):
            count += len(chunk)
            sha.update(chunk)
            git_sha.update(chunk)
        require(identity(os.fstat(stream.fileno())) == identity(before), "opened source file changed")
    require(identity(path.lstat()) == identity(before) and count == before.st_size,
            "source file changed during readback")
    result = {"bytes": count, "sha256": sha.hexdigest()}
    if blob:
        result.update(git_blob=git_sha.hexdigest(), mode=stat.S_IMODE(before.st_mode))
    return result


def git(repository, *arguments, stdin=None, timeout=60):
    process = subprocess.run(["git", "-C", str(repository), *arguments], input=stdin,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             timeout=timeout, env=ENV)
    require(process.returncode == 0,
            "Git source operation failed: " + " ".join(arguments[:2]) + ": "
            + process.stderr.decode(errors="replace")[:1024])
    return process.stdout


def tree_inventory(repository, head):
    paths = {}
    objects = {head: "commit", git(repository, "rev-parse", head + "^{tree}").decode().strip(): "tree"}
    for record in git(repository, "ls-tree", "-r", "-t", "-z", head).split(b"\0"):
        if not record:
            continue
        metadata, name = record.split(b"\t", 1)
        mode, kind, oid = metadata.decode("ascii").split()
        require(re.fullmatch("[0-9a-f]{40}", oid) is not None, "invalid Git object name")
        name = name.decode("utf-8")
        pure = PurePosixPath(name)
        require(not pure.is_absolute() and all(part not in ("", ".", "..") for part in name.split("/"))
                and "\\" not in name, "nonportable source path")
        require(kind in ("tree", "blob") and (kind != "blob" or mode in ("100644", "100755")),
                "source contains a symlink, submodule or unsupported mode")
        require(oid not in objects or objects[oid] == kind, "object type changed")
        objects[oid] = kind
        if kind == "blob":
            require(name not in paths, "duplicate Git source path")
            paths[name] = {"git_blob": oid, "mode": 0o755 if mode == "100755" else 0o644}
    require(paths, "empty source inventory")
    return paths, objects


def object_readback(repository, objects, deadline):
    """Read every full object from Git, independently calculating both hashes."""
    rows = {}
    ordered = sorted(objects)
    require(time.monotonic() < deadline, "source object metadata deadline exceeded")
    metadata = git(repository, "cat-file", "--batch-check", stdin=("\n".join(ordered) + "\n").encode(),
                   timeout=min(30, deadline - time.monotonic())).decode("ascii").splitlines()
    require(time.monotonic() < deadline and len(metadata) == len(ordered), "object metadata readback is late or incomplete")
    batches = []
    batch = []
    batch_bytes = 0
    sizes = {}
    for oid, line in zip(ordered, metadata):
        fields = line.split()
        require(len(fields) == 3 and fields[:2] == [oid, objects[oid]], "object metadata identity differs")
        size = int(fields[2])
        require(0 <= size <= MAX_BLOB, "object exceeds the explicit transport bound")
        sizes[oid] = size
        if batch and (len(batch) >= 128 or batch_bytes + size > MAX_BLOB):
            batches.append(batch)
            batch = []
            batch_bytes = 0
        batch.append(oid)
        batch_bytes += size
    if batch:
        batches.append(batch)
    for batch in batches:
        require(time.monotonic() < deadline, "source object readback deadline exceeded")
        wire = git(repository, "cat-file", "--batch", stdin=("\n".join(batch) + "\n").encode(),
                   timeout=min(30, deadline - time.monotonic()))
        require(time.monotonic() < deadline, "source object readback returned after its deadline")
        position = 0
        for expected in batch:
            end = wire.find(b"\n", position)
            require(end >= position, "missing object readback header")
            fields = wire[position:end].decode("ascii").split()
            require(len(fields) == 3 and fields[0] == expected and fields[1] == objects[expected],
                    "object readback identity or type differs")
            size = int(fields[2])
            require(size == sizes[expected], "object content size changed after metadata admission")
            position = end + 1
            raw = wire[position:position + size]
            require(len(raw) == size and wire[position + size:position + size + 1] == b"\n",
                    "object bytes are incomplete")
            require(hashlib.sha1(fields[1].encode() + b" " + str(size).encode() + b"\0" + raw).hexdigest() == expected,
                    "complete object bytes do not match their Git object name")
            rows[expected] = {"type": fields[1], "bytes": size, "sha256": hashlib.sha256(raw).hexdigest()}
            position += size + 1
        require(position == len(wire), "object reader emitted an unexpected suffix")
    return rows


def main():
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "invoke this source reader with -I -B and assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--expected-head", required=True)
    parser.add_argument("--expected-tree", required=True)
    parser.add_argument("--expected-path-count", type=int, required=True)
    parser.add_argument("--expected-blob-count", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(all(re.fullmatch("[0-9a-f]{40}", value) for value in (args.expected_head, args.expected_tree)),
            "full source commit and tree pins are required")
    source = args.source.resolve(strict=True)
    output = args.output.absolute()
    require(not output.exists(), "a fresh source transport directory is required")
    output.mkdir(mode=0o700, parents=True)
    output = output.resolve(strict=True)
    require(not output.is_relative_to(source), "transport output must be outside the source checkout")
    begun = time.monotonic()
    deadline = begun + 600
    report = {"schema": "hepta.runtime.exact-source-export.v1", "status": "HOLD",
              "source_head": args.expected_head, "source_tree": args.expected_tree,
              "qualification_inherited": False, "runtime_or_compiler_executed": False,
              "whole_release_qualified": False, "parent_history_exported": False,
              "producer_commit": os.environ.get("GITHUB_SHA"), "run_id": os.environ.get("GITHUB_RUN_ID"),
              "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"), "source_transport_deadline_seconds": 600,
              "producer_script": file_pin(Path(__file__).resolve(strict=True))}
    try:
        require(git(source, "rev-parse", "HEAD").decode().strip() == args.expected_head, "source head differs")
        require(git(source, "rev-parse", "HEAD^{tree}").decode().strip() == args.expected_tree, "source tree differs")
        require(not git(source, "status", "--porcelain", "--untracked-files=all"), "source checkout is not clean")
        paths, objects = tree_inventory(source, args.expected_head)
        require(len(paths) == args.expected_path_count, "complete source path count differs")
        require(sum(kind == "blob" for kind in objects.values()) == args.expected_blob_count,
                "complete distinct source blob count differs")
        before_objects = object_readback(source, objects, deadline)
        manifest = {}
        for name, expected in sorted(paths.items()):
            require(time.monotonic() < deadline, "complete source path readback deadline exceeded")
            actual = file_pin(source / name, blob=True)
            require(actual["git_blob"] == expected["git_blob"] and actual["mode"] == expected["mode"],
                    "checked-out source bytes or mode differ: " + name)
            object_row = before_objects[expected["git_blob"]]
            require(actual["bytes"] == object_row["bytes"] and actual["sha256"] == object_row["sha256"],
                    "checked-out source and Git bytes differ: " + name)
            manifest[name] = actual
        dump(output / "source-files.json", {"head": args.expected_head, "tree": args.expected_tree, "files": manifest})
        dump(output / "source-objects.json", {"head": args.expected_head, "tree": args.expected_tree,
                                             "parent_history_exported": False, "objects": before_objects})
        # No --revs: the input is exactly this commit, its trees and its blobs.
        # Its parent names remain in the actual commit bytes but no parent is
        # requested merely because it is part of repository history.
        with (output / "source.objects.pack").open("xb") as stream:
            packed = subprocess.run(["git", "-C", str(source), "pack-objects", "--stdout"],
                                    input=("\n".join(sorted(objects)) + "\n").encode(),
                                    stdout=stream, stderr=subprocess.PIPE, env=ENV,
                                    timeout=min(180, deadline - time.monotonic()))
        report["pack_command"] = {"returncode": packed.returncode, "stderr": packed.stderr.decode(errors="replace")}
        require(packed.returncode == 0, "packing the exact object set failed")
        require(time.monotonic() < deadline, "source object pack returned after the transport deadline")
        pack_pin = file_pin(output / "source.objects.pack")
        require(32 < pack_pin["bytes"] < MAX_PACK, "packed source exceeds the artifact transport bound")
        with tempfile.TemporaryDirectory(prefix="hia-source-independent-readback-", dir=output.parent) as temporary:
            isolated = Path(temporary)
            git(isolated, "init", "--bare", ".")
            with (output / "source.objects.pack").open("rb") as stream:
                imported = subprocess.run(["git", "-C", str(isolated), "index-pack", "--stdin"],
                                          stdin=stream, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                          env=ENV, timeout=min(180, deadline - time.monotonic()))
            report["independent_import_command"] = {"returncode": imported.returncode,
                "stdout": imported.stdout.decode(errors="replace"), "stderr": imported.stderr.decode(errors="replace")}
            require(imported.returncode == 0, "independent current-source pack import failed")
            require(time.monotonic() < deadline, "independent import returned after the transport deadline")
            independently_observed_paths, independently_observed_objects = tree_inventory(isolated, args.expected_head)
            require(independently_observed_paths == paths and independently_observed_objects == objects,
                    "isolated imported source graph differs")
            all_imported = git(isolated, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)").decode().splitlines()
            require(len(all_imported) == len(objects) and set(all_imported) == set(objects),
                    "object pack contains a missing or extra object")
            require(object_readback(isolated, objects, deadline) == before_objects,
                    "full independent imported object bytes differ")
        require(file_pin(output / "source.objects.pack") == pack_pin, "object pack changed after independent readback")
        require(not git(source, "status", "--porcelain", "--untracked-files=all"), "export changed the source checkout")
        require(git(source, "rev-parse", "HEAD").decode().strip() == args.expected_head, "source head changed")
        require(time.monotonic() < deadline, "complete source transport exceeded its deadline")
        report.update(status="COMPLETE_CURRENT_SOURCE_BYTES_EXPORTED", complete_paths=len(paths),
                      distinct_blobs=args.expected_blob_count, distinct_trees=sum(v == "tree" for v in objects.values()),
                      commits=1, objects=len(objects), source_bytes=sum(v["bytes"] for v in manifest.values()),
                      independently_imported_and_fully_read=True, complete_path_mode_blob_sha256_readback=True,
                      git_clean=True, pack=pack_pin, files=file_pin(output / "source-files.json"),
                      object_inventory=file_pin(output / "source-objects.json"))
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        report["seconds"] = time.monotonic() - begun
        dump(output / "report.json", report)
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if report["status"] == "COMPLETE_CURRENT_SOURCE_BYTES_EXPORTED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
