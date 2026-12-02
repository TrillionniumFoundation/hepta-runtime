#!/usr/bin/env python3
"""Retain a complete ordinary evidence tree in one independently read zstd TAR.

This is transport only. It never executes an archived image or grants native
qualification. The original test and cold deadlines are owned by their callers.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tarfile
import time

SECONDS = 60
CLEANUP_SECONDS = 3
ROOTS = ()

def require(value, message):
    if not value:
        raise ValueError(message)

def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)

def relative(name):
    require(type(name) is str and name and "\0" not in name
            and not name.startswith("/")
            and all(part not in ("", ".", "..") for part in name.split("/")),
            "an ordinary relative archive path is required")
    return name

def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")

def inventory(source, roots, *, read_bytes):
    source = source.absolute()
    require(source.resolve(strict=True) == source and source.is_dir(),
            "source root must be an ordinary directory")
    rows, identities, present, missing = {}, {}, [], []
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    root_fd = os.open(source, flags | os.O_DIRECTORY)
    try:
        def visit(parent, name, path):
            relative(path)
            before = os.stat(name, dir_fd=parent, follow_symlinks=False)
            mode = stat.S_IMODE(before.st_mode)
            require(mode <= 0o777, "special permissions cannot be transported: " + path)
            identities[path] = fingerprint(before)
            if stat.S_ISDIR(before.st_mode):
                fd = os.open(name, flags | os.O_DIRECTORY, dir_fd=parent)
                try:
                    require(fingerprint(os.fstat(fd)) == fingerprint(before),
                            "source directory was replaced: " + path)
                    rows[path] = {"kind": "directory", "mode": mode}
                    with os.scandir(fd) as entries:
                        names = sorted(entry.name for entry in entries)
                    for child in names:
                        visit(fd, child, path + "/" + child)
                    require(fingerprint(os.fstat(fd)) == fingerprint(before),
                            "source directory changed during its read: " + path)
                finally:
                    os.close(fd)
            else:
                require(stat.S_ISREG(before.st_mode), "non-regular evidence member: " + path)
                row = {"kind": "file", "mode": mode, "bytes": before.st_size}
                if read_bytes:
                    digest = hashlib.sha256()
                    count = 0
                    fd = os.open(name, flags, dir_fd=parent)
                    with os.fdopen(fd, "rb") as stream:
                        require(fingerprint(os.fstat(stream.fileno())) == fingerprint(before),
                                "source file was replaced: " + path)
                        while block := stream.read(1024 * 1024):
                            count += len(block)
                            require(count <= before.st_size, "source file grew: " + path)
                            digest.update(block)
                        require(count == before.st_size
                                and fingerprint(os.fstat(stream.fileno())) == fingerprint(before),
                                "source file changed during its read: " + path)
                    row["sha256"] = digest.hexdigest()
                rows[path] = row
            require(fingerprint(os.stat(name, dir_fd=parent, follow_symlinks=False)) == fingerprint(before),
                    "source member changed at terminal readback: " + path)
        for name in roots:
            require("/" not in relative(name), "transport roots must be direct children")
            try:
                os.stat(name, dir_fd=root_fd, follow_symlinks=False)
            except FileNotFoundError:
                missing.append(name)
                continue
            present.append(name)
            visit(root_fd, name, name)
    finally:
        os.close(root_fd)
    require(present, "no requested evidence exists")
    return rows, identities, present, missing

def read_archive(path, expected, stderr_path):
    observed = {}
    with stderr_path.open("xb") as stderr:
        process = subprocess.Popen(
            ["/usr/bin/zstd", "-d", "-q", "-c", str(path)],
            stdout=subprocess.PIPE, stderr=stderr)
        try:
            with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
                for member in archive:
                    name = member.name.rstrip("/") if member.isdir() else member.name
                    relative(name)
                    require(name in expected and name not in observed,
                            "extra or duplicate transported member")
                    row = expected[name]
                    require(member.mode == row["mode"], "transported mode differs: " + name)
                    if row["kind"] == "directory":
                        require(member.isdir(), "transported directory kind differs: " + name)
                        actual = {"kind": "directory", "mode": member.mode}
                    else:
                        require(member.isfile() and not member.islnk()
                                and member.size == row["bytes"],
                                "transported file kind or size differs: " + name)
                        digest = hashlib.sha256()
                        count = 0
                        stream = archive.extractfile(member)
                        while block := stream.read(1024 * 1024):
                            count += len(block)
                            require(count <= row["bytes"], "transported file exceeds its extent")
                            digest.update(block)
                        actual = {"kind": "file", "mode": member.mode, "bytes": count,
                                  "sha256": digest.hexdigest()}
                    require(actual == row, "complete transported bytes differ: " + name)
                    observed[name] = actual
            # Consume the complete decoder stream and checksum trailer.
            while process.stdout.read(1024 * 1024):
                pass
            require(process.wait(timeout=CLEANUP_SECONDS) == 0, "complete zstd decoder failed")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=CLEANUP_SECONDS)
            process.stdout.close()
    require(observed == expected, "complete transported member domain differs")
    return {"entries": len(observed), "files": sum(row["kind"] == "file" for row in observed.values()),
            "logical_bytes": sum(row.get("bytes", 0) for row in observed.values())}

def pack(source, output, roots=ROOTS):
    source, output = source.absolute(), output.absolute()
    require(source.resolve(strict=True) == source and output.resolve(strict=True) == output,
            "ordinary independent source and output paths required")
    require(all(not output.is_relative_to(source / name) for name in roots),
            "archive output cannot be inside a retained evidence member")
    started = time.monotonic()
    rows, before, present, missing = inventory(source, roots, read_bytes=True)
    write_json(output / "original-members.json", rows)
    names = output / "members.nul"
    names.write_bytes(b"".join(os.fsencode(name) + b"\0" for name in sorted(rows)))
    archive = output / "native-complete-evidence.tar.zst"
    with (output / "tar.stdout").open("xb") as stdout, (output / "tar.stderr").open("xb") as stderr:
        process = subprocess.Popen([
            "/usr/bin/tar", "--format=pax", "--sort=name", "--no-recursion",
            "--hard-dereference", "-I", "/usr/bin/zstd -T2 -3 --long=27 -q",
            "-cf", str(archive), "-C", str(source), "--null",
            "--verbatim-files-from", "-T", str(names)], stdout=stdout, stderr=stderr)
        try:
            require(process.wait() == 0, "complete original archive writer failed")
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=CLEANUP_SECONDS)
    write_seconds = time.monotonic() - started
    decoded = read_archive(archive, rows, output / "decoder.stderr")
    _, after, after_present, after_missing = inventory(source, roots, read_bytes=False)
    require(before == after and present == after_present and missing == after_missing,
            "source evidence namespace or identities changed while packing")
    digest = hashlib.sha256()
    with archive.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            digest.update(block)
    report = {"schema": "hepta.runtime.complete-evidence-tree.v1", "complete": True,
              "qualification_granted": False, "production_authority_changed": False,
              "source": str(source), "requested_roots": list(roots),
              "present_roots": present, "missing_roots": missing,
              "encoding": "zstd-tar", "compression": {"threads": 2, "level": 3, "window_log": 27},
              "source_read_and_pack_seconds": write_seconds,
              "complete_pack_and_readback_seconds": time.monotonic() - started,
              "readback": decoded,
              "members": {"bytes": (output / "original-members.json").stat().st_size,
                          "sha256": hashlib.sha256((output / "original-members.json").read_bytes()).hexdigest()},
              "archive": {"path": archive.name, "bytes": archive.stat().st_size,
                          "sha256": digest.hexdigest()}}
    write_json(output / "transport.json", report)
    print(json.dumps(report, sort_keys=True), flush=True)
    return report

def own(command, output, seconds=SECONDS):
    """Hold the leader waitable until its whole process group is reclaimed."""
    started = time.monotonic()
    with (output / "archive-worker.stdout").open("xb") as stdout, (output / "archive-worker.stderr").open("xb") as stderr:
        process = subprocess.Popen(command, stdout=stdout, stderr=stderr, start_new_session=True)
        timed_out = False
        owner_error = None
        try:
            while True:
                observed = os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                if observed is not None:
                    break
                if time.monotonic() - started >= seconds:
                    timed_out = True
                    break
                time.sleep(0.01)
        except BaseException as error:
            owner_error = {"type": type(error).__name__, "message": str(error)}
        finally:
            work_seconds = time.monotonic() - started
            cleanup = time.monotonic()
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            code = process.wait(timeout=CLEANUP_SECONDS)
            cleanup_seconds = time.monotonic() - cleanup
    record = {"schema": "hepta.runtime.complete-evidence-owner.v1",
              "work_budget_seconds": seconds, "cleanup_budget_seconds": CLEANUP_SECONDS,
              "work_seconds": work_seconds, "cleanup_seconds": cleanup_seconds,
              "timed_out": timed_out, "child_exit": code, "owner_error": owner_error,
              "complete": owner_error is None and not timed_out and work_seconds <= seconds
                          and code == 0 and cleanup_seconds <= CLEANUP_SECONDS}
    write_json(output / "archive-owner.json", record)
    return record

