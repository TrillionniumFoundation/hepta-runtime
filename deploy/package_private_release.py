#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Retain the real release build and package the existing v1 private artifact.

This records source/build custody. It does not infer compiler correctness or an
installed-service qualification from a successful Cargo command.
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
import tarfile
import time

BUILD_ARGV = ["cargo", "+1.95.0", "build", "--locked", "--release"]
BINARIES = ("hepta-runtime", "hepta-runtime-jobctl")
MAX_FILE = 512 << 20


def require(value, message):
    if not value:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def document(raw):
    def pairs(rows):
        result = {}
        for key, value in rows:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result

    def nonfinite(value):
        raise ValueError("non-finite JSON number: " + value)

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=nonfinite)


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def relative(value):
    require(type(value) is str and value and "\\" not in value
            and not any(ord(char) < 32 for char in value), "invalid package path")
    path = PurePosixPath(value)
    require(not path.is_absolute() and str(path) == value
            and all(part not in {"", ".", ".."} for part in value.split("/")),
            "package path must be normalized and relative")
    return value


def capture(path, *, maximum=MAX_FILE):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "input traverses a symbolic link")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        admitted = {"regular": stat.S_ISREG(before.st_mode),
                    "within_bound": before.st_size <= maximum,
                    "protected_mode": not before.st_mode & 0o7022}
        require(all(admitted.values()), "input is not a bounded private ordinary file: "
                + canonical({"path": str(path), "requirements": admitted,
                    "maximum_bytes": maximum, "fstat": {"device": before.st_dev,
                    "inode": before.st_ino, "mode": format(before.st_mode, "06o"),
                    "uid": before.st_uid, "gid": before.st_gid, "links": before.st_nlink,
                    "bytes": before.st_size}}).decode())
        chunks = []
        remaining = before.st_size + 1
        while remaining:
            part = os.read(fd, min(1 << 20, remaining))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
        raw = b"".join(chunks)
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink",
                  "st_size", "st_mtime_ns", "st_ctime_ns")
        identity = lambda row: tuple(getattr(row, name) for name in fields)
        after = os.fstat(fd)
        require(identity(before) == identity(after) == identity(path.stat(follow_symlinks=False))
                and len(raw) == before.st_size, "input changed during capture")
        return raw, {"sha256": sha256(raw), "bytes": len(raw),
                     "mode": format(stat.S_IMODE(before.st_mode), "04o")}
    finally:
        os.close(fd)


def write_new(path, raw, mode=0o600):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
        os.fchmod(stream.fileno(), mode)


def write_json(path, value):
    write_new(path, json.dumps(value, indent=2, sort_keys=True, allow_nan=False).encode() + b"\n")


def git(root, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args], timeout=60)


def source_snapshot(root, expected_commit):
    root = Path(root).absolute()
    require(root.resolve(strict=True) == root and root.is_dir(), "source root is not canonical")
    require(type(expected_commit) is str and re.fullmatch(r"[0-9a-f]{40}", expected_commit),
            "source must be pinned to one complete Git commit")
    require(git(root, "rev-parse", "HEAD").decode().strip() == expected_commit,
            "source HEAD differs from the requested commit")
    require(not git(root, "status", "--porcelain", "--untracked-files=no"), "tracked source is dirty")
    rows = {}
    for entry in git(root, "ls-tree", "-r", "-z", expected_commit).split(b"\0"):
        if not entry:
            continue
        metadata, name = entry.split(b"\t", 1)
        mode, kind, blob = metadata.decode().split(" ")
        name = relative(name.decode("utf-8"))
        require(kind == "blob" and mode in {"100644", "100755", "120000"},
                "source contains an unsupported Git entry")
        path = root / name
        if mode == "120000":
            require(path.is_symlink(), "tracked symbolic link changed type")
            raw = os.fsencode(os.readlink(path))
        else:
            raw, info = capture(path)
            require(bool(int(info["mode"], 8) & 0o111) == (mode == "100755"),
                    "tracked source executable mode changed")
        actual_blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(actual_blob == blob, "materialized source differs from Git: " + name)
        rows[name] = {"mode": mode, "blob": blob, "sha256": sha256(raw), "bytes": len(raw)}
    require(bool(rows), "empty source tree")
    require(git(root, "rev-parse", "HEAD").decode().strip() == expected_commit
            and not git(root, "status", "--porcelain", "--untracked-files=no"), "source HEAD/status changed during capture")
    return {"schema": "hepta.runtime.release-source.v1", "commit": expected_commit,
            "tree": git(root, "rev-parse", expected_commit + "^{tree}").decode().strip(), "files": rows}


def build_runtime(root, output, expected_commit):
    root, output = Path(root).absolute(), Path(output).absolute()
    output.mkdir(parents=True, exist_ok=False)
    before = source_snapshot(root, expected_commit)
    write_json(output / "source-before.json", before)
    receipt = {"schema": "hepta.runtime.private-release-build.v1", "status": "STARTED",
               "command": BUILD_ARGV, "source_commit": expected_commit, "source_tree": before["tree"],
               "source_snapshot_sha256": sha256(canonical(before)), "binaries": {},
               "production_activated": False}
    started, returncode = time.monotonic(), None
    try:
        receipt["rustc_version"] = subprocess.check_output(["rustc", "+1.95.0", "--version", "--verbose"], text=True).strip()
        receipt["cargo_version"] = subprocess.check_output(["cargo", "+1.95.0", "--version"], text=True).strip()
        env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(root / "target"))
        receipt["environment"] = {name: env.get(name) for name in (
            "CARGO_INCREMENTAL", "CARGO_TARGET_DIR", "CARGO_BUILD_JOBS", "RUSTFLAGS")}
        with (output / "build.stdout").open("xb") as stdout, (output / "build.stderr").open("xb") as stderr:
            result = subprocess.run(BUILD_ARGV, cwd=root, env=env, stdout=stdout, stderr=stderr)
        returncode = result.returncode
        require(returncode == 0, "original locked release build failed")
        after = source_snapshot(root, expected_commit)
        write_json(output / "source-after.json", after)
        require(canonical(after) == canonical(before), "source changed during the build")
        for name in BINARIES:
            _, identity = capture(root / "target/release" / name)
            require(int(identity["mode"], 8) & 0o111, "release binary is not executable")
            receipt["binaries"][name] = identity
        receipt["status"] = "PASS"
    except BaseException as exc:
        receipt.update(status="FAIL", error={"type": type(exc).__name__, "message": str(exc)})
        raise
    finally:
        receipt.update(returncode=returncode, elapsed_seconds=time.monotonic() - started)
        write_json(output / "build-receipt.json", receipt)
    return receipt


class Stager:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=False)
        self.files = {}

    def bytes(self, name, raw, mode=0o600):
        name = relative(name)
        require(name != "manifest.json" and name not in self.files, "duplicate or reserved package member")
        require(type(raw) is bytes and len(raw) <= MAX_FILE and type(mode) is int
                and 0 <= mode <= 0o777 and not mode & 0o22, "invalid package member bytes or mode")
        write_new(self.root / name, raw, mode)
        self.files[name] = {"sha256": sha256(raw), "bytes": len(raw), "mode": format(mode, "04o")}
        return self.files[name]

    def file(self, path, name, *, expected=None):
        raw, info = capture(path)
        require(expected is None or canonical(info) == canonical(expected), "staged input differs from its receipt")
        return self.bytes(name, raw, int(info["mode"], 8))

    def finish(self, output, manifest, archive_name="hepta-runtime-release.tar.gz"):
        require("files" not in manifest, "package inventory must come from staged bytes")
        observed = {}
        for path in self.root.rglob("*"):
            require(not path.is_symlink(), "staged package contains a symbolic link")
            if not path.is_dir():
                observed[str(path.relative_to(self.root))] = capture(path)[1]
        require(canonical(observed) == canonical(self.files), "staged bytes changed before publication")
        manifest = {**manifest, "files": dict(self.files)}
        write_json(self.root / "manifest.json", manifest)
        write_json(Path(output) / "manifest.json", manifest)
        archive_path = Path(output) / relative(archive_name)
        with tarfile.open(archive_path, "x:gz") as archive:
            archive.add(self.root, arcname="hepta-runtime", recursive=True)
        expected = {**self.files, "manifest.json": capture(self.root / "manifest.json")[1]}
        retained = {}
        with tarfile.open(archive_path, "r:gz") as archive:
            for member in archive:
                if member.isdir():
                    continue
                require(member.isfile() and member.name.startswith("hepta-runtime/"), "published archive changed member type/root")
                name = member.name.removeprefix("hepta-runtime/")
                require(name not in retained and name in expected, "published archive changed member set")
                require(member.size == expected[name]["bytes"] and format(member.mode, "04o") == expected[name]["mode"],
                        "published archive changed member length/mode")
                stream = archive.extractfile(member)
                require(stream is not None, "published archive lost member data")
                raw = stream.read(member.size + 1)
                retained[name] = {"sha256": sha256(raw), "bytes": len(raw), "mode": format(member.mode, "04o")}
        require(canonical(retained) == canonical(expected), "published archive bytes differ from their manifest")
        return manifest


def admit_build(root, build_output, expected_commit):
    before = document(capture(Path(build_output) / "source-before.json", maximum=16 << 20)[0])
    receipt = document(capture(Path(build_output) / "build-receipt.json", maximum=1 << 20)[0])
    require(receipt.get("schema") == "hepta.runtime.private-release-build.v1"
            and receipt.get("status") == "PASS" and type(receipt.get("returncode")) is int
            and receipt["returncode"] == 0 and receipt.get("command") == BUILD_ARGV
            and receipt.get("source_commit") == expected_commit
            and receipt.get("source_snapshot_sha256") == sha256(canonical(before))
            and set(receipt.get("binaries", {})) == set(BINARIES), "release build receipt is incomplete or foreign")
    actual = source_snapshot(root, expected_commit)
    require(canonical(actual) == canonical(before) and receipt.get("source_tree") == before["tree"],
            "release build does not bind the current complete source")
    after = document(capture(Path(build_output) / "source-after.json", maximum=16 << 20)[0])
    require(canonical(after) == canonical(before), "build source changed")
    return before, receipt


def package_runtime(root, output, build_output, expected_commit):
    root, output, build_output = map(lambda p: Path(p).absolute(), (root, output, build_output))
    before, receipt = admit_build(root, build_output, expected_commit)
    stage = Stager(output / "bundle")
    for name in BINARIES:
        stage.file(root / "target/release" / name, "bin/" + name, expected=receipt["binaries"][name])
    for name in before["files"]:
        if name.startswith("deploy/"):
            stage.file(root / name, name)
    for name in ("source-before.json", "source-after.json", "build-receipt.json", "build.stdout", "build.stderr"):
        stage.file(build_output / name, "provenance/" + name)
    require(canonical(source_snapshot(root, expected_commit)) == canonical(before), "source changed during packaging")
    return stage.finish(output, {
        "schema": "hepta-runtime-release-manifest-v1", "source_commit": expected_commit,
        "source_tree": before["tree"], "cargo_lock_sha256": before["files"]["Cargo.lock"]["sha256"],
        "rustc_version": receipt["rustc_version"], "cargo_version": receipt["cargo_version"],
        "build_command": " ".join(BUILD_ARGV), "build_receipt_sha256": sha256(canonical(receipt)),
        "source_snapshot_sha256": sha256(canonical(before)), "production_activated": False})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build-runtime", "package-runtime"))
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--expected-source", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--build-output", type=Path)
    args = parser.parse_args(argv)
    require((args.build_output is not None) == (args.command == "package-runtime"), "build output is required only for packaging")
    if args.command == "build-runtime":
        result = build_runtime(args.source, args.output, args.expected_source)
    else:
        result = package_runtime(args.source, args.output, args.build_output, args.expected_source)
    print(json.dumps({"schema": result["schema"], "source_commit": result["source_commit"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
