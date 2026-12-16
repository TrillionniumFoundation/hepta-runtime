# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Control and byte-custody helpers; no model or numerical imports."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path("/home/qian-qi/wsp_weightcode_scan_published_replay_desktop_20261215_5177_v1")
PYTHON = Path("/home/qian-qi/.local/share/uv/python/cpython-3.13.12-linux-x86_64-gnu/bin/python")
PYTHON_IMAGE = Path("/home/qian-qi/.local/share/uv/python/cpython-3.13.12-linux-x86_64-gnu/bin/python3.13")
PYTHON_BYTES = 29294624
PYTHON_SHA = "2f0d1c19c42c46668594cf96d6daab014349ddf9bce5f8bbcb153041805f5bfb"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def read_json(path, cap=2**20):
    raw = read_bytes(path, cap)
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda x: require(False, "nonfinite JSON"))


def relative(name):
    require(isinstance(name, str) and name and "\0" not in name and "\\" not in name, "bad relative path")
    p = PurePosixPath(name)
    require(not p.is_absolute() and str(p) == name and all(x not in ("", ".", "..") for x in p.parts), "unsafe path")
    return p


def open_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise RuntimeError("not a regular file")
    return fd, st


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def read_bytes(path, cap):
    fd, before = open_regular(path)
    try:
        require(before.st_size <= cap, "file exceeds read cap")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(cap + 1)
        require(len(raw) == before.st_size and stamp(os.fstat(fd)) == stamp(before), "file changed while reading")
        return raw
    finally:
        os.close(fd)


def pin(path, cap=2**31):
    fd, before = open_regular(path)
    try:
        require(before.st_size <= cap, "file exceeds hashing cap")
        sha = hashlib.sha256()
        count = 0
        with os.fdopen(fd, "rb", closefd=False) as stream:
            for block in iter(lambda: stream.read(1 << 20), b""):
                count += len(block)
                require(count <= cap, "file grew beyond cap")
                sha.update(block)
        require(count == before.st_size and stamp(os.fstat(fd)) == stamp(before), "file changed while hashing")
        return {"bytes": count, "sha256": sha.hexdigest()}
    finally:
        os.close(fd)


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_new(path, raw, mode=0o600):
    require(isinstance(raw, bytes), "write raw bytes only")
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    fsync_dir(path.parent)
    return pin(path)


def save_new(path, value):
    return write_new(path, (json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True, indent=2) + "\n").encode())


def python_identity():
    require(sys.version_info[:3] == (3, 13, 12), "CPython version differs from frozen profile")
    require(PYTHON.resolve() == PYTHON_IMAGE, "observed Python entry resolves differently")
    require(Path(sys.executable).resolve() == PYTHON_IMAGE, "interpreter image differs")
    actual = pin(PYTHON_IMAGE, 32 << 20)
    require(actual == {"bytes": PYTHON_BYTES, "sha256": PYTHON_SHA}, "Python image pin differs")
    return {"version": sys.version, "entry": str(PYTHON), "image": str(PYTHON_IMAGE), **actual}


def verify_package():
    seal = read_json(HERE / "SOURCE_SEAL.json")
    for item in seal["files"]:
        actual = pin(HERE / relative(item["path"]), 2 << 20)
        require(actual == {"bytes": item["bytes"], "sha256": item["sha256"]}, "preparation source pin differs")
    return pin(HERE / "SOURCE_SEAL.json")


def verify_checkout(root):
    spec = read_json(HERE / "UPSTREAM_TREE.json")
    expected = {x["path"]: x for x in spec["files"]}
    actual = set()
    for path in root.rglob("*"):
        require(not path.is_symlink(), "checkout contains symlink")
        if path.is_file():
            actual.add(path.relative_to(root).as_posix())
    require(actual == set(expected), "checkout file set differs")
    for name, item in expected.items():
        raw = read_bytes(root / relative(name), 4 << 20)
        require(len(raw) == item["bytes"], "checkout size differs")
        git_sha = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        require(git_sha == item["git_blob"], "checkout Git blob differs")
        executable = bool((root / name).stat().st_mode & 0o111)
        require(executable == (item["mode"] == "100755"), "checkout executable bit differs")
    bindings = read_json(HERE / "SOURCE_BINDINGS.json")
    for item in bindings["source_files"]:
        require(pin(root / item["path"]) == {"bytes": item["bytes"], "sha256": item["sha256"]},
                "audited SHA-256 source differs")
    return {"files": len(expected), "bytes": sum(x["bytes"] for x in expected.values()),
            "git_commit": spec["commit"], "git_tree": spec["tree"]}


def verify_asset_receipt():
    receipt = read_json(ROOT / "ASSET_RECEIPT.json")
    require(receipt["status"] == "STAGED_BYTES_ONLY", "asset stage did not succeed")
    for item in receipt["files"]:
        require(pin(ROOT / relative(item["path"]), 64 << 20) ==
                {"bytes": item["bytes"], "sha256": item["sha256"]}, "asset changed since staging")
    verify_checkout(ROOT / "upstream")
    return pin(ROOT / "ASSET_RECEIPT.json")


def manifest_directory(root, max_files=4096, max_total=512 << 20):
    rows, total = [], 0
    for path in sorted(root.rglob("*")):
        require(not path.is_symlink(), "retained artifact symlink")
        if path.is_file():
            item = pin(path, 256 << 20)
            total += item["bytes"]
            require(total <= max_total and len(rows) < max_files, "retention namespace cap exceeded")
            rows.append({"path": path.relative_to(root).as_posix(), **item})
    return {"files": rows, "total_bytes": total}
