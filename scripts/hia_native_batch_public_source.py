"""Complete original public71 source custody, selected only for its Batch domain.

The active public271 product and original public58 recipe keep their own source
identities. This reader never credits the retained public71 tests to either.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tarfile

ROOT = Path(__file__).resolve().parents[1]
RELATIVE = "tests/hia_native/historical_public71"
COMMIT = "c7363fb2e7560366bffa7ba40764c95b90d975b2"
TREE = "79102b6006582dd3b73358bc4d9f47c637da227a"
SOURCE_BYTES = 313171
SOURCE_SHA256 = "fd2e106a9791c1bac5616be0313bfe00fcd3648ba3159d37f2a536f8c92dcfbb"
SOURCE_COUNT = 1252
SOURCE_TOTAL_BYTES = 35931386
VIEW = "batch-public71-source"


def require(value, message):
    if not value:
        raise ValueError("original public71 source: " + message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True, allow_nan=False) + "\n").encode()


def decode(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, "duplicate JSON key")
            value[key] = item
        return value

    def bad(_):
        raise ValueError("original public71 source: nonfinite JSON")
    return json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)


def physical_directory(path):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "redirected directory")
    require(stat.S_ISDIR(path.lstat().st_mode), "not a physical directory")
    return path


def regular_bytes(path, *, size=None, mode=None):
    path = Path(path).absolute()
    require(path.resolve(strict=True) == path, "redirected source file")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "source is not a singly owned regular file")
    if size is not None:
        require(type(size) is int and size >= 0 and before.st_size == size,
                "complete source size differs")
    if mode is not None:
        require(stat.S_IMODE(before.st_mode) == mode, "source mode differs")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(descriptor)
        require((before.st_dev, before.st_ino) == (opened.st_dev, opened.st_ino),
                "source replaced during open")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read()
        after = os.fstat(descriptor)
    finally:
        os.close(descriptor)
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(tuple(getattr(before, key) for key in fields) ==
            tuple(getattr(after, key) for key in fields), "source changed during read")
    final = path.lstat()
    require(tuple(getattr(before, key) for key in fields) ==
            tuple(getattr(final, key) for key in fields), "source replaced after read")
    require(len(raw) == before.st_size, "source read was incomplete")
    return raw


def relative_name(name):
    require(type(name) is str and name != "", "source name is not a string")
    path = PurePosixPath(name)
    require(not path.is_absolute() and ".." not in path.parts and
            "." not in path.parts and path.as_posix() == name, "source name escaped the domain")
    return path


def source_identity(raw, mode):
    return {"bytes": len(raw), "sha256": digest(raw), "mode": mode,
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def _archive_files(root=ROOT):
    root = physical_directory(root)
    folder = physical_directory(root / RELATIVE)
    require({p.name for p in folder.iterdir()} == {"SOURCE.json", "source.tar.gz"},
            "fixture inventory differs")
    raw = regular_bytes(folder / "SOURCE.json", size=SOURCE_BYTES, mode=0o644)
    require(digest(raw) == SOURCE_SHA256, "fixed source inventory changed")
    document = decode(raw)
    require(document.get("schema") == "hepta.runtime.original-public71-source.v1" and
            document.get("original_commit") == COMMIT and document.get("original_tree") == TREE,
            "original Git source endpoint differs")
    require(document.get("source_count") == SOURCE_COUNT and
            document.get("source_bytes") == SOURCE_TOTAL_BYTES and
            document.get("whole_runtime_replaced") is False and
            document.get("current_public271_qualified") is False, "scope or source extent differs")
    files = document["files"]
    require(type(files) is dict and len(files) == SOURCE_COUNT, "complete file inventory differs")
    archive = document["archive"]
    require(set(archive) == {"path", "bytes", "sha256", "mode"} and
            archive["path"] == "source.tar.gz" and archive["mode"] == "100644",
            "archive descriptor differs")
    zipped = regular_bytes(folder / archive["path"], size=archive["bytes"], mode=0o644)
    require(digest(zipped) == archive["sha256"], "complete source archive changed")
    content = gzip.decompress(zipped)
    selected = {}
    with tarfile.open(fileobj=io.BytesIO(content), mode="r:") as stream:
        for member in stream:
            name = member.name
            relative_name(name)
            require(name in files and name not in selected, "unknown or duplicated archive member")
            require(member.isreg() and member.type == tarfile.REGTYPE and
                    not member.linkname and member.uid == 0 and member.gid == 0 and
                    member.mtime == 0 and not member.uname and not member.gname,
                    "archive member kind or ownership differs")
            expected = files[name]
            require(set(expected) == {"bytes", "sha256", "git_blob", "mode"} and
                    expected["mode"] in ("100644", "100755"), "source descriptor differs")
            require(member.size == expected["bytes"] and
                    member.mode == (int(expected["mode"], 8) & 0o777), "archive member extent or mode differs")
            source = stream.extractfile(member)
            require(source is not None, "archive source is absent")
            data = source.read()
            require(source_identity(data, expected["mode"]) == expected,
                    "complete original source or Git blob differs: " + name)
            selected[name] = data
    require(set(selected) == set(files) and sum(map(len, selected.values())) == SOURCE_TOTAL_BYTES,
            "archive source closure differs")
    receipt = {"schema": "hepta.runtime.original-public71-source-custody.v1",
               "original_commit": COMMIT, "original_tree": TREE,
               "inventory_bytes": SOURCE_BYTES, "inventory_sha256": SOURCE_SHA256,
               "archive": archive, "source_count": SOURCE_COUNT,
               "source_bytes": SOURCE_TOTAL_BYTES,
               "complete_source_and_git_blob_bytes_verified": True,
               "current_public271_qualified": False, "original_public58_replaced": False,
               "whole_runtime_replaced": False}
    return document, selected, receipt


def receipt(root=ROOT):
    return _archive_files(root)[2]


def verify_materialized(view, *, root=ROOT):
    view = physical_directory(view)
    document, _, custody = _archive_files(root)
    expected = document["files"]
    observed = set()
    expected_directories = set()
    for name in expected:
        parent = PurePosixPath(name).parent
        while parent != PurePosixPath("."):
            expected_directories.add(parent.as_posix())
            parent = parent.parent
    directories = set()
    for directory, names, files in os.walk(view, followlinks=False):
        physical_directory(directory)
        for name in names:
            path = Path(directory) / name
            physical_directory(path)
            directories.add(path.relative_to(view).as_posix())
        for name in files:
            path = Path(directory) / name
            relative = path.relative_to(view).as_posix()
            require(relative in expected, "unknown physical source: " + relative)
            row = expected[relative]
            raw = regular_bytes(path, size=row["bytes"], mode=int(row["mode"], 8) & 0o777)
            require(source_identity(raw, row["mode"]) == row, "physical source differs: " + relative)
            observed.add(relative)
    require(observed == set(expected) and directories == expected_directories,
            "complete physical source inventory differs")
    return custody


def materialize(output, *, root=ROOT):
    output = physical_directory(output)
    view = output / VIEW
    if os.path.lexists(view):
        verify_materialized(view, root=root)
        return view
    document, files, before = _archive_files(root)
    view.mkdir(mode=0o700)
    for name, raw in files.items():
        path = view / relative_name(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                stream.write(raw)
            os.fchmod(descriptor, int(document["files"][name]["mode"], 8) & 0o777)
        finally:
            os.close(descriptor)
    require(verify_materialized(view, root=root) == before and receipt(root) == before,
            "source custody changed during materialization")
    return view
