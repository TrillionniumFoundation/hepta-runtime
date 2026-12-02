# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded closed-writer evidence; packaging grants no numerical qualification."""
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import zipfile

FILE_CAP, TOTAL_CAP, ZIP_CAP, MAX_FILES = 16 << 20, 32 << 20, 33 << 20, 128


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read(path, cap=FILE_CAP):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= cap:
            raise ValueError("bounded regular evidence")
        body = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
    identity = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    if len(body) != before.st_size or identity(before) != identity(after):
        raise ValueError("complete stable evidence")
    return body


def put(path, body):
    if type(body) is not bytes or len(body) > FILE_CAP:
        raise ValueError("bounded output bytes")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        if stream.write(body) != len(body):
            raise OSError("short evidence write")
        stream.flush(); os.fsync(stream.fileno())
    sync_dir(Path(path).parent)
    return pin(body)


def event(path, value):
    body = encoded(value)
    if len(body) > 65536:
        raise ValueError("event cap")
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "ab") as stream:
        if os.fstat(stream.fileno()).st_size + len(body) > 1 << 20:
            raise ValueError("complete event journal cap")
        if stream.write(body) != len(body):
            raise OSError("short event write")
        stream.flush(); os.fsync(stream.fileno())
    sync_dir(Path(path).parent)


def closed(process):
    return (type(process) is dict and process.get("child_reaped") is True
            and process.get("cleanup_certain") is True
            and process.get("process_group_terminated") is True
            and process.get("scientific_cost_complete") is True)


def inventory(root, process, budget):
    # This check is before the first directory iteration, including on failures.
    if not closed(process):
        raise ValueError("unknown writers: no evidence traversal")
    root = Path(root)
    members, total = {}, 0
    def walk(directory):
        nonlocal total
        for path in sorted(directory.iterdir()):
            budget()
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                walk(path)
            elif stat.S_ISREG(mode):
                name = path.relative_to(root).as_posix()
                if name in {"RESULTS.zip", "SUMMARY.json", "OWNER_FINAL.json"}:
                    raise ValueError("one package only; no recovery re-execution")
                body = read(path)
                total += len(body)
                if total > TOTAL_CAP or len(members) >= MAX_FILES:
                    raise ValueError("complete prefix archive cap")
                members[name] = body
            else:
                raise ValueError("nonregular owned evidence")
    walk(root)
    return members


def verify(root, summary, budget):
    raw = read(Path(root) / "RESULTS.zip", ZIP_CAP)
    if pin(raw) != summary["archive"]:
        raise ValueError("whole archive pin")
    members = summary["members"]
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        if names != ["ARTIFACT_MEMBERS.json", *members] or len(set(names)) != len(names):
            raise ValueError("complete ordered member set")
        manifest = archive.read("ARTIFACT_MEMBERS.json")
        if pin(manifest) != summary["manifest"] or json.loads(manifest)["members"] != members:
            raise ValueError("whole manifest binding")
        total = 0
        for name, expected in members.items():
            budget()
            path = PurePosixPath(name)
            info = archive.getinfo(name)
            if path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
                raise ValueError("relative member")
            if info.flag_bits & 1 or info.file_size > FILE_CAP or info.is_dir():
                raise ValueError("bounded plain member")
            body = archive.read(info)
            total += len(body)
            if total > TOTAL_CAP or pin(body) != expected or read(Path(root) / name) != body:
                raise ValueError("full CRC/SHA and original file bytes")
    return dict(complete_members=len(members), complete_uncompressed_bytes=total,
                all_crc_sha_and_same_file_bytes=True)


def package(root, process, protocol_sha, budget):
    root = Path(root)
    members = inventory(root, process, budget)
    pins = {name:pin(body) for name, body in members.items()}
    manifest = encoded(dict(schema="hepta.combined-v2.owned-members.v1", members=pins))
    if len(manifest) > 65536:
        raise ValueError("manifest cap")
    with (root / "RESULTS.zip").open("xb") as stream:
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("ARTIFACT_MEMBERS.json", manifest)
            for name, body in members.items():
                budget(); archive.writestr(name, body)
        stream.flush(); os.fsync(stream.fileno())
    sync_dir(root)
    summary = dict(schema="hepta.combined-v2.owned-summary.v1", study_protocol_sha256=protocol_sha,
                   archive=pin(read(root / "RESULTS.zip", ZIP_CAP)),
                   manifest=pin(manifest), members=pins, closed_writer_prefix=True)
    check = verify(root, summary, budget)
    put(root / "SUMMARY.json", encoded(summary))
    budget()
    return summary, check
