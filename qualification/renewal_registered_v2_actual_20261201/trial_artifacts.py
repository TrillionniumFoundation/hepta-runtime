# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded private archive for one completed owned registered-fixed-b trial; no extra model work."""
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import zipfile

CAP = 32 << 20
FILE_CAP = 8 << 20
MAX_FILES = 128


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, cap=FILE_CAP):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > cap:
            raise ValueError("bounded owned regular artifact")
        raw = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
    identity = lambda row: (row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
    if len(raw) != before.st_size or identity(before) != identity(after):
        raise ValueError("artifact changed while reading")
    return raw


def put(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    directory = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def inventory(root, runtime_sha, budget):
    root = Path(root)
    members, total, excluded = {}, 0, None
    if not stat.S_ISDIR((root / "attempt").lstat().st_mode):
        raise ValueError("owned attempt directory")
    for path in sorted((root / "attempt").rglob("*")):
        budget()
        row = path.lstat()
        if stat.S_ISDIR(row.st_mode):
            continue
        relative = path.relative_to(root).as_posix()
        if not stat.S_ISREG(row.st_mode):
            raise ValueError("unknown or live writer artifact type")
        if relative == "attempt/installed/hepta-runtime":
            raw = read(path, 128 << 20)
            excluded = dict(path=relative, bytes=len(raw), sha256=sha(raw),
                reason="Complete source-bound ELF is retained in its original CI artifact; this private ZIP binds its bytes without duplication.")
            if excluded["sha256"] != runtime_sha:
                raise ValueError("installed ELF changed")
            continue
        raw = read(path)
        total += len(raw)
        if len(members) >= MAX_FILES or total > CAP:
            raise ValueError("complete private member budget")
        members[relative] = raw
    for name in ("CONFIG.json", "REQUEST.json", "OWNER_PROTOCOL.json", "TRIAL_PROTOCOL.json", "ENTRY.json"):
        body = read(root / name, 65536)
        total += len(body)
        members[name] = body
    if excluded is None or len(members) > MAX_FILES or total > CAP:
        raise ValueError("complete fixed artifact inventory")
    return members, excluded


def verify(root, summary, budget):
    root = Path(root)
    raw = read(root / "TRIAL_RESULTS.zip", CAP)
    if dict(bytes=len(raw), sha256=sha(raw)) != summary["archive"]:
        raise ValueError("complete private ZIP identity")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        expected = summary["members"]
        if len(names) != len(expected) + 1 or len(names) != len(set(names)):
            raise ValueError("complete unique ZIP member set")
        if set(names) != set(expected) | {"ARTIFACT_MEMBERS.json"}:
            raise ValueError("unexpected private ZIP member")
        manifest_info = archive.getinfo("ARTIFACT_MEMBERS.json")
        if manifest_info.file_size > 65536 or manifest_info.flag_bits & 1:
            raise ValueError("bounded unencrypted manifest")
        manifest_raw = archive.read(manifest_info)
        if dict(bytes=len(manifest_raw), sha256=sha(manifest_raw)) != summary["manifest"]:
            raise ValueError("manifest commitment")
        manifest = json.loads(manifest_raw)
        if manifest["members"] != expected or manifest["excluded_native_elf"] != summary["excluded_native_elf"]:
            raise ValueError("manifest structure")
        total = 0
        for name, pin in expected.items():
            budget()
            relative = PurePosixPath(name)
            if relative.is_absolute() or ".." in relative.parts or chr(92) in name or ":" in name:
                raise ValueError("owned relative artifact name")
            info = archive.getinfo(name)
            if info.is_dir() or info.flag_bits & 1 or info.file_size != pin["bytes"] or info.file_size > FILE_CAP:
                raise ValueError("bounded private ZIP extent")
            if total + info.file_size > CAP:
                raise ValueError("complete uncompressed archive cap")
            body = archive.read(info)
            total += len(body)
            if total > CAP or dict(bytes=len(body), sha256=sha(body)) != pin:
                raise ValueError("complete private ZIP member SHA/CRC")
            if read(root / name) != body:
                raise ValueError("owned file and archived bytes differ")
    return dict(all_members_verified=True, complete_member_count=len(expected),
        complete_uncompressed_bytes=total, original_result_byte_identical=True)


def package(root, runtime_sha, protocol_sha, budget):
    root = Path(root)
    result = json.loads(read(root / "attempt/RESULT.json", 65536))
    if result.get("protocol_sha256") != protocol_sha:
        raise ValueError("byte-trial result protocol")
    shutdowns = result.get("mcp_shutdowns", [])
    started = result.get("controller_startup_attempts")
    tracked = result.get("controller_instances_tracked")
    if (type(started) is not int or type(tracked) is not int or not 0 <= started <= 2
            or started != tracked or type(shutdowns) is not list or len(shutdowns) != tracked):
        raise ValueError("uncertain controller construction: no artifact traversal")
    if any(row.get("owner_reaped") is not True or row.get("reader_threads_joined") is not True for row in shutdowns):
        raise ValueError("unknown writer: no artifact traversal or qualification")
    members, excluded = inventory(root, runtime_sha, budget)
    pins = {name: dict(bytes=len(raw), sha256=sha(raw)) for name, raw in members.items()}
    manifest = encoded(dict(schema="hepta.renewal.registered-fixed-b-private-members.v1",
        members=pins, excluded_native_elf=excluded, live_pointer_modified=False))
    if len(manifest) > 65536:
        raise ValueError("bounded manifest")
    budget()
    path = root / "TRIAL_RESULTS.zip"
    with path.open("xb") as stream:
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("ARTIFACT_MEMBERS.json", manifest)
            for name, raw in members.items():
                archive.writestr(name, raw)
        stream.flush(); os.fsync(stream.fileno())
    raw = read(path, CAP)
    summary = dict(schema="hepta.renewal.registered-fixed-b-private-summary.v1", protocol_sha256=protocol_sha,
        archive=dict(bytes=len(raw), sha256=sha(raw)), members=pins,
        manifest=dict(bytes=len(manifest), sha256=sha(manifest)), excluded_native_elf=excluded,
        source_native_planning_attempted=result.get("actual_roundtrip_submissions") == 1,
        native_execution=result.get("native_execution"), package_additional_model_calls=0)
    check = verify(root, summary, budget)
    summary_raw = encoded(summary)
    if len(summary_raw) > 65536:
        raise ValueError("bounded summary")
    put(root / "SUMMARY.json", summary_raw)
    budget()
    return summary, check

