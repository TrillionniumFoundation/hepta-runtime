# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete private operator evidence; no reads of inputs outside this owned root."""
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import stat
import zipfile

CAP = 4 << 20
FILE_CAP = 1 << 20
MAX_FILES = 32
COMPLETE_ATTEMPT = {
    "RESULT.json", "CLAIM_BEFORE_OPERATORS.json", "PARENT_MAPS_BEFORE.txt", "RAW4.f64",
    "OLD_NATIVE_SIX.f64", "ADMISSION_BEFORE_EXP.json", "NUMPY_TRACE.f64", "NUMPY_SIX.f64",
    "MATH_TRACE.f64", "native/REQUEST.bin", "native/CLAIM_BEFORE_FORK.json", "native/NATIVE.bin",
    "native/STDERR.log", "native/PROCESS.json", "NATIVE_MAPS_BEFORE.txt", "NATIVE_MAPS_AFTER.txt",
    "PARENT_MAPS_AFTER.txt",
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def read(path, cap=FILE_CAP):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > cap:
            raise ValueError("bounded regular operator evidence")
        raw = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
    identity = lambda row: (row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
    if len(raw) != before.st_size or identity(before) != identity(after):
        raise ValueError("owned evidence changed")
    return raw


def put(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    parent = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)


def inventory(root, result, budget):
    root = Path(root)
    if result.get("cleanup_certain") is not True:
        raise ValueError("unknown inner writer forbids archive traversal")
    launches = result.get("native_child_launch_attempts")
    if type(launches) is not int or launches not in (0, 1):
        raise ValueError("one native attempt ledger")
    if launches:
        process = result.get("native_process")
        if not isinstance(process, dict) or process.get("child_reaped") is not True or process.get("cleanup_certain") is not True:
            raise ValueError("native writer cleanup not confirmed")
        if json.loads(read(root / "attempt/native/PROCESS.json", 65536)) != process:
            raise ValueError("actual native child receipt differs")
    if not stat.S_ISDIR((root / "attempt").lstat().st_mode):
        raise ValueError("owned attempt directory")
    members, total, attempt_names = {}, 0, set()
    for path in sorted((root / "attempt").rglob("*")):
        budget()
        kind = path.lstat().st_mode
        if stat.S_ISDIR(kind):
            continue
        if not stat.S_ISREG(kind):
            raise ValueError("unexpected evidence type")
        relative = path.relative_to(root).as_posix()
        body = read(path); total += len(body)
        if total > CAP or len(members) >= MAX_FILES:
            raise ValueError("complete private archive budget")
        members[relative] = body
        attempt_names.add(path.relative_to(root / "attempt").as_posix())
    if result.get("complete_diagnostic") is True and attempt_names != COMPLETE_ATTEMPT:
        raise ValueError("complete diagnostic must retain every original intermediate")
    for name in ("CONFIG.json", "REQUEST.json", "OPERATOR_OWNER_PROTOCOL.json", "STUDY_PROTOCOL.json", "ENTRY.json"):
        body = read(root / name, 65536); total += len(body)
        members[name] = body
    if total > CAP or len(members) > MAX_FILES:
        raise ValueError("complete wrapper archive budget")
    return members


def verify(root, summary, budget):
    root = Path(root)
    raw = read(root / "OPERATOR_RESULTS.zip", CAP)
    if dict(bytes=len(raw), sha256=sha(raw)) != summary["archive"]:
        raise ValueError("complete operator ZIP identity")
    expected = summary["members"]
    if not isinstance(expected, dict) or len(expected) > MAX_FILES:
        raise ValueError("bounded exact member map")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        if len(names) != len(expected) + 1 or len(names) != len(set(names)) or set(names) != set(expected) | {"ARTIFACT_MEMBERS.json"}:
            raise ValueError("complete unique member set")
        info = archive.getinfo("ARTIFACT_MEMBERS.json")
        if info.file_size > 65536 or info.flag_bits & 1:
            raise ValueError("bounded plain manifest")
        body = archive.read(info)
        if dict(bytes=len(body), sha256=sha(body)) != summary["manifest"] or json.loads(body)["members"] != expected:
            raise ValueError("exact manifest commitment")
        total = 0
        for name, pin in expected.items():
            budget()
            relative = PurePosixPath(name)
            if relative.is_absolute() or ".." in relative.parts or chr(92) in name or ":" in name:
                raise ValueError("owned relative member")
            info = archive.getinfo(name)
            if info.is_dir() or info.flag_bits & 1 or info.file_size != pin["bytes"] or info.file_size > FILE_CAP:
                raise ValueError("complete bounded member extent")
            total += info.file_size
            if total > CAP:
                raise ValueError("complete decoded member cap")
            body = archive.read(info)
            if dict(bytes=len(body), sha256=sha(body)) != pin or read(root / name) != body:
                raise ValueError("actual file, complete CRC and SHA differ")
    return dict(all_members_verified=True, complete_member_count=len(expected),
        complete_uncompressed_bytes=total, original_result_byte_identical=True)


def package(root, protocol_sha, budget):
    root = Path(root)
    result = json.loads(read(root / "attempt/RESULT.json", 65536))
    if result.get("protocol_sha256") != protocol_sha:
        raise ValueError("study result protocol binding")
    members = inventory(root, result, budget)
    pins = {name:dict(bytes=len(raw), sha256=sha(raw)) for name, raw in members.items()}
    manifest = encoded(dict(schema="hepta.sigmoid.private-members.v1", members=pins))
    if len(manifest) > 65536:
        raise ValueError("bounded complete manifest")
    budget()
    path = root / "OPERATOR_RESULTS.zip"
    with path.open("xb") as stream:
        with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED) as archive:
            archive.writestr("ARTIFACT_MEMBERS.json", manifest)
            for name, body in members.items():
                archive.writestr(name, body)
        stream.flush(); os.fsync(stream.fileno())
    raw = read(path, CAP)
    summary = dict(schema="hepta.sigmoid.private-summary.v1", protocol_sha256=protocol_sha,
        archive=dict(bytes=len(raw), sha256=sha(raw)), members=pins,
        manifest=dict(bytes=len(manifest), sha256=sha(manifest)),
        complete_diagnostic=result.get("complete_diagnostic") is True,
        arithmetic_gate_claim=result.get("causal_arithmetic_gates_passed") is True,
        original_model_operations=0, source_owner_or_adoption_granted=False)
    check = verify(root, summary, budget)
    body = encoded(summary)
    if len(body) > 65536:
        raise ValueError("bounded private summary")
    put(root / "SUMMARY.json", body)
    budget()
    return summary, check
