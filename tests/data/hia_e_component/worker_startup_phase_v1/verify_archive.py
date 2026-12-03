#!/usr/bin/env python3
"""Verify the complete archived diagnostic bytes without extracting any member."""
from __future__ import annotations
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import tarfile

EXPECTED_MANIFEST_SHA256 = "1d4e154acec7726e24daf9ad68894980470df18ffa8114fa70de39fae5def890"

def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def ordinary(path: Path) -> bytes:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or path.is_symlink() or info.st_nlink != 1:
        raise ValueError("expected one ordinary evidence file: " + str(path))
    return path.read_bytes()

def pairs(values):
    result = {}
    for key, value in values:
        if key in result:
            raise ValueError("duplicate JSON key: " + key)
        result[key] = value
    return result

def verify(root: Path) -> dict:
    manifest_bytes = ordinary(root / "SUMMARY-v2.json")
    if sha(manifest_bytes) != EXPECTED_MANIFEST_SHA256:
        raise ValueError("manifest differs")
    manifest = json.loads(manifest_bytes, object_pairs_hook=pairs)
    chunks = []
    if [p["part"] for p in manifest["parts"]] != list(range(31)):
        raise ValueError("archive part ordering differs")
    for part in manifest["parts"]:
        if part["archive_path"] != f"phase-originals.tar.gz.part{part['part']:04d}":
            raise ValueError("archive part path differs")
        raw = ordinary(root / part["archive_path"])
        expected_blob = hashlib.sha1(
            b"blob " + str(len(raw)).encode() + bytes([0]) + raw
        ).hexdigest()
        if (len(raw) != part["bytes"] or sha(raw) != part["sha256"]
                or expected_blob != part["git_blob_sha"]):
            raise ValueError("archive part identity differs")
        chunks.append(raw)
    compressed = b"".join(chunks)
    if (len(compressed) != manifest["gzip"]["bytes"]
            or sha(compressed) != manifest["gzip"]["sha256"]):
        raise ValueError("complete compressed stream differs")
    maximum = manifest["combined_tar"]["bytes"]
    if maximum > 96 << 20:
        raise ValueError("archive extent exceeds the recorded observer bound")
    with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
        complete = stream.read(maximum + 1)
        if len(complete) != maximum or stream.read(1):
            raise ValueError("uncompressed extent differs")
    if sha(complete) != manifest["combined_tar"]["sha256"]:
        raise ValueError("complete tar stream differs")
    with tarfile.open(fileobj=io.BytesIO(complete), mode="r:") as archive:
        members = archive.getmembers()
        names = [m.name for m in members]
        if len(set(names)) != len(names):
            raise ValueError("duplicate archive member")
        index_bytes = archive.extractfile("REMOTE-INDEX.json").read()
        if (len(index_bytes) != manifest["source_index"]["bytes"]
                or sha(index_bytes) != manifest["source_index"]["sha256"]):
            raise ValueError("original member index differs")
        index = json.loads(index_bytes, object_pairs_hook=pairs)
        rows = {row["path"]: row for row in index["rows"]}
        if len(rows) != len(index["rows"]) or len(rows) != 100:
            raise ValueError("original member set differs")
        observers = {row["path"]: row for row in manifest["observer_sources"]}
        if set(names) != set(rows) | set(observers) | {"REMOTE-INDEX.json"}:
            raise ValueError("archive has missing or extra members")
        regular_bytes = 0
        regular_count = 0
        for member in members:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or member.issym() or member.islnk():
                raise ValueError("unsafe or redirected archive member")
            if member.name == "REMOTE-INDEX.json":
                continue
            if member.name in observers:
                row = observers[member.name]
                if not member.isfile() or member.mode != 0o400:
                    raise ValueError("observer member kind or mode differs")
                data = archive.extractfile(member).read()
                if len(data) != row["bytes"] or sha(data) != row["sha256"]:
                    raise ValueError("observer bytes differ")
                continue
            row = rows[member.name]
            if (member.mode != row["mode"] or member.uid != row["uid"]
                    or member.gid != row["gid"]):
                raise ValueError("original metadata differs")
            if row["type"] == "directory":
                if not member.isdir():
                    raise ValueError("original directory differs")
            elif row["type"] == "file":
                if not member.isfile():
                    raise ValueError("original regular file differs")
                data = archive.extractfile(member).read()
                if len(data) != row["size"] or sha(data) != row["sha256"]:
                    raise ValueError("original file bytes differ")
                regular_count += 1
                regular_bytes += len(data)
            else:
                raise ValueError("unrecognized original member kind")
    if regular_count != 92 or regular_bytes != 17105837:
        raise ValueError("original regular-file total differs")
    return {
        "status": "ALL_ARCHIVED_BYTES_PATHS_MODES_AND_GZIP_CRC_VERIFIED",
        "original_nodes": 100,
        "original_regular_files": regular_count,
        "original_regular_bytes": regular_bytes,
        "gzip_sha256": sha(compressed),
        "original_mcp_status": "HOLD",
        "qualification_claim": False,
    }

if __name__ == "__main__":
    print(json.dumps(verify(Path(__file__).resolve().parent), sort_keys=True))
