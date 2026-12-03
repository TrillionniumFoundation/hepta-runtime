#!/usr/bin/env python3
"""Verify complete original native qualification evidence bytes without executing a native product."""
import hashlib
import io
import json
from pathlib import Path
import stat
import sys
import zipfile

def regular(path):
    if path.is_symlink() or not path.is_file():
        raise RuntimeError("expected an ordinary evidence file: " + str(path))
    return path.read_bytes()

def verify(directory):
    index = json.loads(regular(directory / "ARCHIVE.json"))
    parts = []
    for row in index["parts"]:
        raw = regular(directory / row["file"])
        if len(raw) != row["bytes"] or hashlib.sha256(raw).hexdigest() != row["sha256"]:
            raise RuntimeError("original archive part changed: " + row["file"])
        if hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() != row["git_blob"]:
            raise RuntimeError("original Git blob identity changed")
        parts.append(raw)
    raw = b"".join(parts)
    if len(raw) != index["archive"]["bytes"] or hashlib.sha256(raw).hexdigest() != index["archive"]["sha256"]:
        raise RuntimeError("complete original archive changed")
    manifest = regular(directory / "MANIFEST.json")
    context = regular(directory / "CONTEXT.json")
    if hashlib.sha256(manifest).hexdigest() != index["manifest"]["sha256"]:
        raise RuntimeError("original inventory changed")
    inventory = json.loads(manifest)
    expected = {row["path"]: row for row in inventory["files"]}
    if len(expected) != inventory["members"]:
        raise RuntimeError("duplicate inventory paths")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        entries = archive.infolist()
        names = [entry.filename for entry in entries]
        if len(names) != len(set(names)) or set(names) != set(expected) | {"MANIFEST.json", "CONTEXT.json"}:
            raise RuntimeError("archive inventory differs from retained original files")
        if archive.testzip() is not None:
            raise RuntimeError("original ZIP member CRC mismatch")
        if archive.read("MANIFEST.json") != manifest or archive.read("CONTEXT.json") != context:
            raise RuntimeError("physical archive metadata changed")
        for entry in entries:
            if entry.is_dir() or stat.S_ISLNK(entry.external_attr >> 16):
                raise RuntimeError("archive contains non-file entry")
            value = archive.read(entry)
            if entry.filename in expected:
                row = expected[entry.filename]
                if len(value) != row["bytes"] or hashlib.sha256(value).hexdigest() != row["sha256"]:
                    raise RuntimeError("retained original bytes changed: " + entry.filename)
    result = {"status": "ORIGINAL_RECORDS_FULL_READBACK_PASS",
              "original_files": len(expected), "original_bytes": inventory["bytes"],
              "archive": index["archive"], "original_outcomes_unchanged": True,
              "native_calls": 0, "common_product_qualified": False}
    print(json.dumps(result, indent=2, sort_keys=True))
    return result

if __name__ == "__main__":
    verify(Path(sys.argv[1] if len(sys.argv) == 2 else __file__).resolve()
           if len(sys.argv) == 2 else Path(__file__).resolve().parent)
