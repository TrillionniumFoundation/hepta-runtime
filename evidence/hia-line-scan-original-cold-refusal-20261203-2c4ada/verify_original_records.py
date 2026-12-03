#!/usr/bin/env python3
"""Verify the retained original files without executing any product."""
import hashlib
import io
import json
from pathlib import Path
import zipfile

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

root = Path(__file__).resolve().parent
archive_raw = (root / "ARCHIVE.json").read_bytes()
assert pin(archive_raw) == {"bytes": 967, "sha256": "d9381e48dbb268927cee79143763eea54cefc43e63812d2bf247a96d8f809cdb"}
record = json.loads(archive_raw)
parts = []
for part in record["parts"]:
    raw = (root / part["name"]).read_bytes()
    assert pin(raw) == {key: part[key] for key in ("bytes", "sha256")}
    assert hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == part["git_blob"]
    parts.append(raw)
raw = b"".join(parts)
assert pin(raw) == record["archive"]
manifest_raw = (root / "MANIFEST.json").read_bytes()
context_raw = (root / "CONTEXT.json").read_bytes()
assert pin(manifest_raw) == record["manifest"]
assert pin(context_raw) == record["context"]
manifest = json.loads(manifest_raw)
assert len(manifest) == record["original_files"]
assert len({item["path"] for item in manifest}) == len(manifest)
with zipfile.ZipFile(io.BytesIO(raw)) as archive:
    expected = {item["path"] for item in manifest} | {"MANIFEST.json", "CONTEXT.json"}
    assert len(archive.namelist()) == len(expected)
    assert set(archive.namelist()) == expected
    assert archive.testzip() is None
    assert archive.read("MANIFEST.json") == manifest_raw
    assert archive.read("CONTEXT.json") == context_raw
    for item in manifest:
        assert pin(archive.read(item["path"])) == {key: item[key] for key in ("bytes", "sha256")}
assert sum(item["bytes"] for item in manifest) == record["original_logical_bytes"]
print(json.dumps({"status": "PASS_ORIGINAL_EVIDENCE_CUSTODY", "original_files": len(manifest),
                  "native_executions": 0, "model_requests": 0, "candidate_qualified": False}, sort_keys=True))
