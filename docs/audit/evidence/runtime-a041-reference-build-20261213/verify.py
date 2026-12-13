#!/usr/bin/env python3
"""Verify all selected original bytes; never execute a retained program."""
import argparse, base64, hashlib, io, json, os, tarfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent
ARCHIVE_SHA = "b800d990b8fabd1dec777a9986bd004c9c7179a9818700e45588bcf413b4e136"
MANIFEST_SHA = "6de3669b70837f594894bada96f43e669be7670a64fd48b988afdad96f651104"
BINARY = "evidence/build-v2/hepta-runtime-d022-c703-native-v1"
BINARY_SHA = "7a80482bf6fe2dde9a26d76bbc2cde2e32467e6c1f88d6f602f4998f70848db9"
def sha(data):
    return hashlib.sha256(data).hexdigest()
def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary-output", type=Path)
    args = p.parse_args()
    parts = json.loads((ROOT / "PARTS.json").read_bytes())
    chunks, offset = [], 0
    for part in parts["parts"]:
        encoded = (ROOT / part["path"]).read_bytes()
        assert len(encoded) == part["encoded_bytes"] and sha(encoded) == part["encoded_sha256"]
        raw = base64.b64decode(encoded, validate=True)
        assert len(raw) == part["decoded_bytes"] and sha(raw) == part["decoded_sha256"]
        assert part["offset"] == offset
        offset += len(raw)
        chunks.append(raw)
    archive = b"".join(chunks)
    assert len(archive) == 8371068 == parts["archive_bytes"]
    assert sha(archive) == ARCHIVE_SHA == parts["archive_sha256"]
    manifest = (ROOT / "ORIGINALS.json").read_bytes()
    assert sha(manifest) == MANIFEST_SHA
    records = json.loads(manifest)["members"]
    expected = {entry["name"]: entry for entry in records}
    assert len(records) == len(expected) == 27
    binary, total = None, 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:xz") as opened:
        members = opened.getmembers()
        assert len(members) == len(expected) and {m.name for m in members} == set(expected)
        for member in members:
            entry = expected[member.name]
            assert member.isfile() and not member.issym() and not member.islnk()
            assert member.mode == entry["mode"] and member.size == entry["bytes"]
            stream = opened.extractfile(member)
            assert stream is not None
            data = stream.read()
            assert len(data) == member.size and sha(data) == entry["sha256"], member.name
            total += len(data)
            if member.name == BINARY:
                binary = data
    assert total == 35076607
    assert binary is not None and len(binary) == 24685872 and sha(binary) == BINARY_SHA
    if args.binary_output:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(args.binary_output, flags, 0o500)
        with os.fdopen(descriptor, "wb") as output:
            output.write(binary)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(args.binary_output, 0o500)
        assert sha(args.binary_output.read_bytes()) == BINARY_SHA
    print(json.dumps({"archive_verified": True, "members_verified": 27, "member_bytes": total,
        "binary_sha256": BINARY_SHA, "binary_executed": False, "protocol_1146_passed": False,
        "original_build_job_status": "succeeded"}, sort_keys=True))
if __name__ == "__main__":
    main()
