#!/usr/bin/env python3
"""Verify all selected original bytes; never execute a retained program."""
import argparse, base64, hashlib, io, json, os, tarfile
from pathlib import Path
ROOT = Path(__file__).resolve().parent
ARCHIVE_SHA = "1e8357810748426e86c2e71af51b9a71c47dce687fe63d549741b8c3d9ed9d4b"
MANIFEST_SHA = "81a003a0ea92c4946bca2f065eee1b896e3dace3bd83d63f45e3a797dec5dd92"
BINARY = "evidence/custody-v3/hepta-runtime-c703-native-v1"
BINARY_SHA = "f4b7fff53257283eed0b9d431a0b4a151d5f6be7dcede89dffcdda1226451306"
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
    assert len(archive) == 7431712 == parts["archive_bytes"]
    assert sha(archive) == ARCHIVE_SHA == parts["archive_sha256"]
    manifest = (ROOT / "ORIGINALS.json").read_bytes()
    assert sha(manifest) == MANIFEST_SHA
    records = json.loads(manifest)["members"]
    expected = {entry["name"]: entry for entry in records}
    assert len(records) == len(expected) == 51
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
    assert total == 31687617
    assert binary is not None and len(binary) == 24339384 and sha(binary) == BINARY_SHA
    if args.binary_output:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(args.binary_output, flags, 0o500)
        with os.fdopen(descriptor, "wb") as output:
            output.write(binary)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(args.binary_output, 0o500)
        assert sha(args.binary_output.read_bytes()) == BINARY_SHA
    print(json.dumps({"archive_verified": True, "members_verified": 51, "member_bytes": total,
        "binary_sha256": BINARY_SHA, "binary_executed": False, "protocol_1146_passed": False,
        "original_build_job_status": "HOLD"}, sort_keys=True))
if __name__ == "__main__":
    main()
