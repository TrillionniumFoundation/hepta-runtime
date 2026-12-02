#!/usr/bin/env python3
"""Package four private research inputs locally; this does not grant Runtime admission."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct


def read_bound(path, limit, expected, exact=None):
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise ValueError("each input requires its exact lowercase SHA-256")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= limit:
            raise ValueError("input must be a bounded regular file")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        stamp = lambda value: (value.st_dev, value.st_ino, value.st_size,
                               value.st_mtime_ns, value.st_ctime_ns)
        if stamp(before) != stamp(after) or len(raw) != before.st_size:
            raise ValueError("input changed while reading")
    if exact is not None and len(raw) != exact:
        raise ValueError("fixed member size differs")
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("actual input digest differs")
    return raw


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("parent-pt", "basis-npz", "candidate", "selection-json"):
        parser.add_argument("--" + name, required=True, type=Path)
        parser.add_argument("--" + name + "-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    parent = read_bound(args.parent_pt, 3_286_207, args.parent_pt_sha256, 3_286_207)
    basis = read_bound(args.basis_npz, 4 * 1024 * 1024, args.basis_npz_sha256)
    candidate = read_bound(args.candidate, 98_304, args.candidate_sha256, 98_304)
    selection = read_bound(args.selection_json, 64 * 1024, args.selection_json_sha256)
    members = [
        ("parent_pt", "U8", [len(parent)], parent),
        ("basis_npz", "U8", [len(basis)], basis),
        ("candidate", "F32", [96, 256], candidate),
        ("selection_json", "U8", [len(selection)], selection),
    ]
    header, body = {}, bytearray()
    for name, dtype, shape, raw in members:
        begin = len(body)
        body.extend(raw)
        header[name] = {"dtype": dtype, "shape": shape,
                        "data_offsets": [begin, len(body)]}
    encoded = json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
    encoded += b" " * (-len(encoded) % 8)
    capsule = struct.pack("<Q", len(encoded)) + encoded + body
    if len(encoded) > 16 * 1024 or len(capsule) > 9 * 1024 * 1024:
        raise ValueError("fixed capsule byte cap exceeded")
    # Create-only, owner-private output; an interrupted partial file is never a receipt.
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(capsule)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(args.output.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
    print(json.dumps({"capsule_sha256": hashlib.sha256(capsule).hexdigest(),
                      "capsule_bytes": len(capsule), "model_forwards": 0,
                      "admission_verified": False, "promotion": False}, sort_keys=True))


if __name__ == "__main__":
    main()
