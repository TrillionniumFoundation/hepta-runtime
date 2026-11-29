#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Create one private source-only research capsule; this does not authorize execution."""
import argparse
import hashlib
import json
import os
import stat

PINS = {
 "cdf99ad47ae80967a97b861f8d539a073fdeadfb1a9768951e45f5b70f9ef8d4": "af7f96eaf1e3de6cb997678fea34be8d05e77ac2d0f4fc6074d9daeb6c93cfd2",
 "674e1489cf3020d9013aa3ade1fbca8b99e235a21ee04de8012e862c8ed28bba": "d2e905d67b336ba3091825076d91986db9e50bc2f84b0bf491f7d3c69d05ba5b",
 "8e31faf9f7e9a8f11474ebe1ccb3db2f87aaedf20f85e543969e128e2fb79dc8": "18ea07d54ef3788ef4ca7b393c087cba7447a84e69061a28e496a9ec0b19e772",
}
def sha(data):
    return hashlib.sha256(data).hexdigest()
def read(path, cap):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        before = os.fstat(source.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= cap:
            raise ValueError("bounded regular original required")
        data = source.read(cap+1)
        after = os.fstat(source.fileno())
    stamp = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_mtime_ns,
                           value.st_ctime_ns, value.st_mode, value.st_uid, value.st_nlink)
    if stamp(before) != stamp(after) or len(data) != before.st_size:
        raise ValueError("original changed during read")
    return data
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--parent", required=True)
    parser.add_argument("--basis", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    parent = read(args.parent, 3_286_207)
    basis = read(args.basis, 4*1024*1024)
    if len(parent) != 3_286_207 or PINS.get(sha(parent)) != sha(basis):
        raise ValueError("complete original parent/basis pair differs")
    header, payload = {}, bytearray()
    for name, data in (("parent_pt",parent),("basis_npz",basis)):
        start = len(payload)
        payload.extend(data)
        header[name] = {"dtype":"U8","shape":[len(data)],"data_offsets":[start,len(payload)]}
    encoded = json.dumps(header, sort_keys=True, separators=(",",":")).encode()
    encoded += b" " * ((-len(encoded)) % 8)
    capsule = len(encoded).to_bytes(8,"little") + encoded + payload
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd,"wb") as output:
        output.write(capsule)
        output.flush()
        os.fsync(output.fileno())
    print(json.dumps({"schema":"hepta.shared-cosine-source-capsule.v1",
        "capsule_sha256":sha(capsule),"bytes":len(capsule),
        "server_admission_performed":False,"compiler_executed":False,"promotion":False}))
if __name__ == "__main__":
    main()
