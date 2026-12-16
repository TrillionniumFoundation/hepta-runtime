# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Create-only seven-file remote source/data stage; zero native/model/host calls."""
import json
import hashlib
import os
from pathlib import Path
import resource
import signal
import sys


def need(x, msg):
    if not x:
        raise ValueError(msg)


def pairs(items):
    out = {}
    for k, v in items:
        need(k not in out, "duplicate key")
        out[k] = v
    return out


def main():
    resource.setrlimit(resource.RLIMIT_AS, (134217728, 134217728))
    resource.setrlimit(resource.RLIMIT_CPU, (5, 6))
    resource.setrlimit(resource.RLIMIT_FSIZE, (1048576, 1048576))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.alarm(8)
    need(len(sys.argv) == 2 and len(sys.argv[1]) == 64, "full carrier SHA argument")
    raw = sys.stdin.buffer.read(262145)
    need(len(raw) <= 262144 and hashlib.sha256(raw).hexdigest() == sys.argv[1], "complete carrier")
    carrier = json.loads(raw, object_pairs_hook=pairs)
    need(set(carrier) == {"schema", "root", "files"} and
         carrier["schema"] == "wsp-f64-private-remote-stage.v1", "closed stage")
    expected = {"worker.py", "call_01.json", "call_02.json", "call_03.json", "call_04.json",
                "call_02.context.json", "call_04.context.json"}
    need(set(carrier["files"]) == expected, "exact seven-file stage")
    root = Path(carrier["root"])
    need(root.is_absolute() and ".." not in root.parts and root.parent.resolve(strict=True) == root.parent,
         "real dedicated parent")
    prepared = {}
    for name, item in carrier["files"].items():
        need(set(item) == {"content", "bytes", "sha256"} and type(item["bytes"]) is int, "closed member")
        data = item["content"].encode()
        need(len(data) <= 65536 and item["bytes"] == len(data) and
             item["sha256"] == hashlib.sha256(data).hexdigest(), "whole member")
        prepared[name] = data
    need(sum(map(len, prepared.values())) <= 196608, "total stage cap")
    # Validation is complete before the only new directory and its seven members.
    os.mkdir(root, 0o700)
    pfd = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(pfd)
    finally:
        os.close(pfd)
    records = {}
    for name, data in prepared.items():
        fd = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                need(n > 0, "complete write")
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        actual = (root / name).read_bytes()
        need(actual == data, "full stage readback")
        records[name] = {"bytes": len(actual), "sha256": hashlib.sha256(actual).hexdigest()}
    dfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    print(json.dumps({"schema": "wsp-f64-stage-result.v1", "status": "STAGED_NOT_EXECUTED",
                      "root": str(root), "files": records, "native": 0, "model": 0, "DP": 0}, sort_keys=True))
    signal.alarm(0)


if __name__ == "__main__":
    main()

