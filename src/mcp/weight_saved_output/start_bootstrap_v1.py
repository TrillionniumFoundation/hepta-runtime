# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-pinned bootstrap for one existing durable-owner bridge invocation.

Passed as fixed -c text by Runtime, never obtained from caller-supplied source.
It does not spawn, load native code, change a bundle, or authorize adoption.
The original bridge remains byte-for-byte unchanged and writes its own evidence.
"""
from pathlib import Path
import hashlib
import os
import stat
import sys

BRIDGE_RELATIVE = "qualification/weight_saved_output_v1/bridge_once.py"
BRIDGE_BYTES = 27485
BRIDGE_SHA256 = "236860d852398615c3dddd6d06b7bdb87af728b8b969be6cd11746063374ddcd"
BUNDLE_SHA256 = "9f6e1b3ba1137e9ab317989800c5dc18c962feaea371564bf2aa655b0a24922c"
CACHE_NAME = ".saved-output-source-cache-disabled-v1"
IDENTITY = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
            "st_size", "st_mtime_ns", "st_ctime_ns")


def need(value, reason):
    if not value:
        raise ValueError(reason)


def identity(info):
    return tuple(int(getattr(info, key)) for key in IDENTITY)


def canonical(path):
    path = Path(path)
    need(path.is_absolute() and path == path.resolve(strict=True),
         "SAVED_OUTPUT_BOOTSTRAP_CANONICAL")
    for item in (path, *path.parents):
        need(not stat.S_ISLNK(item.lstat().st_mode),
             "SAVED_OUTPUT_BOOTSTRAP_SYMLINK")
    return path


def cache_absent(job_root):
    expected = job_root / CACHE_NAME
    need(sys.flags.isolated == 1 and sys.flags.no_site == 1
         and sys.flags.dont_write_bytecode == 1,
         "SAVED_OUTPUT_BOOTSTRAP_PYTHON_FLAGS")
    need(sys.pycache_prefix == str(expected), "SAVED_OUTPUT_BOOTSTRAP_CACHE_PREFIX")
    # lexists catches a dangling link; -B prohibits creating cache files.
    need(not os.path.lexists(expected), "SAVED_OUTPUT_BOOTSTRAP_CACHE_EXISTS")


def read_entry(path):
    """Read and pin the exact original source; never execute in this helper."""
    path = canonical(path)
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
         and before.st_size == BRIDGE_BYTES, "SAVED_OUTPUT_BOOTSTRAP_FILE")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        need(identity(os.fstat(fd)) == identity(before),
             "SAVED_OUTPUT_BOOTSTRAP_OPEN_IDENTITY")
        parts, count = [], 0
        while True:
            block = os.read(fd, min(65536, BRIDGE_BYTES + 1 - count))
            if not block:
                break
            count += len(block)
            need(count <= BRIDGE_BYTES, "SAVED_OUTPUT_BOOTSTRAP_READ_LIMIT")
            parts.append(block)
        raw = b"".join(parts)
        need(count == BRIDGE_BYTES and identity(before) == identity(os.fstat(fd))
             == identity(path.lstat()), "SAVED_OUTPUT_BOOTSTRAP_STABLE_READ")
        need(hashlib.sha256(raw).hexdigest() == BRIDGE_SHA256,
             "SAVED_OUTPUT_BOOTSTRAP_SOURCE_SHA")
        return raw, identity(before)
    finally:
        os.close(fd)


def main():
    need(len(sys.argv) == 4, "SAVED_OUTPUT_BOOTSTRAP_ARGC")
    root = canonical(sys.argv[1])
    request = canonical(sys.argv[2])
    request_sha = sys.argv[3]
    need(root.is_dir() and request.name == "REQUEST.json"
         and type(request_sha) is str and len(request_sha) == 64
         and all(c in "0123456789abcdef" for c in request_sha),
         "SAVED_OUTPUT_BOOTSTRAP_ARGUMENTS")
    job_root = canonical(request.parent)
    need(Path.cwd() == job_root and root not in (job_root, *job_root.parents)
         and job_root not in (root, *root.parents),
         "SAVED_OUTPUT_BOOTSTRAP_SOURCE_JOB_SEPARATION")
    cache_absent(job_root)
    script = root / BRIDGE_RELATIVE
    raw, before = read_entry(script)
    argv = sys.argv
    sys.argv = [str(script), "--request", str(request), request_sha, BUNDLE_SHA256]
    namespace = {"__name__": "__main__", "__file__": str(script),
                 "__package__": None, "__loader__": None, "__spec__": None}
    try:
        # This executes the already pinned bytes, never a pyc or a second read.
        exec(compile(raw, str(script), "exec"), namespace)
    finally:
        sys.argv = argv
        after_raw, after = read_entry(script)
        need(after_raw == raw and after == before,
             "SAVED_OUTPUT_BOOTSTRAP_SOURCE_CHANGED")
        cache_absent(job_root)


if __name__ == "__main__":
    main()
