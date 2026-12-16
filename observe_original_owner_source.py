#!/usr/bin/env python3
"""Capture exact tracked bytes and physical identity around the original Rust gate."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time

phase, source_arg, output_arg, commit, tree, count_arg, bytes_arg = sys.argv[1:]
source = Path(source_arg).resolve(strict=True)
output = Path(output_arg).resolve(strict=True)
count, total_bytes = int(count_arg), int(bytes_arg)
start = time.monotonic_ns()
if phase not in ("before", "after") or output.is_relative_to(source):
    raise RuntimeError("invalid capture selection")

def git(*args):
    p = subprocess.run(["git", *args], cwd=source, capture_output=True, timeout=30, check=False)
    if p.returncode:
        raise RuntimeError("source metadata query failed: " + repr(args))
    return p.stdout

def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

if git("rev-parse", "HEAD").decode().strip() != commit or git("rev-parse", "HEAD^{tree}").decode().strip() != tree:
    raise RuntimeError("frozen source identity changed")
if git("status", "--porcelain", "--untracked-files=all"):
    raise RuntimeError("source is not clean")
if git("write-tree").decode().strip() != tree:
    raise RuntimeError("source index tree changed")
rows = []
for entry in git("ls-files", "--stage", "-z").split(b"\0"):
    if not entry:
        continue
    fields, path_raw = entry.split(b"\t", 1)
    mode, expected, stage = fields.split()
    if stage != b"0" or mode not in (b"100644", b"100755"):
        raise RuntimeError("unexpected tracked source mode/stage")
    relative = os.fsdecode(path_raw)
    path = source / relative
    before = path.lstat()
    wanted_mode = 0o755 if mode == b"100755" else 0o644
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != wanted_mode:
        raise RuntimeError("tracked source physical identity changed: " + relative)
    raw = path.read_bytes()
    after = path.lstat()
    attrs = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    if any(getattr(before, a) != getattr(after, a) for a in attrs) or blob(raw) != expected.decode():
        raise RuntimeError("tracked source content changed: " + relative)
    rows.append({"path": relative, "mode": mode.decode(), "git": expected.decode(),
                 "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                 "device": before.st_dev, "inode": before.st_ino, "nlink": before.st_nlink,
                 "mtime_ns": before.st_mtime_ns, "ctime_ns": before.st_ctime_ns})
if len(rows) != count or len({r["path"] for r in rows}) != count or sum(r["bytes"] for r in rows) != total_bytes:
    raise RuntimeError("full source count/bytes mismatch")
if phase == "after":
    prior = json.loads(gzip.decompress((output / "before-source.json.gz").read_bytes()))
    if prior != rows:
        raise RuntimeError("tracked bytes or physical source identity changed during Rust controls")
raw = (json.dumps(rows, sort_keys=True, indent=2) + "\n").encode()
target = output / (phase + "-source.json.gz")
with target.open("xb") as f:
    f.write(gzip.compress(raw, mtime=0))
    f.flush()
    os.fsync(f.fileno())
report = {"schema": "runtime.original-owner.rust-source-capture.v1", "phase": phase,
          "commit": commit, "tree": tree, "files": count, "bytes": total_bytes,
          "source_map_sha256": hashlib.sha256(raw).hexdigest(), "source_map_git": blob(raw),
          "physical_comparison": "IDENTICAL" if phase == "after" else "BEFORE_ONLY",
          "elapsed_ns": time.monotonic_ns() - start}
with (output / (phase + "-source-summary.json")).open("x") as f:
    json.dump(report, f, sort_keys=True, indent=2)
    f.write("\n")
    f.flush()
    os.fsync(f.fileno())
print(json.dumps(report, sort_keys=True))
