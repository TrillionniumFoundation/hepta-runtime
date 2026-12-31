# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check a new local build and the complete stream, recording the host and refusal controls."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from grid import EMITTER, digest, need, native_controls


def capture(root, archive):
    need(sys.platform == "darwin" and os.uname().machine == "arm64", "Apple Silicon")
    report = (HERE/"grid.json").read_bytes()
    need(digest(report) == "b4e2a182c6e305066afe0a513d8851625f68667ec1d96f5cbbbb9f5b7bf049bf", "grid")
    grid = json.loads(report)
    acc = sha256()
    need(archive.stat().st_size == grid["archiveBytes"], "stream extent")
    with archive.open("rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            acc.update(block)
    need(acc.hexdigest() == grid["archiveSHA256"], "stream")
    record = json.loads((HERE/"compiler.json").read_bytes())
    for name, stamp in (("leaf-linux", record["sha256"]), ("leaf.o", record["apple"][1]),
                        ("leaf-mac", EMITTER)):
        need(digest((root/name).read_bytes()) == stamp, name)
    def label(*args):
        return subprocess.run(args, capture_output=True, check=True, timeout=10).stdout.decode().splitlines()[0]
    return dict(emitter=EMITTER, archive=acc.hexdigest(), darwin=os.uname().release,
                cpu=label("/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"),
                clang=label("/usr/bin/clang", "--version"), toolArchitecture="arm64",
                controls=native_controls(root/"leaf-mac"), executedX64=False)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("capture.py CHECKED_BUILD RECORD_STREAM")
    print(json.dumps(capture(Path(sys.argv[1]), Path(sys.argv[2])), indent=2, sort_keys=True))
