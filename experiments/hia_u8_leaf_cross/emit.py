# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Launch only the pinned HIA emitter. Return inert cross objects after independent review."""
from base64 import b64decode, b64encode
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from experiments.hia_u8_leaf.agent import compare_leaf, digest, limits
from experiments.hia_u8_leaf_cross.check import TARGETS, EXTRA, frame, inspect_cross, need

MAC = "dd9105731aa11244114d15ab85a9d07ad4df161f7be2b5a9c3c48066cf1619d8"
LINUX = "bf49868fa2b8f6e2f8a93bbd322409b1f841a32cd91ed89361ec46eb642ab1d0"


def emit(tool, packets):
    mac = sys.platform == "darwin" and platform.machine() == "arm64"
    need(mac or (sys.platform == "linux" and platform.machine() in ("aarch64", "x86_64")), "host")
    need(0 < len(packets) <= (4096 if mac else 1), "batch")
    need(all(type(p) is bytes and len(p) == 16 for p in packets), "frames")
    key = MAC if mac else LINUX
    need(tool.is_file() and not tool.is_symlink() and digest(tool.read_bytes()) == key, "pinned tool")
    args = [str(tool.resolve())]
    if platform.machine() == "x86_64":
        args.insert(0, "/usr/bin/qemu-aarch64")
    p = subprocess.run(args, cwd=tool.parent, input=b"".join(packets), env={}, preexec_fn=limits,
                       timeout=15, capture_output=True, check=True)
    need(not p.stderr and digest(tool.read_bytes()) == key, "trusted tool")
    if not mac:
        need(94 <= len(p.stdout) <= 496, "size")
        return [p.stdout]
    rows, pos = [], 0
    for _ in packets:
        size, = struct.unpack_from("<I", p.stdout, pos)
        need(size == 0 or 94 <= size <= 106 or 352 <= size <= 496, "batch size")
        rows.append(p.stdout[pos+4:pos+4+size])
        pos += 4+size
    need(pos == len(p.stdout), "batch extent")
    return rows


def propose(tool, target, source, baseline, proposal, minimum_saving):
    need(type(target) is str and target in EXTRA, "cross target")
    linux, = emit(tool, [frame(TARGETS[0], proposal)])
    candidate, = emit(tool, [frame(target, proposal)])
    info = inspect_cross(target, candidate, proposal, linux)
    original = compare_leaf(TARGETS[0], source, baseline, None, proposal, linux, minimum_saving)
    selected = original["action"] == "SelectCandidate"
    return dict(target=target, candidate=info["object_sha256"], words=original["words"],
                textSHA256=info["text_sha256"], linuxLeaf=b64encode(linux).decode(),
                comparisonToLinux=original, executed=False,
                action="ReturnCrossObject" if selected else "KeepBaseline",
                selected=b64encode(candidate).decode() if selected else None)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("emit.py PINNED_TOOL < REQUEST.json")
    raw = sys.stdin.buffer.read(16385)
    need(len(raw) <= 16384, "single request")
    request = json.loads(raw)
    need(type(request) is dict and set(request) ==
         {"target", "source", "linux", "proposal", "minimumSaving"}, "request")
    result = propose(Path(sys.argv[1]).absolute(), request["target"], request["source"],
                     b64decode(request["linux"], validate=True), request["proposal"],
                     request["minimumSaving"])
    print(json.dumps(result, sort_keys=True))
