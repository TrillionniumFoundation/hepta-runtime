# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Explicit leaf proposals. Only the pinned emitter runs. Never load a proposed object."""
from base64 import b64decode, b64encode
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import resource
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1]), str(HERE.parent/"hia_u8_machine")]
from experiments.hia_u8_agent.backend import contract
from experiments.hia_u8_machine.check import inspect_object
from experiments.hia_u8_apple.check import compare_apple
from experiments.hia_u8_leaf.check import TARGETS, frame, inspect_leaf, need

MAC = "11ea4699d8dc46afe008ef67b4ff7871eb83a3305e994546276a97b424614c62"
LINUX = "42d7bc80294750eee7bd6d9041f557271d930803270d21134f444950c0167465"


def digest(data):
    return sha256(data).hexdigest()


def limits():
    for key, value in ((resource.RLIMIT_CPU, 45), (resource.RLIMIT_FSIZE, 268435456),
                       (resource.RLIMIT_CORE, 0), (resource.RLIMIT_STACK, 16777216)):
        soft, hard = resource.getrlimit(key)
        cap = value if hard == resource.RLIM_INFINITY else min(hard, value)
        resource.setrlimit(key, (cap, cap))


def emit(tool, packets):
    """Return one inert byte string per frame. macOS accepts batches. Linux accepts one."""
    native = sys.platform == "darwin" and platform.machine() == "arm64"
    need(native or (sys.platform == "linux" and platform.machine() in ("x86_64", "aarch64")), "host")
    need(0 < len(packets) <= (4096 if native else 1), "batch")
    need(all(type(p) is bytes and len(p) == 16 for p in packets), "packets")
    need(tool.is_file() and not tool.is_symlink(), "private emitter")
    pin = MAC if native else LINUX
    args = [str(tool.resolve())]
    if platform.machine() == "x86_64":
        args.insert(0, "/usr/bin/qemu-aarch64")
    need(digest(tool.read_bytes()) == pin, "emitter")
    p = subprocess.run(args, cwd=tool.parent, input=b"".join(packets), capture_output=True,
                       env={}, preexec_fn=limits, timeout=15, check=True)
    need(digest(tool.read_bytes()) == pin and not p.stderr, "emitter identity")
    if not native:
        need(352 <= len(p.stdout) <= 496, "object size")
        return [p.stdout]
    at, output = 0, []
    for packet in packets:
        size, = struct.unpack_from("<I", p.stdout, at)
        need(size == 0 or 352 <= size <= 496, "frame")
        output.append(p.stdout[at+4:at+4+size])
        at += 4+size
    need(at == len(p.stdout), "size")
    return output


def compare_leaf(target, source, linux, apple_or_none, proposal, leaf, minimum_saving=1):
    """Check against both original source and object. Decisions cover .text size only."""
    need(type(minimum_saving) is int and 1 <= minimum_saving <= 1024, "minimum saving")
    need(type(source) is str and len(source.encode()) <= 4096, "source")
    new = inspect_leaf(target, leaf, proposal)
    _, seq, slot, values = contract(source)
    if target == TARGETS[0]:
        need(apple_or_none is None, "unexpected Apple object")
        original = inspect_object(linux)
        size = original["text_bytes"]
        baseline = linux
    else:
        original = compare_apple(target, apple_or_none, linux)
        size = original["apple_text_bytes"]
        baseline = apple_or_none
    need((seq, slot, values) == (original["decoded"], original["result_slot"], original["values"]),
         "source/ELF relation")
    delta = size - new["text_bytes"]
    counter = next((dict(x=i, expected=v, observed=new["values"][i]) for i, v in enumerate(values)
                    if v != new["values"][i]), None)
    return dict(target=target, source=digest(source.encode()), linux=digest(linux),
                original=digest(baseline), candidate=digest(leaf), proposal=proposal,
                words=[f"0x{w:08x}" for w in new["words"]], inputsCompared=256,
                objective="textBytes", minimumSaving=minimum_saving, saving=delta,
                equivalent=counter is None, counterexample=counter,
                action="SelectCandidate" if counter is None and delta >= minimum_saving else "KeepBaseline",
                executed=False)


def main(tool):
    raw = sys.stdin.buffer.read(16385)
    need(len(raw) <= 16384, "single request")
    req = json.loads(raw)
    need(type(req) is dict and set(req) ==
         {"target", "source", "linux", "apple", "proposal", "minimumSaving"}, "arguments")
    target, proposal = req["target"], req["proposal"]
    candidate, = emit(tool, [frame(target, proposal)])
    linux = b64decode(req["linux"], validate=True)
    apple = None if req["apple"] is None else b64decode(req["apple"], validate=True)
    out = compare_leaf(target, req["source"], linux, apple, proposal, candidate, req["minimumSaving"])
    selected = candidate if out["action"] == "SelectCandidate" else apple or linux
    print(json.dumps(dict(out, selected=b64encode(selected).decode()), sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("agent.py PINNED_EMITTER < REQUEST.json")
    main(Path(sys.argv[1]).absolute())
