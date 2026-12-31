# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Marshal checked return tables and recorded costs for the HIA decision program."""
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack

TARGETS = ("aarch64-unknown-linux-gnu", "aarch64-linux-android", "aarch64-pc-windows-msvc",
           "arm64-apple-macos13", "arm64-apple-ios16.0")
GOALS = ("textBytes", "objectBytes", "textBytesWithM5")
REASONS = ("eligible", "different_outputs", "size_threshold",
           "no_matching_measurement", "timing_threshold")
RAW = "c63e844c472ae706b3027b003cb91076f2b009f3ca797e24436963f9c775adad"
POLICY = "b814dee0153803ca85c6e8a906621f7acb731d0adcd60922e6dd1f0267b7210c"
LEAF = "09ef121352cdd023cb5b18b546c9b43be2044d4f506dd93be48b0b9ebd2f3979"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def samples(raw, name):
    """HIA consumes doubled medians, in order of candidate/original ratio."""
    need(sha256(raw).hexdigest() == RAW, "M5 evidence")
    task = ("triple", "square", "identity").index(name)
    header, *records = raw.decode("ascii").splitlines()
    step = int(header.split(",")[-1])
    rows = {}
    for line in records:
        cells = line.split(",")
        phase, group, key, mode = map(int, cells[:4])
        if key != task:
            continue
        values = [[], [], [], []]
        for cell in cells[6:]:
            method, cost = map(int, cell.split(":"))
            values[method].append(cost)
        need(all(len(v) == 4 for v in values), "four samples per method")
        rows[mode, phase, group] = tuple(sum(sorted(v)[1:3]) for v in values[:2])
    need(len(rows) == 32, "timing set")
    blocks = []
    for mode in (0, 1):
        for phase in (0, 1):
            pairs = [rows[mode, phase, g] for g in range(8)]
            pairs.sort(key=lambda p: Fraction(p[1], p[0]))
            blocks.extend(pack("<QQ", *pair) for pair in pairs)
    return step, b"".join(blocks)


def packet(target, objective, minimum, left, right, history):
    a, b = left["report"], right["report"]
    x, y = left["values"], right["values"]
    need(type(x) is bytes and type(y) is bytes and len(x) == len(y) == 256, "return tables")
    need(a["target"] == b["target"] == target, "paired target")
    if history["recorded"]:
        need(target == TARGETS[3], "measurement target")
        raw = (Path(__file__).resolve().parent / "raw.csv").read_bytes()
        step, pairs = samples(raw, history["name"])
    else:
        step, pairs = 0, bytes(512)
    return (pack("<10Q", 0x31553848, TARGETS.index(target) + 1, GOALS.index(objective) + 1,
                 minimum, a["textBytes"], b["textBytes"], a["objectBytes"], b["objectBytes"],
                 int(history["recorded"]), step) + x + y + pairs)


def decide(run, target, objective, minimum, left, right, history):
    data = packet(target, objective, minimum, left, right, history)
    reply = run("choose", data)
    reason, index = unpack("<QQ", reply)
    need(reason < len(REASONS) and index <= 256, "policy input")
    need((index < 256) == (reason == 1), "policy index")
    return dict(image=POLICY, request=sha256(data).hexdigest(), reply=reply.hex(),
                reason=REASONS[reason], firstDifference=index if index < 256 else None)
