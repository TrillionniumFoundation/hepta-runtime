# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Recompute both phases, every group and the prespecified decisions without running native code."""
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import struct
import sys

HERE = Path(__file__).resolve().parent
N = 524288
MASK = (1 << 64) - 1
TASKS = ("triple", "square", "identity")
METHODS = ("original", "candidate", "cpp", "rust")
MODES = ("map", "dependency")
PHASES = ("screen", "holdout")


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def checksum(data):
    return f"{sum(v for v, in struct.iter_unpack('<Q', data)) & MASK:016x}"


def inputs(state):
    data = bytearray(N)
    for i in range(0, N, 8):
        state ^= state >> 12
        state ^= (state << 25) & MASK
        state ^= state >> 27
        struct.pack_into("<Q", data, i, (state * 2685821657736338717) & MASK)
    data[:256] = bytes(range(256))
    return state, data


def transform(data, task, mode):
    table = bytes((3*x, x*x, x)[task] % 256 for x in range(256))
    if mode == 0:
        return data.translate(table)
    y = 0
    out = bytearray(N)
    for i, x in enumerate(data):
        y = out[i] = table[x ^ y]
    return out


def parse(raw):
    header, *rows = raw.decode("ascii").splitlines()
    tag, n, first, second, step = header.split(",")
    need(tag == "u8.1" and int(n) == N and len(rows) == 96 and 0 < int(step) < 10000, "dimensions")
    seeds = [int(key, 16) for key in (first, second)]
    need(seeds[0] != seeds[1] and all(0 < s <= MASK for s in seeds), "seeds")
    evidence, times = {}, []
    for phase, state in enumerate(seeds):
        for group in range(-1, 8):
            for order in range(6):
                index = (order + group + 1 + phase) % 6
                task, mode = divmod(index, 2)
                state, data = inputs(state)
                if group < 0:
                    continue
                row = rows.pop(0).split(",")
                need(len(row) == 22 and list(map(int, row[:4])) == [phase, group, task, mode], "order")
                need(row[4] == checksum(data), "stream")
                need(row[5] == checksum(transform(data, task, mode)), "expected output")
                series = [[], [], [], []]
                for k, field in enumerate(row[6:]):
                    method, ns = map(int, field.split(":"))
                    rotation, j = divmod(k, 4)
                    want = ((0, 1, 3, 2)[j] + rotation + group + index + phase) % 4
                    need(method == want and 0 < ns <= 40000000000, "method and elapsed")
                    series[method].append(ns)
                    times.append(ns)
                need(all(len(s) == 4 for s in series), "balanced")
                evidence[task, mode, phase, group] = list(map(median, series))
    need(not rows and len(times) == 1536, "all blocks")
    return evidence, int(step), min(times), max(times)


def compare(pairs, step):
    # Positive savings mean a faster proposal. Require both magnitude and consistency.
    savings = [1 - alt / base for base, alt in pairs]
    strong = sum(100*alt <= 98*base and base-alt >= max(1000, 16*step) for base, alt in pairs)
    need(len(savings) == 8, "groups")
    return dict(medianSavingPct=round(100*median(savings), 3),
                rangePct=[round(100*f(savings), 3) for f in (min, max)], clearWins=strong,
                passed=strong >= 7 and median(savings) >= 0.05)


def analyze(raw):
    evidence, step, minimum, maximum = parse(raw)
    summary = {}
    for task, name in enumerate(TASKS):
        contexts, misses = {}, []
        for mode, style in enumerate(MODES):
            for phase, stage in enumerate(PHASES):
                key = style + "/" + stage
                rows = [evidence[task, mode, phase, g] for g in range(8)]
                costs = {k: round(median(r[i] for r in rows) / N, 5) for i, k in enumerate(METHODS)}
                controls = {METHODS[i]: compare([(r[i], r[1]) for r in rows], step) for i in (0, 2, 3)}
                for baseline, result in controls.items():
                    if not result["passed"]:
                        misses.append(key + "/" + baseline)
                contexts[key] = dict(nsPerCall=costs, versus=controls)
        own = not any(s.endswith("/original") for s in misses)
        peers = not any(s.endswith(("/rust", "/cpp")) for s in misses)
        summary[name] = dict(hiaOnly="SelectCandidate" if own else "KeepBaseline",
                             beatsBothControls=peers, allComparisonsPass=not misses,
                             failed=misses, contexts=contexts)
    return dict(schema="u8.timing.v1", sha256=sha256(raw).hexdigest(),
                positiveClockDeltaNs=step, rangeNs=[minimum, maximum],
                scalarChecks=3*4*256, warmupCalls=2*6*4*N, measuredCalls=1536*N,
                callsPerBlock=N, timedBlocks=1536, results=summary)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("review.py RAW_CSV")
    print(json.dumps(analyze(Path(sys.argv[1]).read_bytes()), sort_keys=True, indent=2))
