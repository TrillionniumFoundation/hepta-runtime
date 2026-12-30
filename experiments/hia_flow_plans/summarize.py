# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import sys
from statistics import median

names = ("flow_mix", "flow_exchange", "flow_logic", "flow_saturate", "z")
variants = ("typed", "flow", "Rust", "C++")
lines = iter(sys.stdin)
for name in names:
    for context in range(2):
        groups = []
        for block in range(6):
            times = []
            for rotation in range(5):
                row = next(lines).split()
                if row[:5] != ["HIA-SAMPLE", name, str(context), str(block), str(rotation)]:
                    raise ValueError("row order")
                if rotation == 0:
                    expected = row[5]
                if row[5] != expected:
                    raise ValueError("work mismatch")
                ns = list(map(int, row[6:]))
                if len(ns) != 5 or min(ns) <= 0:
                    raise ValueError("timing")
                times.append(ns)
            groups.append([median(column) for column in zip(*times)])
        plan = median(row[0] for row in groups) / (64*2048)
        results = []
        for i, method in enumerate(variants, start=1):
            ratios = [row[0] / row[i] for row in groups]
            results.append(f"{method}={median(ratios):.4f}[{min(ratios):.4f},{max(ratios):.4f}]")
        print("HIA-BENCH", name, ("random", "predictable")[context], f"{plan:.4f}ns", *results)
if next(lines, None) is not None:
    raise ValueError("extra")
