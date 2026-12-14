#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Fixed boundary and seeded sorted-table inputs for the original query oracle."""
import random

MAX = (1 << 32) - 1


def unmap(line, column):
    return [line, column, None, None, None, None]


def mapped(line, column, source=0, original_line=0, original_column=0, name=None):
    return [line, column, source, original_line, original_column, name]


def fixtures():
    cases = []
    def add(label, rows, positions, sources=2, names=2, vm=True):
        for index, (line, column) in enumerate(positions):
            cases.append({"label": label + "-" + str(index), "rows": rows,
                          "source_count": sources, "name_count": names,
                          "position": {"line": line, "column": column}, "vm": vm})
    add("empty", [], [(0, 0), (1, 0), (1, MAX), (MAX, MAX)], 0, 0)
    add("single-unmapped", [unmap(0, 5)], [(1, 0), (1, 4), (1, 5), (1, 6), (2, 0), (MAX, MAX)])
    add("single-mapped-named", [mapped(2, 5, 1, 9, 11, 1)], [(1, 0), (3, 4), (3, 5), (3, 6), (4, 0)])
    cross = [mapped(0, 5), unmap(0, 10), mapped(2, 4, 1, 6, 8, 1), mapped(4, 0, 0, 0, 0, 0)]
    add("cross-line-floor", cross, [(1, 0), (1, 9), (1, 10), (2, 0), (2, MAX),
                                    (3, 0), (3, 4), (3, 5), (4, 0), (5, 0), (MAX, MAX)])
    add("maximum-position", [mapped(MAX - 1, MAX, 16383, MAX - 1, MAX - 1, 16383)],
        [(MAX - 1, MAX), (MAX, MAX - 1), (MAX, MAX)], 16384, 16384)
    for count in (2, 255, 256, 257):
        coincident = [unmap(5, 7) if index % 3 == 0 else mapped(5, 7, index % 2, index, index * 2, index % 2)
                      for index in range(count)]
        rows = [mapped(1, 1)] + coincident + [unmap(8, 3)]
        add("coincident-" + str(count), rows, [(6, 6), (6, 7), (6, 8), (7, 0), (9, 3)])
    add("unselected-oversized-group", [unmap(0, 0)] * 257 + [mapped(0, 1)],
        [(1, 0), (1, 1), (2, 0)])
    add("invalid-one-based-line", cross, [(0, 0), (0, MAX)])
    rng = random.Random(0xCF09A)
    for case in range(48):
        rows = []
        for index in range(rng.randrange(65)):
            line, column = rng.randrange(12), rng.randrange(16)
            if rng.randrange(4) == 0:
                rows.append(unmap(line, column))
            else:
                rows.append(mapped(line, column, rng.randrange(2), rng.randrange(32),
                                   rng.randrange(64), rng.choice([None, 0, 1])))
        rows.sort(key=lambda row: (row[0], row[1]))
        positions = [(rng.randrange(1, 15), rng.randrange(18)), (1, 0), (MAX, MAX)]
        add("seeded-sorted-" + str(case), rows, positions)
    for size in (199999, 200000):
        rows = [unmap(0, index) for index in range(size)]
        add("materialized-row-boundary-" + str(size), rows,
            [(1, size // 2), (1, size - 1), (2, 0)], 0, 0, False)
    add("materialized-200000-coincident", [unmap(1, 7)] * 200000,
        [(1, MAX), (2, 7)], 0, 0, False)
    return cases


def pipeline_maps():
    return ["", "A", "AAAA", "AAAAA", "KAAA,LCAA,ADAA", "AAAA,K;",
            "KAAA;;KACA", "AAAAA,KCCEC;ADDDD", "AAAA,AAAA,ACAAA",
            "A;A;A", "KAAA,AAAAA,ACAAA;A", "AAAA;AAAA;AAAA"]
