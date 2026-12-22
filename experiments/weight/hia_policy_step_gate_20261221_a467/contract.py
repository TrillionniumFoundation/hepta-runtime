# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact sign gate for a fixed finite-DAG policy-improvement sufficient condition."""
import struct

MAGIC = int.from_bytes(b"HSTEP001", "little")
OUT_MAGIC = int.from_bytes(b"HSTEPRES", "little")
TARGET = "wsp_policy_step_sign_gate_v1"
MAX_ROWS = 8192
MAX_START = (1 << 48)-MAX_ROWS
OUT_BYTES = 80


def pack(rows, start=0):
    return struct.pack("<8Q", MAGIC, 1, len(rows), start, 0, 0, 0, 0) + b"".join(struct.pack("<8Q", *row) for row in rows)


def reference(wire, output_length=OUT_BYTES):
    untouched = b"\xa5" * output_length
    if len(wire) < 64 or output_length != OUT_BYTES:
        return 1, untouched
    magic, version, n, start, *reserved = struct.unpack_from("<8Q", wire)
    if magic != MAGIC or version != 1 or any(reserved):
        return 2, untouched
    if not 1 <= n <= MAX_ROWS or start > MAX_START:
        return 3, untouched
    if len(wire) != 64+64*n:
        return 1, untouched
    changes = positive = 0
    bad = [0, 0, 0, 0]
    for i in range(n):
        state, legal, old, new, u0, u1, c0, c1 = struct.unpack_from("<8Q", wire, 64+64*i)
        if state != start+i or not 1 <= legal <= 63 or old >= 6 or new >= 6:
            return 4, untouched
        if not (legal & (1 << old) and legal & (1 << new)):
            return 4, untouched
        signs = [u0, u1, c0, c1]
        if any(sign > 2 for sign in signs):
            return 5, untouched
        if old == new and signs != [1, 1, 1, 1]:
            return 6, untouched
        changes += old != new
        positive += old != new and u0 == 2 and u1 == 2
        bad[0] += u0 == 0
        bad[1] += u1 == 0
        bad[2] += c0 == 2
        bad[3] += c1 == 2
    utility = bad[0] == 0 and bad[1] == 0
    cost = utility and bad[2] == 0 and bad[3] == 0
    return 0, struct.pack("<10Q", OUT_MAGIC, 1, n, changes, *bad, positive, int(utility)+2*int(cost))
