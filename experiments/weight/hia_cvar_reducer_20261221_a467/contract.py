# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bounded integer-mass loss distribution; exact rational reference."""
from fractions import Fraction as F
import struct

MAGIC = int.from_bytes(b'WSPCVR01', 'little')
OUT_MAGIC = int.from_bytes(b'WSPCVO01', 'little')
TARGET = 'wsp_loss_tail_q20_v1'
MAX_ROWS = 8192
MAX_MASS = 1 << 32
MAX_LOSS = (1 << 23) - 1
SCALE = 1 << 20
MASK = (1 << 64) - 1
OUT_BYTES = 128


def signed(x):
    return x - (1 << 64) if x >> 63 else x


def pack(rows, mass, p=1, q=20):
    words = [MAGIC, 1, len(rows), mass, p, q, SCALE, 0]
    words += [v for loss, weight in rows for v in (loss & MASK, weight & MASK)]
    return struct.pack('<' + str(len(words)) + 'Q', *words)


def outward(x):
    return x.numerator // x.denominator, -((-x.numerator) // x.denominator)


def reference(wire, outlen=OUT_BYTES):
    unchanged = b'\xa5' * outlen
    if len(wire) < 64:
        return 1, unchanged
    magic, version, n, mass, p, q, scale, reserved = struct.unpack_from('<8Q', wire)
    if (magic, version, scale, reserved) != (MAGIC, 1, SCALE, 0):
        return 2, unchanged
    if not 1 <= n <= MAX_ROWS or not 1 <= mass <= MAX_MASS or not 1 <= p <= q <= 256:
        return 3, unchanged
    if len(wire) != 64 + 16 * n or outlen != OUT_BYTES:
        return 1, unchanged
    rows, total, previous = [], 0, MAX_LOSS
    for i in range(n):
        loss, weight = struct.unpack_from('<2Q', wire, 64 + 16 * i)
        loss = signed(loss)
        if not -MAX_LOSS <= loss <= MAX_LOSS:
            return 4, unchanged
        if not 1 <= weight <= mass:
            return 5, unchanged
        if loss > previous:
            return 6, unchanged
        total += weight
        if total > mass:
            return 5, unchanged
        rows.append((loss, weight))
        previous = loss
    if total != mass:
        return 5, unchanged
    mean = sum((F(x * w, mass) for x, w in rows), F(0))
    remain, tail, used, selected = F(p, q), F(0), [], 0
    for x, w in rows:
        take = min(remain, F(w, mass))
        tail += x * take
        remain -= take
        used.append(int(take * mass * q))
        selected += take > 0
    if remain:
        raise ArithmeticError('Complete distribution failed to fill tail')
    tail /= F(p, q)
    mean_lo, mean_hi = outward(mean)
    tail_lo, tail_hi = outward(tail)
    mean_pos = sum(max(x, 0) * w for x, w in rows)
    mean_neg = sum(max(-x, 0) * w for x, w in rows)
    tail_pos = sum(max(x, 0) * w for (x, _), w in zip(rows, used))
    tail_neg = sum(max(-x, 0) * w for (x, _), w in zip(rows, used))
    words = [OUT_MAGIC, 1, n, mass, p, q, mean_lo & MASK, mean_hi & MASK,
             tail_lo & MASK, tail_hi & MASK, p * mass, selected,
             mean_pos, mean_neg, tail_pos, tail_neg]
    return 0, struct.pack('<16Q', *words)
