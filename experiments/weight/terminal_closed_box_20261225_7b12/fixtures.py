"""Deterministic synthetic cases, without real model or world data."""
import random


def build():
    rows = []
    for scale in (2, 4, 8):
        for p in range(scale + 1):
            for fee in range(2 * scale + 1):
                for eta in range(2 * scale + 1):
                    rows.append([scale, p, fee, eta, 'small_exhaustive'])
    scale = 65536
    ps = {0, 1, 2, scale // 2 - 2, scale // 2 - 1, scale // 2,
          scale // 2 + 1, scale // 2 + 2, scale - 2, scale - 1, scale}
    threshold = (5 * scale) // 7
    for a in range(threshold - 3, threshold + 4):
        if a % 2 == 0:
            ps.add((scale - a) // 2 - 1)
            ps.add((scale + a) // 2)
    fs = [0, 1, 2, scale - 1, scale, scale + 1, 2 * scale - 2, 2 * scale - 1, 2 * scale]
    for p in sorted(ps):
        for fee in fs:
            for eta in fs:
                rows.append([scale, p, fee, eta, 'Q16_boundaries'])
    generator = random.Random(0x7B122025)
    for _ in range(1024):
        rows.append([scale, generator.randrange(scale + 1), generator.randrange(2 * scale + 1),
                     generator.randrange(2 * scale + 1), 'Q16_fixed_prng'])
    for axis in range(3):
        maximum = scale if axis == 0 else 2 * scale
        for bad in [maximum + 1, 1 << 32, 1 << 63, (1 << 64) - 1]:
            for baseline in [(0, 0, 0), (scale // 2, scale, scale), (scale, 2 * scale, 2 * scale)]:
                values = list(baseline); values[axis] = bad
                rows.append([scale, *values, 'Q16_invalid'])
    return rows
