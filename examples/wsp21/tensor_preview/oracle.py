"""Independent byte oracle: struct F32 decoding, math.isfinite, no HIA imports."""

import math
import struct


def swap(expected, candidate, allowed, current):
    extent = len(expected)
    if (not 0 < extent <= 1048576 or extent % 4 or len(candidate) != extent
            or len(current) != extent or len(allowed) != extent // 4):
        return 1, current
    for index, permit in enumerate(allowed):
        if permit not in (0, 1):
            return 2, current
        start = 4 * index
        before, after, present = (body[start:start + 4] for body in (expected, candidate, current))
        if not all(math.isfinite(struct.unpack('<f', word)[0]) for word in (before, after, present)):
            return 3, current
        if before != present:
            return 4, current
        if before != after and permit != 1:
            return 5, current
    return 0, bytes(candidate)
