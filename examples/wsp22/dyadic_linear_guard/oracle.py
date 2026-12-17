"""Independent exact-fraction oracle; it does not use the native bit decoder."""

from fractions import Fraction
import math
import struct


def evaluate(image):
    if len(image) != 176:
        return 1, None
    n, m = image[:2]
    budget = int.from_bytes(image[8:16], "little")
    if not 1 <= n <= 8 or m > 8 or budget > 2 ** 59:
        return 1, None
    values = []
    for j in range(n):
        x = struct.unpack_from("<f", image, 16 + 4 * j)[0]
        if not math.isfinite(x) or abs(x) > 4:
            return 2, None
        scaled = Fraction.from_float(x) * 2 ** 26
        if scaled.denominator != 1:
            return 2, None
        values.append(scaled.numerator)
    coefficients, targets = [], []
    for i in range(m):
        c = [image[48 + 8 * i + j] for j in range(n)]
        target = int.from_bytes(image[112 + 8 * i:120 + 8 * i], "little")
        if any(x > 16 for x in c) or target > 2 ** 35:
            return 3, None
        coefficients.append([x - 8 for x in c])
        targets.append(target - 2 ** 34)
    squared = sum(v * v for v in values)
    residual = max((abs(sum(c * v for c, v in zip(row, values)) - target)
                    for row, target in zip(coefficients, targets)), default=0)
    status = 4 if squared > budget else 5 if residual else 0
    return status, [squared, residual]


def frame(words, coefficients, targets_scaled, budget):
    """Create only the transport layout; acceptance belongs to the guard."""
    out = bytearray(176)
    out[0], out[1] = len(words), len(coefficients)
    out[8:16] = int(budget).to_bytes(8, "little")
    for j, word in enumerate(words):
        struct.pack_into("<I", out, 16 + 4 * j, int(word))
    for i, (row, target) in enumerate(zip(coefficients, targets_scaled)):
        for j, c in enumerate(row):
            out[48 + 8 * i + j] = c + 8
        out[112 + 8 * i:120 + 8 * i] = int(target + 2 ** 34).to_bytes(8, "little")
    return bytes(out)
