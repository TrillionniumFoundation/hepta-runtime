"""Independent bigint rank-bisection reference, never invoked at import.

The numerical answer uses full finite-rank binary search and integer cross
products, not the native binade/small-quotient path. Workspace expectations use
closed-form bigint values; they do not simulate limb shifts or borrows.
"""
import struct
from layout import INPUT_BYTES, OUTPUT_BYTES, WORK_BYTES, INPUT_MAGIC, OUTPUT_MAGIC, VERSION, LIMBS, K32, MAX_RANK, PAST_RANK


def input_words(wire, output_bytes, work_bytes):
    if len(wire) != INPUT_BYTES or output_bytes != OUTPUT_BYTES or work_bytes != WORK_BYTES:
        return 1, None
    h = struct.unpack_from("<8Q", wire)
    if (h[0], h[1], h[2], h[3], h[7]) != (INPUT_MAGIC, VERSION, INPUT_BYTES, LIMBS, 0):
        return 2, None
    control, lo, hi = h[4:7]
    if control > 7:
        return 3, None
    if not 0 <= lo <= hi <= MAX_RANK:
        return 4, None
    n = int.from_bytes(wire[64:272], "little")
    d = int.from_bytes(wire[272:480], "little")
    if n.bit_length() > 1617:
        return 5, None
    if d == 0:
        return 7, None
    if d > 1 << 1075:
        return 6, None
    return 0, (n, d, control, lo, hi)


def rank_units149(rank):
    assert type(rank) is int and 0 <= rank <= MAX_RANK
    negative = rank < K32
    magnitude = K32 - rank if negative else rank - K32
    exponent, fraction = magnitude >> 23, magnitude & 0x7fffff
    units = fraction if exponent == 0 else ((1 << 23) | fraction) << (exponent - 1)
    return -units if negative else units


def ceiling_by_bisection(signed_n, d, closed):
    lo, hi, comparisons = 0, PAST_RANK, 0
    right = signed_n << 149
    while lo < hi:
        mid = (lo + hi) // 2
        left = rank_units149(mid) * d
        accepted = left >= right if closed else left > right
        comparisons += 1
        if accepted:
            hi = mid
        else:
            lo = mid + 1
    assert comparisons <= 32
    return lo, comparisons


def final_workspace(n, d):
    """Closed-form final five slots, with one bigint divmod only in grid cases."""
    t = u = remainder = 0
    workspace_divmod = 0
    if n:
        t = d * (((1 << 24) - 1) << 104)
        u = d << 104
        if n <= t:
            t = n << 149
            if t >= d:
                exponent = n.bit_length() - d.bit_length()
                below = n < d << exponent if exponent >= 0 else n << -exponent < d
                exponent -= bool(below)
                grid = max(exponent - 23, -149)
                dividend = n << max(-grid, 0)
                divisor = d << max(grid, 0)
                quotient, remainder = divmod(dividend, divisor)
                workspace_divmod = 1
                assert 0 <= quotient < 1 << 24 and 0 <= remainder < divisor
                t = u = divisor
    slots = (n, d, t, u, remainder)
    assert all(0 <= v < 1 << 1664 for v in slots)
    return b"".join(v.to_bytes(208, "little") for v in slots), workspace_divmod


def reference(wire, output_bytes=OUTPUT_BYTES, work_bytes=WORK_BYTES):
    status, decoded = input_words(wire, output_bytes, work_bytes)
    if status:
        return {"core_status": status, "output": None, "workspace": None,
                "bisection_comparisons": 0, "workspace_bigint_divmod": 0}
    n, d, control, lo, hi = decoded
    negative, closed, le = bool(control & 1), bool(control & 2), bool(control & 4)
    signed_n = -n if negative else n
    reflected_n = -signed_n if le else signed_n
    boundary, comparisons = ceiling_by_bisection(reflected_n, d, closed)
    lower, upper = (lo, min(hi, MAX_RANK - boundary)) if le else (max(lo, boundary), hi)
    packed = 1 if lower > upper else (upper << 32) | lower
    output = struct.pack("<8Q", OUTPUT_MAGIC, VERSION, 1, packed, boundary, n.bit_length(), d.bit_length(), 0)
    workspace, divisions = final_workspace(n, d)
    return {"core_status": 0, "output": output, "workspace": workspace,
            "bisection_comparisons": comparisons, "workspace_bigint_divmod": divisions}
