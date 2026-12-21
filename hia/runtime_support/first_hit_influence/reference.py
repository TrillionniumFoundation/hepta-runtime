"""Wire/reference adapter for the optional finite first-hit influence kernel.

This module is hosted. It does not make the first-hit cache, change candidates,
or replace original end-to-end evaluation. The native arithmetic lives in the
separately compiled .hepta module.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import math
import struct

MAGIC = b'HFHIT081'
INPUT_BYTES = 656
OUTPUT_BYTES = 152
MAX_SUPPORT = 8


class FastPathUnavailable(ValueError):
    """The caller must use its unchanged full-DP implementation."""


@dataclass(frozen=True)
class Influence:
    delta: tuple[float, ...]
    omega: tuple[float, ...]
    root_backward: float
    root_forward: float


def encode(K, A, b):
    n = len(A)
    if n > MAX_SUPPORT or len(K) != n or len(b) != n or any(len(row) != n for row in K):
        raise FastPathUnavailable('shape or support exceeds this optional kernel')
    data = bytearray(INPUT_BYTES)
    data[:8] = MAGIC
    struct.pack_into('<Q', data, 8, n)
    for i in range(n):
        if not math.isfinite(A[i]) or not math.isfinite(b[i]) or not 0 <= b[i] <= 1:
            raise FastPathUnavailable('finite coefficient profile')
        struct.pack_into('<d', data, 528 + i * 8, A[i])
        struct.pack_into('<d', data, 592 + i * 8, b[i])
        for j in range(n):
            value = K[i][j]
            if not math.isfinite(value) or not 0 <= value <= 1 or (j <= i and value != 0):
                raise FastPathUnavailable('strict upper triangular coefficient profile')
            struct.pack_into('<d', data, 16 + (i * 8 + j) * 8, value)
    return bytes(data)


def decode(raw, n):
    if len(raw) != OUTPUT_BYTES or struct.unpack_from('<Q', raw)[0] != n:
        raise FastPathUnavailable('native output shape')
    delta = struct.unpack_from('<8d', raw, 8)
    omega = struct.unpack_from('<8d', raw, 72)
    left, right = struct.unpack_from('<2d', raw, 136)
    if (any(not math.isfinite(x) for x in (*delta, *omega, left, right))
            or any(x != 0 for x in (*delta[n:], *omega[n:]))):
        raise FastPathUnavailable('native output finite/padding profile')
    return Influence(delta[:n], omega[:n], left, right)


def solve_optional(K, A, b, native_call, full_dp):
    """Preserve caller-owned full-DP fallback; no acceptance/gating decision.

    native_call consumes exact bytes and returns (core_u32, complete_output).
    It must own the pinned image and real process lifetime. No dynamic compiler,
    worker selection, adoption, or parameter publication occurs here. Process
    faults may be translated into FastPathUnavailable by that owner; unrelated
    exceptions are not silently swallowed.
    """
    try:
        payload = encode(K, A, b)
        code, output = native_call(payload)
        if type(code) is not int or code != OUTPUT_BYTES:
            raise FastPathUnavailable('native fast path declined')
        return decode(output, len(A))
    except FastPathUnavailable:
        return full_dp()


def sequential_binary64(K, A, b):
    """Separate multiply then add, with the native loop order and no FMA."""
    n = len(A)
    delta = list(A)
    for i in range(n - 1, -1, -1):
        for j in range(i + 1, n):
            term = K[i][j] * delta[j]
            delta[i] = delta[i] + term
    omega = list(b)
    for i in range(n):
        for j in range(i + 1, n):
            term = omega[i] * K[i][j]
            omega[j] = omega[j] + term
    left = right = 0.0
    for i in range(n):
        left = left + b[i] * delta[i]
        right = right + omega[i] * A[i]
    return Influence(tuple(delta), tuple(omega), left, right)


def exact_binary64_inputs(K, A, b):
    """Rational mathematics of the exact binary64 inputs, not a native run."""
    k = [[Fraction(x) for x in row] for row in K]
    a = [Fraction(x) for x in A]
    base = [Fraction(x) for x in b]
    n = len(a)
    delta = list(a)
    for i in range(n - 1, -1, -1):
        delta[i] += sum((k[i][j] * delta[j] for j in range(i + 1, n)), Fraction(0))
    omega = list(base)
    for i in range(n):
        for j in range(i + 1, n):
            omega[j] += omega[i] * k[i][j]
    left = sum((base[i] * delta[i] for i in range(n)), Fraction(0))
    right = sum((omega[i] * a[i] for i in range(n)), Fraction(0))
    if left != right:
        raise AssertionError('exact triangular identity failed')
    return tuple(delta), tuple(omega), left


def output_bytes(value):
    n = len(value.delta)
    raw = bytearray(OUTPUT_BYTES)
    struct.pack_into('<Q', raw, 0, n)
    struct.pack_into('<8d', raw, 8, *(value.delta + (0.0,) * (8 - n)))
    struct.pack_into('<8d', raw, 72, *(value.omega + (0.0,) * (8 - n)))
    struct.pack_into('<2d', raw, 136, value.root_backward, value.root_forward)
    return bytes(raw)
