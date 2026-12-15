"""Caller for the HIA upper relaxation. Only quantization and slab scheduling live here."""
import ctypes as ct
from pathlib import Path
import operator

import numpy as np

UNIT, DEN, LIMIT = 1 << 24, 1_000_000, 1 << 20
K, MASK = 4 * UNIT, -10 * UNIT
ROOT = Path(__file__).resolve().parent
I, U, P = ct.c_int64, ct.c_uint64, ct.c_void_p
kernel = ct.CDLL(str(ROOT / "target/robust.so")).w20_thin
kernel.argtypes = [P, U] * 7 + [I] * 4
kernel.restype = U


def pack(events):
    """Build 36 consecutive conditional laws in slot-major order."""
    if len(events) != 36:
        raise ValueError("expected four slots times nine states")
    rows = []
    for successors, pay in events:
        s, r = np.asarray(successors), np.asarray(pay)
        if (s.ndim != 1 or r.shape != (s.size, 2) or not 1 <= len(s) <= 305
                or not np.issubdtype(s.dtype, np.integer) or np.any(s < 0) or np.any(s > 8)
                or r.dtype != np.float64 or not np.isfinite(r).all()):
            raise ValueError("invalid atom group")
        rounded = np.ceil(np.clip(r, -8., 8.) * UNIT).astype("<i8")
        rows.append(np.column_stack((s.astype("<i8"), rounded)))
    limits = np.cumsum([0] + [len(row) for row in rows], dtype="<i8")
    return np.concatenate([limits, np.concatenate(rows).ravel()])


def invoke(law, tail, block, start, end, grid, eps):
    args = []
    buffers = [law, tail, *block]
    if len(buffers) != 7:
        raise ValueError("expected seven disjoint buffers")
    for i, x in enumerate(buffers):
        if (not x.flags.c_contiguous or x.dtype != np.dtype("<i8")
                or (i and not x.flags.writeable) or x.nbytes > LIMIT):
            raise ValueError("invalid byte buffer")
        args.extend((x.ctypes.data, x.nbytes))
    scalars = tuple(map(operator.index, (start, end, grid, eps)))
    if any(v < -(1 << 63) or v >= 1 << 63 for v in scalars):
        raise ValueError("scalar out of range")
    return kernel(*args, *scalars)


def solve(law, n, eps, *, first=0, slab=None):
    """Yield complete slabs, newest first. Within each slab time increases."""
    n, eps, first = map(operator.index, (n, eps, first))
    if (not 2 <= n <= 4096 or 2 * K % n or not 0 <= eps <= DEN
            or not 0 <= first < 40):
        raise ValueError("invalid controller parameters")
    tail = np.empty((9, 3, n + 1), "<i8")
    size = LIMIT // tail.nbytes
    if slab is not None:
        size = min(size, operator.index(slab))
        if size < 1:
            raise ValueError("empty slab")
    end = 40
    while end > first:
        start = max(first, end - size)
        block = [np.empty((end - start, *tail.shape), "<i8") for _ in range(5)]
        rc = invoke(law, tail, block, start, end, n, eps)
        if rc:
            raise ValueError(f"HIA rejected invocation ({rc})")
        if not np.array_equal(tail, block[3][0]):
            raise RuntimeError("boundary publication mismatch")
        yield start, end, block
        end = start
