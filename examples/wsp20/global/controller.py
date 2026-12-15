"""Offline joint controller. The preview never exposes a partially loaded program."""
from contextlib import contextmanager
import ctypes as ct
from hashlib import sha256
import math
from pathlib import Path

import numpy as np

SLOTS, STATES, GRID = 40, 9, 561
PAGE, Q, BAD = 1 << 20, 1 << 50, 65535
SLICE = (STATES, 3, GRID)
WORDS = SLOTS * math.prod(SLICE)
SIZE = 4 * WORDS + 8 * (SLOTS + 1) * math.prod(SLICE)
BLANK = sha256(bytes(SIZE)).hexdigest()
H = ct.CDLL(str(Path(__file__).resolve().parent / "target" / "global.so"))
for name, sig in (("pick", "bbi"), ("feedback", "bbiii"), ("swap", "bbb"), ("ndu", "bb")):
    fn = getattr(H, "w20_" + name)
    fn.argtypes = [v for a in sig for v in ((ct.c_void_p, ct.c_uint64) if a == "b" else (ct.c_int64,))]
    fn.restype = ct.c_uint32


def buf(a):
    if not a.flags.c_contiguous or not 0 < a.nbytes <= PAGE:
        raise ValueError("invalid buffer")
    return a.ctypes.data, a.nbytes


def check(status):
    if status:
        raise ValueError("HIA rejected input")


def state_id(x):
    if not isinstance(x, (int, np.integer)) or not 0 <= x < STATES:
        raise ValueError("state id")
    return int(x)


def quantize(pay):
    if not math.isfinite(pay):
        raise ValueError("nonfinite payment")
    return round(min(8., max(-8., float(pay))) * Q)


def ndu(rewards):
    """Daily lower, upper and missing count. Missing settlements use None."""
    pay = np.array([-9 * Q if x is None else quantize(x) for x in rewards], dtype="<i8")
    result = np.zeros(3, dtype="<i8")
    check(H.w20_ndu(*buf(pay), *buf(result)))
    return result[0] / Q, result[1] / Q, int(result[2])


class Day:
    def __init__(self, preview, size):
        if not isinstance(size, int) or not 4 <= size <= SLOTS or size % 4:
            raise ValueError("day length")
        if not preview.active:
            raise ValueError("inactive preview")
        self._preview = preview
        self._epoch = preview.epoch
        self._mem = np.array([SLOTS - size, 2, 0, 32, 0, 0], dtype="<i8")

    @property
    def state(self):
        return tuple(self._mem.tolist())

    def _time(self):
        t = int(self._mem[0])
        if not self._preview.active or self._epoch != self._preview.epoch or not 0 <= t < SLOTS:
            raise ValueError("inactive day")
        return t

    def pick(self, current):
        w = self._preview.w[self._time()]
        move = H.w20_pick(*buf(w), *buf(self._mem), state_id(current))
        if move >= 4:
            raise ValueError("HIA rejected action")
        return (0, 1, 2, -1)[move]

    def feedback(self, successor, reward):
        values = self._preview.values[self._time() + 1]
        amount = 0 if reward is None else quantize(reward)
        check(H.w20_feedback(*buf(values), *buf(self._mem), state_id(successor),
                             amount, int(reward is not None)))


def tables(image):
    w = np.frombuffer(image, "<f4", count=WORDS).reshape(SLOTS, *SLICE)
    lo = np.frombuffer(image, "<f8", offset=4 * WORDS).reshape(SLOTS + 1, *SLICE)
    # Check every word, including untouched addresses and the exact +0.0 encoding.
    if (not np.isin(w.view("<u4"), [0, 0x3f800000, 0xbf800000, 0x40000000]).all()
            or (np.abs(w[:, 0]) == 1).any() or (np.abs(w[:, :, 0]) == 1).any()
            or not np.isfinite(lo).all() or (np.abs(lo) > 4.).any()):
        raise ValueError("invalid program")
    return w, lo


class Preview:
    """Private zero-based edit, rollback verified on success and exceptions."""
    def __init__(self):
        self._scratch = np.zeros(SIZE, "u1")
        self.active = False
        self.epoch = 0
        self.applied = self.restored = 0

    def digest(self):
        return sha256(self._scratch).hexdigest()

    def _exchange(self, start, source, target):
        sl = slice(start, start + PAGE)
        check(H.w20_swap(*buf(source[sl]), *buf(target[sl]), *buf(self._scratch[sl])))

    @contextmanager
    def apply(self, image, trusted_sha):
        if self.active or self.digest() != BLANK:
            raise ValueError("busy or stale")
        if (not isinstance(image, bytes) or len(image) != SIZE
                or sha256(image).hexdigest() != trusted_sha):
            raise ValueError("identity mismatch")
        tables(image)
        blank = np.zeros_like(self._scratch)
        patch = np.frombuffer(image, "u1")
        self.applied = self.restored = 0
        try:
            for start in range(0, SIZE, PAGE):
                self._exchange(start, blank, patch)
                self.applied += 1
            if self.digest() != trusted_sha:
                raise ValueError("readback mismatch")
            self.w, lo = tables(self._scratch)
            self.w.flags.writeable = False
            self.values = np.rint(lo * Q).astype("<i8")
            self.values.flags.writeable = False
            self.epoch += 1
            self.active = True
            yield self
        finally:
            self.active = False
            self.w = self.values = None
            for page in reversed(range(self.applied)):
                self._exchange(page * PAGE, patch, blank)
                self.restored += 1
            if self.digest() != BLANK:
                raise RuntimeError("failed to restore scratch")
