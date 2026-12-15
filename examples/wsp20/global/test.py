"""Behavioral checks of the direct HIA ABI. No archive or compiled solver required."""
from fractions import Fraction as F
from hashlib import sha256
import math
import random
import unittest

import numpy as np

from controller import BAD, BLANK, H, Q, SIZE, SLICE, WORDS, Day, Preview, buf, ndu


def oracle(low, high, payment, values):
    def project(x):
        y = max(-4, min(4, (F(x - 16, 4) - F(payment, Q)) * F(16, 15)))
        return y, sorted({math.floor((y + 4) * 4), math.ceil((y + 4) * 4)})
    a, lows = project(low)
    d, highs = project(high)
    scores = {}
    for j in highs:
        for i in lows:
            if i <= j:
                z = int(values[j * (j + 1) // 2 + i])
                scores[i, j] = F(z, Q) - max(0, F(i - 16, 4) - a, F(j - 16, 4) - d)
    return max(scores, key=scores.get)


class Controller(unittest.TestCase):
    def test_grid(self):
        rng = random.Random(20261214)
        values = np.random.default_rng(12).integers(-4 * Q, 4 * Q + 1, SLICE, dtype="<i8")
        values[1] = 0
        w = np.zeros(SLICE, "<f4")
        for h in range(33):
            for l in range(h + 1):
                for r in (-8 * Q, 8 * Q, 0, rng.randint(-Q, Q), rng.randint(-7 * Q, 7 * Q)):
                    t = rng.choice([0, 1, 2, 3, 15, 21, 38])
                    b = 2 if t % 4 == 0 else rng.choice((1, 2))
                    s, ns = rng.randint(1, 8), rng.randint(0, 8)
                    mem = np.array([t, b, l, h, 0, 0], "<i8")
                    sign = rng.choice((1, -1))
                    w.fill(0)
                    w[s, b, h * (h + 1) // 2 + l] = sign
                    self.assertEqual(H.w20_pick(*buf(w), *buf(mem), s), 1 if sign == 1 else 3)
                    self.assertEqual(H.w20_feedback(*buf(values), *buf(mem), ns, r, 1), 0)
                    nb = 2 if t % 4 == 3 else b - 1
                    u, v = oracle(l, h, r, values[ns, nb])
                    self.assertEqual(mem.tolist(), [t + 1, nb, u, v, 0, 0])

    def test_settle(self):
        rng = random.Random(215)
        for hours in range(1, 11):
            for _ in range(24):
                series = [None if rng.random() < .04 else rng.randint(-500, 500) / 128
                          for _ in range(4 * hours)]
                series[hours] = rng.choice((37., -52., .25))
                a, b, holes = ndu(series)
                self.assertEqual(holes, series.count(None))
                for missing, seen in [(-4, a), (4, b)]:
                    exact = F(0)
                    for r in reversed(series):
                        exact = missing if r is None else min(4, max(-4, F(r) + F(15, 16) * exact))
                    self.assertLessEqual(abs(float(exact) - seen), 9 / Q)

    def test_pick_failure(self):
        w = np.zeros(SLICE, "<f4")
        for state in ([40, 2, 0, 32, 0, 0], [0, 1, 0, 0, 0, 0], [1, 0, 0, 32, 0, 0],
                      [0, 2, 32, 31, 0, 0], [0, 2, 0, 33, 0, 0], [0, 2, 0, 32, 2, 0]):
            mem = np.array(state, "<i8")
            self.assertEqual(H.w20_pick(*buf(w), *buf(mem), 1), BAD)
            self.assertEqual(mem.tolist(), state)
        mem = np.array([0, 2, 0, 32, 0, 0], "<i8")
        before = mem.tobytes()
        self.assertEqual(H.w20_pick(*buf(w[:-1]), *buf(mem), 1), BAD)
        for s, x in ((0, 1), (0, -1), (1, np.nan), (1, 4), (1, -0.0), (-1, 0), (9, 0)):
            w.fill(x)
            self.assertEqual(H.w20_pick(*buf(w), *buf(mem), s), BAD)
            self.assertEqual(mem.tobytes(), before)

    def test_protocol(self):
        w, values = np.zeros(SLICE, "<f4"), np.zeros(SLICE, "<i8")
        mem = np.array([0, 2, 0, 32, 0, 0], "<i8")
        self.assertEqual(H.w20_feedback(*buf(values), *buf(mem), 1, 0, 1), BAD)
        self.assertEqual(H.w20_pick(*buf(w), *buf(mem), 1), 0)
        before = mem.tobytes()
        self.assertEqual(H.w20_pick(*buf(w), *buf(mem), 1), BAD)
        for inputs in ((1, 0, 0), (1, 1, 1), (9, 0, 1), (1, 0, -1), (1, 8 * Q + 1, 1)):
            self.assertEqual(H.w20_feedback(*buf(values), *buf(mem), *inputs), BAD)
        values[1, 2, 528] = 4 * Q + 1
        self.assertEqual(H.w20_feedback(*buf(values), *buf(mem), 1, 0, 1), BAD)
        self.assertEqual(H.w20_feedback(*buf(values[:-1]), *buf(mem), 1, 0, 1), BAD)
        self.assertEqual(mem.tobytes(), before)

    def test_missing_and_halt(self):
        w, values = np.zeros(SLICE, "<f4"), np.zeros(SLICE, "<i8")
        for result, code in ((1, 1), (-1, 3), (2, 2)):
            mem = np.array([3, 1, 5, 24, 0, 0], "<i8")
            w[1, 1] = result
            self.assertEqual(H.w20_pick(*buf(w), *buf(mem), 1), code)
            self.assertEqual(H.w20_feedback(*buf(values), *buf(mem), 1, 0, int(code == 2)), 0)
            self.assertEqual(mem.tolist(), [4, 2, 5, 24, 1, 0])
            w[1, 2] = 1
            self.assertEqual(H.w20_pick(*buf(w), *buf(mem), 1), 2)

    def test_bad_payment(self):
        out = np.array([7, 8, 9], "<i8")
        for x in (8 * Q + 1, -8 * Q - 1, -9 * Q - 1, -(1 << 63)):
            pay = np.array([x, 0, 0, 0], "<i8")
            self.assertEqual(H.w20_ndu(*buf(pay), *buf(out)), BAD)
            self.assertEqual(out.tolist(), [7, 8, 9])
        for series in ([0] * 3, [0] * 44, [np.nan] * 4, [float("-inf")] * 4):
            with self.assertRaises(ValueError):
                ndu(series)

    def test_exchange_before_write(self):
        old = np.zeros(16384, "u1")
        new = np.arange(16384, dtype="u1")
        page = old.copy()
        page[-1] = 42
        before = page.tobytes()
        self.assertEqual(H.w20_swap(*buf(old), *buf(new), *buf(page)), BAD)
        self.assertEqual(H.w20_swap(*buf(old), *buf(new[:-1]), *buf(page)), BAD)
        self.assertEqual(page.tobytes(), before)

    def test_invalid_program_with_matching_hash(self):
        view = Preview()
        for offset, word in ((0, np.float32(np.nan)), (0, np.float32(1)),
                             (4 * WORDS, np.float64(-np.inf)),
                             (SIZE - 8, np.float64(4.01))):
            image = bytearray(SIZE)
            image[offset:offset + word.nbytes] = word.tobytes()
            with self.assertRaises(ValueError), view.apply(bytes(image), sha256(image).hexdigest()):
                self.fail("accepted invalid words")
            self.assertEqual(view.digest(), BLANK)
            self.assertEqual(view.applied, 0)

    def test_preview_lifetime(self):
        view = Preview()
        payload = bytes(SIZE)
        with view.apply(payload, BLANK):
            old = Day(view, 4)
            with self.assertRaises(ValueError), view.apply(payload, BLANK):
                self.fail("nested preview")
            for _ in range(4):
                self.assertEqual(old.pick(0), 0)
                old.feedback(0, 0.)
            with self.assertRaises(ValueError):
                old.pick(0)
            fresh = Day(view, 4)
        with view.apply(payload, BLANK):
            with self.assertRaises(ValueError):
                fresh.pick(0)
        self.assertEqual(view.digest(), BLANK)


if __name__ == "__main__":
    unittest.main()
