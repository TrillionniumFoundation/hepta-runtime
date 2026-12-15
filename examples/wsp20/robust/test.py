"""Small exact-rational checks, overflow margins, chunk boundaries and reject paths."""
from fractions import Fraction
import math
import unittest

import numpy as np

from replay_bound import oracle, verify
from solver import K, DEN, UNIT, MASK, invoke, pack, solve


def fixture():
    rng = np.random.default_rng(2415)
    rows = []
    for j in range(36):
        m = (j % 4) + 1
        successor = rng.integers(0, 9, m)
        pay = rng.uniform(-7., 7., (m, 2))
        if m > 2:
            pay[0] = [-9., 9.]
        rows.append((successor, pay))
    return rows


def rational(packet, n, eps, first):
    points = [2 * K * k // n - K for k in range(n + 1)]
    base = np.array([max(z, 0) for z in points])
    tail = np.tile(base, (9, 3, 1))
    result = np.empty((5, 40 - first, 9, 3, n + 1), "<i8")
    for t in reversed(range(first, 40)):
        output = result[:, t - first]
        for s in range(9):
            r = (t % 4) * 9 + s
            events = packet[37 + 3 * packet[r]:37 + 3 * packet[r + 1]].reshape(-1, 3)
            for b in range(3):
                for k, z in enumerate(points):
                    choices = [max(z, 0)]
                    for a in range(3 if s and b else 1):
                        after = 2 if t % 4 == 3 else b - int(a > 0)
                        vals = []
                        for atom in events:
                            successor = int(atom[0])
                            reward = int(atom[a]) if a else 0
                            row = tail[successor, after]
                            x = Fraction((z - reward) * 16, 15)
                            if x >= K:
                                val = 16 * z
                            elif x <= -K:
                                val = min(16 * K, 16 * reward + 15 * int(row[0]))
                            else:
                                j = max(i for i, y in enumerate(points) if y <= x)
                                ratio = (x - points[j]) / (K - points[j])
                                chord = ratio * K + (1 - ratio) * int(row[j])
                                corrected = min(math.ceil(15 * chord), 15 * int(row[j + 1]))
                                val = min(16 * K, 16 * reward + corrected)
                            vals.append(val)
                        mean = Fraction(sum(vals), len(vals))
                        mixed = mean + Fraction(eps, DEN) * (min(vals) - mean)
                        choices.append(math.ceil(mixed / 16))
                    q = choices[1:] + [MASK] * (4 - len(choices))
                    output[:, s, b, k] = [*q, max(choices), choices.index(max(choices))]
        tail = output[3]
    return result


class Bellman(unittest.TestCase):
    def test_fractions(self):
        packet = pack(fixture())
        for n, eps in [(2, 0), (4, 1), (8, 16500), (8, DEN), (16, 999999)]:
            start, end, block = next(solve(packet, n, eps, first=35))
            self.assertEqual((start, end), (35, 40))
            ref = rational(packet, n, eps, start)
            np.testing.assert_array_equal(block, ref)

    def test_ceil_and_worst(self):
        # Two tiny losses. At k=0, ceil(-1.5) is -1.
        packet = pack([(np.array([1, 2]), np.array([[-1., -1.], [-2., -2.]]) / UNIT)] * 36)
        for eps, expected in [(0, -1), (999999, -1), (DEN, -2)]:
            _, _, output = next(solve(packet, 4, eps, first=39))
            self.assertEqual(output[1][0, 1, 1, 0], expected)
            self.assertEqual(output[4][0, 1, 1, 0], 0)

    def test_publication_and_ties(self):
        packet = pack([(np.array([1]), np.zeros((1, 2)))] * 36)
        _, _, output = next(solve(packet, 64, 16500))
        self.assertTrue((output[-1] == 0).all())
        self.assertTrue((output[1][:, 0] == MASK).all())
        self.assertTrue((output[2][:, :, 0] == MASK).all())
        packet = pack([(np.array([1]), np.ones((1, 2)))] * 36)
        _, _, output = next(solve(packet, 4, 0, first=39))
        self.assertEqual(output[-1][0, 1, 2, 0], 2)

    def test_directed_quantization(self):
        values = np.array([[-1.1 / UNIT, .01 / UNIT], [100., -100.]])
        events = [(np.array([2, 3]), values)] * 36
        self.assertEqual(pack(events)[37:43].tolist(), [2, -1, 1, 3, 2 * K, -2 * K])
        values[0, 1] = np.nan
        with self.assertRaises(ValueError):
            pack(events)

    def test_slabs_and_oracle(self):
        packet = pack(fixture())
        a, info = verify(packet, 16, 1250)
        b, other = verify(packet, 16, 1250, slab=3)
        np.testing.assert_array_equal(a, b)
        self.assertEqual(info["table_sha256"], other["table_sha256"])
        self.assertEqual((info["calls"], other["calls"]), (1, 14))

    def test_interior_corruption(self):
        packet = pack(fixture())
        start, end, tables = next(solve(packet, 8, 16500, first=38))
        check = oracle()
        tail = np.empty((9, 3, 9), "<i8")
        for slot in range(5):
            tables[slot][1, 2, 2, 5] += 1
            mismatch = check(packet, tail, *tables, start, end, 8, 16500)
            expected = 1 + 5 * np.ravel_multi_index((1, 2, 2, 5), tables[slot].shape) + slot
            self.assertEqual(mismatch, expected)
            tables[slot][1, 2, 2, 5] -= 1
        self.assertEqual(check(packet, tail, *tables, start, end, 8, 16500), 0)

    def test_extremes(self):
        # Force the chord numerator close to (30*K)^2 and a 305-atom mixture.
        r = -K // 16 - 1
        packet = pack([(np.zeros(305, int), np.full((305, 2), r / UNIT))] * 36)
        tail = np.full((9, 3, 3), K, "<i8")
        out = [np.empty((1, 9, 3, 3), "<i8") for _ in range(5)]
        self.assertEqual(invoke(packet, tail, out, 38, 39, 2, DEN - 1), 0)
        self.assertEqual(out[2][0, 1, 1, 0], r + 15 * K // 16)

    def test_bad_input_is_read_only(self):
        packet = pack(fixture())
        tail = np.full((9, 3, 5), K, "<i8")
        block = [np.full((1, 9, 3, 5), -50, "<i8") for _ in range(5)]

        def reject(data=packet, state=tail, arrays=block, args=(38, 39, 4, 1)):
            saved = [x.tobytes() for x in (data, state, *arrays)]
            self.assertEqual(invoke(data, state, arrays, *args), 65535)
            self.assertEqual(saved, [x.tobytes() for x in (data, state, *arrays)])

        for index, bad in [(0, 1), (1, 0), (1, 306), (36, 2**62), (37, -1), (-3, 9),
                           (38, 2 * K + 1), (-1, -2 * K - 1)]:
            altered = packet.copy()
            altered[index] = bad
            reject(altered)
        for x in (packet[1:], packet[:-1], packet[:38]):
            reject(x)
        for args in [(39, 39, 4, 1), (38, 39, 0, 1), (38, 39, 3, 1), (-1, 0, 4, 1),
                     (40, 41, 4, 1), (38, 39, 4, DEN + 1), (38, 39, 4, -1)]:
            reject(args=args)
        reject(state=tail[:-1])
        reject(arrays=block[:-1] + [block[-1][0, :-1]])
        for value in (K - 1, K + 1):
            bad = tail.copy()
            bad[-1, -1, -1] = value
            reject(state=bad)
        # Wrapper rejects alias before entering Core. Keep high bits of the status.
        self.assertEqual(invoke(packet, tail, [block[0]] * 5, 38, 39, 4, 1), 4 << 32)
        self.assertTrue(np.all(block[0] == -50))


if __name__ == "__main__":
    unittest.main()
