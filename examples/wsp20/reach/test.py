"""Exact, synthetic cases independent of the private archive."""
from fractions import Fraction as F
import unittest

import numpy as np

import gate
from gate import Q, FEE, LEVELS, screen, dispatch
from oracle import verify

PRICE = "price_logits_only"


def fixture():
    return dict(M=np.array(LEVELS), alpha=F(1, 32),
                beta=[F(0), F(1, 4), F(0), F(23, 32), F(0), F(0), F(0)],
                V=np.zeros((4, 3)))


class Reachability(unittest.TestCase):
    def test_random_boxes(self):
        rng = np.random.default_rng(20261214)
        for k in range(24):
            p = fixture()
            weights = rng.dirichlet(np.ones(8))
            p.update(alpha=weights[0], beta=weights[1:], V=rng.uniform(0, 4, (4, 3)))
            fee = (F(0), FEE, F(8))[k % 3]
            rows = [(j % 4, float(x)) for j, x in enumerate(rng.uniform(0, 8, 9))]
            cap = (0, 1, 8, 65536)[k % 4]
            got = screen(p, rows, fee=fee, odds=cap, scope=PRICE, goal="either")
            verify(p, fee, rows, got, cap)
            if cap:
                self.assertEqual(got.decision, "out_of_scope")

    def test_vertices(self):
        # Exhaust all 128 choices of the extremal logit-probability weights.
        p = fixture()
        p["V"][2] = [0, 1., 2.]
        rows = [(2, F(1, 11)), (0, 8)]
        for cap in (1, 2, 65536):
            got = screen(p, rows, odds=cap)
            verify(p, FEE, rows, got, cap, brute=True)

    def test_floor_and_ceiling_ties(self):
        p = fixture()
        p.update(alpha=F(0), beta=[0, 0, 0, 1, 0, 0, 0])
        got = screen(p, [(0, 0)], fee=0, scope=PRICE, goal="either")
        self.assertEqual((got.decision, got.impossible_mask), ("prune", 3))
        self.assertFalse(got.bounds[:, :, :4].any())
        # An exact tiny positive margin must never be pruned.
        p["V"][0, 0] = 1e-15
        got = screen(p, [(0, 0)], fee=0, scope=PRICE, goal="call")
        self.assertEqual(got.decision, "review")
        self.assertEqual(got.bounds[0, 0, 0], 0)
        self.assertGreater(got.bounds[0, 0, 1], 0)
        verify(p, 0, [(0, 0)], got)

    def test_call_put_symmetry(self):
        p = fixture()
        rows = [(i, F(i, 4)) for i in range(4)]
        a = screen(p, rows, scope=PRICE, goal="call")
        p["beta"].reverse()
        b = screen(p, rows, scope=PRICE, goal="put")
        self.assertEqual((a.impossible_mask, b.impossible_mask), (1, 2))
        np.testing.assert_array_equal(a.bounds[:, :, :2], b.bounds[:, :, 2:4])
        self.assertEqual((a.decision, b.decision), ("prune", "prune"))

    def test_proposal_scope(self):
        seen = []
        def propose():
            seen.append(True)
            return 23
        p, rows = fixture(), [(0, 0)]
        for goal in ("call", "both"):
            self.assertEqual(dispatch(propose, p, rows, scope=PRICE, goal=goal), ("prune", None))
        self.assertFalse(seen)
        for goal in ("put", "either"):
            self.assertEqual(dispatch(propose, p, rows, scope=PRICE, goal=goal), ("review", 23))
        self.assertEqual(dispatch(propose, goal="call"), ("out_of_scope", 23))
        self.assertEqual(dispatch(propose, scope=PRICE, goal="nll"), ("out_of_scope", 23))
        self.assertEqual(dispatch(propose, scope=PRICE, goal="call"), ("unverified", 23))
        self.assertEqual(len(seen), 5)
        for scope, goal in (("other", "call"), (PRICE, "other")):
            self.assertEqual(screen(p, rows, scope=scope, goal=goal).decision, "out_of_scope")

    def test_monotone_bound(self):
        p = fixture()
        rows = [(s, s / 100.) for s in range(4)]
        rng = np.random.default_rng(8)
        for _ in range(10):
            p["V"] = np.sort(rng.uniform(0., 4., (4, 3)), axis=1)
            out = screen(p, rows)
            values, _ = verify(p, FEE, rows, out)
            for j in range(2):
                self.assertGreaterEqual(F(int(out.monotone_upper[j]), Q),
                                        max(r[j] for r in values[1:]))
        # If continuation decreases with budget, use the specific row criterion.
        p["V"][0] = [4., 0., 0.]
        out = screen(p, rows, scope=PRICE, goal="call")
        self.assertLess(out.monotone_upper[0], 0)
        self.assertEqual(out.decision, "review")

    def test_invalid_packet(self):
        policy = gate.calibration(fixture())
        rows = gate.observations([(0, 0), (3, 8)])
        dst = np.full(39, 991, "<i8")

        def reject(p=policy, r=rows, o=dst, args=(1, 1, 0)):
            self.assertEqual(gate.invoke(p, r, o, *args), 65535)
            self.assertTrue(np.all(dst == 991))

        reject(p=policy[:-1])
        reject(r=rows[:-1])
        reject(o=dst[:-1])
        for idx, value in [(0, -1), (1, 2), (14, Q), (18, 1), (39, 4 * Q + 1), (48, -13)]:
            p = policy.copy()
            p[idx] = value
            reject(p=p)
        for idx, value in [(0, 4), (1, -1), (2, 8 * Q + 1)]:
            r = rows.copy()
            r[1, idx] = value
            reject(r=r)
        for args in ((2, 1, 0), (1, 5, 0), (1, 2, 65537), (0, 0, -1)):
            reject(args=args)
        self.assertEqual(gate.invoke(policy, rows, policy[:39], 1, 1, 0), 4 << 32)

    def test_host_input(self):
        for x in (-1, float("nan"), float("inf"), 9):
            with self.assertRaises(ValueError):
                screen(fixture(), [(0, x)])
        with self.assertRaises(ValueError):
            screen(fixture(), [])
        p = fixture()
        p["M"][0] = -12
        with self.assertRaises(ValueError):
            screen(p, [(0, 0)])


if __name__ == "__main__":
    unittest.main()
