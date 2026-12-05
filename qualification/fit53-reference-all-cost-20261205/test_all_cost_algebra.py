"""Pure synthetic exact-path tests. No checkpoint, model or native invocation."""
from functools import lru_cache
import time
import unittest

import independent_all_cost as a

Q, S = a.Q, a.S


def fixture():
    rows = [{'state': {'tick': t}} for t in (0, 1, 1)]
    edges = [{x: [] for x in (1, 2, 3)} for _ in rows]
    edges[0][1] = [(1, 3 * S // 8, (Q(3, 4),) * 2), (2, 3 * S // 8, (Q(1, 4),) * 2)]
    return rows, edges, [(5, 1), (5, 5), (4, 4)], [Q(3, 4), Q(1), Q(0)]


def path_value(edges, actions, endpoints):
    @lru_cache(maxsize=None)
    def value(policy, i, cost):
        if cost >= 2 * S:
            return Q(-1)
        action = actions[i][policy]
        if action in a.TERMINAL:
            lo, hi = a.f.terminal_value((endpoints[i],) * 2, action, cost)
            assert lo == hi
            return lo
        return sum(m[0] * value(policy, target, cost + fee) for target, fee, m in edges[i][action])
    return value


class AllCostAlgebra(unittest.TestCase):
    def test_zero_cost_improvement_reverses_at_complete_nonzero_knot(self):
        rows, edges, actions, endpoints = fixture()
        knots, seed, domain, pins = a.construction(rows, edges, actions, 100, time.monotonic() + 3)
        value = path_value(edges, actions, endpoints)
        self.assertEqual(value(1, 0, 0) - value(0, 0, 0), Q(1, 8))
        self.assertEqual(value(1, 0, 3 * S // 4) - value(0, 0, 3 * S // 4), Q(-1, 16))
        self.assertEqual(knots[0], {0, 13 * S // 8, 2 * S})
        self.assertEqual(value(1, 0, 13 * S // 8) - value(0, 0, 13 * S // 8), Q(-9, 32))
        self.assertEqual(len(seed), 7)
        self.assertEqual(len(domain), 9)
        self.assertEqual(pins['baseline_terminal_type_fee_terms'], 3)
        self.assertEqual(pins['candidate_terminal_type_fee_terms'], 3)

    def test_multiple_future_fees_and_stop_knots_are_affine_piecewise(self):
        rows, edges, _, endpoints = fixture()
        edges[0][1] = [(1, S // 8, (Q(1, 2),) * 2), (2, 3 * S // 16, (Q(1, 2),) * 2)]
        edges[0][3] = [(1, S // 4, (Q(1, 2),) * 2), (2, S // 2, (Q(1, 2),) * 2)]
        actions = [(1, 3), (0, 5), (5, 0)]
        knots, _, _, _ = a.construction(rows, edges, actions, 100, time.monotonic() + 3)
        self.assertEqual(knots[0], {0, 2 * S, 7 * S // 8, 29 * S // 16, 7 * S // 4, S // 2})
        value = path_value(edges, actions, endpoints)
        for i, cuts in enumerate(knots):
            ordered = sorted(cuts)
            for left, right in zip(ordered, ordered[1:]):
                for alpha in (Q(1, 4), Q(1, 2), Q(3, 4)):
                    c = left * (1 - alpha) + right * alpha
                    delta = lambda x: value(1, i, x) - value(0, i, x)
                    self.assertEqual(delta(c), (1 - alpha) * delta(left) + alpha * delta(right))

    def test_incorrect_submission_hinge_has_threshold_zero(self):
        for cost in (0, S // 3, S, 2 * S):
            self.assertEqual(a.f.realized(5, cost, 0), -1)
            self.assertEqual(a.f.realized(4, cost, 1), -1)
        self.assertEqual(a.f.realized(0, S // 3, 0), Q(-(S // 3), S))
        self.assertEqual(a.f.realized(0, Q(S, 3), 0), Q(-1, 3))

    def test_absorption_is_exact_for_every_fixed_suffix(self):
        _, edges, actions, endpoints = fixture()
        value = path_value(edges, actions, endpoints)
        for policy in (0, 1):
            for i in range(len(actions)):
                for cost in (2 * S, 3 * S, 10**100):
                    self.assertEqual(value(policy, i, cost), -1)

    def test_resource_caps_and_expired_deadline_refuse(self):
        rows, edges, actions, _ = fixture()
        for limit in (1, 6, 8):
            with self.assertRaises(AssertionError):
                a.construction(rows, edges, actions, limit, time.monotonic() + 3)
        with self.assertRaises(AssertionError):
            a.construction(rows, edges, actions, 100, time.monotonic() - 1)


if __name__ == '__main__':
    unittest.main()
