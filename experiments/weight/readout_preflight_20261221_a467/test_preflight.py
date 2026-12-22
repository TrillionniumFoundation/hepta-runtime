# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact arithmetic checks independent of generated HIA control flow."""
from fractions import Fraction
import random
import unittest

from preflight import conservative_terms, pack_group, reference, decode_output, MAX_TERM


class ExactRegretTests(unittest.TestCase):
    def test_flooring_is_a_conservative_fixed_weight_lower_bound(self):
        rng = random.Random(467)
        for _ in range(200):
            count, actions, scale = rng.randint(1, 12), rng.randint(2, 8), rng.randint(1, 10000)
            rows, exact = [], [Fraction(0)] * actions
            for state in range(count):
                weight = Fraction(rng.randint(0, 8), rng.randint(1, 9))
                regrets = [Fraction(rng.randint(0, 100), rng.randint(1, 1000)) for _ in range(actions)]
                regrets[rng.randrange(actions)] = Fraction(0)
                optimal = sum(1 << a for a, gap in enumerate(regrets) if gap == 0)
                exact = [x + weight * gap for x, gap in zip(exact, regrets)]
                rows.append({"state_id": state, "representation_words": [1, 2],
                             "legal_mask": (1 << actions) - 1, "optimal_mask": optimal,
                             "regret_lower_terms": conservative_terms(regrets, weight, scale, (1 << actions) - 1)})
            status, raw = reference(pack_group(rows, scale))
            self.assertEqual(status, 0)
            result = decode_output(raw)
            lower = Fraction(result["regret_lower_numerator"], scale)
            self.assertLessEqual(lower, min(exact))
            self.assertLess(min(exact) - lower, Fraction(count, scale))

    def test_zero_occupancy_cannot_create_regret_mass(self):
        self.assertEqual(conservative_terms([Fraction(999), Fraction(0)], Fraction(0), legal_mask=3), [0] * 8)

    def test_negative_or_overflowing_terms_are_refused_not_clipped(self):
        with self.assertRaises(ValueError):
            conservative_terms([Fraction(-1)], Fraction(1), legal_mask=1)
        with self.assertRaises(ValueError):
            conservative_terms([Fraction(MAX_TERM + 1)], Fraction(1), scale=1, legal_mask=1)
        with self.assertRaises(ValueError):
            conservative_terms([Fraction(0)], Fraction(-1), legal_mask=1)

    def test_integer_contract_does_not_accept_boolean_scale(self):
        with self.assertRaises(ValueError):
            conservative_terms([Fraction(0)], Fraction(1), scale=True, legal_mask=1)


if __name__ == "__main__":
    unittest.main()
