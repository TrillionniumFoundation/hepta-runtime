"""Pure preflight checks; never launches an owner or executes a model."""
from fractions import Fraction
import math
import os
from pathlib import Path
import unittest

import native_act_transaction as driver


class ActualPreflight(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(os.environ.get("HEPTA_ACT_FIXTURE_DIR", str(Path(__file__).parent / "local_results")))
        cls.source = (root / "direct_unprotected.rollback.safetensors").read_bytes()
        cls.candidate = (root / "direct_unprotected.safetensors").read_bytes()
        cls.members, cls.factors = driver.changes(cls.source, cls.candidate)

    def test_complete_actual_candidate(self):
        self.assertEqual(sum(len(m["edits"]) for m in self.members), 66)
        self.assertEqual([m["tensor_name"] for m in self.members], list(driver.ACT_NAMES))
        self.assertEqual(driver.sha(self.source), driver.SOURCE_SHA)
        self.assertEqual(driver.sha(self.candidate), driver.CANDIDATE_SHA)

    def test_exact_radius_is_minimum_enclosing_f64(self):
        for b in self.factors["member_budgets"] + [self.factors["global_budget"]]:
            square = Fraction(int(b["delta_squared_numerator"]), int(b["delta_squared_denominator"]))
            r = b["maximum_update_l2_norm"]
            self.assertGreaterEqual(Fraction.from_float(r) ** 2, square)
            self.assertLess(Fraction.from_float(math.nextafter(r, -math.inf)) ** 2, square)
            units = int(b["squared_update_units_hex"], 16)
            self.assertEqual(Fraction(units, 1 << 298), square)

    def test_wrong_candidate_or_source_refused(self):
        for left, right in [(self.source, self.source), (self.candidate, self.source), (self.source, self.candidate[:-1])]:
            with self.assertRaises(ValueError):
                driver.changes(left, right)

    def test_nonfinite_word_and_length_refused(self):
        _, start, _ = driver.parse_adapter(self.source)
        corrupt = self.source[:start] + bytes.fromhex("0000c07f") + self.source[start + 4:]
        with self.assertRaises(ValueError):
            driver.parse_adapter(corrupt)
        with self.assertRaises(ValueError):
            driver.parse_adapter(self.source[:-1])

    def test_native_budget_mismatch_refused(self):
        expected = self.factors["global_budget"]
        driver.check_native_budget(expected, expected)
        for key, value in [("radius_f64_bits", "0000000000000000"), ("squared_update_units_hex", "0"), ("elements_checked", 65), ("within_budget", False)]:
            with self.assertRaises(ValueError):
                driver.check_native_budget({**expected, key: value}, expected)

    def test_json_duplicate_and_nonfinite_refused(self):
        for raw in [b'{"a":1,"a":2}', b'{"a":NaN}']:
            with self.assertRaises(ValueError):
                driver.decoded(raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
