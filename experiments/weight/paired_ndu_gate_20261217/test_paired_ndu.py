"""Behavioral and adversarial checks for adaptive paired simulator evaluations."""
from fractions import Fraction
import json
from pathlib import Path
import random
import tempfile
import unittest
from unittest.mock import patch
import paired_ndu

from paired_ndu import Campaign, GateError, _fraction, gate_integer, slot_alpha_bits


def evaluator(base, candidate, seed, objective):
    # Common random environment component, complete scalar test episodes.
    shock = Fraction(random.Random(seed).randint(-100, 100), 1000)
    parent = Fraction(base.decode()) + shock
    child = Fraction(candidate.decode()) + shock
    return {"baseline_utility": str(parent), "candidate_utility": str(child)}


def bad_evaluator(base, candidate, seed, objective):
    return {"baseline_utility": "0", "candidate_utility": "1.01"}


def fail_evaluator(base, candidate, seed, objective):
    raise RuntimeError("intentional evaluation failure")


def mutating_objective_evaluator(base, candidate, seed, objective):
    objective["metric"] = "mutated local copy"
    return {"baseline_utility": "0", "candidate_utility": "0.8"}


def spec():
    return {"mode": "fresh_simulator_episodes", "objective": {"metric": "test complete episode utility",
                                                               "aggregation": "mean_complete_episode_utility"},
            "episodes": 128, "utility_min": "-1", "utility_max": "1", "minimum_gain": "0",
            "quantization_scale": 1024, "family_alpha_bits": 5,
            "max_candidates": 4, "soft_wall_seconds": 10}


class GateTests(unittest.TestCase):
    def test_numeric_complexity_is_rejected_before_fraction_construction(self):
        for text in ("1e1000000000", "1e-1000000000", "1e999", "3e+100", "9" * 81):
            with patch("paired_ndu.Fraction", side_effect=AssertionError("must not construct Fraction")):
                with self.assertRaises(GateError):
                    _fraction(text, "attack")
        self.assertEqual(_fraction("-0.125", "ok"), Fraction(-1, 8))
        self.assertEqual(_fraction("1/3", "ok"), Fraction(1, 3))

    def test_exact_boundary_strictness(self):
        # lhs=2*(2)^2=8 and rhs=2*(2)^2*1=8 must reject.
        self.assertEqual(gate_integer(2, 2, 0, 0, 1, 1), 0)
        self.assertEqual(gate_integer(3, 3, 0, 0, 1, 1), 1)

    def test_invalid_and_overflow_boundaries(self):
        for values in ((0, 0, 0, 0, 1, 1), (16385, 0, 0, 0, 1, 1),
                       (5, 5, 5, 0, 1, 1), (10, 0, 0, 0, 0, 1),
                       (10, 0, 0, 0, 4097, 1), (10, 0, 0, 0, 1, 65),
                       (10, 2**64 - 1, 0, 0, 1, 1), (True, 0, 0, 0, 1, 1)):
            self.assertEqual(gate_integer(*values), 2)
        self.assertEqual(gate_integer(16384, 67108864, 0, 0, 4096, 64), 1)

    def test_negative_and_noop_never_pass(self):
        self.assertEqual(gate_integer(4096, 0, 0, 0, 4096, 5), 0)
        self.assertEqual(gate_integer(4096, 0, 1024, 0, 4096, 5), 0)

    def test_alpha_spending_bound(self):
        for bits in (1, 5, 32):
            spent = sum((Fraction(1, 2**slot_alpha_bits(bits, j)) for j in range(1, 1025)), Fraction())
            self.assertLessEqual(spent, Fraction(1, 2**bits))
            for j in (1, 2, 3, 31, 1024):
                self.assertLessEqual(Fraction(1, 2**slot_alpha_bits(bits, j)),
                                     Fraction(1, 2**bits * j * (j + 1)))

    def test_all_small_aggregate_domain(self):
        for n in range(1, 9):
            for bound in range(1, 5):
                for pos in range(n * bound + 1):
                    for neg in range(n * bound - pos + 1):
                        for gain in (0, 1, 4):
                            excess = pos - neg - n * gain
                            expected = int(excess > 0 and 2 * excess**2 > n * (2 * bound)**2 * 5)
                            self.assertEqual(gate_integer(n, pos, neg, gain, bound, 5), expected)


class CampaignTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "campaign"

    def tearDown(self):
        self.tmp.cleanup()

    def create(self, evaluator_fn=evaluator, settings=None):
        return Campaign.create(self.root, settings or spec(), b"0", evaluator_fn)

    def test_strong_gain_passes_noop_and_harm_fail(self):
        campaign = self.create()
        good = campaign.run("good", b"0.8", evaluator)
        noop = campaign.run("noop", b"0", evaluator)
        harm = campaign.run("harm", b"-0.8", evaluator)
        self.assertTrue(good["statistical_gate_passed"])
        self.assertFalse(noop["statistical_gate_passed"])
        self.assertFalse(harm["statistical_gate_passed"])
        self.assertFalse(good["production_eligible"])
        self.assertEqual(good["paired_policy_evaluations_completed"], 256)
        seeds = [set(json.loads((self.root / "slots" / f"{j:04d}" / "seeds.json").read_text())["seeds"])
                 for j in (1, 2, 3)]
        self.assertFalse(seeds[0] & seeds[1] or seeds[1] & seeds[2] or seeds[0] & seeds[2])

    def test_exact_retry_has_no_new_rollouts_or_alpha(self):
        campaign = self.create()
        first = campaign.run("same", b"0.8", evaluator)
        self.assertEqual(first, campaign.run("same", b"0.8", evaluator))
        self.assertEqual(len(list((self.root / "slots").iterdir())), 1)
        with self.assertRaisesRegex(GateError, "REQUEST_CONFLICT"):
            campaign.run("same", b"0.7", evaluator)

    def test_changed_saved_candidate_rejected(self):
        campaign = self.create()
        campaign.run("same", b"0.8", evaluator)
        path = self.root / "slots/0001/candidate.bin"
        path.chmod(0o600)
        path.write_bytes(b"0.7")
        with self.assertRaisesRegex(GateError, "REPLAY_MODEL"):
            campaign.run("same", b"0.8", evaluator)

    def test_changed_rows_rejected_on_terminal_replay(self):
        campaign = self.create()
        campaign.run("same", b"0.8", evaluator)
        path = self.root / "slots/0001/rows.json"
        path.chmod(0o600)
        path.write_text("[]")
        with self.assertRaisesRegex(GateError, "REPLAY_EVIDENCE"):
            campaign.run("same", b"0.8", evaluator)

    def test_incomplete_result_consumes_slot_and_cannot_rerun(self):
        campaign = self.create()
        campaign.run("first", b"0.8", evaluator)
        (self.root / "slots/0001/receipt.json").unlink()
        recovered = campaign.run("first", b"0.8", evaluator)
        self.assertEqual(recovered["status"], "unknown_consumed")
        self.assertFalse(recovered["statistical_gate_passed"])
        self.assertEqual(campaign.run("next", b"0.8", evaluator)["slot"], 2)

    def test_budget_cannot_be_reset_by_failures(self):
        settings = spec()
        settings["max_candidates"] = 2
        campaign = self.create(fail_evaluator, settings)
        for request in ("a", "b"):
            result = campaign.run(request, b"0.8", fail_evaluator)
            self.assertEqual(result["status"], "evaluation_failed")
        with self.assertRaisesRegex(GateError, "BUDGET_EXHAUSTED"):
            campaign.run("c", b"0.8", fail_evaluator)

    def test_out_of_bounds_is_not_clipped(self):
        campaign = self.create(bad_evaluator)
        result = campaign.run("bad", b"0.8", bad_evaluator)
        self.assertFalse(result["statistical_gate_passed"])
        self.assertIn("UTILITY_OUTSIDE", result["error"])

    def test_unbound_python_callable_is_not_native_evidence(self):
        campaign = self.create()
        with self.assertRaisesRegex(GateError, "QUALIFIED_NATIVE_GATE_REQUIRED"):
            campaign.run("bad", b"0.8", evaluator, native_gate=lambda *args: gate_integer(*args))

    def test_objective_mutation_cannot_change_the_plan(self):
        campaign = self.create(mutating_objective_evaluator)
        result = campaign.run("a", b"0.8", mutating_objective_evaluator)
        self.assertEqual(result["status"], "completed")
        frozen = json.loads((self.root / "plan.json").read_text())
        self.assertEqual(frozen["spec"]["objective"], spec()["objective"])

    def test_historical_data_is_refused(self):
        settings = spec()
        settings["mode"] = "historical_financial_rows"
        with self.assertRaisesRegex(GateError, "HISTORICAL_ROWS"):
            self.create(settings=settings)

    def test_seed_collision_consumes_budget_without_redraw(self):
        campaign = self.create()
        with patch("paired_ndu.secrets.randbits", return_value=42) as rng:
            result = campaign.run("collision", b"0.8", evaluator)
        self.assertEqual(rng.call_count, spec()["episodes"])
        self.assertIn("SEED_COLLISION", result["error"])
        self.assertEqual(result["episodes_completed"], 0)
        self.assertEqual(campaign.run("next", b"0.8", evaluator)["slot"], 2)

    def test_directory_entries_are_synced_before_random_draw(self):
        events = []
        original_sync, original_rng = paired_ndu._fsync_dir, paired_ndu.secrets.randbits
        def sync(path):
            events.append(("fsync", str(path)))
            return original_sync(path)
        def rng(bits):
            events.append(("rng", bits))
            return original_rng(bits)
        with patch("paired_ndu._fsync_dir", side_effect=sync):
            campaign = self.create()
        self.assertIn(("fsync", str(self.root.parent)), events)
        self.assertIn(("fsync", str(self.root)), events)
        events.clear()
        with patch("paired_ndu._fsync_dir", side_effect=sync), patch("paired_ndu.secrets.randbits", side_effect=rng):
            result = campaign.run("a", b"0.8", evaluator)
        self.assertEqual(result["status"], "completed")
        self.assertLess(events.index(("fsync", str(self.root / "slots"))),
                        next(i for i, event in enumerate(events) if event[0] == "rng"))


if __name__ == "__main__":
    unittest.main()
