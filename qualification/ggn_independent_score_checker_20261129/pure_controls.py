#!/usr/bin/env python3
"""Eight new bounded pure controls for the independent retained-score checker.
No actual packet, labels, weights, scores, prior oracle, model or network is used.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import resource
import struct
import unittest

EXPECTED_SLACKS = json.loads("{\"dev\":{\"current_nll_gain_minus_0p10\":0.3490160942077637,\"past_nll_gain_minus_0p05\":0.4438664436340332,\"protected_0p02_minus_top1_loss\":0.0021428656578064142,\"protected_0p10_minus_nll_increase\":0.04164705276489267},\"held\":{\"current_nll_gain_minus_0p10\":0.35059585571289065,\"past_nll_gain_minus_0p05\":0.4620534896850586,\"protected_0p02_minus_top1_loss\":0.014782611727714529,\"protected_0p10_minus_nll_increase\":0.06688365936279306}}")

def load_checker(path, expected):
    with Path(path).open("rb") as source:
        raw = source.read(65537)
    if len(raw) > 65536 or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("frozen checker source SHA")
    spec = importlib.util.spec_from_file_location("frozen_head_score_checker", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def metric(c, key):
    gold = c.CONFIG["metric_gold"][key]
    groups = {}
    for name in c.GROUPS:
        row = gold["groups"][name]
        groups[name] = {"n": row["n"], "correct": row["correct"],
                        "nll": c.from_bits(row["nll_bits"]), "top1": c.from_bits(row["top1_bits"])}
    return {"rows": gold["rows"], "excluded_future_rows": gold["excluded_future_rows"],
            "groups": groups, "max_logit_error": 0.0, "argmax_mismatches": 0,
            "max_metric_error": 0.0, "expected_count_match": True,
            "maximum_logit_error": c.CONFIG["score_tolerance"],
            "maximum_metric_error": c.CONFIG["metric_tolerance"], "passed": True}

def phase_fixture(c, role="parent"):
    source = {
        "runtime_source_commit": "1" * 40, "frozen_driver_plan_sha256": "2" * 64,
        "transaction_implementation_sha256": "3" * 64,
        "evaluator_source_sha256": c.CONFIG["evaluator_source_sha256"],
        "running_executable_sha256": "4" * 64, "candidate_artifact_sha256": "5" * 64,
    }
    external = {"journal_id": "a" * 64, "plan_sha256": "b" * 64, "attempt_sha256": "c" * 64}
    gold_role = "selected" if role == "candidate" else "parent"
    observation = {
        "schema": "hepta.avtext-head.fixed-score-observation.v1",
        "function": c.expected_function(role, source), "score_sha256": "d" * 64,
        "score_bytes": c.CONFIG["score_bytes"], "score_words": c.CONFIG["score_words"],
        "layout": "dev1147x72_then_held1311x72_f32le_v1",
        "dev": metric(c, "dev_" + gold_role), "held": metric(c, "held_" + gold_role),
        "parity_passed": True, "wall_seconds": 0.001, "counts": dict(c.FORWARD_COUNTS),
        "precision": c.PRECISION_NOTE, "scope": c.SCOPE_NOTE,
    }
    record = {"schema": "hepta.avtext-head.phase-result.v1", **external,
              "phase": role, "completed": True, "within_original_deadline": True,
              "observation": observation, "error": None, "wall_seconds": 0.002,
              "reported_duration_clock": c.CLOCK_NOTE, "optimizer_steps": 0,
              "phase_replay_allowed": False}
    return source, external, record

def suite(c):
    class Controls(unittest.TestCase):
        def test_fixed_source_gold_and_packet_rejection(self):
            self.assertEqual(sum(x["bytes"] for x in c.CONFIG["sections"]) + 432, c.CONFIG["packet_bytes"])
            for gold in c.CONFIG["metric_gold"].values():
                for value in gold["groups"].values():
                    for field in ("nll_bits", "top1_bits"):
                        restored = struct.unpack("<I", struct.pack("<f", c.from_bits(value[field])))[0]
                        self.assertEqual(restored, value[field])
            audit = c.Audit()
            with self.assertRaises(c.Reject):
                c.packet_sections(b"\0" * c.CONFIG["packet_bytes"], audit)
            self.assertEqual(audit.counts["gold_score_f32_decoded"], 0)
            self.assertEqual(audit.counts["phase_score_f32_decoded"], 0)

        def test_last_score_is_compared(self):
            reference = {"rows": [tuple([0.0] * 72), tuple([0.0] * 72)], "predictions": [0, 0]}
            actual = [0.0] * 144
            actual[-1] = 0.0001
            audit = c.Audit()
            report = c.compare_scores(struct.pack("<144f", *actual), reference, 2, audit)
            self.assertFalse(report["passed"])
            self.assertEqual(report["values_compared"], 144)
            self.assertEqual(report["values_above_tolerance"], 1)
            self.assertEqual(report["first_above_tolerance_flat_index"], 143)
            self.assertEqual(report["worst_flat_index"], 143)
            self.assertEqual(report["argmax_mismatches"], 1)
            self.assertEqual(audit.counts["all_value_comparisons"], 144)

        def test_first_index_argmax_and_nonfinite(self):
            self.assertEqual(c.first_argmax((1.0, 1.0, 0.0)), 0)
            self.assertEqual(c.first_argmax((0.0, 1.0, 1.0)), 1)
            self.assertEqual(c.first_argmax((-0.0, 0.0)), 0)
            for value in (float("nan"), float("inf"), -float("inf")):
                with self.assertRaises(c.Reject):
                    c.first_argmax((0.0, value))
            with self.assertRaises(c.Reject):
                c.first_argmax(())

        def test_json_types_and_duplicate_rejection(self):
            self.assertFalse(c.typed_equal({"n": True}, {"n": 1}))
            self.assertFalse(c.typed_equal([1.0], [1]))
            for value in (True, 1.0):
                with self.assertRaises(c.Reject):
                    c.integer(value, 0, 3, "integer-only")
            with self.assertRaises(c.Reject):
                c.parse_json(b'{"x":1,"x":2}')
            with self.assertRaises(c.Reject):
                c.parse_json(b'{"x":{"v":1,"v":1}}')
            with self.assertRaises(c.Reject):
                c.parse_json(b'{"x":NaN}')
            with self.assertRaises(c.Reject):
                c.keys({"known": 1, "unknown": 2}, ("known",), "closed schema")

        def test_external_phase_identity_role_and_function(self):
            source, external, record = phase_fixture(c)
            c.validate_phase_record(record, external, "parent", source)
            for mutation in ("attempt", "role", "function", "count_type"):
                bad = copy.deepcopy(record)
                if mutation == "attempt":
                    bad["attempt_sha256"] = "e" * 64
                elif mutation == "role":
                    bad["phase"] = "restored"
                elif mutation == "function":
                    bad["observation"]["function"]["artifact_sha256"] = "f" * 64
                else:
                    bad["observation"]["counts"]["forward_attempts"] = True
                with self.assertRaises(c.Reject):
                    c.validate_phase_record(bad, external, "parent", source)

        def test_all_six_metric_scalars_and_f32_contract(self):
            value = metric(c, "dev_parent")
            score = {"maximum_absolute_error": 0.0, "argmax_mismatches": 0, "passed": True}
            audit = c.Audit()
            report = c.check_metrics(value, c.CONFIG["metric_gold"]["dev_parent"], score, audit)
            self.assertTrue(report["passed"])
            self.assertEqual(audit.counts["metric_scalars_compared"], 6)
            bad = copy.deepcopy(value)
            bad["groups"]["protected"]["nll"] += 1e-10
            with self.assertRaises(c.Reject):
                c.check_metrics(bad, c.CONFIG["metric_gold"]["dev_parent"], score, c.Audit())
            bad = copy.deepcopy(value)
            old = bad["groups"]["protected"]["nll"]
            bits = c.CONFIG["metric_gold"]["dev_parent"]["groups"]["protected"]["nll_bits"]
            bad["groups"]["protected"]["nll"] = c.from_bits(bits + 16)
            bad["max_metric_error"] = abs(bad["groups"]["protected"]["nll"] - old)
            bad["passed"] = False
            report = c.check_metrics(bad, c.CONFIG["metric_gold"]["dev_parent"], score, c.Audit())
            self.assertFalse(report["passed"])
            self.assertEqual(report["scalars_compared"], 6)

        def test_original_beta_expression_order(self):
            for split in ("dev", "held"):
                report = c.quality_split(metric(c, split + "_parent"), metric(c, split + "_selected"))
                self.assertEqual(report["slacks_in_original_expression_order"], EXPECTED_SLACKS[split])
                self.assertTrue(report["passed"])
            # At the protected boundary the original association is deliberate.
            p = metric(c, "dev_parent")
            q = copy.deepcopy(p)
            p["groups"]["protected"]["nll"] = 0.3
            q["groups"]["protected"]["nll"] = 0.4
            got = c.quality_split(p, q)["slacks_in_original_expression_order"]["protected_0p10_minus_nll_increase"]
            self.assertEqual(got, (.10 + .3) - .4)
            self.assertNotEqual(got, .10 - (.4 - .3))

        def test_same_intent_complete_and_bitwise_restore(self):
            _, _, parent = phase_fixture(c, "parent")
            _, _, candidate = phase_fixture(c, "candidate")
            _, _, restored = phase_fixture(c, "restored")
            raw = b"\0" * c.CONFIG["score_bytes"]
            audit = c.Audit()
            partial = c.qualify_intent("one", {"parent": parent, "candidate": candidate},
                [{"passed": True}, {"passed": True}], {"parent": raw, "candidate": raw}, ["one"], audit)
            self.assertIsNone(partial["fixed_historical_quality"])
            self.assertFalse(partial["passed"])
            separate = c.qualify_intent("two", {"restored": restored}, [{"passed": True}],
                                       {"restored": raw}, [], audit)
            self.assertIsNone(separate["fixed_historical_quality"])
            self.assertEqual(audit.counts["complete_intents_quality_checked"], 0)
            records = {"parent": parent, "candidate": candidate, "restored": restored}
            equal = c.qualify_intent("full", records, [{"passed": True}] * 3,
                {"parent": raw, "candidate": raw, "restored": raw}, ["full"], audit)
            self.assertTrue(equal["passed"])
            self.assertEqual(equal["fixed_historical_quality"]["dev_protected_correct_loss"], 9)
            changed = raw[:-1] + b"\x80"
            failed = c.qualify_intent("full", records, [{"passed": True}] * 3,
                {"parent": raw, "candidate": raw, "restored": changed}, ["full"], audit)
            self.assertFalse(failed["passed"])
            self.assertFalse(failed["restoration"]["bit_identical"])
    return unittest.defaultTestLoader.loadTestsFromTestCase(Controls)

def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--checker", required=True)
    parser.add_argument("--checker-sha256", required=True)
    args = parser.parse_args()
    resource.setrlimit(resource.RLIMIT_AS, (128 * 1024 * 1024, 128 * 1024 * 1024))
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    checker = load_checker(args.checker, args.checker_sha256)
    result = unittest.TextTestRunner(verbosity=2).run(suite(checker))
    return 0 if result.wasSuccessful() and result.testsRun == 8 else 2

if __name__ == "__main__":
    raise SystemExit(main())
