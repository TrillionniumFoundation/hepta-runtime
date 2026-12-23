"""Numbered original Actions steps; synthetic data, no binary execution."""
import argparse
import copy
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).absolute().parent))
import live_read_protocol as p
import live_read_release_gate as gate
import live_read_release_fixtures as fixtures
import live_read_transport as transport

FIXTURES = None
CHECKOUT = "Run actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"


class NumberedStepControls(unittest.TestCase):
    def material(self):
        return fixtures.fixture(FIXTURES)

    def update(self, material, key, mutate):
        job = p.decode(material[key])
        mutate(job)
        material[key] = p.wire(job)

    def admit(self, material):
        report, members = gate.admit(material)
        self.assertTrue(report["both_feature_digest_equality_golden"])
        self.assertFalse(report["whole_release_qualified"] or report["live_qualified"])
        self.assertEqual(report["original_materials"], {k: p.pin(v) for k, v in material.items()})
        self.assertEqual(set(members), set(gate.BINARIES) | {"build.json", "source-before.json"})

    def test_original_required_steps_keep_complete_admission(self):
        self.admit(self.material())

    def test_two_checkouts_and_post_checkouts_have_separate_numbered_identity(self):
        material = self.material()
        def add_checkouts(job):
            rows = job["steps"]
            sample = copy.deepcopy(rows[0])
            before = [dict(sample, name=CHECKOUT), dict(sample, name=CHECKOUT)]
            after = [dict(sample, name="Post " + CHECKOUT), dict(sample, name="Post " + CHECKOUT)]
            job["steps"] = before + rows + after
            for index, row in enumerate(job["steps"], 1):
                row["number"] = index
        self.update(material, "release_job", add_checkouts)
        self.admit(material)

    def test_original_number_gaps_remain_valid(self):
        material = self.material()
        for key in ("release_job", "ci_job"):
            def number_gaps(job):
                for index, row in enumerate(job["steps"], 1):
                    row["number"] = index * 3
            self.update(material, key, number_gaps)
        self.admit(material)

    def test_duplicate_required_name_cannot_choose_the_successful_copy(self):
        for key in ("release_job", "ci_job"):
            for first, second in (("success", "success"), ("failure", "success"), ("success", "failure")):
                material = self.material()
                def duplicate(job):
                    row = job["steps"][0]
                    row["conclusion"] = first
                    extra = dict(row, number=job["steps"][-1]["number"] + 1, conclusion=second)
                    job["steps"].append(extra)
                self.update(material, key, duplicate)
                with self.subTest(key=key, first=first, second=second), self.assertRaisesRegex(
                        p.Refusal, "required original workflow step missing/duplicated"):
                    gate.admit(material)

    def test_duplicate_or_unordered_step_numbers_refuse(self):
        for key in ("release_job", "ci_job"):
            for kind in ("duplicate", "unordered"):
                material = self.material()
                def corrupt(job):
                    rows = job["steps"]
                    if kind == "duplicate":
                        rows[-1]["number"] = rows[0]["number"]
                    else:
                        rows[0], rows[1] = rows[1], rows[0]
                self.update(material, key, corrupt)
                with self.subTest(key=key, kind=kind), self.assertRaisesRegex(
                        p.Refusal, "original step number duplicated or unordered"):
                    gate.admit(material)

    def test_step_shape_and_positive_integer_identity_are_required(self):
        for key in ("release_job", "ci_job"):
            for value in (None, True, False, 0, -1, "1", 1.5):
                material = self.material()
                self.update(material, key, lambda job: job["steps"][0].update(number=value))
                with self.subTest(key=key, value=value), self.assertRaisesRegex(p.Refusal, "closed original numbered steps"):
                    gate.admit(material)
            for field in ("number", "name"):
                material = self.material()
                self.update(material, key, lambda job: job["steps"][0].pop(field))
                with self.subTest(key=key, missing=field), self.assertRaisesRegex(p.Refusal, "closed original numbered steps"):
                    gate.admit(material)
            for value in (None, [], {}, [None]):
                material = self.material()
                self.update(material, key, lambda job: job.update(steps=value))
                with self.subTest(key=key, steps=value), self.assertRaisesRegex(p.Refusal, "closed original numbered steps"):
                    gate.admit(material)

    def test_missing_incomplete_or_late_required_step_refuses(self):
        for key in ("release_job", "ci_job"):
            for kind in ("missing", "skipped", "cancelled", "late", "in-progress"):
                material = self.material()
                def corrupt(job):
                    row = job["steps"][0]
                    if kind == "missing":
                        del job["steps"][0]
                    elif kind == "late":
                        row["completed_at"] = "2026-12-21T00:00:11Z"
                    elif kind == "in-progress":
                        row["status"] = "in_progress"
                    else:
                        row["conclusion"] = kind
                self.update(material, key, corrupt)
                with self.subTest(key=key, kind=kind), self.assertRaises(p.Refusal):
                    gate.admit(material)

    def test_step_shape_never_substitutes_exact_job_run_or_budget(self):
        for key in ("release_job", "ci_job"):
            for field, value in (("run_attempt", 2), ("head_sha", "f" * 40),
                    ("conclusion", "failure"), ("completed_at", "2026-12-22T00:00:00Z")):
                material = self.material()
                self.update(material, key, lambda job: job.update({field: value}))
                with self.subTest(key=key, field=field), self.assertRaises(p.Refusal):
                    gate.admit(material)


def main():
    global FIXTURES
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--fixtures", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    FIXTURES = Path(args.fixtures)
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(NumberedStepControls))
    report = {"schema": "hepta.native-read.numbered-release-step-controls.v1",
        "passed": result.wasSuccessful() and not result.skipped, "tests_run": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors), "skips": len(result.skipped),
        "synthetic_artifact_and_ci_inputs": True, "runtime_executed": False,
        "native_executed": False, "root_helper_executed": False, "live_qualified": False}
    transport.save(args.output, p.wire(report, True))
    print(p.wire(report, True).decode(), end="")
    raise SystemExit(0 if report["passed"] else 1)


if __name__ == "__main__":
    main()
