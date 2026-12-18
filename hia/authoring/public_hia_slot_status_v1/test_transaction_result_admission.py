#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual unittest outcomes for the successor transaction admission boundary."""
from __future__ import annotations
import importlib.util
import io
from pathlib import Path
from types import FunctionType
import unittest

spec = importlib.util.spec_from_file_location(
    "transaction_result_admission", Path(__file__).with_name("transaction_result_admission.py"))
admission = importlib.util.module_from_spec(spec)
spec.loader.exec_module(admission)


def execute(method, decorators=(), count=1):
    method = FunctionType(method.__code__, method.__globals__, method.__name__,
                          method.__defaults__, method.__closure__)
    for decorator in decorators:
        method = decorator(method)
    case = type("ActualCase", (unittest.TestCase,), {"test_actual": method})
    suite = unittest.TestSuite(case("test_actual") for _ in range(count))
    return unittest.TextTestRunner(stream=io.StringIO()).run(suite)


def passing(self):
    self.assertTrue(True)


def failing(self):
    self.fail("actual expected or ordinary failure")


def erroring(self):
    raise RuntimeError("actual test error")


class AdmissionCases(unittest.TestCase):
    def assert_refused(self, result, key, expected=1):
        observations = []
        with self.assertRaises(ValueError):
            admission.admit_result(result, expected, observations)
        self.assertEqual(len(observations), 1)
        if key:
            self.assertTrue(observations[0][key])
        self.assertNotIn("strictly_admitted", observations[0])

    def test_real_success(self):
        result = execute(passing)
        rows = []
        self.assertTrue(admission.admit_result(result, 1, rows)["strictly_admitted"])
        self.assertEqual(rows[0]["expected_failures"], [])

    def test_real_failure(self):
        self.assert_refused(execute(failing), "failures")

    def test_real_error(self):
        self.assert_refused(execute(erroring), "errors")

    def test_real_skip(self):
        result = execute(passing, (unittest.skip("real skip"),))
        self.assertTrue(result.wasSuccessful())
        self.assert_refused(result, "skipped")

    def test_real_expected_failure_is_successful_to_unittest_but_refused(self):
        result = execute(failing, (unittest.expectedFailure,))
        self.assertTrue(result.wasSuccessful())
        self.assert_refused(result, "expected_failures")

    def test_real_unexpected_success(self):
        self.assert_refused(execute(passing, (unittest.expectedFailure,)), "unexpected_successes")

    def test_empty_suite(self):
        self.assert_refused(execute(passing, count=0), None)

    def test_exact_count(self):
        self.assert_refused(execute(passing, count=2), None)

    def test_preserved_function_and_actual_result(self):
        def original(method):
            case = type("PreservedCase", (unittest.TestCase,), {"test_actual": method})
            result = unittest.TextTestRunner(stream=io.StringIO()).run(
                unittest.defaultTestLoader.loadTestsFromTestCase(case))
            return {"tests_run": result.testsRun, "success": result.wasSuccessful(),
                    "errors": [{"test": str(t), "traceback": e} for t, e in result.errors],
                    "failures": [{"test": str(t), "traceback": e} for t, e in result.failures],
                    "skipped": [{"test": str(t), "reason": r} for t, r in result.skipped]}
        code = original.__code__
        before_runner = unittest.TextTestRunner
        rows = []
        result = admission.captured_transaction_suite(original, 1, rows)(passing)
        self.assertTrue(result["actual_result_captured"])
        self.assertTrue(result["original_suite_code_object_unchanged"])
        self.assertIs(original.__code__, code)
        self.assertIs(unittest.TextTestRunner, before_runner)
        self.assertEqual(len(rows), 1)
        bad = unittest.expectedFailure(FunctionType(failing.__code__, failing.__globals__, failing.__name__))
        with self.assertRaises(ValueError):
            admission.captured_transaction_suite(original, 1, [])(bad)


if __name__ == "__main__":
    unittest.main()
