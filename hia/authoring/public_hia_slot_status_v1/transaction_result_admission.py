#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit an actual unittest result without accepting skipped or expected failures.

This successor gate preserves the retained transaction function's code object.
Its isolated globals change only the TextTestRunner used to capture the result.
It does not relabel the earlier 18-case, 415-call development observation.
"""
from __future__ import annotations

from types import FunctionType, SimpleNamespace
import unittest


def require(ok, message):
    if not ok:
        raise ValueError(message)


def result_observation(result, expected_tests):
    require(type(expected_tests) is int and expected_tests > 0,
            "a positive exact transaction count is required")
    require(isinstance(result, unittest.TestResult), "actual unittest result required")
    return {
        "tests_run": result.testsRun,
        "expected_tests": expected_tests,
        "success": result.wasSuccessful(),
        "errors": [{"test": str(test), "traceback": error}
                   for test, error in result.errors],
        "failures": [{"test": str(test), "traceback": error}
                     for test, error in result.failures],
        "skipped": [{"test": str(test), "reason": reason}
                    for test, reason in result.skipped],
        "expected_failures": [{"test": str(test), "traceback": error}
                              for test, error in result.expectedFailures],
        "unexpected_successes": [str(test) for test in result.unexpectedSuccesses],
    }


def admit_result(result, expected_tests, observations):
    row = result_observation(result, expected_tests)
    observations.append(row)
    require(type(row["tests_run"]) is int and row["tests_run"] == expected_tests
            and row["success"] is True
            and all(row[key] == [] for key in (
                "errors", "failures", "skipped", "expected_failures", "unexpected_successes")),
            "all exact transaction cases must pass without skips, expected failures or unexpected successes")
    row["strictly_admitted"] = True
    return row


def captured_transaction_suite(original, expected_tests, observations):
    """Return the same suite code with one separately captured runner namespace."""
    require(isinstance(original, FunctionType), "retained transaction function required")
    require(original.__closure__ is None, "retained transaction closure must be empty")
    require(original.__globals__.get("unittest") is unittest,
            "retained transaction runner namespace differs")
    captured = []
    runner_type = unittest.TextTestRunner

    class CapturingRunner(runner_type):
        def run(self, suite):
            result = super().run(suite)
            captured.append(result)
            return result

    proxy = SimpleNamespace(**vars(unittest))
    proxy.TextTestRunner = CapturingRunner
    namespace = dict(original.__globals__)
    namespace["unittest"] = proxy
    preserved = FunctionType(original.__code__, namespace, original.__name__, original.__defaults__)
    preserved.__kwdefaults__ = original.__kwdefaults__
    require(preserved.__code__ is original.__code__, "retained transaction code changed")

    def strict(*args, **kwargs):
        require(not captured, "one actual transaction suite per admission is required")
        summary = preserved(*args, **kwargs)
        require(len(captured) == 1, "exactly one actual unittest runner result required")
        row = admit_result(captured[0], expected_tests, observations)
        require(all(summary[key] == row[key]
                    for key in ("tests_run", "success", "errors", "failures", "skipped")),
                "retained summary differs from its actual unittest result")
        summary.update(expected_failures=row["expected_failures"],
                       unexpected_successes=row["unexpected_successes"],
                       actual_result_captured=True,
                       original_suite_code_object_unchanged=True,
                       strict_result_admitted=True)
        return summary

    return strict
