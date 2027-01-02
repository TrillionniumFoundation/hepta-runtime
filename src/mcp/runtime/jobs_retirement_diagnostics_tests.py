# Copyright 2027 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Isolated diagnostics regression; never execute a launcher or a frozen test."""
import ast
import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import signal
import subprocess
import sys
import tarfile
import time
import unittest

ARCHIVE_SHA = "65bfc0b02f7cdd9d0ca7774d3c474566132179b14713f64e7b72742b678a41f5"
FIXTURE_SHA = "a6c9355669db6d55ab8678bdb4f96f37d445f1b83709815504a98f906c6167fd"
OUTCOMES = []


def forbid_fixture_effect(event, args):
    if event in {"subprocess.Popen", "os.system", "os.fork", "os.exec",
                 "os.posix_spawn", "os.kill", "os.killpg"}:
        raise AssertionError("isolated observation controls cannot dispatch or signal")


def load_original_functions(payload):
    source = payload["controls"]
    tree = ast.parse(source)
    selected = [node for node in tree.body
                if isinstance(node, ast.FunctionDef) and node.name in {"sha", "run_suite"}]
    assert len(selected) == 2 and {node.name for node in selected} == {"sha", "run_suite"}
    namespace = {"hashlib": hashlib, "io": io, "json": json, "os": os,
                 "sys": sys, "time": time, "unittest": unittest}
    exec(compile(ast.Module(body=selected, type_ignores=[]),
                 "src/mcp/runtime/jobs_retirement_controls.py", "exec"), namespace)

    archive_raw = base64.b64decode(payload["archive_base64"], validate=True)
    assert hashlib.sha256(archive_raw).hexdigest() == ARCHIVE_SHA
    with tarfile.open(fileobj=io.BytesIO(archive_raw), mode="r:xz") as archive:
        member = archive.getmember("inputs/test_retirement_v2.py")
        assert member.isfile() and 0 < member.size < 1 << 20
        frozen_raw = archive.extractfile(member).read()
    assert len(frozen_raw) == member.size
    assert hashlib.sha256(frozen_raw).hexdigest() == FIXTURE_SHA
    frozen_tree = ast.parse(frozen_raw)
    fixture = next(node for node in frozen_tree.body
                   if isinstance(node, ast.ClassDef) and node.name == "Fixture")
    cleanup = [node for node in fixture.body
               if isinstance(node, ast.FunctionDef) and node.name == "cleanup"]
    assert len(cleanup) == 1
    fixture_only = copy.copy(fixture)
    fixture_only.body = cleanup
    frozen_namespace = {"__name__": "isolated_frozen_cleanup", "contextlib": contextlib,
                        "os": os, "signal": signal}
    # Only the original cleanup definition is compiled. No frozen test, fixture
    # constructor, provider, process launcher, or deployment script is executed.
    exec(compile(ast.Module(body=[fixture_only], type_ignores=[]),
                 "inputs/test_retirement_v2.py", "exec"), frozen_namespace)
    return namespace["run_suite"], frozen_namespace["Fixture"]


class CounterResult(unittest.TextTestResult):
    successful_subtests = 0


def observe_case(mode, run_suite, frozen_fixture):
    facts = {"mode": mode, "cleanup_invoked": False, "cleanup_completed": False,
             "communicate_timeouts": [], "observation_fault_injected": False}

    class Child:
        returncode = 0

        def __init__(self):
            self.polls = 0

        def poll(self):
            self.polls += 1
            if mode == "diagnostic-poll-error" and self.polls == 1:
                facts["observation_fault_injected"] = True
                raise OSError("diagnostic observation unavailable")
            return self.returncode

        def communicate(self, *args, **kwargs):
            timeout = kwargs.get("timeout")
            facts["communicate_timeouts"].append(timeout)
            if timeout == 1 and mode in {"diagnostic-timeout", "both-timeouts"}:
                facts["observation_fault_injected"] = True
                raise subprocess.TimeoutExpired("owned diagnostic child", timeout)
            if timeout == 3 and mode in {"cleanup-timeout", "both-timeouts"}:
                raise subprocess.TimeoutExpired("original cleanup", timeout)
            return "original stdout", "original stderr"

    class TemporaryOwner:
        def cleanup(self):
            facts["cleanup_completed"] = True

    fixture = frozen_fixture()
    fixture.children = [Child()]
    fixture.temp = TemporaryOwner()

    def original_cleanup():
        facts["cleanup_invoked"] = True
        fixture.cleanup()

    class PrimaryFailure(unittest.TestCase):
        def setUp(self):
            self.f = fixture
            self.addCleanup(original_cleanup)

        def test_primary_assertion(self):
            self.fail("primary original assertion must remain failed")

    reports = []
    captured = io.StringIO()
    try:
        with contextlib.redirect_stderr(captured):
            run_suite("isolated-original-failure", PrimaryFailure, CounterResult, reports)
        facts["escaped_exception"] = None
    except BaseException as error:
        facts["escaped_exception"] = {"type": type(error).__name__, "message": str(error)}
    facts["reports"] = reports
    facts["diagnostics"] = captured.getvalue()
    OUTCOMES.append(facts)
    return facts


def main():
    payload = json.load(sys.stdin)
    sys.addaudithook(forbid_fixture_effect)
    run_suite, frozen_fixture = load_original_functions(payload)

    class DiagnosticIsolationTests(unittest.TestCase):
        def check_case(self, mode, cleanup_error=False, observation_fault=False):
            value = observe_case(mode, run_suite, frozen_fixture)
            self.assertIsNone(value["escaped_exception"])
            self.assertTrue(value["cleanup_invoked"])
            self.assertEqual(value["communicate_timeouts"].count(3), 1)
            self.assertEqual(value["communicate_timeouts"][-1], 3)
            self.assertEqual(value["observation_fault_injected"], observation_fault)
            self.assertEqual(len(value["reports"]), 1)
            report = value["reports"][0]
            self.assertEqual(report["methods"], 1)
            self.assertEqual(report["failures"], 1)
            self.assertEqual(report["errors"], int(cleanup_error))
            self.assertEqual(report["skips"], 0)
            self.assertFalse(report["passed"])
            self.assertEqual(value["cleanup_completed"], not cleanup_error)
            self.assertIn("primary original assertion must remain failed", value["diagnostics"])

        def test_complete_diagnostic_keeps_original_failure_and_cleanup(self):
            self.check_case("complete")

        def test_diagnostic_timeout_cannot_skip_original_cleanup(self):
            self.check_case("diagnostic-timeout", observation_fault=True)

        def test_diagnostic_poll_error_cannot_skip_original_cleanup(self):
            self.check_case("diagnostic-poll-error", observation_fault=True)

        def test_original_cleanup_timeout_remains_an_error(self):
            self.check_case("cleanup-timeout", cleanup_error=True)

        def test_both_timeouts_keep_original_cleanup_error(self):
            self.check_case("both-timeouts", cleanup_error=True, observation_fault=True)

    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(DiagnosticIsolationTests))
    report = {"schema": "hepta.retirement-diagnostic-isolation-controls.v1",
              "tests_run": result.testsRun, "failures": len(result.failures),
              "errors": len(result.errors), "skips": len(result.skipped),
              "all_passed": result.wasSuccessful() and result.testsRun == 5
                            and not result.skipped,
              "fixture_processes_started": 0, "frozen_tests_executed": False,
              "controls_sha256": hashlib.sha256(payload["controls"].encode()).hexdigest(),
              "fixture_archive_sha256": ARCHIVE_SHA, "frozen_fixture_sha256": FIXTURE_SHA,
              "cases": OUTCOMES}
    print(json.dumps(report, sort_keys=True))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
