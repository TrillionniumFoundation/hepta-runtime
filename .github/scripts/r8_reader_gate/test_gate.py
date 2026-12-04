"""Source-only controls for the explicit original900 integration boundaries.

Copyright (c) 2026 Muvon Un Limited.
These use tiny ordinary files and the real Linux signal/descriptor interfaces.
They do not execute the original native corpus or certify a collector job.
"""
from __future__ import annotations
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import gate
import gate_contract as contract
import parallel_reader as readers


class GateControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="original900-source-", dir=HERE.parent)
        self.path = Path(self.temp.name)
        self.root = readers.Directory(self.path)
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.root.close)

    def environment(self):
        return {"GITHUB_REPOSITORY": contract.REPOSITORY, "GITHUB_JOB": contract.JOB_ID,
                "GITHUB_RUN_ID": "47300000000", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "2" * 40,
                "RUNNER_NAME": "GitHub Actions 123", "GITHUB_WORKSPACE": "/home/runner/work/hepta-runtime/hepta-runtime",
                "RUNNER_TEMP": "/home/runner/work/_temp", "GITHUB_OUTPUT": "/home/runner/work/_temp/action-output",
                "HIA_QUALIFICATION_SOURCE": "/home/runner/work/_temp/hia-historical-public58"}

    def clock(self, *, phase="transport"):
        environment = self.environment()
        expected = contract.context(environment)
        job = {"id": 111, "name": contract.JOB_NAME, "run_id": expected["run_id"], "run_attempt": 1,
               "head_sha": expected["head_sha"], "runner_name": expected["runner_name"], "runner_id": 123,
               "status": "in_progress", "conclusion": None, "completed_at": None,
               "labels": ["ubuntu-24.04"], "run_url": "https://api.github.com/repos/" + contract.REPOSITORY
                    + "/actions/runs/" + str(expected["run_id"]), "started_at": "2026-12-04T00:00:00Z"}
        jobs = gate.encoded({"total_count": 1, "jobs": [job]})
        sent = time.monotonic() - 1
        clock = contract.derive_clock(jobs, "Fri, 04 Dec 2026 00:10:29 GMT", None, expected, sent, sent + .1)
        record = {"schema": "hepta.runtime.r8-original-reader-job-clock.v1", "profile": gate.PROFILE,
                  "runtime": gate.RUNTIME, "runtime_tree": gate.RUNTIME_TREE, "compiler": gate.COMPILER,
                  "invocation": gate.INVOCATION, "boot_id": gate.boot_identity(), "clock": clock}
        raw = gate.encoded(record)
        self.root.save("actions-jobs.json", jobs)
        self.root.save("clock.json", raw)
        self.root.mkdir("seal").close()
        if phase == "final":
            self.root.mkdir("transport").close()
        return environment, record, raw

    def complete(self, phase="transport"):
        directory = self.root.mkdir(phase)
        report = {"status": "COMPLETE_ORIGINAL_COLLECTOR_PHASE", "phase": phase,
                  "profile": gate.PROFILE, "original_returncode": 0,
                  "runtime": gate.RUNTIME, "invocation": gate.INVOCATION}
        raw = gate.encoded(report)
        directory.save("report.json", raw)
        directory.close()
        return report, gate.pin(raw)["sha256"]

    def test_actual_job_name_has_exact_standalone_boundary(self):
        self.assertEqual(contract.JOB_NAME, "Admit every native partition and seal original inputs")
        self.assertEqual(contract.JOB_SECONDS, 900)
        self.assertEqual(contract.REQUEST_SECONDS, 15)

    def test_saved_clock_resumes_original_request_origin_without_http(self):
        env, record, raw = self.clock()
        with patch.object(contract, "capture_job_clock", side_effect=AssertionError("new clock forbidden")):
            actual, same = gate.resume_clock(contract, self.root, env, gate.pin(raw)["sha256"], "transport")
        self.assertEqual(actual, record)
        self.assertEqual(same, raw)
        self.assertEqual(record["clock"]["absolute_deadline_monotonic"],
                         record["clock"]["request_sent_monotonic"] + 270)

    def test_later_phase_does_not_gain_elapsed_seconds(self):
        env, record, raw = self.clock(phase="final")
        at = record["clock"]["request_sent_monotonic"] + 269
        with patch.object(gate.time, "monotonic", return_value=at):
            result, _ = gate.resume_clock(contract, self.root, env, gate.pin(raw)["sha256"], "final")
        self.assertEqual(result["clock"]["absolute_deadline_monotonic"] - at, 1)

    def test_exhausted_original_clock_is_not_restarted(self):
        env, record, raw = self.clock()
        with patch.object(gate.time, "monotonic", return_value=record["clock"]["absolute_deadline_monotonic"]):
            with self.assertRaisesRegex(ValueError, "deadline is exhausted"):
                gate.resume_clock(contract, self.root, env, gate.pin(raw)["sha256"], "transport")

    def test_clock_pin_drift_is_rejected(self):
        env, _, _ = self.clock()
        with self.assertRaisesRegex(ValueError, "clock differs"):
            gate.resume_clock(contract, self.root, env, "0" * 64, "transport")

    def test_other_actual_runner_or_attempt_is_rejected(self):
        env, _, raw = self.clock()
        for field, changed in (("RUNNER_NAME", "another"), ("GITHUB_RUN_ATTEMPT", "2"),
                               ("GITHUB_SHA", "3" * 40)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "runner changed"):
                gate.resume_clock(contract, self.root, {**env, field: changed}, gate.pin(raw)["sha256"], "transport")

    def test_other_boot_cannot_resume_saved_monotonic_clock(self):
        env, _, raw = self.clock()
        with patch.object(gate, "boot_identity", return_value="changed"), self.assertRaisesRegex(ValueError, "kernel"):
            gate.resume_clock(contract, self.root, env, gate.pin(raw)["sha256"], "transport")

    def test_saved_response_must_still_equal_complete_original_pin(self):
        env, _, raw = self.clock()
        path = self.path / "actions-jobs.json"
        value = json.loads(path.read_bytes())
        value["jobs"][0]["id"] += 1
        path.write_bytes(gate.encoded(value))
        with self.assertRaisesRegex(ValueError, "derivation failed"):
            gate.resume_clock(contract, self.root, env, gate.pin(raw)["sha256"], "transport")

    def test_late_hold_and_unknown_job_members_refuse_resume(self):
        env, _, raw = self.clock()
        for name in ("seal-terminal-hold.json", "unexpected.json"):
            with self.subTest(name=name):
                self.root.save(name, b"{}\n")
                with self.assertRaisesRegex(ValueError, "namespace"):
                    gate.resume_clock(contract, self.root, env, gate.pin(raw)["sha256"], "transport")
                (self.path / name).unlink()

    def test_full_prior_phase_and_exact_namespace_are_required(self):
        expected, sha = self.complete()
        self.assertEqual(gate.completed_phase(readers, self.root, "transport", sha), expected)
        (self.path / "transport/terminal-hold.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "prior-phase evidence"):
            gate.completed_phase(readers, self.root, "transport", sha)

    def test_prior_phase_status_exit_runtime_and_full_pin_are_not_summary_only(self):
        expected, sha = self.complete()
        with self.assertRaisesRegex(ValueError, "report differs"):
            gate.completed_phase(readers, self.root, "transport", "0" * 64)
        for key, value in (("status", "HOLD"), ("original_returncode", 1), ("runtime", "0" * 40)):
            with self.subTest(key=key):
                raw = gate.encoded({**expected, key: value})
                (self.path / "transport/report.json").write_bytes(raw)
                with self.assertRaisesRegex(ValueError, "did not actually complete"):
                    gate.completed_phase(readers, self.root, "transport", gate.pin(raw)["sha256"])

    def test_bootstrap_complete_bytes_and_regular_leaf_are_required(self):
        path = self.path / "source.py"
        path.write_bytes(b"same bytes\n")
        self.assertEqual(gate.bootstrap_read(path, 100), b"same bytes\n")
        os.link(path, self.path / "alias.py")
        with self.assertRaisesRegex(ValueError, "ordinary bootstrap file"):
            gate.bootstrap_read(path, 100)

    def test_bootstrap_refuses_parent_symlink_and_preserves_existing_fd(self):
        target = self.path / "real"
        target.mkdir()
        (target / "source.py").write_text("pass\n")
        (self.path / "link").symlink_to(target, target_is_directory=True)
        fd = os.open(target / "source.py", os.O_RDONLY)
        try:
            before = os.fstat(fd)
            with self.assertRaisesRegex(ValueError, "ancestor"):
                gate.bootstrap_read(self.path / "link/source.py", 100)
            self.assertEqual(os.fstat(fd).st_ino, before.st_ino)
        finally:
            os.close(fd)

    def test_bootstrap_closes_owned_descriptors_after_actual_read_failure(self):
        path = self.path / "source.py"
        path.write_text("pass\n")
        before = set(os.listdir("/proc/self/fd"))
        with patch.object(gate.os, "read", side_effect=OSError("read first failure")):
            with self.assertRaisesRegex(OSError, "read first failure"):
                gate.bootstrap_read(path, 100)
        self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    def test_append_only_keeps_full_original_actions_output(self):
        path = self.path / "outputs"
        old = b"native_sha256=" + b"9" * 64 + b"\n"
        path.write_bytes(old)
        gate.append_outputs(readers, path, {"reader_clock_sha256": "1" * 64})
        self.assertEqual(path.read_bytes(), old + b"reader_clock_sha256=" + b"1" * 64 + b"\n")
        with self.assertRaisesRegex(ValueError, "duplicate"):
            gate.append_outputs(readers, path, {"reader_clock_sha256": "2" * 64})

    def test_actions_output_symlink_cannot_write_external_target(self):
        actual = self.path / "actual"
        actual.write_text("unchanged\n")
        linked = self.path / "output"
        linked.symlink_to(actual)
        with self.assertRaises(OSError):
            gate.append_outputs(readers, linked, {"reader_clock_sha256": "1" * 64})
        self.assertEqual(actual.read_text(), "unchanged\n")

    def test_actual_job_alarm_uses_only_remaining_deadline(self):
        old_handler = signal.getsignal(signal.SIGALRM)
        start = time.monotonic()
        with self.assertRaises(gate.WholeJobExpired):
            with gate.job_budget(start + .08):
                time.sleep(.4)
        self.assertLess(time.monotonic() - start, .4)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        self.assertIs(signal.getsignal(signal.SIGALRM), old_handler)

    def test_existing_job_alarm_is_refused_without_changing_it(self):
        handler = signal.getsignal(signal.SIGALRM)
        signal.setitimer(signal.ITIMER_REAL, 10)
        try:
            with self.assertRaisesRegex(ValueError, "earlier watchdog"):
                with gate.job_budget(time.monotonic() + 900):
                    self.fail("must not enter")
            left, interval = signal.getitimer(signal.ITIMER_REAL)
            self.assertTrue(0 < left <= 10)
            self.assertEqual(interval, 0)
            self.assertIs(signal.getsignal(signal.SIGALRM), handler)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)

    def test_original_parent_exception_is_not_relabelled_success(self):
        error = RuntimeError("original first failure")
        with self.assertRaises(RuntimeError) as result:
            with gate.job_budget(time.monotonic() + 1):
                raise error
        self.assertIs(result.exception, error)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_actual_external_cancel_is_distinct_from_expiry(self):
        with self.assertRaises(gate.WholeJobCancelled):
            with gate.job_budget(time.monotonic() + 1):
                os.kill(os.getpid(), signal.SIGTERM)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))

    def test_exact_original_seal_and_transport_arguments(self):
        env = self.environment()
        workspace, temporary = Path(env["GITHUB_WORKSPACE"]), Path(env["RUNNER_TEMP"])
        source, output = temporary / "hia-historical-public58", temporary / "hia-runtime-native"
        original = ["runtime/.github/scripts/hia_native_observer_pipeline.py", "--profile",
                    "hepta.runtime.current-source-observers.v2", "--shell-real-os-profile",
                    "hepta.runtime.shell-real-os-esrch.v1", "--source", str(source), "--entry", "original", "--",
                    str(source / "scripts/hia_native_rust_pipeline.py"), "prepare", "--hepta", str(workspace / "compiler"),
                    "--output", str(output), "--invocation", "47239181793-1", "--github-output", env["GITHUB_OUTPUT"]]
        with patch.object(gate, "require_environment", return_value=(workspace, temporary)):
            self.assertEqual(gate.original_arguments("seal", env, original)[0], original)
            for change in (original[:-1], [*original[:-1], "/tmp/other"],
                           ["unexpected", *original[1:]], [*original[:16], "other-compiler", *original[17:]]):
                with self.assertRaisesRegex(ValueError, "ordering"):
                    gate.original_arguments("seal", env, change)
            self.assertEqual(gate.original_arguments("final", env, [])[0], [])
            with self.assertRaisesRegex(ValueError, "ordering"):
                gate.original_arguments("final", env, ["omitted-input"])

    def test_complete_original_transport_argv_uses_this_seal_and_invocation(self):
        env = {**self.environment(), "ORIGINAL_NATIVE_SHA256": "7" * 64}
        workspace, temporary = Path(env["GITHUB_WORKSPACE"]), Path(env["RUNNER_TEMP"])
        original = ["runtime/.github/scripts/hia_native_collector_transport.py", "pack",
                    "--runtime-source", "6f91f697f1025281f428267b1a871d46bc71fdec",
                    "--invocation", "47239181793-1", "--prepared-sha256",
                    "2f0350629f5c91a614d5b2c96c3858503a790f386219c84d38c52a47c450b425",
                    "--native-sha256", "7" * 64, "--source", str(temporary / "hia-runtime-native"),
                    "--output", str(temporary / "hia-native-complete-transport"),
                    "--report", str(temporary / "hia-native-complete-transport-observation.json"),
                    "--github-output", env["GITHUB_OUTPUT"]]
        with patch.object(gate, "require_environment", return_value=(workspace, temporary)):
            self.assertEqual(gate.original_arguments("transport", env, original)[0], original)
            for index in (1, 3, 5, 7, 9, 11, 13, 15, 17):
                altered = original[:]
                altered[index] = "different"
                with self.subTest(index=index), self.assertRaisesRegex(ValueError, "ordering"):
                    gate.original_arguments("transport", env, altered)


if __name__ == "__main__":
    unittest.main(verbosity=2)
