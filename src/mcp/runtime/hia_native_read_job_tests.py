# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original file-publication controls with explicit process/custody doubles.

These controls do not qualify an installed subject, native child or lease.
Separate entry/process controls exercise the actual native child.
"""
import ast
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
import types
import unittest

HERE = Path(__file__).parent
FAILURE_SCHEMA = "hepta.hia.worker-terminal-custody-request.v1"
SUCCESS_SCHEMA = "hepta.hia.worker-terminal-success-custody-request.v1"


class Proxy:
    def __init__(self, original, **changes):
        self.original, self.changes = original, changes

    def __getattr__(self, name):
        return self.changes.get(name, getattr(self.original, name))


class Capture:
    def __init__(self, harness, state):
        self.harness = harness
        self.capture_deadline = time.monotonic() + 20
        self.state_fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.image = os.memfd_create("native-job-test-image", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        self.stdin = os.memfd_create("native-job-test-stdin", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        for fd, raw in [(self.image, b"synthetic-image"), (self.stdin, harness.input)]:
            os.write(fd, raw)
            os.fchmod(fd, 0o400)
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, 15)
        self.stdin_sha256 = hashlib.sha256(harness.input).hexdigest()
        self.subject_sha256, self.entry_sha256 = "a" * 64, "b" * 64
        self.closed = False

    def close(self):
        if not self.closed:
            self.closed = True
            for fd in [self.state_fd, self.image, self.stdin]:
                os.close(fd)
        if self.harness.capture_close_fault:
            raise OSError("capture-close-control")


class Custody:
    def __init__(self, harness):
        self.harness = harness
        self.before = self.retained = self.decisions = 0
        self.raise_retain = self.released = False

    def before_exec(self, envelope, deadline):
        self.before += 1

    def retain_supervisor(self, envelope, terminal, child, deadline):
        self.retained += 1
        if terminal["exit_code"] == 0:
            raise AssertionError("successful child cannot use the original failure policy")
        if self.raise_retain:
            raise OSError("custody-control")
        return {**terminal, "hia_terminal": {"control": "synthetic-custody"}}

    def retention_decision(self, envelope, deadline):
        self.decisions += 1
        if not (self.harness.job / "exit.witness.json").is_file():
            raise AssertionError("custody decision preceded original terminal witness")
        return self.released


class SuccessCustody(Custody):
    def retain_supervisor(self, envelope, terminal, child, deadline):
        self.retained += 1
        if (envelope.get("schema") != SUCCESS_SCHEMA or terminal["exit_code"] != 0
                or terminal["child_exit_code"] != 0 or not terminal["output_complete"]):
            raise AssertionError("success custody received another policy or physical outcome")
        if self.raise_retain:
            raise OSError("success-custody-control")
        return {**terminal, "hia_terminal": {"control": "synthetic-success-custody"}}


class Harness:
    def __init__(self, base):
        self.job, self.state = base / "job", base / "state"
        self.job.mkdir(mode=0o700)
        self.state.mkdir(mode=0o700)
        self.directory = os.open(self.job, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.input = b' {"synthetic_original": true} \n'
        (self.job / "stdin.bin").write_bytes(self.input)
        (self.job / "stdin.bin").chmod(0o600)
        self.raw = {"stdout": b' {"synthetic": "body"} \n', "stderr": b"\x00exact-stderr\xff"}
        self.spawn_count, self.capture_count = 0, 0
        self.returncode = 0
        self.capture_close_fault = False
        self.capture = self.process_error = self.atomic_error = None
        self.custody = Custody(self)
        self.n = {"__name__": "_native_read_job_fault_control", "os": os,
            "stat": stat, "fcntl": fcntl, "time": time, "json": json,
            "hashlib": hashlib, "job": self.job, "engine_scratch": None,
            "_hepta_directory_pins": [self.directory], "launch_backend": "systemd",
            "owner_binding": {"control": "synthetic-owner"}, "cancel_requested": False,
            "req": {"job_id": "native-job-control", "request_digest": "c" * 64,
                "launch_nonce": "d" * 32, "args": ["synthetic"],
                "env": {"PATH": "", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"},
                "hia_worker_release": {"control": "synthetic-selection"},
                "hia_worker_cgroup_protocol": 1},
            "hia_original_terminal": self.custody, "_hr_remaining": self.remaining,
            "process_identity": lambda pid: {"kind": "synthetic-control", "value": str(pid)},
            "pin_workload_cwd": lambda: os.open(self.state, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC),
            "prepare_hia_native_read_entry": self.prepare,
            "capture_hia_worker_cgroup": lambda *args: {"control": "synthetic-cgroup"}}
        for filename in ["hia_native_read_process.py", "hia_native_read_job.py"]:
            exec(compile((HERE / filename).read_bytes(), str(HERE / filename), "exec"), self.n)
        self.n["execute_native_read_process"] = self.process
        source = (HERE / "jobs.rs").read_text().split('const START_CODE: &str = r#"', 1)[1].split('"#;', 1)[0]
        parent = ast.parse(source)
        runner = next(ast.literal_eval(node.value) for node in parent.body
            if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name)
                and target.id == "runner" for target in node.targets))
        definitions = [node for node in ast.parse(runner).body
            if isinstance(node, ast.FunctionDef) and node.name in {"atomic", "publish_terminal"}]
        if {node.name for node in definitions} != {"atomic", "publish_terminal"}:
            raise AssertionError("original terminal functions absent")
        exec(compile(ast.Module(body=definitions, type_ignores=[]), "<original-supervisor-publication>", "exec"), self.n)
        self.original_atomic = self.n["atomic"]
        self.n["atomic"] = self.atomic

    @staticmethod
    def remaining(deadline):
        if time.monotonic() >= deadline:
            raise TimeoutError("original-deadline-control")
        return deadline - time.monotonic()

    def prepare(self, request, env, stdin):
        self.capture_count += 1
        if stdin.read() != self.input:
            raise AssertionError("original input bytes changed")
        self.capture = Capture(self, self.state)
        return self.capture

    def atomic(self, name, value):
        if name == self.atomic_error:
            raise OSError("atomic-control:" + name)
        return self.original_atomic(name, value)

    def process(self, selected, argv, environment, cwd, on_spawn, cancelled):
        observed = {"completed": True, "child_reaped": True, "child_spawned": True,
            "native_returncode": self.returncode, "output_complete": True, "cleanup_errors": [],
            "output_truncated": {"stdout": False, "stderr": False},
            "output_seen_bytes": {key: len(value) for key, value in self.raw.items()}}
        child = types.SimpleNamespace(pid=123456789, returncode=self.returncode)
        if cancelled():
            observed.update(completed=False, child_reaped=False, child_spawned=False,
                output_complete=False, cancelled=True)
            raise self.n["NativeReadProcessError"]("original-cancel-control", observed, b"", b"", None)
        self.spawn_count += 1
        try:
            on_spawn(child)
        except BaseException as error:
            observed.update(completed=False, output_complete=False)
            raise self.n["NativeReadProcessError"]("original-spawn-receipt-control", observed,
                self.raw["stdout"], self.raw["stderr"], child) from error
        if self.process_error:
            observed.update(completed=False, output_complete=False, **self.process_error)
            raise self.n["NativeReadProcessError"]("original-process-control", observed,
                self.raw["stdout"], self.raw["stderr"], child)
        return {"child": child, "observation": observed, **self.raw}

    def run(self):
        return self.n["run_hia_native_read_job"]()

    def terminal(self):
        return json.loads((self.job / "exit.json").read_bytes())

    def close(self):
        self.capture_close_fault = False
        if self.capture is not None:
            self.capture.close()
        os.close(self.directory)


class NativeReadJobFaultTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="native-read-original-job-")
        self.h = Harness(Path(self.temporary.name))

    def tearDown(self):
        self.h.close()
        self.temporary.cleanup()

    def assert_unknown(self, code=125):
        terminal = self.h.terminal()
        self.assertEqual(terminal["exit_code"], code)
        self.assertFalse(terminal["output_complete"])
        self.assertFalse(terminal["status_authoritative"])
        self.assertEqual(terminal["effect_outcome"], "unknown")
        self.assertFalse(terminal["automatic_retry"])
        self.assertLessEqual(self.h.spawn_count, 1)
        return terminal

    def test_original_bytes_logs_and_terminal_witness_are_durable(self):
        self.assertEqual(self.h.run(), 0)
        terminal = self.h.terminal()
        self.assertTrue(terminal["output_complete"])
        for name, raw in self.h.raw.items():
            self.assertEqual((self.h.job / (name + ".log")).read_bytes(), raw)
            self.assertEqual(terminal["log_bytes"][name], {"seen": len(raw), "stored": len(raw)})
            self.assertTrue(terminal["log_synced"][name])
        witness = json.loads((self.h.job / "exit.witness.json").read_bytes())
        self.assertEqual(witness["exit_sha256"], hashlib.sha256((self.h.job / "exit.json").read_bytes()).hexdigest())
        self.assertEqual(self.h.spawn_count, 1)

    def test_success_exits_for_normal_terminal_consumer_without_failure_policy(self):
        self.h.n["req"]["hia_worker_terminal"] = {"schema": FAILURE_SCHEMA, "timeout_seconds": 15}
        self.assertEqual(self.h.run(), 0)
        self.assertEqual((self.h.custody.before, self.h.custody.retained, self.h.custody.decisions), (1, 0, 0))
        self.assertNotIn("hia_terminal", self.h.terminal())
        self.assertNotIn("hia_terminal_custody", self.h.terminal())
        self.assertTrue((self.h.job / "exit.witness.json").is_file())

    def select_success_custody(self):
        self.h.n["req"]["hia_worker_terminal"] = {"schema": SUCCESS_SCHEMA, "timeout_seconds": 15}
        self.h.custody = SuccessCustody(self.h)
        self.h.n["hia_original_terminal"] = self.h.custody

    def test_success_profile_retains_only_its_complete_physical_success(self):
        self.select_success_custody()
        self.h.custody.released = True
        self.assertEqual(self.h.run(), 0)
        self.assertEqual((self.h.custody.before, self.h.custody.retained, self.h.custody.decisions), (1, 1, 1))
        terminal = self.h.terminal()
        self.assertEqual((terminal["exit_code"], terminal["child_exit_code"]), (0, 0))
        self.assertEqual(terminal["hia_terminal"]["control"], "synthetic-success-custody")
        witness = json.loads((self.h.job / "exit.witness.json").read_bytes())
        self.assertEqual(witness["exit_sha256"], hashlib.sha256((self.h.job / "exit.json").read_bytes()).hexdigest())

    def test_success_profile_failure_is_hold_without_failure_policy_fallback(self):
        self.select_success_custody()
        self.h.returncode = 5
        self.assertEqual(self.h.run(), 5)
        self.assertEqual((self.h.custody.before, self.h.custody.retained, self.h.custody.decisions), (1, 0, 0))
        self.assertEqual(self.h.terminal()["hia_terminal_custody"], "HOLD")
        self.assertNotIn("hia_terminal", self.h.terminal())

    def test_success_profile_incomplete_result_cannot_retain_or_decide(self):
        self.select_success_custody()
        self.h.process_error = {"timed_out": True, "cleanup_errors": ["original-wait-unconfirmed"]}
        self.assertEqual(self.h.run(), 124)
        self.assert_unknown(124)
        self.assertEqual((self.h.custody.before, self.h.custody.retained, self.h.custody.decisions), (1, 0, 0))

    def test_success_custody_exception_remains_hold_without_decision(self):
        self.select_success_custody()
        self.h.custody.raise_retain = True
        self.assertEqual(self.h.run(), 0)
        self.assertEqual(self.h.terminal()["hia_terminal_custody"], "HOLD")
        self.assertEqual((self.h.custody.retained, self.h.custody.decisions), (1, 0))

    def test_success_profile_cannot_use_the_original_failure_policy_double(self):
        self.h.n["req"]["hia_worker_terminal"] = {"schema": SUCCESS_SCHEMA, "timeout_seconds": 15}
        self.assertEqual(self.h.run(), 0)
        self.assertEqual(self.h.terminal()["hia_terminal_custody"], "HOLD")
        self.assertEqual((self.h.custody.retained, self.h.custody.decisions), (1, 0))

    def test_unknown_custody_schema_is_refused_before_capture_or_launch(self):
        self.h.n["req"]["hia_worker_terminal"] = {"schema": "unknown", "timeout_seconds": 15}
        self.assertEqual(self.h.run(), 125)
        self.assert_unknown()
        self.assertEqual((self.h.capture_count, self.h.spawn_count, self.h.custody.before), (0, 0, 0))

    def test_missing_custody_schema_is_refused_before_capture_or_launch(self):
        self.h.n["req"]["hia_worker_terminal"] = {"timeout_seconds": 15}
        self.assertEqual(self.h.run(), 125)
        self.assert_unknown()
        self.assertEqual((self.h.capture_count, self.h.spawn_count, self.h.custody.before), (0, 0, 0))

    def test_custody_failure_is_hold_without_a_release_decision(self):
        self.h.n["req"]["hia_worker_terminal"] = {"schema": FAILURE_SCHEMA, "timeout_seconds": 15}
        self.h.returncode = 5
        self.h.custody.raise_retain = True
        self.assertEqual(self.h.run(), 5)
        self.assertEqual(self.h.terminal()["hia_terminal_custody"], "HOLD")
        self.assertEqual(self.h.custody.decisions, 0)

    def test_complete_nonzero_retains_original_failure_custody(self):
        self.h.n["req"]["hia_worker_terminal"] = {"schema": FAILURE_SCHEMA, "timeout_seconds": 15}
        self.h.returncode = 5
        self.assertEqual(self.h.run(), 5)
        self.assertEqual(self.h.terminal()["exit_code"], 5)
        self.assertEqual((self.h.custody.before, self.h.custody.retained, self.h.custody.decisions), (1, 1, 1))
        self.assertIn("hia_terminal", self.h.terminal())

    def test_original_failure_policy_release_only_changes_supervisor_status(self):
        self.h.n["req"]["hia_worker_terminal"] = {"schema": FAILURE_SCHEMA, "timeout_seconds": 15}
        self.h.returncode = 5
        self.h.custody.released = True
        self.assertEqual(self.h.run(), 0)
        terminal = self.h.terminal()
        self.assertEqual((terminal["exit_code"], terminal["child_exit_code"]), (5, 5))
        witness = json.loads((self.h.job / "exit.witness.json").read_bytes())
        self.assertEqual(witness["exit_sha256"], hashlib.sha256((self.h.job / "exit.json").read_bytes()).hexdigest())

    def test_failure_without_optional_custody_preserves_original_exit(self):
        self.h.returncode = 5
        self.assertEqual(self.h.run(), 5)
        self.assertEqual(self.h.terminal()["child_exit_code"], 5)
        self.assertEqual((self.h.custody.before, self.h.custody.retained, self.h.custody.decisions), (0, 0, 0))

    def test_incomplete_result_cannot_enter_failure_custody(self):
        self.h.n["req"]["hia_worker_terminal"] = {"schema": FAILURE_SCHEMA, "timeout_seconds": 15}
        self.h.process_error = {"timed_out": True, "cleanup_errors": ["original-wait-unconfirmed"]}
        self.assertEqual(self.h.run(), 124)
        self.assert_unknown(124)
        self.assertEqual((self.h.custody.before, self.h.custody.retained, self.h.custody.decisions), (1, 0, 0))

    def test_capture_close_fault_preserves_original_raw_output_but_refuses_completion(self):
        self.h.capture_close_fault = True
        self.assertEqual(self.h.run(), 125)
        terminal = self.assert_unknown()
        self.assertIn("capture-close-control", " ".join(terminal["supervisor_cleanup_errors"]))
        self.assertEqual((self.h.job / "stdout.log").read_bytes(), self.h.raw["stdout"])

    def test_cancel_before_process_has_no_child_and_no_second_attempt(self):
        self.h.n["cancel_requested"] = True
        self.assertEqual(self.h.run(), 125)
        self.assertTrue(self.assert_unknown()["cancelled"])
        self.assertEqual(self.h.spawn_count, 0)

    def test_native_timeout_keeps_timeout_and_original_cleanup(self):
        self.h.process_error = {"timed_out": True, "cleanup_errors": ["original-wait-unconfirmed"]}
        self.assertEqual(self.h.run(), 124)
        terminal = self.assert_unknown(124)
        self.assertTrue(terminal["timed_out"])
        self.assertIn("original-wait-unconfirmed", terminal["supervisor_cleanup_errors"])

    def test_missing_child_identity_does_not_relaunch(self):
        self.h.n["process_identity"] = lambda pid: None
        self.assertEqual(self.h.run(), 125)
        self.assert_unknown()
        self.assertEqual(self.h.spawn_count, 1)
        self.assertFalse((self.h.job / "child.json").exists())

    def test_child_receipt_failure_does_not_relaunch(self):
        self.h.atomic_error = "child.json"
        self.assertEqual(self.h.run(), 125)
        self.assert_unknown()
        self.assertEqual(self.h.spawn_count, 1)

    def test_entry_receipt_failure_precedes_any_child(self):
        self.h.atomic_error = "worker-release-entry.json"
        self.assertEqual(self.h.run(), 125)
        self.assert_unknown()
        self.assertEqual(self.h.spawn_count, 0)

    def test_process_receipt_failure_keeps_original_terminated_child_unknown(self):
        self.h.atomic_error = "native-read-process.json"
        self.assertEqual(self.h.run(), 125)
        self.assert_unknown()
        self.assertEqual(self.h.spawn_count, 1)

    def test_exit_witness_failure_propagates_without_new_child(self):
        self.h.atomic_error = "exit.witness.json"
        with self.assertRaisesRegex(OSError, "exit.witness"):
            self.h.run()
        self.assertTrue((self.h.job / "exit.json").is_file())
        self.assertFalse((self.h.job / "exit.witness.json").exists())
        self.assertEqual(self.h.spawn_count, 1)

    def test_preexisting_log_is_retained_as_a_tombstone(self):
        original = b"original-log-tombstone"
        (self.h.job / "stdout.log").write_bytes(original)
        self.assertEqual(self.h.run(), 125)
        self.assert_unknown()
        self.assertEqual((self.h.job / "stdout.log").read_bytes(), original)
        self.assertEqual(self.h.spawn_count, 0)

    def test_changed_state_descriptor_prevents_process(self):
        other = Path(self.temporary.name) / "other-state"
        other.mkdir(mode=0o700)
        self.h.n["pin_workload_cwd"] = lambda: os.open(other, os.O_RDONLY | os.O_DIRECTORY)
        self.assertEqual(self.h.run(), 125)
        self.assert_unknown()
        self.assertEqual(self.h.spawn_count, 0)

    def log_fault(self, operation):
        def wrap(fd, *args, **kwargs):
            stream = os.fdopen(fd, *args, **kwargs)
            if not os.readlink("/proc/self/fd/" + str(fd)).endswith("stdout.log"):
                return stream
            def broken(*args, **kwargs):
                if operation == "close":
                    stream.close()
                raise OSError(operation + "-log-control")
            return Proxy(stream, **{operation: broken})
        self.h.n["os"] = Proxy(os, fdopen=wrap)

    def test_log_write_error_prevents_complete_terminal(self):
        self.log_fault("write")
        self.assertEqual(self.h.run(), 125)
        self.assertIn("write-log-control", self.assert_unknown()["log_errors"]["stdout"])

    def test_log_flush_error_prevents_complete_terminal(self):
        self.log_fault("flush")
        self.assertEqual(self.h.run(), 125)
        self.assertIn("flush-log-control", self.assert_unknown()["log_errors"]["stdout"])

    def test_log_close_error_prevents_complete_terminal(self):
        self.log_fault("close")
        self.assertEqual(self.h.run(), 125)
        terminal = self.assert_unknown()
        self.assertIn("close-log-control", terminal["log_errors"]["stdout"])
        self.assertTrue(terminal["supervisor_cleanup_errors"])

    def test_log_fsync_error_prevents_complete_terminal(self):
        def broken(fd):
            if os.readlink("/proc/self/fd/" + str(fd)).endswith("stdout.log"):
                raise OSError("fsync-log-control")
            return os.fsync(fd)
        self.h.n["os"] = Proxy(os, fsync=broken)
        self.assertEqual(self.h.run(), 125)
        self.assertIn("fsync-log-control", self.assert_unknown()["log_errors"]["stdout"])

    def test_invalid_log_write_progress_preserves_no_partial_completion(self):
        original_fdopen = os.fdopen
        def wrap(fd, *args, **kwargs):
            stream = original_fdopen(fd, *args, **kwargs)
            if os.readlink("/proc/self/fd/" + str(fd)).endswith("stdout.log"):
                return Proxy(stream, write=lambda raw: 0)
            return stream
        self.h.n["os"] = Proxy(os, fdopen=wrap)
        self.assertEqual(self.h.run(), 125)
        self.assertIn("invalid progress", self.assert_unknown()["log_errors"]["stdout"])

    def test_wrapper_and_descriptor_retirement_failures_preserve_first_error(self):
        def broken_fdopen(fd, *args, **kwargs):
            if os.readlink("/proc/self/fd/" + str(fd)).endswith("stdout.log"):
                raise OSError("first-fdopen-control")
            return os.fdopen(fd, *args, **kwargs)
        def broken_close(fd):
            original_log = os.readlink("/proc/self/fd/" + str(fd)).endswith("stdout.log")
            os.close(fd)
            if original_log:
                raise OSError("second-close-control")
        self.h.n["os"] = Proxy(os, fdopen=broken_fdopen, close=broken_close)
        self.assertEqual(self.h.run(), 125)
        terminal = self.assert_unknown()
        self.assertIn("first-fdopen-control", terminal["supervisor_error"])
        self.assertIn("second-close-control", " ".join(terminal["supervisor_cleanup_errors"]))
        self.assertEqual(self.h.spawn_count, 0)

    def test_detached_backend_refuses_before_capture_or_child(self):
        self.h.n["launch_backend"] = "detached"
        self.assertEqual(self.h.run(), 125)
        self.assert_unknown()
        self.assertEqual((self.h.capture_count, self.h.spawn_count), (0, 0))

    def test_wrong_cgroup_protocol_refuses_before_capture_or_child(self):
        self.h.n["req"]["hia_worker_cgroup_protocol"] = True
        self.assertEqual(self.h.run(), 125)
        self.assert_unknown()
        self.assertEqual((self.h.capture_count, self.h.spawn_count), (0, 0))

    def test_original_deadline_expiration_prevents_native_child(self):
        def expired(deadline):
            raise TimeoutError("original-deadline-control")
        self.h.n["_hr_remaining"] = expired
        self.assertEqual(self.h.run(), 124)
        self.assert_unknown(124)
        self.assertEqual(self.h.spawn_count, 0)



class NativeReadDeclaredJobFaultTests(NativeReadJobFaultTests):
    """Run original publication and cleanup controls through declared dispatch."""
    def setUp(self):
        super().setUp()
        self.h.n["req"]["hia_worker_release"]["domain_json"]="explicit-synthetic-declaration"
        self.h.n["prepare_hia_native_read_entry_in_domain"]=self.h.prepare
        def old_entry(*args,**kwargs):
            raise AssertionError("declared owner fell back to legacy entry")
        self.h.n["prepare_hia_native_read_entry"]=old_entry

    def test_missing_declared_capture_cannot_fall_back_to_legacy(self):
        del self.h.n["prepare_hia_native_read_entry_in_domain"]
        self.assertEqual(self.h.run(),125)
        self.assert_unknown()
        self.assertEqual(self.h.spawn_count,0)
        self.assertEqual(self.h.capture_count,0)

if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    print(json.dumps({"tests_run": result.testsRun, "failures": len(result.failures),
        "errors": len(result.errors), "skips": len(result.skipped),
        "native_child_qualified": False, "lease_qualified": False}, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
