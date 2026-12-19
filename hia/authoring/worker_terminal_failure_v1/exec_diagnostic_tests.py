# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Read-only diagnostics and refused non-program constructor controls.

No selected Worker or executable program is run. Failed constructor tests use
private files with every execute bit clear, or an absent private file.
"""
import ast
import contextlib
import errno
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
ENTRY = ROOT / "src/mcp/runtime/hia_worker_entry.py"
JOBS = ROOT / "src/mcp/runtime/jobs.rs"
spec = importlib.util.spec_from_file_location("worker_exec_diagnostic_candidate", ENTRY)
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)


def runner_source():
    start, = re.findall(r'const START_CODE: &str = r#"(.*?)"#;', JOBS.read_text(), re.S)
    module = ast.parse(start)
    runner, = [node.value.value for node in ast.walk(module)
               if isinstance(node, ast.Assign) and any(
                   isinstance(target, ast.Name) and target.id == "runner"
                   for target in node.targets) and isinstance(node.value, ast.Constant)]
    return runner


def launch_failure_handler():
    module = ast.parse(runner_source())
    launches = [node for node in ast.walk(module) if isinstance(node, ast.Try)
                and any(isinstance(statement, ast.Assign)
                        and any(isinstance(target, ast.Name) and target.id == "child"
                                for target in statement.targets)
                        and isinstance(statement.value, ast.Call)
                        and isinstance(statement.value.func, ast.Attribute)
                        and statement.value.func.attr == "Popen"
                        for statement in node.body)]
    launch, = launches
    handler, = launch.handlers
    return compile(ast.fix_missing_locations(ast.Module(
        body=handler.body, type_ignores=[])), "<actual-supervisor-failure-handler>", "exec")


class WorkerExecDiagnosticTests(unittest.TestCase):
    def setUp(self):
        # Non-program data only. The descriptor is never passed to an exec API.
        self.raw = b"read-only worker launch diagnostic metadata\n"
        self.fd = entry._hr_seal(self.raw)
        self.capture = entry.HiaCapturedWorkerEntry(
            self.fd, None, None, "a" * 64, "b" * 64, "c" * 64, time.monotonic() + 30)
        self.error = PermissionError(errno.EACCES, "synthetic exec refusal", self.capture.executable)

    def tearDown(self):
        self.capture.close()

    def test_actual_descriptor_metadata_is_retained_without_mutation(self):
        before = (os.fstat(self.fd), fcntl.fcntl(self.fd, fcntl.F_GET_SEALS),
                  fcntl.fcntl(self.fd, fcntl.F_GETFD), os.pread(self.fd, 4096, 0))
        result = self.capture.launch_diagnostic(self.error)
        after = (os.fstat(self.fd), fcntl.fcntl(self.fd, fcntl.F_GET_SEALS),
                 fcntl.fcntl(self.fd, fcntl.F_GETFD), os.pread(self.fd, 4096, 0))
        self.assertEqual(before, after)
        self.assertEqual(result["errno"], errno.EACCES)
        self.assertFalse(result["execution_proved"])
        self.assertFalse(result["permission_cause_determined"])
        self.assertEqual(result["image_before"], result["image_after"])
        self.assertEqual(result["image_before"]["value"]["mode"], 0o500)
        self.assertEqual(result["image_before"]["value"]["uid"], os.geteuid())
        self.assertEqual(result["image_seals"]["value"], 15)
        self.assertEqual(result["uid"], os.getuid())
        self.assertEqual(result["euid"], os.geteuid())
        self.assertEqual(result["gid"], os.getgid())
        self.assertEqual(result["egid"], os.getegid())
        self.assertLess(len(json.dumps(result)), 65536)
        self.assertNotIn("environ", result)

    def test_unavailable_kernel_metadata_remains_unavailable(self):
        with mock.patch.object(entry._hr_os, "open", side_effect=PermissionError(
                errno.EACCES, "synthetic metadata refusal")) as opened:
            result = self.capture.launch_diagnostic(self.error)
        self.assertEqual(result["errno"], errno.EACCES)
        for observation in result["kernel_context"].values():
            self.assertEqual(observation["status"], "unavailable")
            self.assertEqual(observation["errno"], errno.EACCES)
        self.assertEqual(result["process_status"]["status"], "unavailable")
        self.assertEqual(result["image_seals"]["value"], 15)
        allowed = {"/proc/self/status", "/proc/self/attr/current",
                   "/proc/self/attr/apparmor/current", "/sys/kernel/security/lsm",
                   "/proc/sys/vm/memfd_noexec", "/proc/self/uid_map", "/proc/self/gid_map"}
        self.assertEqual({call.args[0] for call in opened.call_args_list}, allowed)

    def test_bounded_metadata_is_not_reported_as_complete(self):
        with tempfile.TemporaryFile() as stream:
            stream.write(b"x" * 8192)
            stream.seek(0)
            def read_only_fixture(path, flags):
                self.assertFalse(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT))
                if path == "/proc/sys/vm/memfd_noexec":
                    return os.dup(stream.fileno())
                raise FileNotFoundError(errno.ENOENT, "synthetic unavailable metadata")
            with mock.patch.object(entry._hr_os, "open", side_effect=read_only_fixture):
                result = self.capture.launch_diagnostic(self.error)
        selected = result["kernel_context"]["memfd_noexec"]
        self.assertEqual(selected["status"], "observed")
        self.assertFalse(selected["value"]["complete"])
        self.assertEqual(len(selected["value"]["text"]), 4096)

    def test_actual_failure_handler_preserves_first_failure_and_exit(self):
        handler = launch_failure_handler()
        for diagnostic_write_fails in (False, True):
            with self.subTest(diagnostic_write_fails=diagnostic_write_fails):
                records = []
                terminals = []
                def atomic(name, value):
                    records.append((name, value))
                    if diagnostic_write_fails:
                        raise OSError(errno.EIO, "synthetic diagnostic storage failure")
                with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
                    scope = {"child": None, "selected_worker": self.capture,
                             "exc": self.error, "atomic": atomic,
                             "publish_terminal": terminals.append, "out": out, "err": err,
                             "os": os, "time": time}
                    with self.assertRaises(SystemExit) as stopped:
                        exec(handler, scope)
                    self.assertEqual(stopped.exception.code, 127)
                    self.assertEqual(len(terminals), 1)
                    self.assertEqual(terminals[0]["exit_code"], 127)
                    self.assertEqual(terminals[0]["launch_error"], str(self.error))
                    self.assertTrue(terminals[0]["output_complete"])
                    self.assertTrue(terminals[0]["output_durable"])
                    err.seek(0)
                    self.assertEqual(err.read(), (str(self.error) + "\n").encode())
                    out.seek(0)
                    self.assertEqual(out.read(), b"")
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0][0], "worker-release-launch-diagnostic.json")
                self.assertEqual(records[0][1]["errno"], errno.EACCES)


class FailedPopenTracebackTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="hia-failed-popen-")
        self.addCleanup(self.directory.cleanup)
        self.target = Path(self.directory.name) / "non-program-data"
        self.target.write_bytes(b"private non-program launch refusal fixture\n")
        self.target.chmod(0o600)

    def refused_constructor(self, target=None, constructor=subprocess.Popen, depth=0, **kwargs):
        target = str(target or self.target)
        def launch(remaining):
            if remaining:
                return launch(remaining - 1)
            return constructor([target], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               start_new_session=True, **kwargs)
        try:
            launched = launch(depth)
        except Exception as error:
            return error
        launched.wait(timeout=2)
        raise AssertionError("non-program fixture unexpectedly executed")

    def observe(self, error, target=None):
        return entry._hr_failed_popen_observation(error, str(target or self.target))

    def test_actual_permission_refusal_retains_original_pid_and_completed_wait(self):
        error = self.refused_constructor()
        self.assertIsInstance(error, PermissionError)
        result = self.observe(error)
        self.assertEqual(result["status"], "observed")
        trace = error.__traceback__
        while trace.tb_frame.f_code is not subprocess.Popen._execute_child.__code__:
            trace = trace.tb_next
        original = trace.tb_frame.f_locals["self"]
        self.assertEqual(result["child_pid"], original.pid)
        self.assertTrue(result["original_wait_observed"])
        self.assertEqual(result["returncode"], original.returncode)
        self.assertEqual(result["returncode"], 255)
        self.assertFalse(result["constructor_returned"])
        self.assertFalse(result["execution_proved"])
        self.assertFalse(result["child_birth_identity_observed"])
        self.assertEqual(error.errno, errno.EACCES)
        self.assertEqual(len(result["implementation_code_sha256"]), 64)
        self.assertLess(len(json.dumps(result)), 4096)

    def test_observation_neither_looks_up_nor_controls_pid_nor_repeats_constructor(self):
        error = self.refused_constructor()
        with contextlib.ExitStack() as stack:
            for name in ("open", "read", "readlink", "waitpid", "kill", "killpg",
                         "fork", "execv", "execve", "posix_spawn"):
                if hasattr(entry._hr_os, name):
                    stack.enter_context(mock.patch.object(entry._hr_os, name,
                        side_effect=AssertionError("diagnosis performed " + name)))
            stack.enter_context(mock.patch.object(subprocess.Popen, "__init__",
                side_effect=AssertionError("diagnosis repeated constructor")))
            result = self.observe(error)
        self.assertEqual(result["status"], "observed")
        self.assertTrue(result["original_wait_observed"])

    def test_original_absent_file_refusal_is_observed_with_original_errno(self):
        target = self.target.with_name("absent")
        error = self.refused_constructor(target)
        self.assertIsInstance(error, FileNotFoundError)
        result = self.observe(error, target)
        self.assertEqual(result["status"], "observed")
        self.assertTrue(result["original_wait_observed"])
        self.assertEqual(error.errno, errno.ENOENT)

    def test_parent_argument_failure_is_not_child_observation(self):
        try:
            subprocess.Popen([None])
        except TypeError as error:
            result = self.observe(error)
        else:
            self.fail("invalid parent arguments unexpectedly accepted")
        self.assertEqual(result["status"], "unavailable")
        self.assertNotIn("child_pid", result)

    def test_synthetic_exception_pid_attribute_does_not_supply_child_identity(self):
        error = PermissionError(errno.EACCES, "synthetic", str(self.target))
        error.pid = 123456
        result = self.observe(error)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reason"], "original_constructor_frame_absent")
        self.assertNotIn("child_pid", result)

    def test_similarly_named_function_is_not_original_implementation(self):
        def _execute_child():
            raise PermissionError(errno.EACCES, "lookalike", str(self.target))
        try:
            _execute_child()
        except PermissionError as error:
            result = self.observe(error)
        self.assertEqual(result["status"], "unavailable")
        self.assertNotIn("child_pid", result)

    def test_other_target_does_not_inherit_original_child(self):
        result = self.observe(self.refused_constructor(), self.target.with_name("different"))
        self.assertEqual(result["status"], "unavailable")
        self.assertNotIn("child_pid", result)

    def test_traceback_walk_has_fixed_limit(self):
        result = self.observe(self.refused_constructor(depth=40))
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reason"], "traceback_frame_limit")
        self.assertEqual(result["frames_inspected"], 32)
        self.assertNotIn("child_pid", result)

    def test_subclass_constructor_is_not_original_constructor_type(self):
        class DifferentPopen(subprocess.Popen):
            pass
        result = self.observe(self.refused_constructor(constructor=DifferentPopen))
        self.assertEqual(result["status"], "unavailable")
        self.assertNotIn("child_pid", result)

    def test_replaced_implementation_cannot_inherit_old_traceback_observation(self):
        error = self.refused_constructor()
        with mock.patch.object(subprocess.Popen, "_execute_child", lambda *a: None):
            result = self.observe(error)
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["reason"], "original_implementation_unavailable")
        self.assertNotIn("child_pid", result)

    def test_preexec_exception_does_not_claim_kernel_exec_refusal(self):
        def refused_preexec():
            raise RuntimeError("private fixture preexec refusal")
        error = self.refused_constructor(preexec_fn=refused_preexec)
        self.assertIsInstance(error, subprocess.SubprocessError)
        result = self.observe(error)
        self.assertEqual(result["status"], "unavailable")
        self.assertNotIn("child_pid", result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
