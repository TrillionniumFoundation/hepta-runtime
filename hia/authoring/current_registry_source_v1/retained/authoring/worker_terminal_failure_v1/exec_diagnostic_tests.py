# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Normal read-only diagnostic checks; no Worker or executable is launched."""
import ast
import errno
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import re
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
