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


def launch_attempt():
    module = ast.parse(runner_source())
    launch, = [node for node in ast.walk(module) if isinstance(node, ast.Try)
               and any(isinstance(statement, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == "child"
                               for target in statement.targets)
                       and isinstance(statement.value, ast.Call)
                       and isinstance(statement.value.func, ast.Attribute)
                       and statement.value.func.attr == "Popen"
                       for statement in node.body)]
    return compile(ast.fix_missing_locations(ast.Module(
        body=launch.body, type_ignores=[])), "<actual-supervisor-launch-attempt>", "exec")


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


    def _synthetic_bound_refusal(self):
        # A unit fixture for the pure projection, never an execution receipt.
        # Its PID/birth/record are synthetic and confer no Worker qualification.
        result = self.capture.launch_diagnostic(self.error)
        image = {key: result["image_before"]["value"][key]
                 for key in ("device", "inode", "uid", "gid", "mode", "bytes")}
        record = {
            "schema": "hepta.hia.worker-child-preexec.v1",
            "pid": result["pid"] + 1, "parent_pid": result["pid"], "start_ticks": "123",
            "image": image, "image_path_stat": {"status": "observed", "value": dict(image)},
            "image_seals": {"status": "observed", "value": 15},
            "image_descriptor_flags": {"status": "observed", "value": fcntl.FD_CLOEXEC},
            **{key: result[key] for key in ("uid", "euid", "gid", "egid")},
        }
        result["failed_popen"] = {
            "status": "observed", "source": "original_cpython_popen_exception_traceback",
            "original_wait_observed": True, "constructor_returned": False,
            "execution_proved": False, "child_pid": record["pid"],
        }
        result["child_preexec"] = {
            "status": "observed", "child_birth_identity_observed": True,
            "execution_proved": False, "record": record,
        }
        self._bind_synthetic_record(result)
        return result

    @staticmethod
    def _bind_synthetic_record(result):
        raw = entry._hr_encode(result["child_preexec"]["record"])
        result["child_preexec"].update(bytes=len(raw), sha256=entry._hr_sha(raw))

    def test_synthetic_error_and_valid_sealed_fd_do_not_claim_a_child_exec(self):
        result = self.capture.launch_diagnostic(self.error)
        compatibility = result["sealed_compatibility"]
        self.assertEqual(compatibility["status"], "UNKNOWN")
        self.assertFalse(compatibility["execution_authorized"])
        self.assertFalse(compatibility["platform_compatibility_proved"])
        self.assertFalse(compatibility["retry_attempted"])
        self.assertFalse(compatibility["fallback_selected"])

    def test_synthetic_bound_refusal_is_scoped_to_one_attempt_without_cause_claim(self):
        observation = self._synthetic_bound_refusal()
        original = json.loads(json.dumps(observation))
        result = entry._hr_sealed_launch_compatibility(observation)
        self.assertEqual(result["status"], "BLOCKED_OBSERVED_SEALED_EXEC")
        self.assertEqual(result["scope"], "one_original_sealed_launch_attempt")
        self.assertEqual(result["original_errno"], errno.EACCES)
        self.assertEqual(result["child_pid"], observation["failed_popen"]["child_pid"])
        self.assertEqual(result["image_inode"], observation["image_before"]["value"]["inode"])
        for field in ("execution_proved", "execution_authorized", "platform_compatibility_proved",
                      "permission_cause_determined", "retry_attempted", "fallback_selected", "policy_changed"):
            self.assertIs(result[field], False)
        self.assertEqual(observation, original)

    def test_missing_or_different_original_refusal_stays_unknown(self):
        mutations = [
            ("errno", None), ("errno", errno.ENOENT), ("errno", errno.EPERM), ("errno", True),
            ("schema", "different"), ("scope", "different"), ("diagnostic_only", False),
            ("execution_proved", True), ("permission_cause_determined", True),
            ("target", "/tmp/program"), ("target", "/proc/self/fd/"),
            ("target", "/proc/self/fd/1/2"), ("target", "/proc/self/fd/\u0661"),
            ("failed_popen", {}), ("child_preexec", {}),
        ]
        for key, value in mutations:
            with self.subTest(field=key, value=value):
                observation = self._synthetic_bound_refusal()
                observation[key] = value
                self.assertEqual(entry._hr_sealed_launch_compatibility(observation)["status"], "UNKNOWN")
        for value in (None, [], "{}", False):
            self.assertEqual(entry._hr_sealed_launch_compatibility(value)["status"], "UNKNOWN")

    def test_changed_mode_seals_or_image_identity_never_yields_blocked_sealed_status(self):
        for mutation in ("mode", "seals", "after", "child_inode", "path_inode", "owner", "descriptor"):
            with self.subTest(mutation=mutation):
                observation = self._synthetic_bound_refusal()
                record = observation["child_preexec"]["record"]
                if mutation == "mode":
                    observation["image_before"]["value"]["mode"] = 0o400
                    observation["image_after"]["value"]["mode"] = 0o400
                    record["image"]["mode"] = record["image_path_stat"]["value"]["mode"] = 0o400
                elif mutation == "seals":
                    observation["image_seals"]["value"] = 7
                    record["image_seals"]["value"] = 7
                elif mutation == "after":
                    observation["image_after"]["value"]["inode"] += 1
                elif mutation == "child_inode":
                    record["image"]["inode"] += 1
                elif mutation == "path_inode":
                    record["image_path_stat"]["value"]["inode"] += 1
                elif mutation == "owner":
                    record["euid"] += 1
                else:
                    record["image_descriptor_flags"]["value"] = 0
                self._bind_synthetic_record(observation)
                self.assertEqual(entry._hr_sealed_launch_compatibility(observation)["status"], "UNKNOWN")

    def test_missing_child_binding_or_corrupt_record_never_identifies_an_attempt(self):
        for mutation in ("wait", "constructor", "birth", "pid", "parent", "ticks", "digest", "bytes"):
            with self.subTest(mutation=mutation):
                observation = self._synthetic_bound_refusal()
                child = observation["child_preexec"]
                record = child["record"]
                if mutation == "wait":
                    observation["failed_popen"]["original_wait_observed"] = False
                elif mutation == "constructor":
                    observation["failed_popen"]["constructor_returned"] = True
                elif mutation == "birth":
                    child["child_birth_identity_observed"] = False
                elif mutation == "pid":
                    record["pid"] += 1
                elif mutation == "parent":
                    record["parent_pid"] += 1
                elif mutation == "ticks":
                    record["start_ticks"] = "0"
                self._bind_synthetic_record(observation)
                if mutation == "digest":
                    child["sha256"] = "0" * 64
                elif mutation == "bytes":
                    child["bytes"] += 1
                self.assertEqual(entry._hr_sealed_launch_compatibility(observation)["status"], "UNKNOWN")

    def test_compatibility_projection_performs_no_io_or_process_operation(self):
        observation = self._synthetic_bound_refusal()
        with contextlib.ExitStack() as stack:
            guards = []
            for name in ("open", "read", "readlink", "stat", "fstat", "fstatvfs",
                         "waitpid", "kill", "killpg", "fork", "execv", "execve", "memfd_create"):
                guards.append(stack.enter_context(mock.patch.object(entry._hr_os, name,
                    side_effect=AssertionError("compatibility projection used " + name))))
            guards.append(stack.enter_context(mock.patch.object(entry._hr_fcntl, "fcntl",
                side_effect=AssertionError("compatibility projection accessed descriptor"))))
            guards.append(stack.enter_context(mock.patch.object(entry._hr_subprocess, "Popen",
                side_effect=AssertionError("compatibility projection repeated launch"))))
            result = entry._hr_sealed_launch_compatibility(observation)
            self.assertEqual(result["status"], "BLOCKED_OBSERVED_SEALED_EXEC")
            for guard in guards:
                guard.assert_not_called()

    def test_kernel_metadata_never_upgrades_the_projection_to_cause_or_authority(self):
        for context in ({}, {"memfd_noexec": {"status": "observed", "value": {"text": "0\n", "complete": True}}},
                        {"lsm_current": {"status": "observed", "value": {"text": "unconfined\n", "complete": True}}},
                        {"lsm_current": {"status": "observed", "value": {"text": "apparmor-example (enforce)\n", "complete": True}}}):
            with self.subTest(context=context):
                observation = self._synthetic_bound_refusal()
                observation["kernel_context"] = context
                result = entry._hr_sealed_launch_compatibility(observation)
                self.assertEqual(result["status"], "BLOCKED_OBSERVED_SEALED_EXEC")
                self.assertFalse(result["permission_cause_determined"])
                self.assertFalse(result["platform_compatibility_proved"])
                self.assertFalse(result["execution_authorized"])

    def test_mutating_the_returned_projection_never_reuses_or_changes_source_observations(self):
        observation = self._synthetic_bound_refusal()
        original = json.loads(json.dumps(observation))
        first = entry._hr_sealed_launch_compatibility(observation)
        expected = dict(first)
        first["status"] = "unsupported_external_claim"
        first["execution_authorized"] = True
        self.assertEqual(entry._hr_sealed_launch_compatibility(observation), expected)
        self.assertEqual(observation, original)

class ChildPreexecDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="hia-child-preexec-")
        self.addCleanup(self.directory.cleanup)
        # Non-program bytes, with all execute bits absent. Only the existing
        # supervisor's own preexec callback runs; kernel exec must refuse.
        image = entry._hr_seal(b"non-program child observation fixture\n", mode=0o400)
        self.capture = entry.HiaCapturedWorkerEntry(image, os.dup(image),
            entry._hr_seal(b"original fixture input\n", mode=0o400),
            "a" * 64, "b" * 64, "c" * 64, time.monotonic() + 8)
        self.addCleanup(self.capture.close)

    def actual_attempt(self):
        cwd = os.open(self.directory.name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        namespace = {"os": os, "fcntl": fcntl, "stat": __import__("stat"),
            "time": time, "subprocess": subprocess, "pin_workload_cwd": lambda: cwd,
            "prepare_engine_scratch": lambda: None,
            "prepare_hia_worker_entry": lambda *args: self.capture,
            "capture_hia_worker_cgroup": lambda *args: {"diagnostic_fixture": True},
            "owner_binding": {"diagnostic_fixture": True}, "launch_backend": "systemd",
            "atomic": lambda *args: None, "process_identity": lambda pid: {"pid": pid},
            "env": os.environ.copy(), "req": {"hia_worker_release": {},
                "hia_worker_cgroup_protocol": 1, "job_id": "diagnostic-fixture",
                "request_digest": "d" * 64},
            "cancel_requested": False, "selected_worker": None,
            "selected_worker_deadline": None, "stdin_handle": None, "child": None}
        try:
            try:
                exec(launch_attempt(), namespace)
            except Exception as error:
                return error
            namespace["child"].wait(timeout=2)
            raise AssertionError("non-program fixture unexpectedly executed")
        finally:
            os.close(cwd)

    def test_original_child_birth_maps_and_fd_path_are_retained_before_failed_exec(self):
        error = self.actual_attempt()
        self.assertIsInstance(error, PermissionError)
        self.assertEqual(error.errno, errno.EACCES)
        readers = (self.capture._launch_read, self.capture._launch_write)
        result = self.capture.launch_diagnostic(error)
        child = result["child_preexec"]
        self.assertEqual(child["status"], "observed", child)
        self.assertTrue(child["child_birth_identity_observed"])
        self.assertFalse(child["execution_proved"])
        self.assertFalse(child["permission_cause_determined"])
        record = child["record"]
        self.assertEqual(record["pid"], result["failed_popen"]["child_pid"])
        self.assertEqual(record["parent_pid"], os.getpid())
        self.assertGreater(int(record["start_ticks"]), 0)
        self.assertEqual(record["euid"], os.geteuid())
        self.assertEqual(record["image"]["mode"], 0o400)
        self.assertEqual(record["image_path_stat"]["value"], record["image"])
        self.assertFalse(record["image_path_execute_access"]["value"])
        self.assertEqual(record["image_descriptor_flags"]["value"], fcntl.FD_CLOEXEC)
        self.assertLessEqual(child["bytes"], 4096)
        self.assertEqual(child["sha256"], entry._hr_sha(entry._hr_encode(record)))
        for fd in readers:
            with self.assertRaises(OSError) as closed:
                os.fstat(fd)
            self.assertEqual(closed.exception.errno, errno.EBADF)

    def test_pipe_allocation_failure_preserves_original_exec_refusal(self):
        with mock.patch.object(entry._hr_os, "pipe2", side_effect=OSError(errno.EMFILE, "fixture")):
            error = self.actual_attempt()
        self.assertIsInstance(error, PermissionError)
        self.assertEqual(error.errno, errno.EACCES)
        child = self.capture.launch_diagnostic(error)["child_preexec"]
        self.assertEqual(child["reason"], "preparation_unavailable")
        self.assertFalse(child["child_birth_identity_observed"])

    def test_missing_child_metadata_preserves_original_exec_refusal(self):
        original = os.open
        def refused_map(path, *args, **kwargs):
            if path == "/proc/self/uid_map":
                raise PermissionError(errno.EACCES, "fixture read refusal")
            return original(path, *args, **kwargs)
        with mock.patch.object(entry._hr_os, "open", side_effect=refused_map):
            error = self.actual_attempt()
        self.assertIsInstance(error, PermissionError)
        child = self.capture.launch_diagnostic(error)["child_preexec"]
        self.assertEqual(child["status"], "observed", child)
        self.assertEqual(child["record"]["kernel_context"]["uid_map"]["status"], "unavailable")
        self.assertEqual(child["record"]["kernel_context"]["uid_map"]["errno"], errno.EACCES)

    def test_nonblocking_overfull_record_cannot_supply_child_identity(self):
        self.capture.prepare_launch_diagnostic()
        os.write(self.capture._launch_write, b"x" * self.capture._launch_limit)
        error = self.actual_attempt()
        self.assertIsInstance(error, PermissionError)
        child = self.capture.launch_diagnostic(error)["child_preexec"]
        self.assertEqual(child["status"], "unavailable")
        self.assertFalse(child["child_birth_identity_observed"])

    def test_parent_metadata_cannot_be_substituted_for_original_child(self):
        self.capture.prepare_launch_diagnostic()
        self.capture.capture_child_launch_diagnostic()
        error = self.actual_attempt()
        self.assertIsInstance(error, PermissionError)
        child = self.capture.launch_diagnostic(error)["child_preexec"]
        self.assertEqual(child["status"], "unavailable")
        self.assertFalse(child["child_birth_identity_observed"])

    def test_original_deadline_still_refuses_the_single_spawn(self):
        self.capture.deadline = time.monotonic() - 1
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("late spawn")):
            error = self.actual_attempt()
        self.assertIsInstance(error, TimeoutError)
        self.assertIn("original selected Worker deadline expired", str(error))
        self.assertIsNone(self.capture._launch_read)
        self.assertIsNone(self.capture._launch_write)

    def test_observation_uses_no_late_pid_lookup_signal_or_wait(self):
        error = self.actual_attempt()
        with contextlib.ExitStack() as stack:
            for name in ("waitpid", "kill", "killpg", "fork", "execv", "execve"):
                stack.enter_context(mock.patch.object(entry._hr_os, name,
                    side_effect=AssertionError("late process operation " + name)))
            result = self.capture.launch_diagnostic(error)
        self.assertEqual(result["child_preexec"]["status"], "observed")
        self.assertTrue(result["failed_popen"]["original_wait_observed"])

    def test_deadline_expiring_in_child_still_refuses_the_physical_exec(self):
        original_monotonic = time.monotonic
        parent_pid = os.getpid()
        def child_budget_expired():
            if os.getpid() != parent_pid:
                return self.capture.deadline + 1
            return original_monotonic()
        # The parent still admits the single Popen. Only the child's clock
        # crosses the same budget during its optional observation. Without
        # the final preexec deadline check this reaches the non-program image
        # and returns EACCES; the original preexec must instead refuse exec.
        with mock.patch.object(entry._hr_time, "monotonic", child_budget_expired):
            error = self.actual_attempt()
        self.assertIsInstance(error, subprocess.SubprocessError)
        self.assertIn("preexec_fn", str(error))
        descriptors = (self.capture._launch_read, self.capture._launch_write)
        diagnostic = self.capture.launch_diagnostic(error)
        self.assertFalse(diagnostic["execution_proved"])
        self.assertFalse(diagnostic["child_preexec"]["child_birth_identity_observed"])
        for descriptor in descriptors:
            with self.assertRaises(OSError) as closed:
                os.fstat(descriptor)
            self.assertEqual(closed.exception.errno, errno.EBADF)


    def test_actual_non_executable_refusal_does_not_claim_sealed_platform_incompatibility(self):
        error = self.actual_attempt()
        self.assertIsInstance(error, PermissionError)
        diagnostic = self.capture.launch_diagnostic(error)
        self.assertEqual(diagnostic["child_preexec"]["status"], "observed")
        self.assertEqual(diagnostic["image_before"]["value"]["mode"], 0o400)
        self.assertEqual(diagnostic["sealed_compatibility"]["status"], "UNKNOWN")
        self.assertFalse(diagnostic["sealed_compatibility"]["execution_authorized"])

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
