# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source controls only; no manager service or native policy image is executed."""
import ast
from contextlib import contextmanager
import copy
import errno
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def source_control_cloexec_pipe(flags):
    """Test-only pipe2 capability for captured Linux source on other Unix hosts."""
    if flags != os.O_CLOEXEC:
        raise ValueError("source control requires exactly O_CLOEXEC")
    read_fd, write_fd = os.pipe()
    try:
        os.set_inheritable(read_fd, False)
        os.set_inheritable(write_fd, False)
        if os.get_inheritable(read_fd) or os.get_inheritable(write_fd):
            raise ValueError("source control pipe must close both descriptors on exec")
    except BaseException as error:
        for fd in (read_fd, write_fd):
            try:
                os.close(fd)
            except OSError as cleanup:
                error.add_note("source control pipe cleanup failed: " + repr(cleanup))
        raise
    return read_fd, write_fd


def load_manager():
    spec = importlib.util.spec_from_file_location("owned_parent_manager", HERE / "hia_worker_system_manager.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.SOURCE_SHA256 = module.sha((HERE / "hia_worker_system_manager.py").read_bytes())
    return module


def source_constant(name):
    match = re.search(r"const " + name + r': &str = r#"(.*?)"#;', (HERE / "jobs.rs").read_text(), re.S)
    if match is None:
        raise AssertionError(name)
    return match.group(1)


def request_fixture(manager):
    request = {"manager_scope": manager.SCOPE, "execution_mode": "operator", "platform": "linux",
        "hia_worker_cgroup_protocol": 1, "job_id": "original-job",
        "job_dir": "/srv/runtime/jobs/original-job", "unit": "hepta-runtime-job-original-job",
        "request_digest": "a" * 64, "launch_nonce": "1" * 32, "timeout_seconds": 30,
        "allow_job_network": False, "nice": 0, "cpu_quota_percent": 37,
        "memory_max_bytes": 16 * 1024 * 1024,
        "hia_worker_release": {"subject_sha256": "b" * 64}}
    request["hia_worker_terminal"] = {"schema": "hepta.hia.worker-terminal-custody-request.v1",
        "bindings": {key: request[key] for key in ("job_id", "job_dir", "unit", "request_digest")},
        "terminal": {"selection": {"profile": manager.PROFILE}}, "ledger": {},
        "timeout_seconds": 10, "custody_seconds": 90}
    request["hia_worker_terminal"]["bindings"]["subject_sha256"] = "b" * 64
    return request


def parent_props(manager, request, active, invocation="2" * 32):
    name = manager.parent_name(request)
    return {"Id": name, "LoadState": "loaded", "ActiveState": "active" if active else "inactive",
        "SubState": "active" if active else "dead", "ControlGroup": "/" + name if active else "",
        "InvocationID": invocation if active else "", "StopWhenUnneeded": "no",
        "FragmentPath": "", "SourcePath": "", "DropInPaths": "", "Transient": "no"}


def load_custody(*, owned_parent):
    sources = {"protocol": (ROOT / "hia/authoring/worker_terminal_failure_v1/protocol.py").read_text(),
        "native": (HERE / "hia_worker_terminal_native.py").read_text(),
        "custody": (HERE / "hia_worker_terminal_custody.py").read_text(),
        "terminal": (HERE / "hia_release_terminal.py").read_text(),
        "capture": (HERE / "hia_release_ledger_transport.py").read_text(),
        "directory": source_constant("PRIVATE_DIRECTORY_CODE")}
    if owned_parent:
        sources["manager"] = (HERE / "hia_worker_system_manager.py").read_text()
        sources["custody"] += "\n" + (HERE / "hia_worker_system_manager_custody.py").read_text()
    scope = {"__name__": "source_only_custody_control"}
    exec(compile(sources["custody"], "<source-only-custody-control>", "exec"), scope)
    scope["setup"](sources)
    return scope


class ManagerSourceControls(unittest.TestCase):
    def setUp(self):
        self.manager = load_manager()
        self.identity = [mock.patch.object(self.manager.os, name, return_value=value)
            for name, value in (("getuid", 1001), ("geteuid", 1001), ("getgid", 1002), ("getegid", 1002))]
        for patch in self.identity:
            patch.start()
            self.addCleanup(patch.stop)
        self.request = request_fixture(self.manager)
        self.deadline = time.monotonic() + 10
        self.manager.freeze_request(self.request, self.deadline)

    def test_explicit_scope_fixes_uid_gid_parent_and_original_deadline(self):
        owner = self.manager.validate_request(self.request)
        self.assertEqual((owner["uid"], owner["gid"]), (1001, 1002))
        self.assertEqual(owner["launch_deadline_monotonic_ns"], int(self.deadline * 1e9))
        self.assertEqual(owner["parent_unit"], self.manager.parent_name(self.request))
        for key, value in (("uid", 0), ("gid", 0), ("scope", "user"), ("parent_unit", "unrelated.slice"),
            ("launch_deadline_monotonic_ns", True)):
            changed = copy.deepcopy(self.request)
            changed["system_manager_owner"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.manager.validate_request(changed)
        with self.assertRaises(ValueError):
            self.manager.freeze_request(self.request, self.deadline)

    def test_old_absent_or_crossed_profile_never_selects_manager(self):
        for key, value in (("manager_scope", None), ("execution_mode", "isolated"), ("platform", "macos")):
            changed = copy.deepcopy(self.request)
            changed[key] = value
            with self.subTest(key=key), mock.patch.object(self.manager.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    self.manager.launch_command(changed, "pass", "{}", "/usr/bin/python3")
                run.assert_not_called()
        changed = copy.deepcopy(self.request)
        changed["hia_worker_terminal"]["terminal"]["selection"]["profile"] = "same-boot-native-terminal-development-v2"
        with self.assertRaises(ValueError):
            self.manager.validate_request(changed)

    def test_complete_original_binding_is_required_for_observation(self):
        query = {key: self.request[key] for key in ("manager_scope", "job_id", "job_dir", "unit", "request_digest")}
        self.manager.validate_observation(query, self.request)
        for key in query:
            changed = dict(query, **{key: None})
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.manager.validate_observation(changed, self.request)
        for key in ("job_id", "launch_nonce", "request_digest"):
            changed = copy.deepcopy(self.request)
            changed[key] = "f" * (32 if key == "launch_nonce" else 64) if key != "job_id" else "other-job"
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.manager.validate_request(changed)

    def test_command_keeps_resources_and_nonroot_manager_boundary(self):
        self.request["args"] = ["--property", "User=0", "--system"]
        argv = self.manager.launch_command(self.request, "pass", "{}", "/usr/bin/python3")
        self.assertEqual(argv[:4], ["/usr/bin/systemd-run", "--system", "--no-ask-password", "--quiet"])
        split = argv.index("--")
        properties = argv[:split]
        for value in ("User=1001", "Group=1002", "CPUQuota=37%", "MemoryMax=16777216",
            "RuntimeMaxSec=90s", "PrivateUsers=yes", "NoNewPrivileges=yes", "ProtectControlGroups=yes",
            "PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX AF_NETLINK"):
            self.assertIn(value, properties)
        self.assertNotIn("User=0", properties)
        self.assertFalse(any("sudo" in value for value in argv))
        self.assertEqual(argv[split + 1:], ["/usr/bin/python3", "-I", "-S", "-c",
            "pass", self.request["job_dir"], "{}", "systemd"])

    def test_service_watchdog_covers_original_custody_without_changing_worker_timeout(self):
        request = copy.deepcopy(self.request)
        request["timeout_seconds"] = 8
        request["hia_worker_terminal"]["timeout_seconds"] = 8
        request["hia_worker_terminal"]["custody_seconds"] = 68
        before = self.manager.canonical(request)
        argv = self.manager.launch_command(request, "pass", "{}", "/usr/bin/python3")
        self.assertIn("RuntimeMaxSec=68s", argv)
        self.assertIn("TimeoutStopSec=10s", argv)
        self.assertNotIn("RuntimeMaxSec=8s", argv)
        self.assertEqual(self.manager.canonical(request), before)
        self.assertEqual(request["timeout_seconds"], 8)
        self.assertEqual(request["hia_worker_terminal"]["timeout_seconds"], 8)
        for custody in (8, 67, 69, True, 86401):
            changed = copy.deepcopy(request)
            changed["hia_worker_terminal"]["custody_seconds"] = custody
            with self.subTest(custody=custody), mock.patch.object(self.manager.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    self.manager.launch(changed, "pass", "{}", "/usr/bin/python3")
                run.assert_not_called()
        request["timeout_seconds"] = 86340
        request["hia_worker_terminal"]["custody_seconds"] = 86400
        self.assertIn("RuntimeMaxSec=86400s",
            self.manager.launch_command(request, "pass", "{}", "/usr/bin/python3"))
        request["timeout_seconds"] += 1
        request["hia_worker_terminal"]["custody_seconds"] += 1
        with self.assertRaises(ValueError):
            self.manager.launch_command(request, "pass", "{}", "/usr/bin/python3")

    def test_actual_expired_deadline_refuses_before_manager_submission(self):
        self.request["system_manager_owner"]["launch_deadline_monotonic_ns"] = time.monotonic_ns() - 1
        with mock.patch.object(self.manager.subprocess, "run") as run, self.assertRaises(ValueError):
            self.manager.launch(self.request, "pass", "{}", "/usr/bin/python3")
        run.assert_not_called()

    def test_system_bus_environment_cannot_change_the_frozen_manager(self):
        with mock.patch.dict(self.manager.os.environ,
            {"DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/other", "SYSTEMD_UNIT_PATH": "/other"}):
            env = self.manager.environment()
        self.assertNotIn("DBUS_SYSTEM_BUS_ADDRESS", env)
        self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", env)
        self.assertNotIn("SYSTEMD_UNIT_PATH", env)

    def test_permission_failure_never_falls_back_or_claims_cleanup(self):
        records = []
        absent = FileNotFoundError(errno.ENOENT, "absent")
        with mock.patch.object(self.manager, "show", return_value=parent_props(self.manager, self.request, False)), \
            mock.patch.object(self.manager, "open_cgroup", side_effect=absent), \
            mock.patch.object(self.manager.subprocess, "run",
                return_value=subprocess.CompletedProcess([], 1, b"", b"Access denied")) as run:
            with self.assertRaises(ValueError) as raised:
                self.manager.OwnedParent(self.request, self.deadline, lambda *args: records.append(args))
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args.args[0][:4],
            ["/usr/bin/systemctl", "--system", "--no-ask-password", "start"])
        failure = raised.exception.manager_creation_failure
        self.assertTrue(failure["start_attempted"])
        self.assertEqual(failure["stage"], "awaiting_start_ack")
        self.assertFalse(failure["start_acknowledged"])
        self.assertEqual(failure["manager_command"]["returncode"], 1)
        self.assertEqual(bytes.fromhex(failure["manager_command"]["stderr"]["retained_hex"]),
            b"Access denied")
        self.assertTrue(failure["manager_command"]["stderr"]["retained_complete"])
        self.assertFalse(failure["cleanup_attempted"])
        self.assertFalse(failure["lease_release_authorized"])
        self.assertEqual(records[-1][0], "creation_incomplete")

    def test_start_timeout_retains_partial_bytes_without_ack_or_guessed_stop(self):
        records = []
        timed_out = subprocess.TimeoutExpired(["/usr/bin/systemctl"], 0.25,
            output=b"submitted\x00\xff", stderr=b"reply incomplete\xfe")
        with mock.patch.object(self.manager, "show", return_value=parent_props(self.manager, self.request, False)), \
            mock.patch.object(self.manager, "open_cgroup", side_effect=FileNotFoundError(errno.ENOENT, "absent")), \
            mock.patch.object(self.manager.subprocess, "run", side_effect=timed_out) as run:
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                self.manager.OwnedParent(self.request, self.deadline, lambda *row: records.append(row))
        self.assertIs(caught.exception, timed_out)
        self.assertEqual(run.call_count, 1)
        failure = caught.exception.manager_creation_failure
        self.assertTrue(failure["start_attempted"])
        self.assertEqual(failure["stage"], "awaiting_start_ack")
        self.assertFalse(failure["start_acknowledged"])
        self.assertIsNone(failure["original_invocation"])
        self.assertFalse(failure["cleanup_attempted"])
        self.assertFalse(failure["lease_release_authorized"])
        observed = failure["manager_command"]
        self.assertEqual(observed["state"], "timed_out")
        self.assertIsNone(observed["returncode"])
        for key, raw in (("stdout", timed_out.output), ("stderr", timed_out.stderr)):
            self.assertEqual(bytes.fromhex(observed[key]["retained_hex"]), raw)
            self.assertEqual(observed[key]["captured_sha256"], self.manager.sha(raw))
            self.assertFalse(observed[key]["capture_complete"])
            self.assertFalse(observed[key]["retained_complete"])
        self.assertEqual([row[0] for row in records], ["preflight", "start_intent", "creation_incomplete"])

    def test_start_return_after_original_deadline_keeps_result_but_never_acknowledges(self):
        clock = [self.deadline - 1]
        raw = subprocess.CompletedProcess([], 0, b"started\x00", b"warning\xff")
        def result(*args, **kwargs):
            clock[0] = self.deadline
            return raw
        with mock.patch.object(self.manager.time, "monotonic", side_effect=lambda: clock[0]), \
            mock.patch.object(self.manager, "show", return_value=parent_props(self.manager, self.request, False)), \
            mock.patch.object(self.manager, "open_cgroup", side_effect=FileNotFoundError(errno.ENOENT, "absent")), \
            mock.patch.object(self.manager.subprocess, "run", side_effect=result) as run:
            with self.assertRaisesRegex(ValueError, "original deadline expired") as caught:
                self.manager.OwnedParent(self.request, self.deadline, lambda *row: None)
        self.assertEqual(run.call_count, 1)
        failure = caught.exception.manager_creation_failure
        self.assertTrue(failure["start_attempted"])
        self.assertFalse(failure["start_acknowledged"])
        self.assertFalse(failure["cleanup_attempted"])
        self.assertFalse(failure["lease_release_authorized"])
        self.assertEqual(failure["manager_command"]["state"], "returned")
        self.assertEqual(failure["manager_command"]["returncode"], 0)
        for key in ("stdout", "stderr"):
            self.assertEqual(bytes.fromhex(failure["manager_command"][key]["retained_hex"]), getattr(raw, key))
            self.assertTrue(failure["manager_command"][key]["retained_complete"])

    def test_manager_overflow_keeps_bounded_original_prefix_and_full_captured_identity(self):
        for field, limit in (("stdout", 16384), ("stderr", 4096)):
            payload = bytes(range(256)) * ((limit // 256) + 1)
            result = subprocess.CompletedProcess([], 0, payload if field == "stdout" else b"",
                payload if field == "stderr" else b"")
            with self.subTest(field=field), mock.patch.object(self.manager.subprocess, "run", return_value=result):
                with self.assertRaisesRegex(ValueError, "manager result exceeds") as caught:
                    self.manager.control("start", self.manager.parent_name(self.request), self.deadline)
            observed = caught.exception.manager_command[field]
            self.assertEqual(observed["captured_bytes"], len(payload))
            self.assertEqual(observed["captured_sha256"], self.manager.sha(payload))
            self.assertEqual(bytes.fromhex(observed["retained_hex"]), payload[:limit])
            self.assertTrue(observed["capture_complete"])
            self.assertFalse(observed["retained_complete"])

    def test_rejected_manager_property_parse_retains_actual_original_bytes(self):
        for raw in (b"MainPID=1\nMainPID=2\n", b"MainPID=\xff\n"):
            with self.subTest(raw=raw), mock.patch.object(self.manager.subprocess, "run",
                return_value=subprocess.CompletedProcess([], 0, raw, b"original stderr")):
                with self.assertRaises(ValueError) as caught:
                    self.manager.show(self.request["unit"] + ".service", ("MainPID",), self.deadline)
            observed = caught.exception.manager_command
            self.assertEqual(bytes.fromhex(observed["stdout"]["retained_hex"]), raw)
            self.assertEqual(observed["returncode"], 0)
            self.assertTrue(observed["stdout"]["retained_complete"])

    def test_start_intent_storage_failure_never_submits_control(self):
        records = []
        def record(kind, value):
            if kind == "start_intent":
                raise OSError(errno.ENOSPC, "intent storage full")
            records.append((kind, value))
        with mock.patch.object(self.manager, "show", return_value=parent_props(self.manager, self.request, False)), \
            mock.patch.object(self.manager, "open_cgroup", side_effect=FileNotFoundError(errno.ENOENT, "absent")), \
            mock.patch.object(self.manager, "control") as control:
            with self.assertRaises(OSError) as caught:
                self.manager.OwnedParent(self.request, self.deadline, record)
        control.assert_not_called()
        failure = caught.exception.manager_creation_failure
        self.assertEqual(failure["stage"], "before_parent_start")
        self.assertFalse(failure["start_attempted"])
        self.assertFalse(failure["start_acknowledged"])
        self.assertFalse(failure["cleanup_attempted"])
        self.assertIsNone(failure["manager_command"])
        self.assertEqual(records[-1][0], "creation_incomplete")

    def test_canonical_start_expansion_preserves_original_supervisor_body(self):
        original = source_constant("START_CODE")
        expanded = self.manager.launch_source(original)
        def runner(source):
            return next(node.value.value for node in ast.walk(ast.parse(source))
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
                and any(isinstance(target, ast.Name) and target.id == "runner" for target in node.targets))
        self.assertEqual(runner(original), runner(expanded))
        self.assertIn("retention_decision", runner(expanded))
        self.assertIn("hia_original_terminal.before_exec", runner(expanded))
        self.assertNotIn('"systemd-run", "--user"', expanded)
        with self.assertRaises(ValueError):
            self.manager.launch_source(original + "\n")
        for name, kind in (("STATUS_CODE", "status"), ("READ_CODE", "read"), ("CANCEL_CODE", "cancel")):
            self.assertIsInstance(ast.parse(self.manager.observation_source(source_constant(name), kind)), ast.Module)
            with self.assertRaises(ValueError):
                self.manager.observation_source(source_constant(name) + "\n", kind)

    def test_started_parent_show_failure_is_retained_without_guessed_stop(self):
        records = []
        with mock.patch.object(self.manager, "show", side_effect=[
            parent_props(self.manager, self.request, False), ValueError("post-start show failed")]), \
            mock.patch.object(self.manager, "open_cgroup", side_effect=FileNotFoundError(errno.ENOENT, "absent")), \
            mock.patch.object(self.manager, "control") as control:
            with self.assertRaises(ValueError) as caught:
                self.manager.OwnedParent(self.request, self.deadline, lambda *row: records.append(row))
        self.assertEqual([call.args[0] for call in control.call_args_list], ["start"])
        failure = caught.exception.manager_creation_failure
        self.assertTrue(failure["start_acknowledged"])
        self.assertIsNone(failure["original_invocation"])
        self.assertFalse(failure["original_descriptor_custody"])
        self.assertEqual(failure["cleanup_status"], "not_attempted")
        self.assertFalse(failure["lease_release_authorized"])
        self.assertEqual(records[-1], ("creation_incomplete", failure))

    def test_started_parent_open_failure_keeps_invocation_but_never_adopts_a_path(self):
        records = []
        with mock.patch.object(self.manager, "show", side_effect=[
            parent_props(self.manager, self.request, False), parent_props(self.manager, self.request, True)]), \
            mock.patch.object(self.manager, "open_cgroup", side_effect=[
                FileNotFoundError(errno.ENOENT, "absent"), PermissionError(errno.EACCES, "open failed")]), \
            mock.patch.object(self.manager, "control") as control:
            with self.assertRaises(PermissionError) as caught:
                self.manager.OwnedParent(self.request, self.deadline, lambda *row: records.append(row))
        failure = caught.exception.manager_creation_failure
        self.assertEqual(failure["original_invocation"], "2" * 32)
        self.assertFalse(failure["original_descriptor_custody"])
        self.assertFalse(failure["cleanup_attempted"])
        self.assertEqual([call.args[0] for call in control.call_args_list], ["start"])

    def test_record_failure_after_original_custody_cleans_only_that_empty_parent(self):
        records = []
        d = {"device": 1, "inode": 2, "mode": 0o40755, "mount_id": 3, "link": "/sys/fs/cgroup/original"}
        e = dict(d, inode=4, mode=0o100444, link=d["link"] + "/cgroup.events")
        pin = types.SimpleNamespace(directory=101, stream=102, initial={"directory": d, "events_fd": e})
        observations = [{"state": "retained_empty_original", "events": {"populated": "0"}},
            {"state": "removed_original_kernel_object"}]
        def observe(record=None):
            value = observations.pop(0)
            if record:
                record(value)
            return value
        pin.observe_terminal = mock.Mock(side_effect=observe)
        pin.close = mock.Mock()
        def record(kind, value):
            if kind == "created":
                raise OSError(errno.EIO, "created observation append failed")
            records.append((kind, value))
        with mock.patch.object(self.manager, "show", side_effect=[
            parent_props(self.manager, self.request, False), parent_props(self.manager, self.request, True),
            parent_props(self.manager, self.request, True), parent_props(self.manager, self.request, False)]), \
            mock.patch.object(self.manager, "open_cgroup", side_effect=[
                FileNotFoundError(errno.ENOENT, "absent"), 99]), \
            mock.patch.object(self.manager, "fd_identity", side_effect=lambda fd: e if fd == 102 else d), \
            mock.patch.object(self.manager.os, "close"), \
            mock.patch.object(self.manager, "OriginalCgroup", return_value=pin), \
            mock.patch.object(self.manager, "control") as control:
            with self.assertRaises(OSError) as caught:
                self.manager.OwnedParent(self.request, self.deadline, record)
        failure = caught.exception.manager_creation_failure
        self.assertEqual([call.args[0] for call in control.call_args_list], ["start", "stop"])
        self.assertTrue(failure["original_descriptor_custody"])
        self.assertTrue(failure["cleanup_attempted"])
        self.assertEqual(failure["cleanup_status"], "removed_original_parent")
        self.assertEqual(len(failure["cleanup_observations"]), 2)
        self.assertFalse(failure["workload_launch_acknowledged"])
        self.assertFalse(failure["lease_release_authorized"])
        pin.close.assert_called_once()
        self.assertEqual(records[-1][0], "creation_incomplete")

    def test_live_or_lost_original_parent_cannot_be_cleaned_after_creation_failure(self):
        parent = self.manager.OwnedParent.__new__(self.manager.OwnedParent)
        parent.name = self.manager.parent_name(self.request)
        parent.creation_stage = "after_original_fd_before_ready"
        parent.start_attempted = True
        parent.start_acknowledged = True
        parent.invocation = "2" * 32
        parent.original = types.SimpleNamespace()
        parent.check = mock.Mock(side_effect=ValueError("original FD lost"))
        with mock.patch.object(self.manager, "control") as control:
            failed = parent.incomplete_creation(ValueError("initial failure"), self.deadline)
        self.assertEqual(failed["cleanup_status"], "incomplete")
        self.assertFalse(failed["cleanup_attempted"])
        control.assert_not_called()

    def test_cleanup_requires_third_zero_before_stop_and_retains_removed_original(self):
        parent = self.manager.OwnedParent.__new__(self.manager.OwnedParent)
        parent.name = self.manager.parent_name(self.request)
        parent.request = self.request
        parent.invocation = "2" * 32
        parent.original = types.SimpleNamespace(initial={"directory": {"inode": 7}})
        parent.zero_reads = [{"first": 0}, {"second": 0}]
        parent.removal = None
        events = []
        def zero(label, deadline):
            self.assertEqual(label, "before_cleanup")
            events.append("third_zero")
            parent.zero_reads.append({"third": 0})
        parent.zero = zero
        parent.verify_removed = mock.Mock(side_effect=lambda deadline:
            events.append("same_fd_removed") or {"kernel": {"state": "removed_original_kernel_object"}})
        origin = {"invocation_id": "3" * 32, "supervisor_pid": 55, "cgroup_path": "/original/unit.service"}
        props = {"LoadState": "loaded", "ActiveState": "active", "SubState": "exited",
            "Result": "success", "MainPID": "0", "ExecMainPID": "55", "InvocationID": "3" * 32,
            "RemainAfterExit": "yes", "Restart": "no", "KillMode": "control-group",
            "ProtectControlGroups": "yes", "NoNewPrivileges": "yes", "Delegate": "no",
            "Description": "Hepta Runtime job original-job " + "1" * 32, "ControlGroup": ""}
        with mock.patch.object(self.manager, "show", return_value=props), \
            mock.patch.object(self.manager, "control", side_effect=lambda action, unit, deadline, **kwargs:
                events.append("stop_parent" if unit.endswith(".slice") else "stop_unit")):
            result = parent.cleanup(origin, self.deadline)
        self.assertEqual(events, ["third_zero", "stop_unit", "stop_parent", "same_fd_removed"])
        self.assertEqual(result["terminal_zero"], [{"first": 0}, {"second": 0}])
        self.assertEqual(result["before_cleanup_zero"], {"third": 0})
        self.assertTrue(result["cleanup_complete"])
        with self.assertRaises(ValueError):
            parent.cleanup(origin, self.deadline)

    def test_failed_or_another_service_is_never_stopped_as_completed(self):
        origin = {"invocation_id": "3" * 32, "supervisor_pid": 55,
            "cgroup_path": "/original/unit.service"}
        complete = {"LoadState": "loaded", "ActiveState": "active", "SubState": "exited",
            "Result": "success", "MainPID": "0", "ExecMainPID": "55", "InvocationID": "3" * 32,
            "RemainAfterExit": "yes", "Restart": "no", "KillMode": "control-group",
            "ProtectControlGroups": "yes", "NoNewPrivileges": "yes", "Delegate": "no",
            "Description": "Hepta Runtime job original-job " + "1" * 32, "ControlGroup": ""}
        for key, value in (("Result", "exit-code"), ("Result", "timeout"), ("Result", "signal"),
            ("ActiveState", "failed"), ("InvocationID", "4" * 32), ("ExecMainPID", "56"),
            ("MainPID", "55"), ("ControlGroup", "/another/unit.service"),
            ("ProtectControlGroups", "no"), ("Delegate", "yes")):
            parent = self.manager.OwnedParent.__new__(self.manager.OwnedParent)
            parent.request, parent.removal, parent.zero_reads = self.request, None, [{}, {}]
            parent.zero = mock.Mock(side_effect=lambda *args: parent.zero_reads.append({}))
            parent.verify_removed = mock.Mock()
            with self.subTest(key=key, value=value), \
                mock.patch.object(self.manager, "show", return_value=dict(complete, **{key: value})), \
                mock.patch.object(self.manager, "control") as control:
                with self.assertRaises(ValueError):
                    parent.cleanup(origin, self.deadline)
                control.assert_not_called()
                parent.verify_removed.assert_not_called()


class ExistingSudoSourceControls(unittest.TestCase):
    """Only the sudo binary/manager boundary is replaced; no service is started."""
    def setUp(self):
        ManagerSourceControls.setUp(self)
        del self.request["system_manager_owner"]
        self.request["manager_scope"] = self.manager.SUDO_SCOPE
        self.request["hia_worker_terminal"]["terminal"]["selection"]["profile"] = self.manager.SUDO_PROFILE
        self.request["hia_worker_terminal_sources"] = load_custody(owned_parent=True)["COMPILED_SOURCES"]
        self.pin = {"path": "/usr/bin/sudo", "device": 1, "inode": 2, "uid": 0, "gid": 0,
            "mode": 0o4755, "bytes": 17, "sha256": "c" * 64, "mtime_ns": 3, "ctime_ns": 4}
        pin = mock.patch.object(self.manager, "sudo_identity", return_value=self.pin)
        self.sudo_pin = pin.start()
        self.addCleanup(pin.stop)
        self.manager.freeze_request(self.request, self.deadline)

    def test_fixed_existing_authority_keeps_original_nonroot_worker_and_launch_bytes(self):
        self.request["args"] = ["--property", "User=0", "--system"]
        with mock.patch.object(self.manager.subprocess, "run",
            return_value=subprocess.CompletedProcess([], 0, b"", b"")) as run:
            self.manager.launch(self.request, "pass", "{}", "/usr/bin/python3")
        argv = run.call_args.args[0]
        self.assertEqual(argv[:7], ["/usr/bin/sudo", "-n", "--", "/usr/bin/systemd-run",
            "--system", "--no-ask-password", "--quiet"])
        split = argv.index("--", 3)
        self.assertIn("User=1001", argv[:split])
        self.assertIn("Group=1002", argv[:split])
        self.assertNotIn("User=0", argv[:split])
        self.assertEqual(argv[split + 1:], ["/usr/bin/python3", "-I", "-S", "-c",
            "pass", self.request["job_dir"], "{}", "systemd"])
        self.assertEqual(run.call_args.kwargs["env"], self.manager.environment())
        self.assertFalse(run.call_args.kwargs["check"])
        self.assertLessEqual(run.call_args.kwargs["timeout"], self.deadline - time.monotonic() + 0.1)
        self.assertEqual(self.request["system_manager_owner"]["authority"]["sudo"], self.pin)
        self.assertGreater(self.sudo_pin.call_count, 1)
        shortened = self.manager.launch_command(self.request, "pass", "{}", "/usr/bin/python3")
        shortened[shortened.index("RuntimeMaxSec=90s")] = "RuntimeMaxSec=30s"
        with self.assertRaises(ValueError):
            self.manager.authorized_argv(shortened, self.request, self.deadline)

    def test_complete_source_closure_and_loader_pin_are_required_on_each_entry(self):
        for change in ("manager", "custody", "missing", "scope", "profile", "loader"):
            request = copy.deepcopy(self.request)
            loader = self.manager.SOURCE_SHA256
            if change in ("manager", "custody"):
                request["hia_worker_terminal_sources"][change] += "\n"
            elif change == "missing":
                del request["hia_worker_terminal_sources"]["directory"]
            elif change == "scope":
                request["manager_scope"] = self.manager.SCOPE
            elif change == "profile":
                request["hia_worker_terminal"]["terminal"]["selection"]["profile"] = self.manager.PROFILE
            else:
                loader = None
            query = {key: request[key] for key in ("manager_scope", "job_id", "job_dir", "unit", "request_digest")}
            with self.subTest(change=change), mock.patch.object(self.manager, "SOURCE_SHA256", loader), \
                mock.patch.object(self.manager.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    self.manager.launch(request, "pass", "{}", "/usr/bin/python3")
                with self.assertRaises(ValueError):
                    self.manager.validate_observation(query, request)
                run.assert_not_called()

    def test_changed_existing_executable_refuses_launch_and_original_status(self):
        for field, changed in (("inode", 9), ("sha256", "d" * 64), ("uid", 1001), ("uid", False),
            ("mode", 0o4777), ("path", "/other/sudo")):
            self.sudo_pin.return_value = dict(self.pin, **{field: changed})
            with self.subTest(field=field), mock.patch.object(self.manager.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    self.manager.launch(self.request, "pass", "{}", "/usr/bin/python3")
                with self.assertRaises(ValueError):
                    self.manager.status_result(self.request)
                run.assert_not_called()

    def test_existing_authorization_denial_never_selects_direct_or_another_identity(self):
        with mock.patch.object(self.manager.subprocess, "run",
            return_value=subprocess.CompletedProcess([], 1, b"", b"sudo: a password is required\n")) as run:
            with self.assertRaisesRegex(ValueError, "no fallback") as caught:
                self.manager.control("start", self.manager.parent_name(self.request),
                    self.deadline, request=self.request)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0][:7], ["/usr/bin/sudo", "-n", "--",
            "/usr/bin/systemctl", "--system", "--no-ask-password", "start"])
        self.assertEqual(caught.exception.manager_command["manager_scope"], self.manager.SUDO_SCOPE)
        self.assertEqual(caught.exception.manager_command["returncode"], 1)
        self.assertTrue(caught.exception.manager_command["stderr"]["retained_complete"])

    def test_readonly_observation_stays_unprivileged_and_rechecks_original_authority(self):
        raw = b"".join(name.encode()+b"=0\n" for name in self.manager.STATUS_PROPERTIES)
        before = self.sudo_pin.call_count
        with mock.patch.object(self.manager.subprocess,"run",
            return_value=subprocess.CompletedProcess([],0,raw,b"")) as run:
            self.manager.status_result(self.request)
        run.assert_called_once()
        self.assertEqual(run.call_args.args[0][:4],
            ["/usr/bin/systemctl","--system","--no-ask-password","show"])
        self.assertNotIn("/usr/bin/sudo",run.call_args.args[0])
        self.assertGreater(self.sudo_pin.call_count,before)
        with mock.patch.object(self.manager.subprocess,"run",
            return_value=subprocess.CompletedProcess([],1,b"",b"read denied")) as denied:
            with self.assertRaises(ValueError):self.manager.status_result(self.request)
        denied.assert_called_once()
        self.assertEqual(denied.call_args.args[0][0],"/usr/bin/systemctl")

    def test_adapter_rechecks_fixed_command_unit_fields_and_protected_properties(self):
        parent = self.manager.parent_name(self.request)
        commands = [
            ["/usr/bin/systemctl", "--system", "--no-ask-password", "start", "unrelated.slice"],
            ["/usr/bin/systemctl", "--system", "--no-ask-password", "reset-failed", parent],
            ["/usr/bin/systemctl", "--user", "--no-ask-password", "stop", parent],
            ["/usr/bin/systemctl", "--system", "--no-ask-password", "show", parent,
                "--no-pager", "--property=Environment"],
        ]
        launch = self.manager.launch_command(self.request, "pass", "{}", "/usr/bin/python3")
        launch[launch.index("User=1001")] = "User=0"
        commands.append(launch)
        for argv in commands:
            with self.subTest(argv=argv[:7]), mock.patch.object(self.manager.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    self.manager.command(argv, self.deadline, request=self.request)
                run.assert_not_called()

    def test_actual_byte_reader_checks_root_owned_fixed_executable_metadata(self):
        manager = load_manager()
        raw = b"fixed-existing-sudo-fixture\n"
        with tempfile.TemporaryFile() as stream:
            stream.write(raw); stream.flush()
            original = os.fstat(stream.fileno())
            fixed = {field: getattr(original, field) for field in (
                "st_dev", "st_ino", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")}
            fixed.update(st_uid=0, st_gid=0, st_mode=stat.S_IFREG | 0o4755, st_nlink=1)
            directory = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0, st_gid=0)
            for change in ({}, {"st_uid": 1001}, {"st_gid": 1002}, {"st_mode": stat.S_IFREG | 0o4777},
                {"st_mode": stat.S_IFLNK | 0o777}):
                info = types.SimpleNamespace(**dict(fixed, **change))
                stream.seek(0)
                descriptor = os.dup(stream.fileno())
                with self.subTest(change=change), mock.patch.object(manager.os, "open", return_value=descriptor), \
                    mock.patch.object(manager.os, "fstat", return_value=info), \
                    mock.patch.object(manager.os, "lstat", side_effect=lambda path:
                        info if path == "/usr/bin/sudo" else directory), \
                    mock.patch.object(manager.os.path, "realpath", side_effect=lambda path: path):
                    if change:
                        with self.assertRaises(ValueError):
                            manager.sudo_identity(self.deadline)
                    else:
                        observed = manager.sudo_identity(self.deadline)
                        self.assertEqual(observed["sha256"], manager.sha(raw))
                        self.assertEqual(observed["bytes"], len(raw))
                        self.assertEqual((observed["uid"], observed["gid"], observed["mode"]), (0, 0, 0o4755))
                with self.assertRaises(OSError):
                    os.fstat(descriptor)

    def test_crossed_original_observation_scope_never_reselects_authority(self):
        query = {key: self.request[key] for key in ("manager_scope", "job_id", "job_dir", "unit", "request_digest")}
        self.manager.validate_observation(query, self.request)
        for scope in (None, self.manager.SCOPE, "automatic", "/usr/bin/sudo"):
            with self.subTest(scope=scope), mock.patch.object(self.manager.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    self.manager.validate_observation(dict(query, manager_scope=scope), self.request)
                run.assert_not_called()


class CustodySourceControls(unittest.TestCase):
    """Exercise the production transaction; HIA and kernel boundaries are explicit fakes."""
    def setUp(self):
        ManagerSourceControls.setUp(self)
        self.scope = load_custody(owned_parent=True)

    def transaction(self):
        scope = self.scope
        keeper = scope["Keeper"].__new__(scope["Keeper"])
        keeper.b = {"job_dir": self.request["job_dir"], "lease_sha256": "1" * 64,
            "request_digest": "a" * 64, "job_sha256": "2" * 64}
        keeper.q = {"ledger": {"config_sha256": "3" * 64}}
        keeper.custody_raw = b"original custody"
        keeper.origin_raw = b"original origin"
        keeper.manager_cleanup = None
        keeper.check = mock.Mock()
        keeper.pin = types.SimpleNamespace(check=mock.Mock())
        keeper.parent = types.SimpleNamespace(zero=mock.Mock(), verify_removed=mock.Mock())
        cleanup = {"schema": "hepta.hia.worker-owned-parent-cleanup.v1",
            "cleanup_complete": True, "cleanup_errors": [], "original_fd_test_marker": 17}
        keeper.parent.cleanup = mock.Mock(return_value=cleanup)
        logs = {"stdout": b"full original stdout\n", "stderr": b"full original stderr\n"}
        files = {scope["RETAIN_FILE"]: bytes(256), "exit.json": b"original exit",
            "exit.witness.json": b"original witness"}
        def read(name, maximum, missing=False):
            if name not in files:
                if missing:
                    return None
                raise FileNotFoundError(name)
            raw = files[name]
            self.assertLessEqual(len(raw), maximum)
            return raw
        keeper.job = types.SimpleNamespace(deadline=self.deadline, read=read)
        data = {"request_raw": b"original request", "request": self.request,
            "started_raw": b"original started", "origin_raw": keeper.origin_raw,
            "origin": {"invocation_id": "3" * 32}, "binding": b"b" * 448}
        wire = bytearray(3008)
        wire[256:704] = data["binding"]
        wire[232:240] = time.monotonic_ns().to_bytes(8, "little")
        for index, name in enumerate(("stdout", "stderr")):
            digest = bytes.fromhex(scope["sha"](logs[name]))
            wire[2752 + 64 * index:2816 + 64 * index] = digest * 2
        wire = bytes(wire)
        evidence = {"request": scope["sha"](data["request_raw"]),
            "started": scope["sha"](data["started_raw"]), "origin": scope["sha"](data["origin_raw"]),
            "exit": scope["sha"](files["exit.json"]), "witness": scope["sha"](files["exit.witness.json"]),
            "custody": scope["sha"](keeper.custody_raw), "query": scope["sha"](scope["p"].canonical(keeper.q))}
        facts = {"input_sha256": scope["sha"](wire), "private_evidence_sha256": evidence}
        scope["original"] = mock.Mock(return_value=data)
        scope["packet"] = mock.Mock(return_value=(wire, facts))
        scope["decision"] = mock.Mock(return_value={"action": 2, "outcome": 2})
        scope["p"].capture = mock.Mock(side_effect=lambda path, limit: logs[path.stem])
        keeper.policy = types.SimpleNamespace(once=mock.Mock(return_value=b"native result"))
        row = {"state": 1, "receipt": "0" * 64, "lease": keeper.b["lease_sha256"],
            "body": keeper.b["request_digest"], "job": keeper.b["job_sha256"]}
        lp = types.SimpleNamespace(BOUND=1, FENCED=2, RELEASED=3, RELEASE=7,
            digest_bytes=bytes.fromhex,
            snapshot=lambda state: {"leases": [dict(row)], "sequence": 5, "phase": 3})
        journal = types.SimpleNamespace(observe=mock.Mock(return_value={"intent": None, "state": b"state"}))
        def release(operation, **values):
            self.assertEqual(operation, lp.RELEASE)
            self.assertIn(scope["PROOF_FILE"], files)
            self.assertIsNotNone(keeper.manager_cleanup)
            row.update(state=lp.RELEASED, receipt=values["receipt"].hex())
            return types.SimpleNamespace(recovered_original_update=False, changed=True)
        journal.apply_observed = mock.Mock(side_effect=release)
        config = {"policy_source": {"sha256": "4" * 64}, "policy_image": {"sha256": "5" * 64},
            "modules": {"module": {"sha256": "6" * 64}}}
        @contextmanager
        def capture():
            yield config, journal, lp, mock.Mock()
        keeper.journal = capture
        def publish(job, name, raw):
            self.assertNotIn(name, files)
            files[name] = raw
        scope["private_publish"] = mock.Mock(side_effect=publish)
        return types.SimpleNamespace(keeper=keeper, journal=journal, row=row, files=files,
            logs=logs, wire=wire, facts=facts)

    def test_explicit_seven_source_setup_does_not_change_old_six_source_policy(self):
        original = load_custody(owned_parent=False)
        self.assertEqual(len(original["COMPILED_SOURCES"]), 6)
        self.assertEqual(len(self.scope["COMPILED_SOURCES"]), 7)
        self.assertNotIn(self.manager.PROFILE, original["native"].COMPILER_PROFILES)
        self.assertEqual(self.scope["native"].COMPILER_PROFILES[self.manager.PROFILE],
            original["native"].COMPILER_PROFILES["same-boot-native-terminal-development-v2"])
        for name in ("native", "protocol", "capture", "directory", "terminal"):
            self.assertEqual(original["COMPILED_SOURCES"][name], self.scope["COMPILED_SOURCES"][name])
        self.assertEqual(original["native"].SOURCE_SHA, self.scope["native"].SOURCE_SHA)
        self.assertEqual(original["native"].IMAGE_SHA, self.scope["native"].IMAGE_SHA)
        self.assertIs(original["p"].kernel_snapshot.__globals__["show"], original["p"].show)
        self.assertIs(self.scope["p"].kernel_snapshot.__globals__["show"], self.scope["_manager_show"])
        with self.assertRaises(ValueError):
            self.scope["setup"](original["COMPILED_SOURCES"])

    def test_actual_seven_source_setup_binds_manager_function_globals(self):
        manager = self.scope["manager"]
        sources = self.scope["COMPILED_SOURCES"]
        request = request_fixture(manager)
        request["manager_scope"] = manager.SUDO_SCOPE
        request["hia_worker_terminal"]["terminal"]["selection"]["profile"] = manager.SUDO_PROFILE
        request["hia_worker_terminal_sources"] = sources
        identity = manager.source_identity(request)
        self.assertEqual(identity, {"manager_source_sha256": manager.sha(sources["manager"].encode()),
            "source_closure_sha256": manager.sha(manager.canonical(sources))})
        self.assertIs(manager.source_identity.__globals__, manager.__dict__)
        self.assertEqual(manager.source_identity.__globals__["SOURCE_SHA256"],
            manager.sha(sources["manager"].encode()))
        pin = {"path": "/usr/bin/sudo", "device": 1, "inode": 2, "uid": 0, "gid": 0,
            "mode": 0o4755, "bytes": 17, "sha256": "c" * 64, "mtime_ns": 3, "ctime_ns": 4}
        with mock.patch.object(manager, "sudo_identity", return_value=pin), \
            mock.patch.object(manager.subprocess, "run") as run:
            manager.freeze_request(request, self.deadline)
            self.scope["_bind_manager"](request, self.deadline)
            self.assertIs(self.scope["_manager_request"], request)
            self.assertEqual(manager.validate_request(request, self.deadline),
                request["system_manager_owner"])
            changed = copy.deepcopy(request)
            changed["hia_worker_terminal_sources"]["manager"] += "\n"
            with self.assertRaisesRegex(ValueError, "source closure differs"):
                self.scope["_bind_manager"](changed, self.deadline)
            self.assertIs(self.scope["_manager_request"], request)
            run.assert_not_called()

    def test_cleanup_failure_keeps_lease_and_does_not_publish_proof(self):
        tx = self.transaction()
        tx.keeper.parent.cleanup.side_effect = ValueError("held original parent removal failed")
        with self.assertRaisesRegex(ValueError, "removal failed"):
            tx.keeper.consume()
        self.assertEqual(tx.row["state"], 1)
        self.assertIsNone(tx.keeper.manager_cleanup)
        tx.journal.apply_observed.assert_not_called()
        self.scope["private_publish"].assert_not_called()
        tx.keeper.parent.verify_removed.assert_not_called()
        self.assertEqual([call.args[0] for call in tx.keeper.parent.zero.call_args_list],
            ["terminal_before", "terminal_after"])

    def test_private_query_freezes_exact_profile_before_original_keeper_record(self):
        for first, other in ((self.manager.PROFILE, self.manager.SUDO_PROFILE),
            (self.manager.SUDO_PROFILE, self.manager.PROFILE)):
            scope = load_custody(owned_parent=True)
            scope["_original_query"] = mock.Mock(return_value=("original bindings", "original query"))
            q = {"terminal": {"selection": {"profile": first}}}
            self.assertEqual(scope["query"](q), ("original bindings", "original query"))
            self.assertEqual(scope["native"].PROFILE, first)
            self.assertEqual(scope["query"](q), ("original bindings", "original query"))
            with self.assertRaisesRegex(ValueError, "profile cannot change"):
                scope["query"]({"terminal": {"selection": {"profile": other}}})
            self.assertEqual(scope["native"].PROFILE, first)

    def test_new_authority_proof_cannot_replay_as_direct_scope(self):
        self.request["manager_scope"] = self.manager.SUDO_SCOPE
        tx = self.transaction()
        value = tx.keeper.consume()
        self.assertEqual(value["manager_scope"], self.manager.SUDO_SCOPE)
        proof = self.scope["p"].decode(tx.files[self.scope["PROOF_FILE"]])
        self.assertEqual(proof["manager_scope"], self.manager.SUDO_SCOPE)
        proof["manager_scope"] = self.manager.SCOPE
        tx.files[self.scope["PROOF_FILE"]] = self.scope["p"].canonical(proof)
        with self.assertRaises(ValueError):
            tx.keeper.consume()
        tx.journal.apply_observed.assert_called_once()
        tx.keeper.parent.cleanup.assert_called_once()

    def test_failed_publication_after_cleanup_cannot_recapture_or_release(self):
        tx = self.transaction()
        self.scope["private_publish"].side_effect = OSError(errno.ENOSPC, "proof publication failed")
        with self.assertRaises(OSError):
            tx.keeper.consume()
        self.assertIsNotNone(tx.keeper.manager_cleanup)
        self.assertNotIn(self.scope["PROOF_FILE"], tx.files)
        with self.assertRaisesRegex(ValueError, "no replacement capture"):
            tx.keeper.consume()
        tx.journal.apply_observed.assert_not_called()
        self.scope["packet"].assert_called_once()
        tx.keeper.parent.cleanup.assert_called_once()

    def test_release_and_same_keeper_replay_use_original_proof_and_held_parent(self):
        tx = self.transaction()
        first = tx.keeper.consume()
        proof = tx.files[self.scope["PROOF_FILE"]]
        second = tx.keeper.consume()
        self.assertTrue(first["changed"])
        self.assertFalse(second["changed"])
        self.assertEqual(first["proof_json"].encode(), proof)
        self.assertEqual(second["proof_json"].encode(), proof)
        self.assertEqual(first["manager_scope"], self.manager.SCOPE)
        self.assertFalse(first["whole_stack_closure"])
        self.assertFalse(first["process_launch_authorized"])
        self.scope["packet"].assert_called_once()
        tx.keeper.parent.cleanup.assert_called_once()
        tx.journal.apply_observed.assert_called_once()
        self.assertEqual(tx.keeper.parent.verify_removed.call_count, 2)

    def test_replay_refuses_changed_output_proof_or_lost_original_keeper(self):
        for kind in ("stdout", "stderr", "proof", "keeper"):
            with self.subTest(kind=kind):
                tx = self.transaction()
                tx.keeper.consume()
                if kind in tx.logs:
                    tx.logs[kind] += b"changed"
                elif kind == "proof":
                    proof = self.scope["p"].decode(tx.files[self.scope["PROOF_FILE"]])
                    proof["owned_parent_cleanup"]["original_fd_test_marker"] = 18
                    tx.files[self.scope["PROOF_FILE"]] = self.scope["p"].canonical(proof)
                else:
                    tx.keeper.manager_cleanup = None
                with self.assertRaises(ValueError):
                    tx.keeper.consume()
                self.scope["packet"].assert_called_once()
                tx.keeper.parent.cleanup.assert_called_once()
                tx.journal.apply_observed.assert_called_once()

    def test_initialization_failure_has_create_only_original_binding_evidence(self):
        scope = self.scope
        failure = {"cleanup_status": "incomplete", "start_acknowledged": True,
            "original_invocation": None, "original_descriptor_custody": False,
            "lease_release_authorized": False}
        error = ValueError("post-start original show failed")
        error.manager_creation_failure = failure
        raw = scope["p"].canonical(self.request)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            self.addCleanup(os.close, fd)
            job = types.SimpleNamespace(fd=fd, deadline=self.deadline, check=mock.Mock(),
                read=lambda name, maximum: (path / name).read_bytes())
            def first(keeper, query):
                keeper.request_raw, keeper.job, keeper.b = raw, job, {"request_digest": "a" * 64}
            with mock.patch.object(scope["_OriginalKeeper"], "__init__", first), \
                mock.patch.object(scope["_OriginalKeeper"], "close"), \
                mock.patch.object(scope["manager"], "OwnedParent", side_effect=error):
                with self.assertRaisesRegex(ValueError, "post-start"):
                    scope["Keeper"]({})
            evidence = scope["p"].decode((path / "worker-system-manager-incomplete.json").read_bytes())
            self.assertEqual(evidence["creation_failure"], failure)
            self.assertEqual(evidence["bindings"], {"request_digest": "a" * 64})
            self.assertEqual(evidence["request_sha256"], scope["sha"](raw))
            self.assertFalse(evidence["whole_stack_closure"])
            self.assertFalse((path / scope["PROOF_FILE"]).exists())



class InstalledStartupCustodyControls(unittest.TestCase):
    def setUp(self):
        self.scope = load_custody(owned_parent=True)
        self.manager = self.scope["manager"]
        self.clock = [100.0]
        self.boot = "11111111-1111-1111-1111-111111111111"
        self.request = request_fixture(self.manager)
        self.request["manager_scope"] = self.manager.INSTALLED_SCOPE
        self.request["hia_worker_terminal"]["terminal"]["selection"]["profile"] = self.manager.INSTALLED_PROFILE
        self.request["hia_worker_terminal_sources"] = self.scope["COMPILED_SOURCES"]
        self.owner = {"scope": self.manager.INSTALLED_SCOPE, "uid": os.geteuid(), "gid": os.getegid(),
            "launch_deadline_monotonic_ns": 110000000000}
        self.request["system_manager_owner"] = self.owner
        self.bindings = self.request["hia_worker_terminal"]["bindings"]
        self.bindings["owner_sha256"] = "e" * 64
        self.child = types.SimpleNamespace(pid=4321, returncode=None)
        self.child.poll = mock.Mock(side_effect=lambda: self.child.returncode)
        self.child.kill = mock.Mock()
        def wait(timeout):
            self.assertEqual(timeout, 2)
            self.child.returncode = -9
            return -9
        self.child.wait = mock.Mock(side_effect=wait)
        for patcher in (mock.patch.object(self.scope["time"], "monotonic", side_effect=lambda: self.clock[0]),
                mock.patch.object(self.manager, "validate_request", return_value=self.owner),
                mock.patch.object(self.scope["p"], "ticks", return_value=12345),
                mock.patch.dict(self.scope, {"query": lambda q: (self.bindings, {}), "boot": lambda: self.boot})):
            patcher.start(); self.addCleanup(patcher.stop)

    def launch(self, ready, *, late=False, recovery_error=None):
        def popen(argv, **kwargs):
            compile(argv[-1], "<actual-original-keeper-argument>", "exec")
            self.assertEqual(argv[1:5], ["-I", "-S", "-B", "-c"])
            self.assertTrue(kwargs["start_new_session"])
            self.assertEqual(len(kwargs["pass_fds"]), 1)
            return self.child
        def select(read, write, error, timeout):
            self.assertGreater(timeout, 0)
            if late: self.clock[0] = 111.0
            return (read if ready else [], [], [])
        with mock.patch.object(self.scope["os"], "pipe2",
                getattr(os, "pipe2", source_control_cloexec_pipe), create=True), \
                mock.patch.object(self.scope["subprocess"], "Popen", side_effect=popen) as spawn, \
                mock.patch.object(self.scope["select"], "select", side_effect=select), \
                mock.patch.object(self.scope["os"], "read", return_value=b"R"), \
                mock.patch.dict(self.scope, {"_recover_unacknowledged_start":
                    mock.Mock(side_effect=recovery_error, return_value={"cleanup_only": True})}):
            recovery = self.scope["_recover_unacknowledged_start"]
            caught = None
            try: self.scope["start_keeper"](self.scope["COMPILED_SOURCES"], self.request, 110.0)
            except BaseException as error: caught = error
            return caught, spawn, recovery

    def test_first_ready_ack_keeps_one_keeper_and_no_recovery(self):
        error, spawn, recovery = self.launch(True)
        self.assertIsNone(error); self.assertEqual(spawn.call_count, 1)
        recovery.assert_not_called(); self.child.kill.assert_not_called(); self.child.wait.assert_not_called()

    def test_lost_ack_reaps_original_child_and_preserves_primary_failure(self):
        error, spawn, recovery = self.launch(False)
        self.assertIn("did not acknowledge", str(error)); self.assertEqual(spawn.call_count, 1)
        self.child.kill.assert_called_once(); self.child.wait.assert_called_once_with(timeout=2)
        recovery.assert_called_once_with(self.request, 110.0, self.child, 12345, self.boot)
        self.assertEqual(error.manager_startup_recovery, {"cleanup_only": True})

    def test_late_ready_ack_does_not_extend_launch_or_allow_work(self):
        error, spawn, recovery = self.launch(True, late=True)
        self.assertIn("deadline expired", str(error)); self.assertEqual(spawn.call_count, 1)
        self.child.kill.assert_called_once(); self.child.wait.assert_called_once()
        self.assertEqual(recovery.call_count, 1)

    def test_busy_root_or_unresolved_management_keeps_failed_ack(self):
        for failure in (BlockingIOError(errno.EWOULDBLOCK, "root lock busy"), ValueError("unresolved start intent")):
            self.child.returncode = None
            with self.subTest(failure=type(failure).__name__):
                error, spawn, recovery = self.launch(False, recovery_error=failure)
                self.assertIn("did not acknowledge", str(error))
                self.assertIn("recovery remains incomplete", " ".join(error.__notes__))
                self.assertEqual(spawn.call_count, 1); self.assertEqual(recovery.call_count, 1)

    def test_unreaped_keeper_cannot_start_root_recovery(self):
        self.child.wait.side_effect = subprocess.TimeoutExpired("original keeper", 2)
        error, spawn, recovery = self.launch(False)
        self.assertIn("did not acknowledge", str(error))
        self.assertIn("reap failed", " ".join(error.__notes__))
        self.assertEqual(spawn.call_count, 1); recovery.assert_not_called()

    def test_old_manager_profiles_use_unchanged_original_start_function(self):
        for profile in (self.manager.SCOPE, self.manager.SUDO_SCOPE):
            request = dict(self.request, manager_scope=profile)
            original = mock.Mock(return_value="old-start")
            with self.subTest(profile=profile), mock.patch.dict(self.scope, {"_original_start_keeper": original}), \
                    mock.patch.object(self.scope["subprocess"], "Popen") as spawn:
                result = self.scope["start_keeper"](self.scope["COMPILED_SOURCES"], request, 110.0)
                self.assertEqual(result, "old-start")
                original.assert_called_once_with(self.scope["COMPILED_SOURCES"], request, 110.0)
                spawn.assert_not_called()

    def recovery_fixture(self):
        scope = self.scope
        request_raw = scope["p"].canonical(self.request)
        custody = {"schema": "hepta.hia.worker-terminal-original-keeper.v1", "bindings": self.bindings,
            "query_sha256": scope["sha"](scope["p"].canonical(self.request["hia_worker_terminal"])),
            "request_sha256": scope["sha"](request_raw), "pid": 4321, "start_ticks": 12345,
            "uid": os.geteuid(), "boot_id": self.boot,
            "socket": scope["socket_name"](self.bindings, self.request["launch_nonce"]),
            "expires_monotonic_ns": 170000000000, "profile": self.manager.INSTALLED_PROFILE,
            "cold_qualified": False, "cross_boot_qualified": False}
        custody_raw = scope["p"].canonical(custody)
        startup = scope["_startup_identity"](self.request, request_raw, self.bindings,
            custody_raw, 110000000000, 4321, 12345, self.boot)
        saved = {"schema": "hepta.hia.worker-original-startup.v1", "bindings": self.bindings,
            "query_sha256": custody["query_sha256"], "launch_deadline_monotonic_ns": 110000000000,
            "keeper": startup}
        files = {"request.json": request_raw, scope["CUSTODY_FILE"]: custody_raw,
            scope["_MANAGER_STARTUP"]: scope["p"].canonical(saved)}
        class Job:
            def __init__(job, bindings, deadline):
                self.assertEqual(bindings, self.bindings); job.deadline = deadline; job.closed = False
            def check(job): scope["remaining"](job.deadline)
            def acquire(job): job.check()
            def read(job, name, maximum, missing=False):
                job.check()
                if missing and name not in files: return None
                raw = files[name]; self.assertLessEqual(len(raw), maximum); return raw
            def close(job): job.closed = True
        def publish(job, name, raw):
            job.check(); self.assertNotIn(name, files); files[name] = raw
        self.child.returncode = -9
        return files, startup, Job, publish

    def recover(self, files, Job, publish, *, deadline=90.0, root_error=None):
        scope = self.scope
        with mock.patch.object(scope["p"], "ticks", side_effect=FileNotFoundError(errno.ENOENT, "gone")), \
                mock.patch.object(scope["core"], "OriginalJob", side_effect=Job) as opened, \
                mock.patch.dict(scope, {"private_publish": publish}), \
                mock.patch.object(self.manager, "recover_parent_start",
                    side_effect=root_error, return_value={"proof": {"state": "not_created"}}) as root:
            error, result = None, None
            try: result = scope["_recover_unacknowledged_start"](self.request, deadline, self.child, 12345, self.boot)
            except BaseException as failure: error = failure
            return error, result, opened, root

    def test_recovery_preserves_earlier_caller_and_existing_custody_tail(self):
        files, startup, Job, publish = self.recovery_fixture()
        error, result, _, root = self.recover(files, Job, publish)
        self.assertIsNone(error); root.assert_called_once_with(self.request, startup, 110.0)
        intent = self.scope["p"].decode(files[self.scope["_MANAGER_RECOVERY_INTENT"]])
        self.assertEqual(intent["original_launch_deadline_monotonic_ns"], 90000000000)
        self.assertEqual(intent["cleanup_deadline_monotonic_ns"], 150000000000)
        self.assertFalse(result["startup_acknowledged"]); self.assertFalse(result["workload_launch_acknowledged"])
        self.assertFalse(result["lease_release_authorized"]); self.assertNotIn(self.scope["PROOF_FILE"], files)

    def test_expired_tail_and_unavailable_original_lock_refuse_before_dispatch(self):
        files, _, Job, publish = self.recovery_fixture()
        error, _, _, root = self.recover(files, Job, publish, deadline=39.0)
        self.assertIsInstance(error, ValueError); root.assert_not_called()
        class Busy(Job):
            def acquire(job): raise BlockingIOError(errno.EWOULDBLOCK, "original job lock busy")
        error, _, _, root = self.recover(files, Busy, publish)
        self.assertIsInstance(error, BlockingIOError); root.assert_not_called()

    def test_prior_supervisor_proof_or_recovery_attempt_cannot_be_replaced(self):
        for name in ("started.json", "worker-release-cgroup.json", "exit.json", "exit.witness.json",
                self.scope["PROOF_FILE"], self.scope["RETAIN_FILE"], self.scope["_MANAGER_RECOVERY_INTENT"],
                self.scope["_MANAGER_RECOVERY_RESULT"]):
            files, _, Job, publish = self.recovery_fixture(); files[name] = b"retained original"
            with self.subTest(name=name):
                error, _, _, root = self.recover(files, Job, publish)
                self.assertIsInstance(error, ValueError); root.assert_not_called()

    def test_request_custody_and_startup_bindings_cannot_drift(self):
        for name, key, value in (("request.json", "launch_nonce", "f" * 32),
                (self.scope["CUSTODY_FILE"], "start_ticks", 12346),
                (self.scope["CUSTODY_FILE"], "boot_id", "22222222-2222-2222-2222-222222222222"),
                (self.scope["_MANAGER_STARTUP"], "query_sha256", "d" * 64)):
            files, _, Job, publish = self.recovery_fixture()
            data = self.scope["p"].decode(files[name]); data[key] = value; files[name] = self.scope["p"].canonical(data)
            with self.subTest(name=name, key=key):
                error, _, _, root = self.recover(files, Job, publish)
                self.assertIsInstance(error, ValueError); root.assert_not_called()

    def test_recovery_intent_write_failure_never_dispatches_root(self):
        files, _, Job, _ = self.recovery_fixture()
        def failed(job, name, raw): raise OSError(errno.ENOSPC, "original intent write failed")
        error, _, _, root = self.recover(files, Job, failed)
        self.assertIsInstance(error, OSError); root.assert_not_called()

    def test_lost_recovery_ack_keeps_one_intent_without_terminal_or_release(self):
        files, _, Job, publish = self.recovery_fixture()
        error, result, _, root = self.recover(files, Job, publish,
            root_error=subprocess.TimeoutExpired("root gateway", 10))
        self.assertIsInstance(error, subprocess.TimeoutExpired); self.assertIsNone(result)
        self.assertEqual(root.call_count, 1)
        self.assertIn(self.scope["_MANAGER_RECOVERY_INTENT"], files)
        self.assertNotIn(self.scope["_MANAGER_RECOVERY_RESULT"], files); self.assertNotIn(self.scope["PROOF_FILE"], files)

    def test_present_or_reused_keeper_pid_never_reaches_original_job_or_root(self):
        self.child.returncode = -9
        with mock.patch.object(self.scope["core"], "OriginalJob") as job, \
                mock.patch.object(self.manager, "recover_parent_start") as root:
            with self.assertRaises(ValueError):
                self.scope["_recover_unacknowledged_start"](self.request, 90.0, self.child, 12345, self.boot)
            job.assert_not_called(); root.assert_not_called()


    def retimed_fixture(self, frozen, launch_ns, expiry):
        self.owner["launch_deadline_monotonic_ns"] = frozen
        files, _, Job, publish = self.recovery_fixture()
        scope = self.scope
        custody = scope["p"].decode(files[scope["CUSTODY_FILE"]])
        custody["expires_monotonic_ns"] = expiry
        custody_raw = scope["p"].canonical(custody)
        startup = scope["_startup_identity"](self.request, files["request.json"], self.bindings,
            custody_raw, launch_ns, 4321, 12345, self.boot)
        saved = scope["p"].decode(files[scope["_MANAGER_STARTUP"]])
        saved.update(launch_deadline_monotonic_ns=launch_ns, keeper=startup)
        files[scope["CUSTODY_FILE"]] = custody_raw
        files[scope["_MANAGER_STARTUP"]] = scope["p"].canonical(saved)
        return files, startup, Job, publish

    def test_startup_identity_keeps_original_integer_at_lossy_seconds_boundary(self):
        for frozen in (2163796763213, 8388608000000001):
            failure = None
            try: _, startup, _, _ = self.retimed_fixture(frozen, frozen, frozen + 60 * 10**9)
            except Exception as error: failure = error
            self.assertIsNone(failure, "frozen startup integer was rejected: " + repr(failure))
            self.assertEqual(startup["custody_deadline_monotonic_ns"], frozen + 60 * 10**9)

    def test_recovery_intent_preserves_original_frozen_integer_deadline(self):
        frozen = 2163796763213
        self.clock[0] = frozen / 1e9 - 1
        files, _, Job, publish = self.retimed_fixture(
            frozen, int((frozen / 1e9) * 1e9), frozen + 60 * 10**9)
        error, result, _, root = self.recover(files, Job, publish, deadline=frozen / 1e9)
        self.assertIsNone(error)
        self.assertEqual(root.call_count, 1)
        intent = self.scope["p"].decode(files[self.scope["_MANAGER_RECOVERY_INTENT"]])
        self.assertEqual(intent["original_launch_deadline_monotonic_ns"], frozen)
        self.assertFalse(result["lease_release_authorized"])

    def test_earlier_custody_expiry_bounds_authority_and_every_later_read(self):
        files, _, Job, publish = self.retimed_fixture(110000000000, 100000000000, 105000000000)
        reads = []
        class Observed(Job):
            def read(job, name, maximum, missing=False):
                reads.append((name, job.deadline))
                return super().read(name, maximum, missing)
        self.manager.validate_request.reset_mock()
        error, _, _, root = self.recover(files, Observed, publish)
        self.assertIsNone(error)
        self.assertTrue(self.manager.validate_request.call_args_list)
        self.assertTrue(all(call.args[1] <= 105.0 for call in self.manager.validate_request.call_args_list),
            "authority capture ran outside the earlier original custody expiry")
        after_custody = False
        for name, deadline in reads:
            if after_custody: self.assertLessEqual(deadline, 105.0)
            if name == self.scope["CUSTODY_FILE"]: after_custody = True
        self.assertEqual(root.call_count, 1)
        files, _, Job, publish = self.retimed_fixture(110000000000, 100000000000, 105000000000)
        self.clock[0] = 106.0
        self.manager.validate_request.reset_mock()
        error, _, _, root = self.recover(files, Job, publish)
        self.assertIsInstance(error, ValueError)
        self.manager.validate_request.assert_not_called()
        root.assert_not_called()
