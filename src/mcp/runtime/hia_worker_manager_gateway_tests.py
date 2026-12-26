# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Installed-authority boundaries with exact adapter source and inert I/O."""
import copy
import errno
import json
import os
from pathlib import Path
import subprocess
import time
import unittest
from unittest import mock
import hia_worker_system_manager_tests as old


class InstalledManagerControls(unittest.TestCase):
    def setUp(self):
        old.ManagerSourceControls.setUp(self)
        del self.request["system_manager_owner"]
        m = self.manager
        self.request["manager_scope"] = m.INSTALLED_SCOPE
        self.request["hia_worker_terminal_sources"] = old.load_custody(owned_parent=True)["COMPILED_SOURCES"]
        self.directory = "/usr/local/libexec/hepta-worker-manager/u1001/" + "f" * 64
        self.contents = {self.directory + "/gateway": b"exact compiled gateway fixture", self.directory + "/policy.py": b"exact policy fixture",
            "/usr/bin/python3.12": b"python fixture", "/usr/bin/systemctl": b"systemctl fixture", "/usr/bin/systemd-run": b"systemd-run fixture"}
        def pin(path): return {"bytes": len(self.contents[path]), "sha256": m.sha(self.contents[path])}
        self.config = {"schema": "hepta.hia.worker-manager-installation.v1", "profile": m.INSTALLED_PROFILE,
            "installation_id": "f" * 64, "operator_uid": 1001, "operator_gid": 1002,
            "runtime_commit": "1" * 40, "runtime_tree": "2" * 40, "core_commit": "3" * 40,
            "gateway": pin(self.directory + "/gateway"), "policy": pin(self.directory + "/policy.py"),
            "executables": {name: {"path": path, **pin(path)} for name, path in (("python", "/usr/bin/python3.12"),
                ("systemctl", "/usr/bin/systemctl"), ("systemd_run", "/usr/bin/systemd-run"))},
            "limits": {"active_jobs": 3, "cpu_quota_percent": 100, "memory_max_bytes": 256 << 20, "minimum_nice": 0},
            "state_root": "/var/lib/hepta-worker-manager-gateway"}
        raw = m.canonical(self.config)
        self.installation = {"path": self.directory + "/INSTALLATION.json", "sha256": m.sha(raw)}
        self.contents[self.installation["path"]] = raw
        manifest = m.canonical({"profile": m.INSTALLED_PROFILE, "manager_installation": self.installation})
        self.request["hia_worker_terminal"]["terminal"] = {"selection": {"profile": m.INSTALLED_PROFILE,
            "manifest": "/srv/terminal/manifest.json", "manifest_sha256": m.sha(manifest)}, "manifest_json": manifest.decode()}
        self.sudo = {"path": "/usr/bin/sudo", "device": 1, "inode": 2, "uid": 0, "gid": 0,
            "mode": 0o4755, "bytes": 17, "sha256": "c" * 64, "mtime_ns": 3, "ctime_ns": 4}
        for patcher in (mock.patch.object(m, "sudo_identity", return_value=self.sudo),
            mock.patch.object(m, "installed_file", side_effect=self.capture)):
            patcher.start(); self.addCleanup(patcher.stop)
        self.fresh = m.installed_file
        m.freeze_request(self.request, self.deadline)

    def capture(self, path, deadline, *, mode=None, maximum=32 << 20):
        if path not in self.contents: raise FileNotFoundError(errno.ENOENT, "original installed authority missing", path)
        raw = self.contents[path]
        return raw, {"path": path, "device": 1, "inode": 3, "uid": 0, "gid": 0,
            "mode": mode or 0o755, "bytes": len(raw), "sha256": self.manager.sha(raw), "mtime_ns": 5, "ctime_ns": 6}

    def returned(self, argv, **kwargs):
        raw = kwargs["input"]; request = json.loads(raw)
        self.assertEqual(argv, ["/usr/bin/sudo", "-n", "-u", "root", "-g", "root", "--", self.directory + "/gateway"])
        response = {"schema": "hepta.hia.worker-manager-gateway-result.v1", "status": "RETURNED",
            "request_sha256": self.manager.sha(raw), "installation_sha256": self.installation["sha256"],
            "operation": request["operation"], "sequence": 1, "root_owner_sha256": "d" * 64,
            "result": {"returncode": 0, "stdout_hex": "", "stderr_hex": ""}, "worker_execution_qualified": False,
            "lease_release_authorized": False, "full_hia_business_worker_qualified": False}
        return subprocess.CompletedProcess(argv, 0, self.manager.canonical(response), b"")

    def control(self):
        return self.manager.control("start", self.request["system_manager_owner"]["parent_unit"],
            self.deadline, request=self.request)

    def test_explicit_frozen_installation_has_complete_source_and_member_identities(self):
        owner = self.manager.validate_request(self.request, self.deadline)
        authority = owner["authority"]
        self.assertEqual(authority["schema"], "hepta.hia.worker-installed-manager-authority.v1")
        self.assertEqual(authority["installation"]["sha256"], self.installation["sha256"])
        self.assertEqual(set(authority["members"]), {"gateway", "policy", "python", "systemctl", "systemd_run"})
        self.assertEqual(authority["manager_source_sha256"], self.manager.SOURCE_SHA256)

    def test_fixed_zero_argument_gateway_receives_original_bound_stdin(self):
        before = self.fresh.call_count
        with mock.patch.object(self.manager.subprocess, "run", side_effect=self.returned) as run:
            self.control()
        self.assertEqual(run.call_count, 1)
        request = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(request["operation"], "parent-start")
        self.assertEqual(request["payload"], {})
        self.assertEqual(request["bindings"]["subject_sha256"], self.request["hia_worker_release"]["subject_sha256"])
        self.assertEqual(request["bindings"]["uid"], 1001)
        self.assertEqual(request["bindings"]["gid"], 1002)
        self.assertGreaterEqual(self.fresh.call_count - before, 12)

    def test_launch_preserves_original_deadlines_resources_and_full_runner(self):
        with mock.patch.object(self.manager.subprocess, "run", side_effect=self.returned) as run:
            self.manager.launch(self.request, "original supervisor bytes", "original binding", "/usr/bin/python3.12")
        body = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(body["operation"], "worker-launch")
        self.assertEqual(body["payload"]["runner"], "original supervisor bytes")
        self.assertEqual(body["payload"]["binding"], "original binding")
        self.assertEqual(body["payload"]["timeout_seconds"], 30)
        self.assertEqual(body["payload"]["custody_seconds"], 90)
        self.assertEqual(body["payload"]["cpu_quota_percent"], 37)
        self.assertEqual(body["payload"]["memory_max_bytes"], 16 << 20)
        self.assertEqual(body["deadline_monotonic_ns"], self.request["system_manager_owner"]["launch_deadline_monotonic_ns"])

    def test_readonly_show_keeps_unprivileged_system_bus_and_fresh_authority(self):
        m = self.manager; before = self.fresh.call_count
        fields = m.STATUS_PROPERTIES
        output = "".join(key + "=fixture\n" for key in fields).encode()
        with mock.patch.object(m.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, output, b"")) as run:
            m.show(self.request["unit"] + ".service", fields, self.deadline, request=self.request)
        self.assertEqual(run.call_args.args[0][0], "/usr/bin/systemctl")
        self.assertNotIn("/usr/bin/sudo", run.call_args.args[0])
        self.assertGreater(self.fresh.call_count, before)

    def test_same_metadata_changed_actual_bytes_refuse_before_dispatch(self):
        for path in tuple(self.contents):
            saved = self.contents[path]; self.contents[path] = saved + b"changed"
            with self.subTest(path=path), mock.patch.object(self.manager.subprocess, "run") as run:
                with self.assertRaises(ValueError): self.control()
                run.assert_not_called()
            self.contents[path] = saved

    def test_readonly_show_refuses_authority_change_during_actual_observation(self):
        m = self.manager
        def observed(argv, **kwargs):
            self.contents[self.installation["path"]] += b"changed during read-only observation"
            output = "".join(key + "=fixture\n" for key in m.STATUS_PROPERTIES).encode()
            return subprocess.CompletedProcess(argv, 0, output, b"")
        with mock.patch.object(m.subprocess, "run", side_effect=observed) as run:
            with self.assertRaises(ValueError) as caught:
                m.show(self.request["unit"] + ".service", m.STATUS_PROPERTIES, self.deadline, request=self.request)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(caught.exception.manager_command["returncode"], 0)
        self.assertEqual(caught.exception.manager_command["installed_authority_after"], "refused")

    def test_post_return_missing_authority_keeps_original_transport_not_spawn_failed(self):
        def returned(argv, **kwargs):
            result = self.returned(argv, **kwargs)
            del self.contents[self.installation["path"]]
            return result
        with mock.patch.object(self.manager.subprocess, "run", side_effect=returned) as run:
            with self.assertRaises(FileNotFoundError) as caught: self.control()
        self.assertEqual(run.call_count, 1)
        self.assertEqual(caught.exception.manager_command["state"], "refused")
        self.assertEqual(caught.exception.manager_command["gateway_transport"]["returncode"], 0)

    def test_changed_source_or_sudo_authority_refuses(self):
        self.request["hia_worker_terminal_sources"]["manager"] += "\n"
        with mock.patch.object(self.manager.subprocess, "run") as run, self.assertRaises(ValueError): self.control()
        run.assert_not_called()

    def test_revocation_after_dispatch_never_returns_success(self):
        def returned(argv, **kwargs):
            result = self.returned(argv, **kwargs)
            self.contents[self.installation["path"]] += b"changed after dispatch"
            return result
        with mock.patch.object(self.manager.subprocess, "run", side_effect=returned) as run:
            with self.assertRaises(ValueError) as caught: self.control()
        self.assertEqual(run.call_count, 1)
        self.assertEqual(caught.exception.manager_command["gateway_transport"]["returncode"], 0)
        self.assertEqual(caught.exception.manager_command["state"], "refused")

    def test_unknown_gateway_result_is_retained_without_retry_or_fallback(self):
        with mock.patch.object(self.manager.subprocess, "run", side_effect=subprocess.TimeoutExpired("gateway", 10, output=b"partial")) as run:
            with self.assertRaises(subprocess.TimeoutExpired) as caught: self.control()
        self.assertEqual(run.call_count, 1)
        self.assertEqual(caught.exception.manager_command["state"], "timed_out")
        self.assertEqual(caught.exception.manager_command["gateway_transport"]["stdout"]["retained_hex"], b"partial".hex())

    def test_unknown_or_foreign_reply_is_not_execution_or_release_authority(self):
        for field, value in (("request_sha256", "e" * 64), ("operation", "worker-launch"),
            ("installation_sha256", "e" * 64), ("worker_execution_qualified", True), ("lease_release_authorized", True)):
            def returned(argv, **kwargs):
                result = self.returned(argv, **kwargs); reply = json.loads(result.stdout)
                reply[field] = value; result.stdout = self.manager.canonical(reply); return result
            with self.subTest(field=field), mock.patch.object(self.manager.subprocess, "run", side_effect=returned) as run:
                with self.assertRaises(ValueError): self.control()
                self.assertEqual(run.call_count, 1)

    def test_foreign_target_or_property_never_reaches_installed_gateway(self):
        m = self.manager
        for argv in (["/usr/bin/systemctl", "--system", "--no-ask-password", "stop", "foreign.service"],
            ["/usr/bin/systemctl", "--system", "--no-ask-password", "start", "system.slice"],
            ["/usr/bin/systemctl", "--system", "--no-ask-password", "set-property", "system.slice", "User=root"]):
            with self.subTest(argv=argv), mock.patch.object(m.subprocess, "run") as run:
                with self.assertRaises(ValueError): m.command(argv, self.deadline, request=self.request)
                run.assert_not_called()

    def test_installed_resource_caps_and_interpreter_cannot_be_changed(self):
        for key, value in (("cpu_quota_percent", 101), ("memory_max_bytes", 257 << 20), ("nice", -1)):
            changed = copy.deepcopy(self.request); changed[key] = value
            with self.subTest(key=key), mock.patch.object(self.manager.subprocess, "run") as run:
                with self.assertRaises(ValueError): self.manager.launch(changed, "pass", "{}", "/usr/bin/python3.12")
                run.assert_not_called()
        with mock.patch.object(self.manager.subprocess, "run") as run, self.assertRaises(ValueError):
            self.manager.launch(self.request, "pass", "{}", "/other/python")
        run.assert_not_called()

    def test_profile_scope_and_installed_capture_cannot_be_crossed(self):
        for profile in (self.manager.PROFILE, self.manager.SUDO_PROFILE, "same-boot-native-terminal-development-v2"):
            changed = copy.deepcopy(self.request)
            changed["hia_worker_terminal"]["terminal"]["selection"]["profile"] = profile
            with self.subTest(profile=profile), self.assertRaises(ValueError): self.manager.validate_request(changed)


    def test_frozen_launch_nanoseconds_survive_lossy_seconds_round_trip(self):
        m = self.manager
        changed = copy.deepcopy(self.request)
        del changed["system_manager_owner"]
        with mock.patch.object(m.time, "monotonic", return_value=2153.0):
            m.freeze_request(changed, 2163.7967632130003)
            frozen = changed["system_manager_owner"]["launch_deadline_monotonic_ns"]
            self.assertEqual(frozen, 2163796763213)
            self.assertEqual(int((frozen / 1e9) * 1e9), frozen - 1)
            before = m.canonical(changed)
            argv = m.launch_command(changed, "original supervisor bytes", "original binding", "/usr/bin/python3.12")
            direct = m.installed_gateway_request(argv, changed, changed["system_manager_owner"], 2163.7967632130003)
            self.assertEqual(direct["deadline_monotonic_ns"], frozen)
            with mock.patch.object(m.subprocess, "run", side_effect=self.returned) as run:
                result = m.launch(changed, "original supervisor bytes", "original binding", "/usr/bin/python3.12")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(json.loads(run.call_args.kwargs["input"])["deadline_monotonic_ns"], frozen)
        self.assertEqual(result.manager_command["deadline_monotonic_ns"], frozen)
        self.assertEqual(m.canonical(changed), before)

    def test_valid_integer_launch_deadline_is_not_rounded_up(self):
        m = self.manager
        changed = copy.deepcopy(self.request)
        frozen = 8388608000000001
        changed["system_manager_owner"]["launch_deadline_monotonic_ns"] = frozen
        self.assertEqual(int((frozen / 1e9) * 1e9), frozen + 1)
        with mock.patch.object(m.time, "monotonic", return_value=8388598.0):
            m.validate_request(changed)
            before = m.canonical(changed)
            with mock.patch.object(m.subprocess, "run", side_effect=self.returned) as run:
                result = m.launch(changed, "original supervisor bytes", "original binding", "/usr/bin/python3.12")
        self.assertEqual(run.call_count, 1)
        self.assertEqual(json.loads(run.call_args.kwargs["input"])["deadline_monotonic_ns"], frozen)
        self.assertEqual(result.manager_command["deadline_monotonic_ns"], frozen)
        self.assertEqual(m.canonical(changed), before)

    def test_installed_launch_refuses_an_independently_changed_deadline(self):
        m = self.manager
        original = self.request["system_manager_owner"]["launch_deadline_monotonic_ns"] / 1e9
        argv = m.launch_command(self.request, "original supervisor bytes", "original binding", "/usr/bin/python3.12")
        for delta in (-0.25, 0.25):
            with self.subTest(delta=delta), mock.patch.object(m.subprocess, "run", side_effect=self.returned) as run:
                with self.assertRaisesRegex(ValueError, "frozen launch deadline"):
                    m.command(argv, original + delta, request=self.request)
                run.assert_not_called()

    def test_installed_lifecycle_retains_its_own_earlier_and_later_deadlines(self):
        m = self.manager
        owner = self.request["system_manager_owner"]
        original = owner["launch_deadline_monotonic_ns"] / 1e9
        for action, unit, operation in (("start", owner["parent_unit"], "parent-start"),
            ("stop", owner["parent_unit"], "parent-stop"),
            ("stop", self.request["unit"] + ".service", "worker-stop")):
            for delta in (-1.0, 1.0):
                deadline = original + delta
                with self.subTest(operation=operation, delta=delta), mock.patch.object(
                    m.subprocess, "run", side_effect=self.returned) as run:
                    result = m.control(action, unit, deadline, request=self.request)
                body = json.loads(run.call_args.kwargs["input"])
                self.assertEqual(body["operation"], operation)
                self.assertEqual(body["deadline_monotonic_ns"], int(deadline * 1e9))
                self.assertNotEqual(body["deadline_monotonic_ns"], owner["launch_deadline_monotonic_ns"])
                self.assertIsNone(result)




class InstalledStartupControls(unittest.TestCase):
    setUp = InstalledManagerControls.setUp
    capture = InstalledManagerControls.capture
    returned = InstalledManagerControls.returned

    def startup(self):
        return {"pid": 4321, "start_ticks": 12345, "boot_id": "11111111-1111-1111-1111-111111111111",
            "custody_deadline_monotonic_ns": int(self.deadline * 1e9) + 60 * 10**9,
            "request_sha256": "b" * 64, "custody_sha256": "c" * 64}

    def argv(self, action="start"):
        return ["/usr/bin/systemctl", "--system", "--no-ask-password", action,
            self.request["system_manager_owner"]["parent_unit"]]

    def test_startup_payload_preserves_original_wire_deadline_and_command(self):
        with mock.patch.object(self.manager.subprocess, "run", side_effect=self.returned) as run:
            result = self.manager.installed_command(self.argv(), self.deadline, text=True,
                request=self.request, startup=self.startup())
        envelope = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(envelope["payload"], {"keeper": self.startup()})
        self.assertEqual(envelope["deadline_monotonic_ns"], int(self.deadline * 1e9))
        self.assertEqual(result.manager_command["deadline_monotonic_ns"], envelope["deadline_monotonic_ns"])
        self.assertEqual(run.call_count, 1)

    def test_startup_cannot_select_another_operation_or_expand_custody(self):
        for change in ("scope", "command", "tail", "pid", "birth", "unknown", "recovery"):
            startup, argv, recovery = self.startup(), self.argv(), False
            request = copy.deepcopy(self.request)
            if change == "scope": request["manager_scope"] = self.manager.SCOPE
            if change == "command": argv[3] = "stop"
            if change == "tail": startup["custody_deadline_monotonic_ns"] += 1
            if change == "pid": startup["pid"] = True
            if change == "birth": startup["start_ticks"] = 0
            if change == "unknown": startup["extra"] = 1
            if change == "recovery": startup, recovery = None, True
            with self.subTest(change=change), mock.patch.object(self.manager.subprocess, "run") as run:
                with self.assertRaises(ValueError):
                    self.manager.installed_command(argv, self.deadline, text=False,
                        request=request, startup=startup, recovery=recovery)
                run.assert_not_called()

    def proof_reply(self, argv, **kwargs):
        envelope = json.loads(kwargs["input"])
        response = json.loads(self.returned(argv, **kwargs).stdout)
        proof = {"schema": "hepta.hia.worker-startup-recovery.v1", "state": "not_created",
            "bindings": envelope["bindings"], "keeper": envelope["payload"]["startup_recovery"],
            "parent_created": False, "startup_acknowledged": False,
            "workload_launch_acknowledged": False, "lease_release_authorized": False}
        response["result"]["stdout_hex"] = self.manager.canonical(proof).hex()
        return subprocess.CompletedProcess(argv, 0, self.manager.canonical(response), b"")

    def test_bound_recovery_keeps_original_parent_and_no_launch_authority(self):
        with mock.patch.object(self.manager.subprocess, "run", side_effect=self.proof_reply) as run:
            result = self.manager.recover_parent_start(self.request, self.startup(), self.deadline)
        envelope = json.loads(run.call_args.kwargs["input"])
        self.assertEqual(envelope["operation"], "parent-stop")
        self.assertEqual(envelope["payload"], {"startup_recovery": self.startup()})
        self.assertEqual(run.call_count, 1)
        self.assertFalse(result["proof"]["lease_release_authorized"])
        self.assertFalse(result["proof"]["workload_launch_acknowledged"])

    def test_wrong_recovery_identity_or_authority_is_refused_after_one_result(self):
        for change in ("keeper", "bindings", "schema", "authority", "state", "extra"):
            def altered(argv, **kwargs):
                done = self.proof_reply(argv, **kwargs)
                reply = json.loads(done.stdout)
                proof = json.loads(bytes.fromhex(reply["result"]["stdout_hex"]))
                if change == "keeper": proof["keeper"]["start_ticks"] += 1
                if change == "bindings": proof["bindings"]["launch_nonce"] = "f" * 32
                if change == "schema": proof["schema"] = "other"
                if change == "authority": proof["lease_release_authorized"] = True
                if change == "state": proof["state"] = "unknown"
                if change == "extra": proof["extra"] = 1
                reply["result"]["stdout_hex"] = self.manager.canonical(proof).hex()
                return subprocess.CompletedProcess(argv, 0, self.manager.canonical(reply), b"")
            with self.subTest(change=change), mock.patch.object(self.manager.subprocess, "run", side_effect=altered) as run:
                with self.assertRaises(ValueError):
                    self.manager.recover_parent_start(self.request, self.startup(), self.deadline)
                self.assertEqual(run.call_count, 1)

    def test_recovery_transport_timeout_keeps_partial_bytes_and_no_retry(self):
        failure = subprocess.TimeoutExpired("sudo", 1, output=b"partial ACK", stderr=b"still unknown")
        with mock.patch.object(self.manager.subprocess, "run", side_effect=failure) as run:
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                self.manager.recover_parent_start(self.request, self.startup(), self.deadline)
        self.assertIs(caught.exception, failure)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(failure.manager_command["state"], "timed_out")


    def test_startup_same_frozen_nanosecond_deadline_is_exact(self):
        for frozen in (2163796763213, 8388608000000001):
            self.request["system_manager_owner"]["launch_deadline_monotonic_ns"] = frozen
            self.deadline = frozen / 1e9
            startup = self.startup()
            startup["custody_deadline_monotonic_ns"] = frozen + 60 * 10**9
            failure = None
            with mock.patch.object(self.manager.time, "monotonic", return_value=self.deadline - 1), \
                    mock.patch.object(self.manager.subprocess, "run", side_effect=self.returned) as run:
                try:
                    self.manager.installed_command(self.argv(), self.deadline, text=False,
                        request=self.request, startup=startup)
                except Exception as error: failure = error
            self.assertIsNone(failure, "same frozen startup point changed: " + repr(failure))
            body = json.loads(run.call_args.kwargs["input"])
            self.assertEqual(body["deadline_monotonic_ns"], frozen)

if __name__ == "__main__": unittest.main()
