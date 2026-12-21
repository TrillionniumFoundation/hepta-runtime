# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline refusal tests only: no systemd calls, native exec, or host policy writes."""
import contextlib
import errno
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import types
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location("system_manager_component", Path(__file__).with_name("diagnose.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def fixtures():
    original = {"namespaces": {"user": "user:[1]", "mnt": "mnt:[2]", "net": "net:[3]",
                                "pid": "pid:[4]", "cgroup": "cgroup:[5]"}}
    record = {"pid": 31, "status": {"Uid": "1001 1001 1001 1001", "Gid": "1001 1001 1001 1001",
        "Groups": "1001 65534", "NoNewPrivs": "1", "Seccomp": "2", "CapEff": "0", "CapPrm": "0",
        "CapInh": "0", "CapBnd": "0", "CapAmb": "0"},
        "namespaces": {**original["namespaces"], "user": "user:[11]", "mnt": "mnt:[12]", "net": "net:[13]"},
        "uid_map": "0 0 1\n1001 1001 1\n", "gid_map": "0 0 1\n1001 1001 1\n",
        "apparmor_label": "unconfined", "cgroup_path": "/system.slice/test.service"}
    boundary = {"filesystem": "cgroup2", "mount_options": ["ro", "nosuid", "nodev", "noexec"],
                "statvfs_flags": os.ST_RDONLY, "write_open_errno": errno.EROFS,
                "events": {"populated": "1"}}
    config = {"uid": 1001, "gid": 1001, "unit": "test.service", "description": "owned fixture"}
    supervisor = {"pid": 31, "context": record, "invocation_id": "a" * 32}
    props = dict.fromkeys(probe.UNIT_PROPERTIES, "")
    props.update(Description=config["description"], LoadState="loaded", ActiveState="active", SubState="exited",
        Result="success", MainPID="0", ExecMainPID="31", ExecMainCode="1", ExecMainStatus="0", User="1001",
        Group="1001", PrivateUsers="yes", ProtectControlGroups="yes", NoNewPrivileges="yes", Delegate="no",
        KillMode="control-group", TimeoutStopUSec="10s", RemainAfterExit="yes", Restart="no", PrivateNetwork="yes",
        RuntimeMaxUSec="20s", ControlGroup=record["cgroup_path"], InvocationID=supervisor["invocation_id"],
        RestrictAddressFamilies="AF_UNIX AF_NETLINK")
    return original, record, boundary, config, supervisor, props


class ComponentSourceTests(unittest.TestCase):
    def test_fixture_exact_bytes_and_nonexecuting_structure(self):
        raw = probe.native_fixture()
        self.assertEqual(len(raw), 464)
        self.assertEqual(probe.sha(raw), "d5760f875a60bfa4b2578885433dfd6a23248736d86dc4fa022339a98f2d99b6")
        self.assertEqual(raw[:8], b"\x7fELF\x02\x01\x01\x00")
        self.assertEqual(struct.unpack_from("<H", raw, 18)[0], 62)
        self.assertEqual(struct.unpack_from("<II", raw, 64), (1, 5))
        self.assertEqual(struct.unpack_from("<II", raw, 120), (0x6474E551, 6))
        self.assertIn(probe.ACK, raw)

    def test_native_frame_binds_actual_birth_and_primary_owner(self):
        frame = probe.FRAME + struct.pack("<6Q", 41, 31, 1001, 1001, 1001, 1001)
        self.assertEqual(probe.frame_values(frame, 41, 31, 1001, 1001)["pid"], 41)
        for raw in (frame[:-1], frame + b"x", b"different" + frame[9:]):
            with self.subTest(raw=raw), self.assertRaises(probe.Refusal):
                probe.frame_values(raw, 41, 31, 1001, 1001)
        for args in ((42, 31, 1001, 1001), (41, 32, 1001, 1001), (41, 31, 1002, 1001)):
            with self.subTest(args=args), self.assertRaises(probe.Refusal):
                probe.frame_values(frame, *args)

    def test_actual_context_and_readonly_boundary_accept_positive_fixture(self):
        original, record, boundary, _, _, _ = fixtures()
        probe.verify_context(record, original, 1001, 1001, "test.service")
        probe.verify_boundary(boundary)

    def test_loaded_property_cannot_substitute_for_actual_readonly_mount(self):
        _, _, boundary, config, supervisor, props = fixtures()
        probe.verify_unit(props, config, supervisor)
        boundary["mount_options"] = ["rw"]
        boundary["statvfs_flags"] = 0
        with self.assertRaisesRegex(probe.Refusal, "actual cgroup mount"):
            probe.verify_boundary(boundary)

    def test_each_actual_boundary_field_is_required(self):
        for name, value in (("filesystem", "tmpfs"), ("statvfs_flags", 0),
                            ("mount_options", ["rw"]), ("write_open_errno", None),
                            ("events", {"populated": "0"})):
            boundary = fixtures()[2]
            boundary[name] = value
            with self.subTest(name=name), self.assertRaises(probe.Refusal):
                probe.verify_boundary(boundary)

    def test_unchanged_namespace_is_refused(self):
        for name in ("user", "mnt", "net"):
            original, record, *_ = fixtures()
            record["namespaces"][name] = original["namespaces"][name]
            with self.subTest(name=name), self.assertRaises(probe.Refusal):
                probe.verify_context(record, original, 1001, 1001, "test.service")

    def test_owner_capabilities_and_nnp_drift_are_refused(self):
        for name, value in (("Uid", "0 0 0 0"), ("Gid", "0 0 0 0"), ("NoNewPrivs", "0"),
                            ("Seccomp", "0"), ("CapEff", "1"), ("CapBnd", "1"), ("CapAmb", "1")):
            original, record, *_ = fixtures()
            record["status"][name] = value
            with self.subTest(name=name), self.assertRaises(probe.Refusal):
                probe.verify_context(record, original, 1001, 1001, "test.service")

    def test_identity_mapping_and_cgroup_scope_drift_are_refused(self):
        for name, value in (("uid_map", "0 0 4294967295\n"), ("gid_map", "1001 1001 1\n"),
                            ("cgroup_path", "/system.slice/other.service"), ("apparmor_label", "")):
            original, record, *_ = fixtures()
            record[name] = value
            with self.subTest(name=name), self.assertRaises(probe.Refusal):
                probe.verify_context(record, original, 1001, 1001, "test.service")

    def test_unit_builder_keeps_fixed_owner_and_original_boundaries(self):
        config = fixtures()[3]
        args = probe.unit_command(config, Path("/runtime"), Path("/output"))
        self.assertEqual(args[:5], ["/usr/bin/sudo", "-n", "/usr/bin/systemd-run", "--system", "--quiet"])
        for item in ("User=1001", "Group=1001", "PrivateUsers=yes", "ProtectControlGroups=yes",
                     "NoNewPrivileges=yes", "Delegate=no", "KillMode=control-group", "Restart=no",
                     "RemainAfterExit=yes", "PrivateNetwork=yes", "CapabilityBoundingSet=", "AmbientCapabilities="):
            self.assertIn(item, args)
        self.assertNotIn("--user", args)
        self.assertNotIn("DynamicUser=yes", args)
        self.assertEqual(args[-3:], ["supervisor", "--config", "/output/CONFIG.json"])

    def test_unit_builder_refuses_root_or_noninteger_owner(self):
        for name, value in (("uid", 0), ("gid", 0), ("uid", True), ("gid", "1001")):
            config = fixtures()[3]
            config[name] = value
            with self.subTest(name=name), self.assertRaises(probe.Refusal):
                probe.unit_command(config, Path("/runtime"), Path("/output"))

    def test_observer_binds_same_manager_invocation_and_terminal(self):
        _, _, _, config, supervisor, props = fixtures()
        probe.verify_unit(props, config, supervisor)
        for name, value in (("InvocationID", "b" * 32), ("ExecMainPID", "32"), ("User", "0"),
                            ("PrivateUsers", "no"), ("ProtectControlGroups", "no"), ("MainPID", "31"),
                            ("SubState", "running"), ("Result", "timeout"), ("ExecMainStatus", "37"),
                            ("RestrictAddressFamilies", "AF_UNIX AF_INET")):
            changed = dict(props, **{name: value})
            with self.subTest(name=name), self.assertRaises(probe.Refusal):
                probe.verify_unit(changed, config, supervisor)

    def test_complete_properties_refuse_duplicates_and_omissions(self):
        props = fixtures()[5]
        raw = "".join(key + "=" + value + "\n" for key, value in props.items()).encode()
        self.assertEqual(probe.parse_show(raw), props)
        for changed in (raw + b"User=1001\n", raw.replace(b"User=1001\n", b""), b"LoadState=loaded\n"):
            with self.subTest(changed=changed), self.assertRaises(probe.Refusal):
                probe.parse_show(changed, allow_absent=True)
        self.assertEqual(probe.parse_show(b"LoadState=not-found\n", allow_absent=True),
                         {"LoadState": "not-found"})
        with self.assertRaises(probe.Refusal):
            probe.parse_show(b"LoadState=not-found\n")

    def test_cleanup_requires_a_previously_bound_invocation(self):
        _, _, _, config, _, props = fixtures()
        with self.assertRaisesRegex(probe.Refusal, "without an original bound"):
            probe.bind_invocation(props, config)
        original = probe.bind_invocation(props, config, allow_initial=True)
        self.assertEqual(original, "a" * 32)
        self.assertEqual(probe.bind_invocation(props, config, original), original)
        with self.assertRaisesRegex(probe.Refusal, "invocation changed"):
            probe.bind_invocation(dict(props, InvocationID="b" * 32), config, original)

    def test_driver_invocation_sequences_keep_A_and_never_adopt_B(self):
        original, _, _, _, _, props = fixtures()
        token = "c" * 32
        unit = "hia-system-manager-component-" + token + ".service"
        first = dict(props, Description="Hepta component experiment " + token,
                     SubState="running", MainPID="31", ControlGroup="/system.slice/" + unit)
        replacement = dict(first, InvocationID="b" * 32)
        policy = {"apparmor_enabled": "Y", "restrict_unprivileged_userns": "1"}
        exited = dict(first, SubState="exited", MainPID="0")
        scenarios = (
            ("poll", [first, replacement, replacement], ["launch", "unit-journal", "kernel-journal"]),
            ("after-stop", [exited, exited, replacement],
             ["launch", "stop-owned-unit", "unit-journal", "kernel-journal"]),
        )
        for name, sequence, commands in scenarios:
            with self.subTest(name=name), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                runtime = root / "runtime"
                runtime.mkdir()
                output = root / "output"
                with mock.patch.dict(os.environ, {"RUNNER_TEMP": str(root), "ImageOS": "ubuntu24"}), \
                        mock.patch.object(probe, "hosted_admission"), \
                        mock.patch.object(probe, "bind_sources", return_value={"fixture": "unchanged"}), \
                        mock.patch.object(probe, "host_policy", return_value=policy), \
                        mock.patch.object(probe, "context", return_value=original), \
                        mock.patch.object(probe.os, "getuid", return_value=1001), \
                        mock.patch.object(probe.os, "getgid", return_value=1001), \
                        mock.patch.object(probe.uuid, "uuid4", return_value=types.SimpleNamespace(hex=token)), \
                        mock.patch.object(probe.time, "sleep"), \
                        mock.patch.object(probe, "show", side_effect=[{"LoadState": "not-found"}, *sequence]) as observe, \
                        mock.patch.object(probe, "command", return_value=({"exit": 0, "timed_out": False}, b"")) as execute, \
                        contextlib.redirect_stdout(io.StringIO()):
                    result = probe.driver(runtime, "d" * 40, output)
                report = json.loads((output / "REPORT.json").read_text())
                self.assertEqual(result, 1)
                self.assertEqual(report["status"], "FAILED")
                self.assertEqual(report["bound_invocation_id"], "a" * 32)
                if name == "poll":
                    self.assertIn("invocation changed", report["error"]["message"])
                self.assertTrue(any("invocation changed" in error for error in report["cleanup_errors"]))
                self.assertNotIn("original_unit_cleanup_complete", report)
                self.assertEqual(observe.call_count, 4)
                self.assertEqual([call.args[3] for call in execute.call_args_list], commands)
                self.assertTrue(all("reset-failed" not in call.args[0] for call in execute.call_args_list))

    def test_cgroup_membership_is_unique_and_canonical(self):
        self.assertEqual(probe.cgroup_path("0::/system.slice/test.service\n"), "/system.slice/test.service")
        for raw in ("0::/\n", "0::/a/../b\n", "0::/a//b\n", "0::/a\n0::/b\n", "1:name:/a\n"):
            with self.subTest(raw=raw), self.assertRaises(probe.Refusal):
                probe.cgroup_path(raw)

    def test_all_qualification_and_policy_change_flags_stay_false(self):
        self.assertGreaterEqual(len(probe.flags()), 9)
        self.assertTrue(all(value is False for value in probe.flags().values()))
        self.assertIn("original_user_manager_route_qualified", probe.flags())
        self.assertIn("original_owner_protocol_exercised", probe.flags())

    def test_nonhosted_invocation_refuses_before_any_subprocess(self):
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(probe.subprocess, "Popen") as spawn:
            with self.assertRaises(probe.Refusal):
                probe.hosted_admission()
            with self.assertRaises(probe.Refusal):
                probe.supervisor(Path("/must-not-be-read/config.json"))
        spawn.assert_not_called()

    def test_pinned_sealer_refuses_changed_bytes_before_import(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / probe.ENTRY
            path.parent.mkdir(parents=True)
            path.write_text("raise RuntimeError('must never execute')\n")
            with self.assertRaisesRegex(probe.Refusal, "helper bytes changed"):
                probe.load_entry(root)

    def test_command_timeout_kills_reaps_and_keeps_both_complete_streams(self):
        process = mock.Mock(pid=71, returncode=-9)
        process.poll.return_value = None
        process.communicate.side_effect = [subprocess.TimeoutExpired(["fixture"], 1, output=b"part", stderr=b"err"),
                                           (b"part-full", b"err-full")]
        report = {}
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(probe.subprocess, "Popen", return_value=process), \
                mock.patch.object(probe.os, "killpg") as kill:
            root = Path(directory)
            with self.assertRaisesRegex(probe.Refusal, "timed out"):
                probe.command(["fixture"], root, report, "timeout", timeout=1)
            self.assertEqual((root / "timeout.stdout.bin").read_bytes(), b"part-full")
            self.assertEqual((root / "timeout.stderr.bin").read_bytes(), b"err-full")
        kill.assert_called_once_with(71, probe.signal.SIGKILL)
        self.assertTrue(report["commands"][0]["timed_out"])
        self.assertTrue(report["commands"][0]["stdout"]["complete"])

    def test_command_kill_failure_does_not_skip_reap_or_erase_original_error(self):
        process = mock.Mock(pid=71, returncode=-9)
        process.poll.return_value = None
        process.communicate.side_effect = [subprocess.TimeoutExpired(["fixture"], 1), (b"out", b"err")]
        report = {}
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(probe.subprocess, "Popen", return_value=process), \
                mock.patch.object(probe.os, "killpg", side_effect=PermissionError("fixture cleanup refusal")):
            with self.assertRaises(probe.Refusal):
                probe.command(["fixture"], Path(directory), report, "cleanup-failed", timeout=1)
        self.assertEqual(process.communicate.call_count, 2)
        row = report["commands"][0]
        self.assertEqual(row["error"]["type"], "TimeoutExpired")
        self.assertEqual(len(row["cleanup_errors"]), 1)
        self.assertEqual(row["stdout"]["bytes"], 3)

    def test_command_drain_timeout_retains_partial_without_claiming_complete(self):
        process = mock.Mock(pid=71, returncode=None)
        process.poll.return_value = None
        process.communicate.side_effect = [subprocess.TimeoutExpired(["fixture"], 1),
            subprocess.TimeoutExpired(["fixture"], 2, output=b"partial-output", stderr=b"partial-error")]
        report = {}
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(probe.subprocess, "Popen", return_value=process), \
                mock.patch.object(probe.os, "killpg"):
            root = Path(directory)
            with self.assertRaises(probe.Refusal):
                probe.command(["fixture"], root, report, "incomplete", timeout=1)
            self.assertEqual((root / "incomplete.stdout.bin").read_bytes(), b"partial-output")
            self.assertEqual((root / "incomplete.stderr.bin").read_bytes(), b"partial-error")
        self.assertFalse(report["commands"][0]["stdout"]["complete"])
        self.assertFalse(report["commands"][0]["stderr"]["complete"])

    def test_overlarge_output_is_retained_and_refused(self):
        process = mock.Mock(returncode=0)
        process.communicate.return_value = (b"not-truncated", b"stderr")
        report = {}
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(probe.subprocess, "Popen", return_value=process), \
                mock.patch.object(probe, "MAX_LOG", 4):
            root = Path(directory)
            with self.assertRaisesRegex(probe.Refusal, "exceeds bound"):
                probe.command(["fixture"], root, report, "oversize")
            self.assertEqual((root / "oversize.stdout.bin").read_bytes(), b"not-truncated")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ComponentSourceTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.testsRun == 22 and result.wasSuccessful()
                     and not result.skipped and not result.expectedFailures
                     and not result.unexpectedSuccesses else 1)
