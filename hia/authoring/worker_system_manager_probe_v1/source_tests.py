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
import stat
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
    record = {"pid": 31, "start_ticks": "123", "status": {"Uid": "1001 1001 1001 1001", "Gid": "1001 1001 1001 1001",
        "Groups": "1001 65534", "NoNewPrivs": "1", "Seccomp": "2", "CapEff": "0", "CapPrm": "0",
        "CapInh": "0", "CapBnd": "0", "CapAmb": "0"},
        "namespaces": {**original["namespaces"], "user": "user:[11]", "mnt": "mnt:[12]", "net": "net:[13]"},
        "uid_map": "0 0 1\n1001 1001 1\n", "gid_map": "0 0 1\n1001 1001 1\n",
        "apparmor_label": "unconfined", "cgroup_path": "/system.slice/test.service"}
    boundary = {"filesystem": "cgroup2", "mount_options": ["ro", "nosuid", "nodev", "noexec"],
                "statvfs_flags": os.ST_RDONLY, "write_open_errno": errno.EROFS,
                "events": {"populated": "1"}, "device": 31, "inode": 6880}
    config = {"uid": 1001, "gid": 1001, "unit": "test.service", "description": "owned fixture",
              "original_context": original}
    supervisor = {"pid": 31, "context": record, "invocation_id": "a" * 32}
    props = dict.fromkeys(probe.UNIT_PROPERTIES, "")
    props.update(Description=config["description"], LoadState="loaded", ActiveState="active", SubState="exited",
        Result="success", MainPID="0", ExecMainPID="31", ExecMainCode="1", ExecMainStatus="0", User="1001",
        Group="1001", PrivateUsers="yes", ProtectControlGroups="yes", NoNewPrivileges="yes", Delegate="no",
        KillMode="control-group", TimeoutStopUSec="10s", RemainAfterExit="yes", Restart="no", PrivateNetwork="yes",
        RuntimeMaxUSec="20s", ControlGroup=record["cgroup_path"], InvocationID=supervisor["invocation_id"],
        RestrictAddressFamilies="AF_UNIX AF_NETLINK")
    return original, record, boundary, config, supervisor, props


def ready_fixture():
    original, record, boundary, config, supervisor, props = fixtures()
    ready = {"schema": "hia.system-manager.component-ready.v1", **supervisor,
             "cgroup_boundary": boundary, "config_sha256": "d" * 64,
             "deadline_monotonic": 8.0}
    running = dict(props, SubState="running", MainPID="31", ExecMainCode="0")
    directory = {"device": 31, "inode": 6880, "mode": stat.S_IFDIR | 0o755,
                 "mount_id": 27, "link": "/sys/fs/cgroup/system.slice/test.service"}
    stream = {"device": 31, "inode": 6881, "mode": stat.S_IFREG | 0o444,
              "mount_id": 27, "link": directory["link"] + "/cgroup.events"}
    return ready, config, running, directory, stream


def pinned_fixture():
    ready, _, _, directory, stream = ready_fixture()
    value = probe.OriginalCgroup.__new__(probe.OriginalCgroup)
    value.directory, value.stream = 41, 42
    value.path = ready["context"]["cgroup_path"]
    value.origin = ready["cgroup_boundary"]
    value.initial = {"directory": directory, "events_fd": stream, "events": {"populated": "1"}}
    return value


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

    def test_recorded_45ff_exited_empty_controlgroup_still_refuses_without_binding(self):
        # Original run 50841727632: two running observations, then the same
        # invocation in active/exited with an empty ControlGroup. This alone
        # remains insufficient evidence; no missing-path-as-empty fallback.
        _, _, _, config, supervisor, props = fixtures()
        supervisor["pid"] = supervisor["context"]["pid"] = 2294
        supervisor["context"]["start_ticks"] = "2979"
        supervisor["invocation_id"] = "5caa89772d8449999c3cc9ef142ab600"
        path = "/system.slice/hia-system-manager-component-a297022aeb4c4458b73afd80df98d288.service"
        supervisor["context"]["cgroup_path"] = path
        props.update(ExecMainPID="2294", InvocationID=supervisor["invocation_id"], ControlGroup=path)
        running = dict(props, SubState="running", MainPID="2294", ExecMainCode="0")
        probe.verify_unit(running, config, supervisor, running=True)
        probe.verify_unit(running, config, supervisor, running=True)
        with self.assertRaisesRegex(probe.Refusal, "identity or loaded boundary"):
            probe.verify_unit(dict(props, ControlGroup=""), config, supervisor)

    def test_live_binding_checks_actual_pid_start_on_both_sides_of_fd_acquisition(self):
        ready, config, running, _, _ = ready_fixture()
        pinned = mock.Mock(initial={"fixture": "original"})
        identity = probe.expected_process_identity(ready["context"])
        with mock.patch.object(probe, "process_identity", side_effect=[identity, identity]) as contexts, \
                mock.patch.object(probe, "OriginalCgroup", return_value=pinned) as acquire:
            result, acknowledgement = probe.bind_live_supervisor(
                ready, "e" * 64, running, config, "d" * 64, "a" * 32)
        self.assertIs(result, pinned)
        self.assertEqual(contexts.call_args_list, [mock.call(31), mock.call(31)])
        acquire.assert_called_once_with(ready)
        self.assertEqual(acknowledgement, probe.binding_ack(ready, "e" * 64))
        pinned.close.assert_not_called()

    def test_live_binding_refuses_pid_reuse_before_or_during_fd_acquisition(self):
        for after in (False, True):
            ready, config, running, _, _ = ready_fixture()
            identity = probe.expected_process_identity(ready["context"])
            reused = dict(identity, start_ticks="124")
            contexts = [identity, reused] if after else [reused]
            pinned = mock.Mock()
            with self.subTest(after=after), mock.patch.object(probe, "process_identity", side_effect=contexts), \
                    mock.patch.object(probe, "OriginalCgroup", return_value=pinned) as acquire:
                with self.assertRaisesRegex(probe.Refusal, "identity changed|PID/start"):
                    probe.bind_live_supervisor(ready, "e" * 64, running, config, "d" * 64, "a" * 32)
            self.assertEqual(acquire.call_count, int(after))
            self.assertEqual(pinned.close.call_count, int(after))

    def test_live_binding_refuses_changed_invocation_or_loaded_cgroup_before_open(self):
        for key, value in (("InvocationID", "b" * 32), ("ControlGroup", "/system.slice/replacement.service"),
                           ("ControlGroup", ""), ("MainPID", "32"), ("PrivateUsers", "no")):
            ready, config, running, _, _ = ready_fixture()
            with self.subTest(key=key, value=value), mock.patch.object(probe, "OriginalCgroup") as acquire:
                with self.assertRaises(probe.Refusal):
                    probe.bind_live_supervisor(ready, "e" * 64, dict(running, **{key: value}),
                                               config, "d" * 64, "a" * 32)
            acquire.assert_not_called()

    def test_live_cgroup_acquisition_binds_both_descriptors_and_refuses_inode_change(self):
        for changed in (False, True):
            ready, _, _, directory, stream = ready_fixture()
            if changed:
                directory["inode"] += 1
            with self.subTest(changed=changed), mock.patch.object(probe, "open_cgroup", return_value=41), \
                    mock.patch.object(probe.os, "open", return_value=42), \
                    mock.patch.object(probe, "fd_identity", side_effect=[directory, stream]), \
                    mock.patch.object(probe, "read_events", return_value={"populated": "1"}), \
                    mock.patch.object(probe.os, "close") as close:
                if changed:
                    with self.assertRaisesRegex(probe.Refusal, "physical identity changed"):
                        probe.OriginalCgroup(ready)
                else:
                    pinned = probe.OriginalCgroup(ready)
                    self.assertEqual(pinned.initial["directory"], directory)
                    self.assertEqual(pinned.initial["events_fd"], stream)
                    pinned.close()
                self.assertEqual(close.call_args_list, [mock.call(42), mock.call(41)])

    def test_retained_original_requires_actual_zero_and_same_path_inode(self):
        for populated, inode in (("0", 6880), ("1", 6880), ("0", 6889)):
            pinned = pinned_fixture()
            with self.subTest(populated=populated, inode=inode), \
                    mock.patch.object(probe, "fd_identity", side_effect=[pinned.initial["directory"], pinned.initial["events_fd"]]), \
                    mock.patch.object(probe, "read_events", return_value={"populated": populated}), \
                    mock.patch.object(probe, "open_cgroup", return_value=43), \
                    mock.patch.object(probe.os, "fstat", return_value=types.SimpleNamespace(st_dev=31, st_ino=inode)), \
                    mock.patch.object(probe.os, "close") as close:
                if (populated, inode) == ("0", 6880):
                    observed = pinned.observe_terminal()
                    self.assertEqual(observed["state"], "retained_empty_original")
                    self.assertEqual(observed["events"]["populated"], "0")
                else:
                    with self.assertRaises(probe.Refusal):
                        pinned.observe_terminal()
                close.assert_called_once_with(43)

    def test_removed_original_accepts_both_bound_file_spellings_without_fabricated_zero(self):
        # 35b2 recorded the empty suffix on the held events FD. Its directory
        # FD was deleted; the old both-deleted spelling remains supported too.
        for events_suffix in ("", " (deleted)"):
            pinned = pinned_fixture()
            identities = [dict(pinned.initial["directory"], link=pinned.initial["directory"]["link"] + " (deleted)"),
                          dict(pinned.initial["events_fd"], link=pinned.initial["events_fd"]["link"] + events_suffix)]
            snapshots = []
            with self.subTest(events_suffix=events_suffix), \
                    mock.patch.object(probe, "fd_identity", side_effect=identities), \
                    mock.patch.object(probe, "read_events", side_effect=OSError(errno.ENODEV, "removed")), \
                    mock.patch.object(probe, "open_cgroup", side_effect=FileNotFoundError(errno.ENOENT, "removed")):
                observed = pinned.observe_terminal(record=snapshots.append)
            self.assertEqual(observed["state"], "removed_original_kernel_object")
            self.assertEqual(observed["events_read_errno"], errno.ENODEV)
            self.assertEqual(observed["original_path_errno"], errno.ENOENT)
            self.assertEqual(snapshots[0]["events_fd"], identities[1])
            self.assertEqual(observed["events_fd"], identities[1])
            self.assertNotIn("events", observed)
            self.assertNotIn("populated", observed)

    def test_file_only_inactivation_refuses_a_retained_parent_directory(self):
        for events_suffix in ("", " (deleted)"):
            pinned = pinned_fixture()
            identities = [pinned.initial["directory"],
                          dict(pinned.initial["events_fd"], link=pinned.initial["events_fd"]["link"] + events_suffix)]
            with self.subTest(events_suffix=events_suffix), \
                    mock.patch.object(probe, "fd_identity", side_effect=identities), \
                    mock.patch.object(probe, "read_events", side_effect=OSError(errno.ENODEV, "file inactive")), \
                    mock.patch.object(probe, "open_cgroup", return_value=43), \
                    mock.patch.object(probe.os, "fstat", return_value=types.SimpleNamespace(st_dev=31, st_ino=6880)), \
                    mock.patch.object(probe.os, "close") as close:
                with self.assertRaisesRegex(probe.Refusal, "not bound to both live-opened"):
                    pinned.observe_terminal()
            close.assert_called_once_with(43)

    def test_removed_cgroup_refuses_missing_live_or_mismatched_pinned_descriptors(self):
        scenarios = (("directory", "inode", 6889), ("events_fd", "inode", 6889),
                     ("directory", "mount_id", 99), ("events_fd", "device", 99),
                     ("directory", "device", 99), ("events_fd", "mount_id", 99),
                     ("directory", "mode", stat.S_IFREG | 0o755),
                     ("events_fd", "mode", stat.S_IFDIR | 0o444),
                     ("directory", "link", "/sys/fs/cgroup/system.slice/test.service"),
                     ("events_fd", "link", "/sys/fs/cgroup/system.slice/other.service/cgroup.events"),
                     ("events_fd", "link", "/sys/fs/cgroup/system.slice/other.service/cgroup.events (deleted)"),
                     ("events_fd", "link", "/sys/fs/cgroup/system.slice/test.service/memory.events (deleted)"))
        for selected, field, value in scenarios:
            pinned = pinned_fixture()
            identities = {key: dict(pinned.initial[key], link=pinned.initial[key]["link"] + " (deleted)")
                          for key in ("directory", "events_fd")}
            identities[selected][field] = value
            with self.subTest(selected=selected, field=field), \
                    mock.patch.object(probe, "fd_identity", side_effect=[identities["directory"], identities["events_fd"]]), \
                    mock.patch.object(probe, "read_events", side_effect=OSError(errno.ENODEV, "removed")), \
                    mock.patch.object(probe, "open_cgroup", side_effect=FileNotFoundError(errno.ENOENT, "absent")) as reopen:
                with self.assertRaises(probe.Refusal):
                    pinned.observe_terminal()
            # The failure remains required; the exact-path read is now also
            # attempted before validation so rejection retains that evidence.
            reopen.assert_called_once_with(pinned.path)

    def test_removed_first_observation_does_not_hide_second_descriptor_drift(self):
        for selected, field, value in (("directory", "inode", 6889), ("events_fd", "mount_id", 99),
                                       ("events_fd", "link", "/sys/fs/cgroup/system.slice/other.service/cgroup.events")):
            pinned = pinned_fixture()
            first = {"directory": dict(pinned.initial["directory"],
                                       link=pinned.initial["directory"]["link"] + " (deleted)"),
                     "events_fd": dict(pinned.initial["events_fd"])}
            second = {key: dict(identity) for key, identity in first.items()}
            second[selected][field] = value
            snapshots = []
            with self.subTest(selected=selected, field=field), \
                    mock.patch.object(probe, "fd_identity", side_effect=[first["directory"], first["events_fd"],
                                                                       second["directory"], second["events_fd"]]), \
                    mock.patch.object(probe, "read_events", side_effect=OSError(errno.ENODEV, "removed")), \
                    mock.patch.object(probe, "open_cgroup", side_effect=FileNotFoundError(errno.ENOENT, "absent")):
                self.assertEqual(pinned.observe_terminal(record=snapshots.append)["state"],
                                 "removed_original_kernel_object")
                with self.assertRaises(probe.Refusal):
                    pinned.observe_terminal(record=snapshots.append)
            self.assertEqual(len(snapshots), 2)
            self.assertEqual(snapshots[1][selected][field], value)

    def test_removed_cgroup_refuses_arbitrary_missing_permission_or_io_error(self):
        for code in (errno.ENOENT, errno.EACCES, errno.EIO, errno.EBADF):
            pinned = pinned_fixture()
            identities = [dict(pinned.initial[key], link=pinned.initial[key]["link"] + " (deleted)")
                          for key in ("directory", "events_fd")]
            with self.subTest(code=code), mock.patch.object(probe, "fd_identity", side_effect=identities), \
                    mock.patch.object(probe, "read_events", side_effect=OSError(code, "not release evidence")), \
                    mock.patch.object(probe, "open_cgroup", side_effect=FileNotFoundError(errno.ENOENT, "absent")):
                with self.assertRaisesRegex(probe.Refusal, "without kernel removal"):
                    pinned.observe_terminal()

    def test_removed_cgroup_refuses_recreated_path_and_permission_only_absence(self):
        for replacement in (True, False):
            pinned = pinned_fixture()
            identities = [dict(pinned.initial[key], link=pinned.initial[key]["link"] + " (deleted)")
                          for key in ("directory", "events_fd")]
            with self.subTest(replacement=replacement), \
                    mock.patch.object(probe, "fd_identity", side_effect=identities), \
                    mock.patch.object(probe, "read_events", side_effect=OSError(errno.ENODEV, "removed")), \
                    mock.patch.object(probe, "open_cgroup", return_value=43,
                                      side_effect=None if replacement else PermissionError(errno.EACCES, "not absence")), \
                    mock.patch.object(probe.os, "close") as close:
                with self.assertRaises((probe.Refusal, PermissionError)):
                    pinned.observe_terminal()
            self.assertEqual(close.call_args_list, [mock.call(43)] if replacement else [])

    def test_handshake_ack_requires_exact_ready_config_pid_start_and_cgroup_binding(self):
        ready = ready_fixture()[0]
        for field, value in ((None, None), ("ready_sha256", "0" * 64), ("invocation_id", "b" * 32),
                             ("pid", 32), ("start_ticks", "124"), ("cgroup_inode", 6889)):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                raw = json.dumps(ready, sort_keys=True, indent=2).encode() + b"\n"
                acknowledgement = probe.binding_ack(ready, probe.sha(raw))
                if field is not None:
                    acknowledgement[field] = value
                probe.save(output / "ORIGINAL_BOUND.json", acknowledgement)
                with mock.patch.object(probe.time, "monotonic", return_value=0):
                    if field is None:
                        self.assertEqual(probe.wait_for_binding(output, ready, 8), acknowledgement)
                    else:
                        with self.assertRaisesRegex(probe.Refusal, "acknowledgement differs"):
                            probe.wait_for_binding(output, ready, 8)

    def test_unacknowledged_supervisor_keeps_original_eight_second_deadline(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(probe.time, "sleep"), \
                mock.patch.object(probe, "remaining", side_effect=[0.1, 0.1, probe.Refusal("original component deadline expired")]):
            output = Path(directory)
            with self.assertRaisesRegex(probe.Refusal, "original component deadline"):
                probe.wait_for_binding(output, ready_fixture()[0], 8)
            self.assertEqual(sorted(path.name for path in output.iterdir()), ["SUPERVISOR_READY.json"])
        self.assertEqual(probe.SUPERVISOR_SECONDS, 8.0)
        self.assertEqual(probe.UNIT_SECONDS, 20)

    def test_cgroup_event_observation_restarts_the_same_original_descriptor(self):
        with mock.patch.object(probe.os, "lseek") as seek, \
                mock.patch.object(probe.os, "read", return_value=b"populated 0\nfrozen 0\n") as read:
            self.assertEqual(probe.read_events(42)["populated"], "0")
        seek.assert_called_once_with(42, 0, os.SEEK_SET)
        read.assert_called_once_with(42, 4097)

    def test_original_descriptor_cleanup_attempts_both_after_first_close_error(self):
        pinned = pinned_fixture()
        with mock.patch.object(probe.os, "close", side_effect=[OSError("fixture close failure"), None]) as close:
            with self.assertRaisesRegex(probe.Refusal, "descriptor cleanup"):
                pinned.close()
        self.assertEqual(close.call_args_list, [mock.call(42), mock.call(41)])

    def test_real_deleted_directory_and_file_keep_the_original_fd_identity(self):
        # Ordinary private temporary files only; no cgroup creation/removal.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "original"
            root.mkdir()
            item = root / "events-fixture"
            item.write_bytes(b"fixture")
            directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            file_fd = os.open(item, os.O_RDONLY | os.O_CLOEXEC)
            try:
                before = [probe.fd_identity(fd) for fd in (directory_fd, file_fd)]
                item.unlink()
                root.rmdir()
                after = [probe.fd_identity(fd) for fd in (directory_fd, file_fd)]
                for original, removed in zip(before, after):
                    self.assertEqual(removed["link"], original["link"] + " (deleted)")
                    for key in ("device", "inode", "mode", "mount_id"):
                        self.assertEqual(removed[key], original[key])
            finally:
                os.close(file_fd)
                os.close(directory_fd)

    def test_live_binding_cleanup_error_retains_the_original_identity_refusal(self):
        ready, config, running, _, _ = ready_fixture()
        pinned = mock.Mock()
        pinned.close.side_effect = OSError("cleanup failure")
        identity = probe.expected_process_identity(ready["context"])
        reused = dict(identity, start_ticks="124")
        with mock.patch.object(probe, "process_identity", side_effect=[identity, reused]), \
                mock.patch.object(probe, "OriginalCgroup", return_value=pinned):
            with self.assertRaisesRegex(probe.Refusal, "identity changed") as failure:
                probe.bind_live_supervisor(ready, "e" * 64, running, config, "d" * 64, "a" * 32)
        self.assertTrue(any("cleanup also failed" in note for note in failure.exception.__notes__))

    def test_outer_identity_reads_only_unprivileged_birth_owner_and_membership_files(self):
        record = ready_fixture()[0]["context"]
        start = b"31 (fixture name) " + b" ".join([b"S"] + [b"0"] * 18 + [b"123"])
        status = b"Uid:\t1001\t1001\t1001\t1001\nGid:\t1001\t1001\t1001\t1001\n"
        membership = b"0::/system.slice/test.service\n"
        reads = []

        def read(path, maximum):
            reads.append(str(path))
            return {"stat": start, "status": status, "cgroup": membership}[path.name]

        with mock.patch.object(probe, "read_bytes", side_effect=read), \
                mock.patch.object(probe.os, "readlink", side_effect=PermissionError("cross-userns ptrace denied")) as namespaces:
            self.assertEqual(probe.process_identity(31), probe.expected_process_identity(record))
        self.assertEqual(reads, ["/proc/31/stat", "/proc/31/status", "/proc/31/cgroup", "/proc/31/stat"])
        namespaces.assert_not_called()

    def test_required_narrow_metadata_permission_failure_is_never_unknown_or_success(self):
        start = b"31 (fixture) " + b" ".join([b"S"] + [b"0"] * 18 + [b"123"])
        status = b"Uid: 1001 1001 1001 1001\nGid: 1001 1001 1001 1001\n"
        for denied in ("stat", "status", "cgroup"):
            def read(path, maximum):
                if path.name == denied:
                    raise PermissionError(errno.EACCES, "required identity read denied")
                return {"stat": start, "status": status, "cgroup": b"0::/system.slice/test.service\n"}[path.name]

            ready, config, running, _, _ = ready_fixture()
            with self.subTest(denied=denied), mock.patch.object(probe, "read_bytes", side_effect=read), \
                    mock.patch.object(probe, "OriginalCgroup") as acquire:
                with self.assertRaises(PermissionError) as failure:
                    probe.bind_live_supervisor(ready, "e" * 64, running, config, "d" * 64, "a" * 32)
                self.assertEqual(failure.exception.errno, errno.EACCES)
                acquire.assert_not_called()

    def test_narrow_metadata_rejects_pid_reuse_within_its_own_reads(self):
        prefix = b"31 (fixture) " + b" ".join([b"S"] + [b"0"] * 18) + b" "
        raw = [prefix + b"123", b"Uid: 1001 1001 1001 1001\nGid: 1001 1001 1001 1001\n",
               b"0::/system.slice/test.service\n", prefix + b"124"]
        with mock.patch.object(probe, "read_bytes", side_effect=raw):
            with self.assertRaisesRegex(probe.Refusal, "PID was reused"):
                probe.process_identity(31)

    def test_live_narrow_binding_refuses_primary_owner_or_cgroup_drift_before_open(self):
        for key, value in (("uid_fields", ["0"] * 4), ("gid_fields", ["0"] * 4),
                           ("cgroup_path", "/system.slice/replacement.service")):
            ready, config, running, _, _ = ready_fixture()
            actual = dict(probe.expected_process_identity(ready["context"]), **{key: value})
            with self.subTest(key=key), mock.patch.object(probe, "process_identity", return_value=actual), \
                    mock.patch.object(probe, "OriginalCgroup") as acquire:
                with self.assertRaisesRegex(probe.Refusal, "PID/start, owner or actual cgroup"):
                    probe.bind_live_supervisor(ready, "e" * 64, running, config, "d" * 64, "a" * 32)
                acquire.assert_not_called()

    def test_narrow_metadata_rejects_missing_duplicate_or_incomplete_owner_fields(self):
        start = b"31 (fixture) " + b" ".join([b"S"] + [b"0"] * 18 + [b"123"])
        for status in (b"Uid: 1001 1001 1001 1001\n", b"Uid: 1001 1001\nGid: 1001 1001 1001 1001\n",
                       b"Uid: 1001 1001 1001 1001\nUid: 1001 1001 1001 1001\nGid: 1001 1001 1001 1001\n"):
            with self.subTest(status=status), mock.patch.object(probe, "read_bytes", side_effect=[start, status]):
                with self.assertRaisesRegex(probe.Refusal, "process owner"):
                    probe.process_identity(31)

    def test_refused_terminal_link_check_persists_exact_sample_before_validation(self):
        # Neither a deleted file alone nor ENODEV alone proves parent removal.
        # The directory-only deleted spelling is covered by the positive test.
        for deleted_key in ("events_fd", None):
            pinned = pinned_fixture()
            identities = {key: dict(pinned.initial[key]) for key in ("directory", "events_fd")}
            if deleted_key is not None:
                identities[deleted_key]["link"] += " (deleted)"
            report = {}
            with self.subTest(deleted_key=deleted_key), tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                with mock.patch.object(probe, "fd_identity", side_effect=[identities["directory"], identities["events_fd"]]), \
                        mock.patch.object(probe, "read_events", side_effect=OSError(errno.ENODEV, "original seek refused")), \
                        mock.patch.object(probe, "open_cgroup", side_effect=FileNotFoundError(errno.ENOENT, "original path absent")):
                    with self.assertRaisesRegex(probe.Refusal, "not bound to both live-opened"):
                        pinned.observe_terminal(record=lambda value: probe.record_terminal_observation(output, report, value))
                self.assertEqual(len(report["terminal_observations"]), 1)
                record = report["terminal_observations"][0]
                raw = (output / record["file"]).read_bytes()
                self.assertEqual(len(raw), record["bytes"])
                self.assertEqual(probe.sha(raw), record["sha256"])
                observed = json.loads(raw)
                self.assertEqual(observed, record["observation"])
                self.assertEqual(observed["directory"], identities["directory"])
                self.assertEqual(observed["events_fd"], identities["events_fd"])
                self.assertEqual(observed["events_read"]["error"]["errno"], errno.ENODEV)
                self.assertEqual(observed["path_reopen"]["error"]["errno"], errno.ENOENT)
                self.assertFalse(observed["path_reopen"]["opened"])
                self.assertNotIn("state", observed)

    def test_terminal_required_descriptor_error_is_recorded_then_raised(self):
        pinned = pinned_fixture()
        report = {}
        denied = PermissionError(errno.EACCES, "original directory metadata denied")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            with mock.patch.object(probe, "fd_identity", side_effect=[denied, pinned.initial["events_fd"]]), \
                    mock.patch.object(probe, "read_events", side_effect=OSError(errno.ENODEV, "dead")), \
                    mock.patch.object(probe, "open_cgroup", side_effect=FileNotFoundError(errno.ENOENT, "absent")):
                with self.assertRaises(PermissionError) as failure:
                    pinned.observe_terminal(record=lambda value: probe.record_terminal_observation(output, report, value))
            self.assertIs(failure.exception, denied)
            observed = json.loads((output / "cgroup-terminal-1.json").read_text())
            self.assertEqual(observed["directory"]["error"]["errno"], errno.EACCES)
            self.assertEqual(observed["events_fd"], pinned.initial["events_fd"])

    def test_terminal_snapshot_bound_refuses_without_truncating_or_publishing(self):
        with tempfile.TemporaryDirectory() as directory:
            output, report = Path(directory), {}
            with self.assertRaisesRegex(probe.Refusal, "exceeds fixed bound"):
                probe.record_terminal_observation(output, report, {"oversize": "x" * 32769})
            self.assertFalse(list(output.iterdir()))
            self.assertEqual(report, {})

    def test_terminal_snapshot_write_failure_cannot_turn_into_success(self):
        pinned = pinned_fixture()
        with mock.patch.object(probe, "fd_identity", side_effect=[pinned.initial["directory"], pinned.initial["events_fd"]]), \
                mock.patch.object(probe, "read_events", return_value={"populated": "0"}), \
                mock.patch.object(probe, "open_cgroup", return_value=43), \
                mock.patch.object(probe.os, "fstat", return_value=types.SimpleNamespace(st_dev=31, st_ino=6880)), \
                mock.patch.object(probe.os, "close") as close:
            with self.assertRaisesRegex(OSError, "snapshot write refused"):
                pinned.observe_terminal(record=mock.Mock(side_effect=OSError("snapshot write refused")))
        close.assert_called_once_with(43)

    def test_driver_binds_live_then_observes_original_kernel_release_and_rejects_drift(self):
        for scenario in ("removed", "replacement", "terminal-drift"):
            replacement, terminal_drift = scenario == "replacement", scenario == "terminal-drift"
            original, record, boundary, _, _, props = fixtures()
            token = "c" * 32
            unit = "hia-system-manager-component-" + token + ".service"
            record["cgroup_path"] = "/system.slice/" + unit
            first = dict(props, Description="Hepta component experiment " + token,
                         SubState="running", MainPID="31", ExecMainCode="0", ControlGroup=record["cgroup_path"])
            exited = dict(first, SubState="exited", MainPID="0", ExecMainCode="1", ControlGroup="")
            policy = {"apparmor_enabled": "Y", "restrict_unprivileged_userns": "1"}
            pinned = mock.Mock(initial={"directory": {"device": 31, "inode": 6880}})
            pinned.observe_terminal.return_value = {"state": "removed_original_kernel_object"}
            if terminal_drift:
                pinned.observe_terminal.side_effect = [{"state": "removed_original_kernel_object"},
                                                       {"state": "retained_empty_original"}]
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                runtime = root / "runtime"
                runtime.mkdir()
                output = root / "output"
                ready = {}

                def observe(_unit, _output, _report, name, **kwargs):
                    if name in ("unit-before", "unit-after-stop"):
                        return {"LoadState": "not-found"}
                    if name == "unit-observation-0":
                        ready.update(schema="hia.system-manager.component-ready.v1", pid=31,
                                     invocation_id="a" * 32, context=record, cgroup_boundary=boundary,
                                     config_sha256=probe.sha((output / "CONFIG.json").read_bytes()),
                                     deadline_monotonic=probe.time.monotonic() + 8)
                        probe.save(output / "SUPERVISOR_READY.json", ready)
                        return first
                    if name == "unit-live-bound":
                        self.assertFalse((output / "ORIGINAL_BOUND.json").exists())
                        return first
                    if name == "unit-observation-1":
                        acknowledgement = json.loads((output / "ORIGINAL_BOUND.json").read_text())
                        observed = {**ready, "early_binding": acknowledgement, "status": "COMPONENT_EXECUTED",
                                    "original_wait_complete": True, "cleanup_errors": []}
                        probe.save(output / "SUPERVISOR.json", observed)
                        return exited
                    if name in ("unit-retained", "unit-before-cleanup"):
                        if terminal_drift:
                            return dict(exited, ControlGroup=record["cgroup_path"])
                        return dict(exited, InvocationID="b" * 32) if replacement else exited
                    raise AssertionError(name)

                with mock.patch.dict(os.environ, {"RUNNER_TEMP": str(root), "ImageOS": "ubuntu24"}), \
                        mock.patch.object(probe, "hosted_admission"), \
                        mock.patch.object(probe, "bind_sources", return_value={"fixture": "unchanged"}), \
                        mock.patch.object(probe, "host_policy", return_value=policy), \
                        mock.patch.object(probe, "context", side_effect=lambda pid: record if pid == 31 else original), \
                        mock.patch.object(probe, "process_identity", return_value=probe.expected_process_identity(record)), \
                        mock.patch.object(probe.os, "getuid", return_value=1001), \
                        mock.patch.object(probe.os, "getgid", return_value=1001), \
                        mock.patch.object(probe.uuid, "uuid4", return_value=types.SimpleNamespace(hex=token)), \
                        mock.patch.object(probe.time, "sleep"), \
                        mock.patch.object(probe, "OriginalCgroup", return_value=pinned), \
                        mock.patch.object(probe, "show", side_effect=observe), \
                        mock.patch.object(probe, "command", return_value=({"exit": 0, "timed_out": False}, b"")) as execute, \
                        contextlib.redirect_stdout(io.StringIO()):
                    result = probe.driver(runtime, "d" * 40, output)
                report = json.loads((output / "REPORT.json").read_text())
                self.assertEqual(result, int(replacement or terminal_drift))
                self.assertEqual(report["bound_invocation_id"], "a" * 32)
                self.assertIn("original_live_binding", report)
                self.assertEqual(report["status"], "FAILED" if replacement or terminal_drift else "COMPONENT_PASSED")
                if replacement:
                    self.assertIn("invocation changed", report["error"]["message"])
                    self.assertNotIn("original_unit_cleanup_complete", report)
                    self.assertFalse(any(call.args[3] == "stop-owned-unit" for call in execute.call_args_list))
                elif terminal_drift:
                    self.assertIn("terminal observation changed", report["error"]["message"])
                    self.assertTrue(report["original_unit_cleanup_complete"])
                    self.assertEqual(pinned.observe_terminal.call_count, 2)
                    self.assertNotIn("sources_after", report)
                else:
                    self.assertTrue(report["original_unit_cleanup_complete"])
                    self.assertEqual(pinned.observe_terminal.call_count, 2)
                    self.assertEqual(report["sources_before"], report["sources_after"])
                    self.assertTrue(all(report[key] is False for key in probe.flags()))
                pinned.close.assert_called_once()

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
    raise SystemExit(0 if result.testsRun == 50 and result.wasSuccessful()
                     and not result.skipped and not result.expectedFailures
                     and not result.unexpectedSuccesses else 1)
