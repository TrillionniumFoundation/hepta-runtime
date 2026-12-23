# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Recovery refusal, process lifetime, and authenticated return-path controls."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import shlex
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
import operator_recovery as recovery


def args(**changes):
    values = dict(recovery_profile=recovery.SSH_PROFILE,
                  recovery_system_unit="ssh.service", recovery_peer_ssh_alias="mac-ts",
                  recovery_return_ssh_alias="x230-ts")
    values.update(changes)
    return argparse.Namespace(**values)


def properties(**changes):
    values = dict(Id="ssh.service", Names="ssh.service sshd.service", LoadState="loaded",
                  ActiveState="active", SubState="running", MainPID="1944", User="",
                  ControlGroup="/system.slice/ssh.service", DropInPaths="",
                  FragmentPath="/usr/lib/systemd/system/ssh.service",
                  ExecStart="{ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D ; pid=0 ; }")
    values.update(changes)
    return "\n".join(key + "=" + value for key, value in values.items()) + "\n"


CONTROLLER = {"uid": 1000, "home": "/home/qian", "hostname": "controller",
              "boot_id": "01234567-89ab-cdef-0123-456789abcdef"}
SELECTION = recovery._selection(args())
SERVICE = {"process": {"pid": 1944, "parent_pid": 1, "start_ticks": 2472}}
ANCESTRY = [{"pid": 42, "ppid": 1944, "start_ticks": 3000, "name": "python3", "uid": 1000},
            {"pid": 1944, "ppid": 1, "start_ticks": 2472, "name": "sshd", "uid": 0}]


def response():
    return {"nonce": "nonce", **CONTROLLER, "leaf_pid": 42, "ancestry": deepcopy(ANCESTRY)}


class IndependentRecoveryTests(unittest.TestCase):
    def test_same_machine_other_sshd_and_disconnected_or_reused_daemon_are_refused(self):
        invalid = []
        other = response()
        other["ancestry"][0]["ppid"] = 9999
        other["ancestry"][-1]["pid"] = 9999
        invalid.append(other)
        disconnected = response()
        disconnected["ancestry"][0]["ppid"] = 9999
        invalid.append(disconnected)
        for key, value in (("start_ticks", 2473), ("uid", 1000), ("ppid", 2), ("name", "fake")):
            changed = response()
            changed["ancestry"][-1][key] = value
            invalid.append(changed)
        cyclic = response()
        cyclic["ancestry"][0]["ppid"] = 42
        cyclic["ancestry"].insert(1, deepcopy(cyclic["ancestry"][0]))
        invalid.append(cyclic)
        invalid.append({**response(), "leaf_pid": True})
        invalid.append({**response(), "ancestry": ANCESTRY * 33})
        with patch.object(recovery.secrets, "token_hex", return_value="nonce"):
            for observed in invalid:
                with patch.object(recovery, "_run", return_value=json.dumps(observed)):
                    with self.subTest(observed=observed), self.assertRaises(RuntimeError):
                        recovery._roundtrip(SELECTION, CONTROLLER, SERVICE)

    def test_daemon_change_during_roundtrip_and_failed_return_are_refused(self):
        before = {"process": {"pid": 1944, "start_ticks": 2472}}
        after = {"process": {"pid": 1944, "start_ticks": 2473}}
        with patch.object(recovery, "_controller_identity", return_value=CONTROLLER), \
                patch.object(recovery, "_system_service", side_effect=[before, after]), \
                patch.object(recovery, "_roundtrip", return_value={"completed": True}):
            with self.assertRaisesRegex(RuntimeError, "changed during"):
                recovery.capture_recovery(args(), controller_pid=20)
        with patch.object(recovery, "_controller_identity", return_value=CONTROLLER), \
                patch.object(recovery, "_system_service", return_value=before), \
                patch.object(recovery, "_roundtrip", side_effect=RuntimeError("host key refused")):
            with self.assertRaisesRegex(RuntimeError, "host key refused"):
                recovery.capture_recovery(args(), controller_pid=20)

    def test_recheck_performs_fresh_roundtrip_and_rejects_changed_boot(self):
        service = {"process": {"pid": 1944, "start_ticks": 2472}}
        with patch.object(recovery, "_controller_identity", return_value=CONTROLLER), \
                patch.object(recovery, "_system_service", return_value=service), \
                patch.object(recovery, "_roundtrip", return_value={"completed": True}) as trip:
            first = recovery.capture_recovery(args(), controller_pid=20)
            recovery.recheck_recovery(first, controller_pid=21)
            self.assertEqual(trip.call_count, 2)
            changed = deepcopy(first)
            changed["controller"] = {**CONTROLLER, "boot_id": "different"}
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                recovery.recheck_recovery(changed, controller_pid=21)
            changed = deepcopy(first)
            changed["selection"]["skip_roundtrip"] = True
            with self.assertRaisesRegex(RuntimeError, "unknown fields"):
                recovery.recheck_recovery(changed, controller_pid=21)

    def test_real_observation_commands_enforce_exit_time_and_output_bounds(self):
        self.assertEqual(recovery._run([sys.executable, "-c", "print('observed')"], 3), "observed\n")
        with self.assertRaisesRegex(RuntimeError, "exited 7"):
            recovery._run([sys.executable, "-c", "raise SystemExit(7)"], 3)
        with self.assertRaisesRegex(RuntimeError, "64 KiB"):
            recovery._run([sys.executable, "-c", "print('x'*65536)"], 3)
        with self.assertRaises(subprocess.TimeoutExpired):
            recovery._run([sys.executable, "-c", "import time; time.sleep(30)"], .1)

    def test_daemon_pid_reuse_wrong_uid_group_or_dead_state_is_refused(self):
        def row(ticks="2472", state="S"):
            return "1944 (sshd) " + " ".join([state] + ["0"] * 18 + [ticks] + ["0"] * 8)
        status = "Name:\tsshd\nPid:\t1944\nUid:\t0\t0\t0\t0\n"
        group = "/system.slice/ssh.service"
        good = [row(), status, "0::" + group, row()]
        with patch.object(recovery, "_proc_text", side_effect=good):
            self.assertEqual(recovery._process_identity(1944, group)["start_ticks"], 2472)
        bad = ([row(), status.replace("0\t0\t0\t0", "1000\t1000\t1000\t1000")],
               [row(), status, "0::/user.slice/wrong"],
               [row(state="Z"), status],
               [row(), status, "0::" + group, row("2473")])
        for stream in bad:
            with patch.object(recovery, "_proc_text", side_effect=stream):
                with self.subTest(stream=stream), self.assertRaises(RuntimeError):
                    recovery._process_identity(1944, group)

    def test_roundtrip_uses_two_strict_fresh_connections_and_exact_identity(self):
        with patch.object(recovery.secrets, "token_hex", return_value="nonce"), \
                patch.object(recovery, "_run", return_value=json.dumps(
                    response())) as run:
            result = recovery._roundtrip(SELECTION, CONTROLLER, SERVICE)
        self.assertTrue(result["completed"])
        outer = run.call_args.args[0]
        inner = shlex.split(outer[-1])
        self.assertEqual(outer[-2], "mac-ts")
        self.assertEqual(inner[-2], "x230-ts")
        for command in (outer, inner):
            for option in ("BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no",
                           "ControlMaster=no", "ControlPath=none", "ControlPersist=no"):
                self.assertIn(option, command)

    def test_wrong_nonce_login_boot_or_response_types_cannot_pass_roundtrip(self):
        valid = response()
        mutations = ({"nonce": "old"}, {"uid": 1}, {"uid": True}, {"home": "/home/other"},
                     {"hostname": "peer"}, {"boot_id": "other"}, {"extra": "field"})
        with patch.object(recovery.secrets, "token_hex", return_value="nonce"):
            for change in mutations:
                with patch.object(recovery, "_run", return_value=json.dumps({**valid, **change})):
                    with self.subTest(change=change), self.assertRaises(RuntimeError):
                        recovery._roundtrip(SELECTION, CONTROLLER, SERVICE)
            duplicate = json.dumps(valid)[:-1] + ', "uid": 1000}'
            with patch.object(recovery, "_run", return_value=duplicate):
                with self.assertRaisesRegex(RuntimeError, "duplicate"):
                    recovery._roundtrip(SELECTION, CONTROLLER, SERVICE)

    def test_explicit_alias_unit_and_platform_required_before_commands(self):
        invalid = (None, "-oProxyCommand=bad", "user@host", "host;true", "a b", "a" * 129)
        with patch.object(recovery, "_run") as run:
            for value in invalid:
                with self.subTest(value=value), self.assertRaises(RuntimeError):
                    recovery.capture_recovery(args(recovery_peer_ssh_alias=value), controller_pid=20)
            with self.assertRaises(RuntimeError):
                recovery.capture_recovery(args(recovery_system_unit="other.service"), controller_pid=20)
            with patch.object(recovery.sys, "platform", "darwin"), self.assertRaises(RuntimeError):
                recovery.capture_recovery(args(), controller_pid=20)
            run.assert_not_called()

    def test_service_requires_live_independent_system_daemon(self):
        bad = (dict(ActiveState="inactive"), dict(MainPID="0"), dict(MainPID="20"),
               dict(ControlGroup="/user.slice/controller"), dict(User="1000"),
               dict(SubState="failed"), dict(ExecStart="{ path=/tmp/fake ; argv[]=fake ; }"))
        with patch.object(recovery, "_system_file") as file:
            for changes in bad:
                with patch.object(recovery, "_run", return_value=properties(**changes)):
                    with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                        recovery._system_service("ssh.service", 20)
            file.assert_not_called()

    def test_system_properties_cannot_omit_duplicate_or_inject_fields(self):
        for raw in (properties() + "MainPID=1\n", properties() + "Extra=1\n",
                    properties().replace("User=\n", "")):
            with self.subTest(raw=raw), self.assertRaises(RuntimeError):
                recovery._properties(raw)

    def test_configured_file_is_identity_not_loaded_memory(self):
        # CI containers may remap system UID 0. Model root ownership while
        # retaining the real file bytes, descriptor, modes, and physical stamps.
        original_stat, original_fstat = Path.stat, recovery.os.fstat
        def root_owned(info):
            return SimpleNamespace(**{**{key: getattr(info, key) for key in dir(info)
                                          if key.startswith("st_")}, "st_uid": 0, "st_gid": 0})
        def path_stat(path, *positional, **keywords):
            return root_owned(original_stat(path, *positional, **keywords))
        with patch.object(Path, "stat", path_stat), \
                patch.object(recovery.os, "fstat", side_effect=lambda fd: root_owned(original_fstat(fd))):
            observed = recovery._system_file("/usr/bin/env", 16 * 1024 * 1024)
            with self.assertRaises(RuntimeError):
                recovery._system_file("/usr/bin/env", 1)
        self.assertEqual(observed["physical"]["uid"], 0)
        self.assertGreater(observed["physical"]["size"], 0)
        self.assertEqual(len(observed["sha256"]), 64)
        with patch.object(recovery, "_run", return_value=properties()), \
                patch.object(recovery, "_system_file", return_value=observed), \
                patch.object(recovery, "_process_identity", return_value={"pid": 1944}):
            result = recovery._system_service("sshd.service", 20)
        self.assertFalse(result["configured_executable_is_loaded_memory_attestation"])

    def test_default_preserves_dc_and_rejects_ignored_ssh_options(self):
        parser = argparse.ArgumentParser()
        recovery.add_recovery_arguments(parser)
        selected = parser.parse_args([])
        self.assertEqual(recovery._selection(selected), {"profile": recovery.DC_PROFILE})
        with patch.object(recovery, "_run", return_value="777\n") as run:
            first = recovery.capture_recovery(selected, controller_pid=20)
            self.assertEqual(recovery.recheck_recovery(first, controller_pid=21), first)
            self.assertEqual(run.call_count, 2)
            self.assertIn("--user", run.call_args.args[0])
            self.assertIn(recovery.DC_SERVICE, run.call_args.args[0])
        selected.recovery_peer_ssh_alias = "mac-ts"
        with self.assertRaisesRegex(RuntimeError, "explicit OpenSSH"):
            recovery._selection(selected)

    def test_absent_changed_or_controller_dc_pid_is_refused(self):
        selected = {"profile": recovery.DC_PROFILE}
        for value in ("0", "bad", "20"):
            with patch.object(recovery, "_run", return_value=value), self.subTest(value=value):
                with self.assertRaisesRegex(RuntimeError, "DC rescue"):
                    recovery._observe(selected, 20)
        with patch.object(recovery, "_run", side_effect=["777", "778"]):
            first = recovery._observe(selected, 20)
            with self.assertRaisesRegex(RuntimeError, "identity changed"):
                recovery.recheck_recovery(first, controller_pid=21)


class ObservationProcessOwnershipTests(unittest.TestCase):
    def _inert_child(self):
        from contextlib import ExitStack
        from unittest.mock import MagicMock, Mock
        child = SimpleNamespace(pid=987654321, returncode=None,
                                stdout=Mock(), stderr=Mock(), wait=Mock())
        selector = MagicMock()
        selector.__enter__.return_value = selector
        selector.get_map.return_value = {}
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.object(recovery.subprocess, "Popen", return_value=child))
        stack.enter_context(patch.object(recovery.selectors, "DefaultSelector", return_value=selector))
        stack.enter_context(patch.object(recovery.os, "set_blocking"))
        kill = stack.enter_context(patch.object(recovery.os, "killpg"))
        return child, kill

    def test_reaped_nonzero_child_is_never_signalled_again(self):
        with patch.object(recovery.os, "killpg") as kill:
            with self.assertRaisesRegex(RuntimeError, "exited 7"):
                recovery._run([sys.executable, "-c", "raise SystemExit(7)"], 3)
            kill.assert_not_called()

    def test_reaped_child_with_invalid_utf8_is_never_signalled_again(self):
        with patch.object(recovery.os, "killpg") as kill:
            with self.assertRaises(UnicodeDecodeError):
                recovery._run([sys.executable, "-c", "import os; os.write(1, bytes([255]))"], 3)
            kill.assert_not_called()

    def test_cleanup_wait_failure_preserves_original_timeout(self):
        child, kill = self._inert_child()
        primary = subprocess.TimeoutExpired(["inert"], .1)
        cleanup = RuntimeError("inert cleanup wait failed")
        child.wait.side_effect = [primary, cleanup]
        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            recovery._run(["inert"], .1)
        self.assertIs(caught.exception, primary)
        kill.assert_called_once_with(child.pid, recovery.signal.SIGKILL)
        self.assertEqual(child.wait.call_count, 2)
        self.assertEqual(child.wait.call_args.kwargs, {"timeout": 3})
        self.assertEqual(primary.recovery_cleanup_errors,
                         (("wait", "RuntimeError", "inert cleanup wait failed"),))
        child.stdout.close.assert_called_once_with()
        child.stderr.close.assert_called_once_with()

    def test_cleanup_signal_failure_still_attempts_bounded_reap(self):
        child, kill = self._inert_child()
        primary = subprocess.TimeoutExpired(["inert"], .1)
        child.wait.side_effect = [primary, -9]
        kill.side_effect = PermissionError("inert signal denied")
        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            recovery._run(["inert"], .1)
        self.assertIs(caught.exception, primary)
        self.assertEqual(child.wait.call_count, 2)
        self.assertEqual(child.wait.call_args.kwargs, {"timeout": 3})
        self.assertEqual(primary.recovery_cleanup_errors,
                         (("killpg", "PermissionError", "inert signal denied"),))

    def test_wait_that_reaps_before_interrupt_does_not_signal_recycled_pid(self):
        child, kill = self._inert_child()
        primary = KeyboardInterrupt("inert interruption after reap")
        def interrupted_wait(**kwargs):
            child.returncode = 0
            raise primary
        child.wait.side_effect = interrupted_wait
        with self.assertRaises(KeyboardInterrupt) as caught:
            recovery._run(["inert"], .1)
        self.assertIs(caught.exception, primary)
        kill.assert_not_called()
        self.assertEqual(child.wait.call_count, 1)
        child.stdout.close.assert_called_once_with()
        child.stderr.close.assert_called_once_with()

    def test_close_failure_preserves_primary_and_closes_other_pipe(self):
        child, kill = self._inert_child()
        primary = subprocess.TimeoutExpired(["inert"], .1)
        child.wait.side_effect = [primary, -9]
        child.stdout.close.side_effect = OSError("inert stdout close failed")
        with self.assertRaises(subprocess.TimeoutExpired) as caught:
            recovery._run(["inert"], .1)
        self.assertIs(caught.exception, primary)
        kill.assert_called_once_with(child.pid, recovery.signal.SIGKILL)
        child.stderr.close.assert_called_once_with()
        self.assertEqual(primary.recovery_cleanup_errors,
                         (("stdout.close", "OSError", "inert stdout close failed"),))

    def test_close_failure_after_reap_closes_both_pipes_without_signalling(self):
        child, kill = self._inert_child()
        def completed_wait(**kwargs):
            child.returncode = 0
            return 0
        child.wait.side_effect = completed_wait
        first = OSError("inert stdout close failed")
        child.stdout.close.side_effect = first
        child.stderr.close.side_effect = OSError("inert stderr close failed")
        with self.assertRaises(OSError) as caught:
            recovery._run(["inert"], .1)
        self.assertIs(caught.exception, first)
        kill.assert_not_called()
        self.assertEqual(child.wait.call_count, 1)
        child.stdout.close.assert_called_once_with()
        child.stderr.close.assert_called_once_with()
        self.assertEqual(first.recovery_cleanup_errors,
                         (("stderr.close", "OSError", "inert stderr close failed"),))

    def test_nondefault_sigchld_is_refused_before_spawn_without_signal_changes(self):
        def reaper(signum, frame):
            raise AssertionError("inert handler must never be installed or called")
        for disposition in (recovery.signal.SIG_IGN, reaper):
            with self.subTest(disposition=disposition), \
                    patch.object(recovery.signal, "getsignal", return_value=disposition) as current, \
                    patch.object(recovery.signal, "signal") as change, \
                    patch.object(recovery.subprocess, "Popen",
                                 side_effect=AssertionError("inert spawn forbidden")) as launch:
                with self.assertRaisesRegex(RuntimeError, "default SIGCHLD disposition"):
                    recovery._run(["inert"], .1)
                current.assert_called_once_with(recovery.signal.SIGCHLD)
                launch.assert_not_called()
                change.assert_not_called()


if __name__ == "__main__":
    unittest.main()
