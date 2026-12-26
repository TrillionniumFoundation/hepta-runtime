#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Real file-custody and fail-before-mutation controls for the administrator tool."""
import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve(strict=True).parent))
import install
import policy
import preflight
from test_policy import sample_manifest

class InputCustody(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="hepta-sealed-input-")
        self.root = Path(self.tmp.name)
        self.path = self.root/"input"
        self.path.write_bytes(b"exact input\n")
        self.path.chmod(0o644)
        self.pin = install.pin_bytes(self.path, b"exact input\n")

    def tearDown(self):
        self.tmp.cleanup()

    def test_same_fd_complete_bytes_and_physical_identity(self):
        row, raw = policy.capture(self.path, self.pin, owner=os.geteuid(), keep_bytes=True)
        self.assertEqual(raw, b"exact input\n")
        self.assertEqual(row["physical"], policy.physical(self.path.lstat()))

    def test_symlink_file_and_ancestor_are_refused(self):
        link = self.root/"alias"
        link.symlink_to(self.path)
        with self.assertRaises((OSError, policy.Refused)):
            policy.capture(link, self.pin)
        alias = self.root/"directory-alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises((OSError, policy.Refused)):
            policy.capture(alias/"input", self.pin)

    def test_multiple_links_are_refused(self):
        os.link(self.path, self.root/"second")
        with self.assertRaises(policy.Refused):
            policy.capture(self.path, self.pin)

    def test_writable_input_and_wrong_hash_are_refused(self):
        bad = dict(self.pin, sha256="0"*64)
        with self.assertRaises(policy.Refused):
            policy.capture(self.path, bad)
        self.path.chmod(0o666)
        with self.assertRaises(policy.Refused):
            policy.capture(self.path, self.pin)

    def test_same_bytes_name_replacement_during_read_is_refused(self):
        replacement = self.root/"replacement"
        replacement.write_bytes(self.path.read_bytes())
        replacement.chmod(0o644)
        real_read = os.read
        changed = False
        def replace_after_read(fd, count):
            nonlocal changed
            value = real_read(fd, count)
            if value and not changed:
                os.replace(replacement, self.path)
                changed = True
            return value
        with mock.patch.object(policy.os, "read", side_effect=replace_after_read):
            with self.assertRaisesRegex(policy.Refused, r"^(?:input changed while held|input name no longer identifies held file)$"):
                policy.capture(self.path, self.pin)
        self.assertTrue(changed)

class AdministratorRefusal(unittest.TestCase):
    def run_refusal(self, system=None, command=None, target_exists=False):
        obj = sample_manifest()
        raw = json.dumps(obj).encode()
        h = hashlib.sha256(raw).hexdigest()
        observation = {"boot_id": obj["boot_id"], "kernel": obj["distribution"]["kernel"],
                       "apparmor_enabled": "Y", "unprivileged_userns": "1",
                       "restricted_userns": "1"}
        if system:
            observation.update(system)
        def reply(argv, deadline):
            if command:
                return command(argv)
            if "-W" in argv:
                out = "systemd\t"+obj["distribution"]["systemd"]+"\n"
                out += "apparmor\t"+obj["distribution"]["apparmor"]+"\n"
            else:
                out = "LoadState=loaded\nActiveState=active\nMainPID=123\nControlGroup=\n"
            return {"status": "PASS", "stdout": out, "argv": argv}
        with mock.patch.object(install.os, "geteuid", return_value=0), \
             mock.patch.object(preflight, "account_matches"), \
             mock.patch.object(preflight, "system_observation", return_value=observation), \
             mock.patch.object(preflight, "capture_inputs", return_value={"bound": "original"}), \
             mock.patch.object(install, "bounded_command", side_effect=reply), \
             mock.patch.object(preflight, "os_text", return_value="other (enforce)\n"), \
             mock.patch.object(install.os.path, "lexists", return_value=target_exists), \
             mock.patch.object(install, "create_file") as write, \
             mock.patch.object(install, "trusted_directory") as mkdir:
            result = install.apply_installation(raw, h)
            write.assert_not_called()
            mkdir.assert_not_called()
        self.assertEqual(result["status"], "FAIL")
        self.assertFalse(result["automatic_cleanup_performed"])
        return result

    def test_active_manager_refuses_before_any_file_or_policy_change(self):
        result = self.run_refusal()
        self.assertIn("stop the empty dedicated user manager", result["error"])

    def test_boot_or_enforcing_policy_drift_refuses_before_any_change(self):
        for change in ({"boot_id": "different"}, {"restricted_userns": "0"},
                       {"apparmor_enabled": "N"}):
            with self.subTest(change=change):
                self.run_refusal(system=change)

    def test_existing_target_refuses_before_mutation(self):
        obj = sample_manifest()
        def inactive(argv):
            if "-W" in argv:
                out = "systemd\t"+obj["distribution"]["systemd"]+"\n"
                out += "apparmor\t"+obj["distribution"]["apparmor"]+"\n"
            else:
                out = "LoadState=loaded\nActiveState=inactive\nMainPID=0\nControlGroup=\n"
            return {"status": "PASS", "stdout": out, "argv": argv}
        result = self.run_refusal(command=inactive, target_exists=True)
        self.assertIn("already exists", result["error"])

    def test_nonadministrator_refused_before_system_reads(self):
        with mock.patch.object(install.os, "geteuid", return_value=1000), \
             mock.patch.object(preflight, "capture_inputs") as read:
            with self.assertRaisesRegex(policy.Refused, "administrator"):
                install.apply_installation(b"{}", "0"*64)
            read.assert_not_called()

    def test_plan_is_explicit_and_never_starts_or_reconfigures_a_manager(self):
        obj = sample_manifest()
        raw = json.dumps(obj).encode()
        with mock.patch.object(install, "bounded_command") as command:
            result = install.plan(obj, raw, hashlib.sha256(raw).hexdigest())
            command.assert_not_called()
        self.assertFalse(result["manager_will_be_started"])
        self.assertFalse(result["old_policy_will_be_changed"])
        self.assertFalse(result["automatic_downgrade"])

class OriginalCommandOwnership(unittest.TestCase):
    def test_real_completed_child_is_reaped_without_signals(self):
        row = install.bounded_command([sys.executable, "-I", "-B", "-c",
                                       "print('bounded child')"], time.monotonic()+25)
        self.assertEqual(row["status"], "PASS", row)
        self.assertTrue(row["observed_echild"])
        self.assertTrue(row["process_group_absent"])
        self.assertEqual(row["signals"], [])

    def test_real_timeout_stays_failed_and_reaps_original_group(self):
        row = install.bounded_command([sys.executable, "-I", "-B", "-c",
                                       "import time;time.sleep(5)"], time.monotonic()+3.2)
        self.assertEqual(row["status"], "FAIL")
        self.assertTrue(row["timed_out"])
        self.assertTrue(row["observed_echild"])
        self.assertTrue(row["process_group_absent"])
        self.assertEqual(row["signals"], ["SIGKILL_ORIGINAL_UNREAPED_GROUP"])

if __name__ == "__main__":
    unittest.main()
