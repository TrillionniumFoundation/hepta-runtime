#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Local controls only. Never create a fixture, spawn a process or contact a host."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import runtime_echo as driver


class Controls(unittest.TestCase):
    base = ["--hepta-root", "/source", "--controls", "/controls", "--runtime", "/binary",
            "--expected-runtime-source", "d" * 40, "--expected-runtime-sha256", "e" * 64]
    real = ["--environment-profile", driver.PROFILE, "--private-local-root", "/selected",
            "--allow-private-local-sshd", "--allow-job-network",
            "--campaign-id", "new", "--output", "/selected/result"]

    def test_no_default_action_or_implicit_authorization(self):
        with patch.object(driver, "admit") as admission, redirect_stdout(StringIO()):
            self.assertEqual(driver.main([]), 0)
            admission.assert_not_called()
        for args in (["run", *self.base], ["preflight", *self.base, *self.real],
                     ["run", *self.base, *self.real, "--existing-dev-ssh-target", "other"],
                     ["run", *self.base, *self.real, "--evaluate"],
                     ["run", *self.base, *self.real, "--runtime-config", "other"],
                     ["run", *self.base, *self.real, "--allow-disposable-sshd"]):
            with self.subTest(args=args), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                driver.options(args)
        for field in ("--allow-private-local-sshd", "--allow-job-network", "--environment-profile",
                      "--private-local-root", "--campaign-id", "--output"):
            with self.subTest(field=field), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                driver.options(["run", *self.base, *(arg for arg in self.real if arg != field)])

    def test_profile_and_pins_are_explicit(self):
        args = driver.options(["run", *self.base, *self.real])
        self.assertTrue(args.allow_private_local_sshd and args.allow_job_network)
        self.assertFalse(args.allow_disposable_sshd)
        self.assertIsNone(args.existing_dev_ssh_target)
        self.assertIsNone(args.existing_dev_root)
        for wrong in (["run", *self.base, *self.real, "--environment-profile", "github-disposable-ssh-v1"],
                      ["preflight", *self.base, "--expected-runtime-source", "short"],
                      ["preflight", *self.base, "--expected-runtime-sha256", "d" * 40]):
            with self.subTest(wrong=wrong), redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                driver.options(wrong)
        args.allow_job_network = False
        with self.assertRaises(driver.Hold):
            driver.configuration(args, None, {}, None)

    def test_exact_owner_key_rules(self):
        helper = SimpleNamespace(encoded=lambda value: json.dumps(
            value, sort_keys=True, separators=(",", ":")).encode())
        first = {"catalog_sha256": "c" * 64, "worker_sha256": "a" * 64}
        changed = dict(first, worker_sha256="b" * 64)
        for name, key in (("hia_describe", "observation_key"), ("hia_emit", "request_key")):
            original = driver.operation(helper, first, name, {key: "campaign/a"})
            related = driver.operation(helper, changed, name, {key: "campaign/a"})
            other = driver.operation(helper, first, name, {key: "campaign/b"})
            self.assertEqual(original[0], related[0])
            self.assertNotEqual(original[1], related[1])
            self.assertNotEqual(original[0], other[0])
        self.assertNotEqual(driver.operation(helper, first, "hia_read", {})[0],
                            driver.operation(helper, changed, "hia_read", {})[0])

    def test_cleanup_does_not_cancel_unrelated_job(self):
        helper = Mock()
        helper.job_ids.return_value = ["unrelated"]
        report = {"cleanup_errors": [], "dispatched": {}}
        with patch.object(Path, "glob", return_value=[]):
            driver.reconcile(helper, None, None, report, {"state_dir": "/unused"})
        helper.generic_call.assert_not_called()
        self.assertTrue(report["cleanup_errors"])

    def test_unchanged_foreign_owner_cannot_be_promoted(self):
        helper = Mock()
        helper.job_ids.return_value = ["unknown"]
        report = {"cleanup_errors": [], "dispatched": {}, "owners": []}
        with patch.object(Path, "glob", return_value=[]), self.assertRaises(driver.Hold):
            driver.reconcile(helper, None, None, report, {"state_dir": "/unused"})
        helper.generic_call.assert_not_called()


if __name__ == "__main__":
    unittest.main()
