# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original-output and owned-cleanup controls; no account or manager operations."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("installed_ci", Path(__file__).with_name("qualify_installation.py"))
q = importlib.util.module_from_spec(spec); spec.loader.exec_module(q)


class FixtureCustodyControls(unittest.TestCase):
    def test_retains_original_bytes_without_following_symlinks_or_opening_fifos(self):
        with tempfile.TemporaryDirectory(prefix="hia-installed-retention-") as temporary:
            root = Path(temporary); source = root / "source"; source.mkdir()
            (source / "nested").mkdir(); (source / "nested" / "original.bin").write_bytes(b"original\x00bytes")
            (root / "outside").write_bytes(b"must not be read")
            (source / "link").symlink_to(root / "outside")
            os.mkfifo(source / "fifo")
            result = q.retain_regular_tree(source, root / "retained", os.getuid())
            self.assertEqual((root / "retained/nested/original.bin").read_bytes(), b"original\x00bytes")
            self.assertEqual([row["path"] for row in result["regular_files"]], ["nested/original.bin"])
            self.assertEqual({row["path"] for row in result["non_regular_objects"]}, {"link", "fifo"})
            self.assertTrue(all(row["read_or_followed"] is False for row in result["non_regular_objects"]))
            self.assertFalse((root / "retained/link").exists())

    def test_hardlinked_evidence_refuses_instead_of_adopting_shared_bytes(self):
        with tempfile.TemporaryDirectory(prefix="hia-installed-hardlink-") as temporary:
            root = Path(temporary); source = root / "source"; source.mkdir()
            (source / "one").write_bytes(b"shared"); os.link(source / "one", source / "two")
            with self.assertRaisesRegex(ValueError, "member bound"):
                q.retain_regular_tree(source, root / "retained", os.getuid())

    def test_evidence_path_replacement_during_read_refuses(self):
        with tempfile.TemporaryDirectory(prefix="hia-installed-race-") as temporary:
            root = Path(temporary); source = root / "source"; source.mkdir()
            original = source / "one"; original.write_bytes(b"original")
            real_read = q.os.read; replaced = False
            def read(fd, count):
                nonlocal replaced
                raw = real_read(fd, count)
                if raw and not replaced:
                    replaced = True
                    original.rename(source / "old")
                    original.write_bytes(b"replaced")
                return raw
            with patch.object(q.os, "read", side_effect=read), self.assertRaisesRegex(ValueError, "identity changed"):
                q.retain_regular_tree(source, root / "retained", os.getuid())

    def test_operator_transition_has_no_login_session_or_inherited_environment(self):
        account = SimpleNamespace(pw_uid=1234, pw_gid=1235, pw_name="owned", pw_dir="/private/owned")
        argv = q.as_operator(account, ["/usr/bin/python3", "-B", "/private/program.py"])
        self.assertEqual(argv[:9], ["/usr/bin/setpriv", "--reuid", "1234", "--regid", "1235",
            "--init-groups", "--", "/usr/bin/env", "-i"])
        self.assertNotIn("runuser", " ".join(argv))
        self.assertNotIn("sudo", " ".join(argv))
        self.assertEqual(argv[-3:], ["/usr/bin/python3", "-B", "/private/program.py"])


class FixtureRemovalControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-installed-cleanup-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.home = self.root / "home"; self.home.mkdir()
        self.output = self.root / "output"; self.output.mkdir()
        self.owner = {"name": "owned", "uid": 1234, "gid": 1235, "home": str(self.home)}
        self.report = {"status": "FAILED", "new_operator": self.owner, "installation": None,
            "installation_attempted": True, "cleanup_errors": [], "kernel_policy_before": {"original": "policy"}}
        self.receiver = SimpleNamespace(pw_uid=1001, pw_gid=1001)
        self.patches = [patch.object(q, "kernel_policy", return_value={"original": "policy"}),
            patch.object(q, "chown_private_tree"), patch.object(q, "expect_success"),
            patch.object(q.pwd, "getpwnam", return_value=SimpleNamespace(
                pw_uid=1234, pw_gid=1235, pw_dir=str(self.home)))]
        self.policy, self.chown, self.run, self.lookup = [p.start() for p in self.patches]
        for p in self.patches: self.addCleanup(p.stop)

    def finish(self):
        q.finish_fixture(self.report, self.root / "stage", ["--policy-sha256", "a" * 64],
            self.home, self.output, self.receiver)

    def install_result(self):
        self.report["installation"] = {"installation": "/root/exact/INSTALLATION.json", "installation_sha256": "c" * 64}
        self.run.return_value = ({"returncode": 0}, q.canonical({"status": "REMOVED"}))

    def test_unknown_install_preserves_account_and_never_uninstalls(self):
        self.finish()
        self.run.assert_not_called(); self.lookup.assert_not_called()
        self.assertFalse(self.report.get("fixture_account_removed", False))
        self.assertIn("installation result is unknown", " ".join(self.report["cleanup_errors"]))
        self.assertEqual(json.loads((self.output / "REPORT.json").read_bytes())["status"], "FAILED")

    def test_active_original_root_owner_refuses_uninstall_and_account_deletion(self):
        self.install_result()
        with patch.object(q, "retain_root_records", return_value={"active_count": 1}): self.finish()
        self.run.assert_not_called(); self.lookup.assert_not_called()
        self.assertIn("active or unknown", " ".join(self.report["cleanup_errors"]))

    def test_exact_removed_grant_precedes_only_original_account_deletion(self):
        self.install_result()
        with patch.object(q, "retain_root_records", return_value={"active_count": 0}): self.finish()
        self.assertEqual(self.run.call_count, 2)
        first = self.run.call_args_list[0].args[0]
        self.assertIn("remove", first)
        self.assertEqual(first[first.index("--installation") + 1], "/root/exact/INSTALLATION.json")
        self.assertEqual(first[first.index("--installation-sha256") + 1], "c" * 64)
        self.assertEqual(self.run.call_args_list[1].args[0], ["/usr/sbin/userdel", "--remove", "owned"])
        self.assertTrue(self.report["fixture_account_removed"])

    def test_changed_original_account_is_never_removed(self):
        self.install_result(); self.lookup.return_value.pw_uid += 1
        with patch.object(q, "retain_root_records", return_value={"active_count": 0}): self.finish()
        self.assertEqual(self.run.call_count, 1)
        self.assertFalse(self.report.get("fixture_account_removed", False))
        self.assertIn("account identity changed", " ".join(self.report["cleanup_errors"]))

    def test_unknown_removal_never_deletes_account(self):
        self.install_result(); self.run.side_effect = TimeoutError("original uninstall result unknown")
        with patch.object(q, "retain_root_records", return_value={"active_count": 0}): self.finish()
        self.assertEqual(self.run.call_count, 1); self.lookup.assert_not_called()
        self.assertFalse(self.report.get("fixture_account_removed", False))


if __name__ == "__main__": unittest.main()
