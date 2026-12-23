# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original-output and owned-cleanup controls; no account or manager operations."""
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("installed_ci", Path(__file__).with_name("qualify_installation.py"))
q = importlib.util.module_from_spec(spec); spec.loader.exec_module(q)


class PrivateRootFilesystem:
    """Real unprivileged private files with only their uid/gid modeled as root."""
    def __init__(self, root):
        self.root = root; self.paths = {}; self.closed = []; self.chmods = []
        self.overrides = {}; self.after_chmod = None

    def __getattr__(self, name): return getattr(os, name)

    def path(self, name, dir_fd=None):
        if str(name) == "/": return self.root
        return self.paths[dir_fd] / name if dir_fd is not None else Path(name)

    def model(self, info, path):
        fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_gid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        values = {key: getattr(info, key) for key in fields}
        values.update(st_uid=0, st_gid=0); values.update(self.overrides.get(path, {}))
        return SimpleNamespace(**values)

    def open(self, name, flags, *, dir_fd=None):
        path = self.path(name, dir_fd)
        fd = os.open(path if str(name) == "/" else name, flags, dir_fd=None if str(name) == "/" else dir_fd)
        self.paths[fd] = path
        return fd

    def stat(self, name, *, dir_fd=None, follow_symlinks=False):
        path = self.path(name, dir_fd)
        info = os.stat(path if str(name) == "/" else name,
            dir_fd=None if str(name) == "/" else dir_fd, follow_symlinks=follow_symlinks)
        return self.model(info, path)

    def fstat(self, fd): return self.model(os.fstat(fd), self.paths[fd])

    def fchmod(self, fd, mode):
        self.chmods.append((self.paths[fd], mode)); os.fchmod(fd, mode)
        if self.after_chmod: self.after_chmod()

    def close(self, fd):
        self.closed.append(fd); os.close(fd)


class HostedRunnerPermissionControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-private-runner-sudoers-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "private-root"; self.root.mkdir(mode=0o755)
        (self.root / "etc").mkdir(mode=0o755)
        (self.root / "etc/sudoers.d").mkdir(mode=0o755)
        self.original = b"# retained original CI authorization\nrunner ALL=(ALL) NOPASSWD: ALL\n"
        self.rule = self.root / "etc/sudoers.d/runner"
        self.rule.write_bytes(self.original); self.rule.chmod(0o644)
        self.output = Path(temporary.name) / "evidence"; self.output.mkdir()
        self.fs = PrivateRootFilesystem(self.root); self.record = {}

    def invoke(self):
        try: q.tighten_original_runner_rule(self.output, self.record, fs=self.fs)
        finally:
            self.assertEqual(set(self.fs.paths), set(self.fs.closed))
            self.assertEqual(len(self.fs.closed), len(set(self.fs.closed)))

    def test_only_removes_bits_from_same_regular_file_and_retains_original(self):
        before = self.rule.stat()
        self.invoke()
        after = self.rule.stat()
        self.assertEqual((after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns),
            (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns))
        self.assertEqual(stat.S_IMODE(after.st_mode), 0o440)
        self.assertEqual(self.rule.read_bytes(), self.original)
        self.assertEqual((self.output / "hosted-runner-sudoers.original").read_bytes(), self.original)
        self.assertEqual(self.fs.chmods, [(self.rule, 0o440)])
        self.assertTrue(self.record["contents_unchanged"] and self.record["mode_change_confirmed"])
        saved = json.loads((self.output / "hosted-runner-sudoers.before.json").read_bytes())
        self.assertEqual(saved["before"]["st_mode"], before.st_mode)
        self.assertFalse(saved["mode_change_attempted"])

    def test_existing_exact_mode_is_observed_without_mutation(self):
        self.rule.chmod(0o440); self.invoke()
        self.assertFalse(self.fs.chmods)
        self.assertFalse(self.record["mode_change_attempted"])
        self.assertFalse(self.record["mode_change_confirmed"])
        self.assertTrue(self.record["contents_unchanged"])

    def test_missing_read_permissions_are_never_added(self):
        for mode in (0o400, 0o600):
            with self.subTest(mode=oct(mode)):
                self.rule.chmod(mode)
                with self.assertRaisesRegex(ValueError, "without adding rights"):
                    q.tighten_original_runner_rule(self.output, {}, fs=self.fs)
                self.assertEqual(stat.S_IMODE(self.rule.stat().st_mode), mode)
        self.assertFalse(self.fs.chmods)

    def test_writable_or_executable_authority_is_not_adopted(self):
        for mode in (0o664, 0o666, 0o744, 0o4644):
            with self.subTest(mode=oct(mode)):
                self.rule.chmod(mode)
                with self.assertRaisesRegex(ValueError, "writable authority"):
                    q.tighten_original_runner_rule(self.output, {}, fs=self.fs)
        self.assertFalse(self.fs.chmods)

    def test_symlink_is_not_followed(self):
        target = self.root / "target"; self.rule.rename(target); self.rule.symlink_to(target)
        with self.assertRaises(OSError): self.invoke()
        self.assertFalse(self.fs.chmods); self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)

    def test_hardlink_is_not_mutated(self):
        os.link(self.rule, self.root / "shared")
        with self.assertRaisesRegex(ValueError, "one bounded original"): self.invoke()
        self.assertFalse(self.fs.chmods)

    def test_fifo_is_opened_nonblocking_and_refused(self):
        self.rule.unlink(); os.mkfifo(self.rule)
        with self.assertRaisesRegex(ValueError, "one bounded original"): self.invoke()
        self.assertFalse(self.fs.chmods)

    def test_nonroot_file_owner_or_group_refuses(self):
        for key in ("st_uid", "st_gid"):
            with self.subTest(key=key):
                self.fs.overrides[self.rule] = {key: 1001}
                with self.assertRaisesRegex(ValueError, "root-owned"):
                    q.tighten_original_runner_rule(self.output, {}, fs=self.fs)
        self.assertFalse(self.fs.chmods)

    def test_nonroot_or_writable_parent_refuses(self):
        parent = self.root / "etc/sudoers.d"
        self.fs.overrides[parent] = {"st_uid": 1001}
        with self.assertRaisesRegex(ValueError, "directory ownership"):
            q.tighten_original_runner_rule(self.output, {}, fs=self.fs)
        self.fs.overrides.clear(); parent.chmod(0o775)
        with self.assertRaisesRegex(ValueError, "directory ownership"):
            q.tighten_original_runner_rule(self.output, {}, fs=self.fs)
        self.assertFalse(self.fs.chmods)

    def test_empty_or_oversize_original_refuses(self):
        for raw in (b"", b"x" * 65537):
            with self.subTest(size=len(raw)):
                self.rule.write_bytes(raw)
                with self.assertRaisesRegex(ValueError, "bounded original"):
                    q.tighten_original_runner_rule(self.output, {}, fs=self.fs)
        self.assertFalse(self.fs.chmods)

    def replace_rule(self):
        self.rule.rename(self.root / "captured-original")
        self.rule.write_bytes(b"replacement must remain untouched\n"); self.rule.chmod(0o644)

    def test_path_replacement_during_evidence_write_prevents_chmod(self):
        original_publish = q.publish
        def retain_then_replace(path, value):
            original_publish(path, value)
            if path.name == "hosted-runner-sudoers.before.json": self.replace_rule()
        with patch.object(q, "publish", side_effect=retain_then_replace), self.assertRaisesRegex(ValueError, "identity changed"):
            self.invoke()
        self.assertFalse(self.fs.chmods)
        self.assertEqual(stat.S_IMODE(self.rule.stat().st_mode), 0o644)

    def test_replacement_after_chmod_is_refused_and_replacement_is_not_modified(self):
        self.fs.after_chmod = self.replace_rule
        with self.assertRaisesRegex(ValueError, "identity changed"): self.invoke()
        self.assertEqual(stat.S_IMODE(self.rule.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE((self.root / "captured-original").stat().st_mode), 0o440)
        self.assertFalse(self.record["mode_change_confirmed"])

    def test_held_writer_change_after_chmod_refuses(self):
        writer = os.open(self.rule, os.O_WRONLY); self.addCleanup(os.close, writer)
        self.fs.after_chmod = lambda: os.pwrite(writer, b"!", 0)
        with self.assertRaisesRegex(ValueError, "identity or final mode"):
            self.invoke()
        self.assertFalse(self.record["contents_unchanged"])
        self.assertEqual((self.output / "hosted-runner-sudoers.original").read_bytes(), self.original)

    def test_chmod_failure_retains_original_failure_without_success(self):
        with patch.object(self.fs, "fchmod", side_effect=PermissionError("original denied chmod")), \
            self.assertRaisesRegex(PermissionError, "original denied"):
            self.invoke()
        self.assertTrue(self.record["mode_change_attempted"])
        self.assertFalse(self.record["mode_change_confirmed"])
        self.assertEqual(stat.S_IMODE(self.rule.stat().st_mode), 0o644)


class HostedRunnerSelectionControls(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(ephemeral_ci_fixture=True, tighten_hosted_runner_sudoers_mode=True, token="12345-1")
        self.receiver = SimpleNamespace(pw_name="runner", pw_uid=1001, pw_gid=1002)
        self.environment = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": "TrillionniumFoundation/hepta-runtime", "GITHUB_RUN_ID": "12345",
            "GITHUB_RUN_ATTEMPT": "1", "SUDO_UID": "1001", "SUDO_GID": "1002"}

    def test_exact_explicit_selection_retains_actual_ci_metadata(self):
        self.assertEqual(q.hosted_runner_identity(self.args, self.receiver, self.environment), self.environment)

    def test_each_missing_or_different_identity_refuses(self):
        for key in self.environment:
            for value in (None, "different"):
                with self.subTest(key=key, value=value):
                    environment = dict(self.environment)
                    if value is None: del environment[key]
                    else: environment[key] = value
                    with self.assertRaises(ValueError): q.hosted_runner_identity(self.args, self.receiver, environment)

    def test_explicit_flags_token_and_original_runner_are_required(self):
        for obj, key, value in ((self.args, "ephemeral_ci_fixture", False),
            (self.args, "tighten_hosted_runner_sudoers_mode", False), (self.args, "token", "999-1"),
            (self.receiver, "pw_name", "existing-user"), (self.receiver, "pw_uid", 0), (self.receiver, "pw_gid", 0)):
            with self.subTest(key=key), patch.object(obj, key, value), self.assertRaises(ValueError):
                q.hosted_runner_identity(self.args, self.receiver, self.environment)

    def test_preparation_keeps_original_global_check_after_exact_mode_capture(self):
        with tempfile.TemporaryDirectory(prefix="hia-private-preparation-") as root:
            output = Path(root); report = {}; order = []
            def tighten(path, record): order.append("capture-and-tighten"); record["contents_unchanged"] = True
            def global_check(argv, path, label, **kwargs):
                self.assertEqual(order, ["capture-and-tighten"])
                self.assertEqual(argv, ["/usr/sbin/visudo", "-c"])
                self.assertEqual(kwargs, {"timeout": 10})
                order.append("original-global-check"); return {"returncode": 0}, b"original output"
            with patch.dict(q.os.environ, self.environment, clear=True), \
                patch.object(q, "tighten_original_runner_rule", side_effect=tighten), \
                patch.object(q, "expect_success", side_effect=global_check):
                q.prepare_hosted_runner_sudoers(self.args, self.receiver, output, report)
            self.assertEqual(report["hosted_runner_sudoers_preparation"]["status"], "PREPARED")
            self.assertFalse(report["hosted_runner_sudoers_preparation"]["worker_execution_qualified"])

    def test_selection_failure_precedes_any_rule_open_or_global_command(self):
        with tempfile.TemporaryDirectory(prefix="hia-private-preparation-refusal-") as root:
            output = Path(root); report = {}
            with patch.dict(q.os.environ, {}, clear=True), patch.object(q, "tighten_original_runner_rule") as tighten, \
                patch.object(q, "expect_success") as run, self.assertRaises(ValueError):
                q.prepare_hosted_runner_sudoers(self.args, self.receiver, output, report)
            tighten.assert_not_called(); run.assert_not_called()
            saved = json.loads((output / "hosted-runner-sudoers-preparation.json").read_bytes())
            self.assertEqual(saved["status"], "REFUSED")

    def test_global_check_failure_is_retained_and_never_becomes_qualified(self):
        with tempfile.TemporaryDirectory(prefix="hia-private-global-refusal-") as root:
            output = Path(root); report = {}
            with patch.dict(q.os.environ, self.environment, clear=True), patch.object(q, "tighten_original_runner_rule"), \
                patch.object(q, "expect_success", side_effect=ValueError("original global visudo rejected")), \
                self.assertRaisesRegex(ValueError, "global visudo"):
                q.prepare_hosted_runner_sudoers(self.args, self.receiver, output, report)
            saved = json.loads((output / "hosted-runner-sudoers-preparation.json").read_bytes())
            self.assertEqual(saved["status"], "REFUSED")
            self.assertFalse(saved["worker_execution_qualified"])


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


class ExistingSystemManagerReadinessControls(unittest.TestCase):
    def observe(self, root, code, stdout, stderr=b""):
        report = {}
        with patch.object(q, "command", return_value=({"returncode": code}, stdout, stderr)) as run:
            try:
                q.wait_existing_system_manager(root, report)
            finally:
                run.assert_called_once_with(
                    ["/usr/bin/systemctl", "--system", "--no-ask-password", "is-system-running", "--wait"],
                    root, "existing-system-manager-readiness", timeout=60)
        return report

    def test_ready_states_keep_exact_readonly_command_and_no_worker_authority(self):
        for code, stdout in ((0, b"running\n"), (1, b"degraded\n")):
            with self.subTest(state=stdout), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); report = self.observe(root, code, stdout)
                saved = json.loads((root / "existing-system-manager-readiness-summary.json").read_bytes())
                self.assertEqual(saved, report["system_manager_readiness"])
                self.assertEqual(saved["status"], "READY_FOR_ORIGINAL_QUALIFICATION")
                self.assertEqual(saved["observation_limit_seconds"], 60)
                for key in ("automatic_retry", "manager_started", "security_policy_changed", "worker_execution_qualified"):
                    self.assertIs(saved[key], False)

    def test_booting_and_shutdown_states_are_never_admitted_or_retried(self):
        for state in (b"starting\n", b"initializing\n", b"stopping\n", b"maintenance\n", b"offline\n", b"unknown\n"):
            with self.subTest(state=state), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                with self.assertRaisesRegex(ValueError, "original ready state"):
                    self.observe(root, 1, state)
                saved = json.loads((root / "existing-system-manager-readiness-summary.json").read_bytes())
                self.assertEqual(saved["status"], "UNAVAILABLE")
                self.assertEqual(saved["stdout_hex"], state.hex())
                self.assertFalse(saved["worker_execution_qualified"])

    def test_wrong_exit_or_ambiguous_output_cannot_supply_ready_state(self):
        for code, stdout, stderr in ((1, b"running\n", b""), (0, b"degraded\n", b""),
                (-9, b"degraded\n", b""), (True, b"degraded\n", b""),
                (0, b"running\nstarting\n", b""), (0, b"running\n", b"query warning"),
                (0, b"running", b""), (0, b"\xff\n", b"")):
            with self.subTest(code=code, stdout=stdout), tempfile.TemporaryDirectory() as tmp:
                with self.assertRaisesRegex(ValueError, "original ready state"):
                    self.observe(Path(tmp), code, stdout, stderr)

    def test_oversize_observation_refuses_before_decoding(self):
        for stdout, stderr in ((b"x" * 16385, b""), (b"running\n", b"x" * 4097)):
            with self.subTest(size=(len(stdout), len(stderr))), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                with self.assertRaisesRegex(ValueError, "exceeds its bound"):
                    self.observe(root, 0, stdout, stderr)
                saved = json.loads((root / "existing-system-manager-readiness-summary.json").read_bytes())
                self.assertEqual(saved["status"], "UNAVAILABLE")
                self.assertNotIn("observed_state", saved)

    def test_original_deadline_or_query_error_is_retained_without_retry(self):
        for error in (TimeoutError("original readiness deadline"), PermissionError("original query denied")):
            with self.subTest(error=type(error).__name__), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp); report = {}
                with patch.object(q, "command", side_effect=error) as run, self.assertRaises(type(error)):
                    q.wait_existing_system_manager(root, report)
                run.assert_called_once()
                saved = json.loads((root / "existing-system-manager-readiness-summary.json").read_bytes())
                self.assertEqual(saved["status"], "UNAVAILABLE")
                self.assertEqual(saved["error"], type(error).__name__ + ": " + str(error))
                self.assertFalse(saved["automatic_retry"])
                self.assertFalse(saved["worker_execution_qualified"])

    def test_unready_manager_precedes_any_fixture_account_or_installation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); report = {}
            with patch.object(q, "wait_existing_system_manager", side_effect=TimeoutError("not ready")) as ready, \
                    patch.object(q, "expect_success") as run, self.assertRaisesRegex(TimeoutError, "not ready"):
                q.prepare_and_qualify(None, None, None, root / "home", root / "stage", [],
                    "unused-fixture-account", root, report)
            ready.assert_called_once_with(root, report)
            run.assert_not_called()


if __name__ == "__main__": unittest.main()
