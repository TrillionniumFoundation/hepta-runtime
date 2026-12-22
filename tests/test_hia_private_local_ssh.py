#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Private local SSH source controls; real connectivity remains a separate gate."""
from __future__ import annotations
import ast
import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

def source(name, filename):
    path = Path(__file__).with_name(filename)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module

support = source("private_ssh_runtime_source", "hia_native_helper_mcp_integration.py")
fixture = source("private_ssh_source", "hia_private_local_ssh.py")


class PrivateLocalSSHControls(unittest.TestCase):
    def test_ordinary_mcp_workflows_run_private_selection_controls_without_enabling_private_mode(self):
        workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
        for name in ("hia-common-native-integration.yml", "hia-audited-candidate-integration.yml"):
            source = (workflows / name).read_text()
            with self.subTest(workflow=name):
                self.assertEqual(source.count("python -I -B tests/test_hia_private_local_ssh.py -v"), 1)
                self.assertIn("'tests/hia_private_local_ssh.py'", source)
                self.assertIn("'tests/test_hia_private_local_ssh.py'", source)
                self.assertNotIn("--allow-private-local-sshd", source)
                self.assertNotIn("--environment-profile private-local-ssh-v1", source)

    def test_shared_environment_router_keeps_all_three_selections_exclusive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            selected = SimpleNamespace(environment_profile=fixture.PROFILE,
                allow_private_local_sshd=True, private_local_root=root,
                allow_disposable_sshd=False, existing_dev_root=None, existing_dev_ssh_target=None)
            uid = root.stat().st_uid or 1000
            with patch.object(support.os, "getuid", return_value=uid), \
                    patch.object(Path, "stat", return_value=SimpleNamespace(
                        st_uid=uid, st_mode=stat.S_IFDIR | 0o700)):
                self.assertEqual(support.environment_workspace(selected, {}), root)
                for field, value in (("allow_disposable_sshd", True), ("existing_dev_root", root),
                        ("existing_dev_ssh_target", "ssh://fixture@127.0.0.1:22")):
                    with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "without other SSH selections"):
                        support.environment_workspace(SimpleNamespace(**{**vars(selected), field: value}), {})
                for profile in (support.GITHUB_ENVIRONMENT, support.EXISTING_DEV_ENVIRONMENT):
                    for extra in ({"allow_private_local_sshd": True, "private_local_root": None},
                                  {"allow_private_local_sshd": False, "private_local_root": root}):
                        args = SimpleNamespace(environment_profile=profile, allow_disposable_sshd=False,
                            existing_dev_root=None, existing_dev_ssh_target=None, **extra)
                        with self.subTest(profile=profile, extra=extra), self.assertRaisesRegex(
                                RuntimeError, "private local fields require their explicit environment profile"):
                            support.environment_workspace(args, {})

    def test_shared_factory_selects_only_the_source_bound_private_fixture(self):
        args = SimpleNamespace(environment_profile=fixture.PROFILE)
        private, output, runtime = Path("/fixture/private"), Path("/fixture/output"), Path("/fixture/runtime")
        environment = {"PATH": "/usr/bin:/bin"}
        with patch.object(support, "private_local_ssh_fixture") as local, \
                patch.object(support, "ExistingDevSSH") as existing, \
                patch.object(support, "DisposableSSH") as disposable:
            for kwargs in ({}, {"runtime_source": runtime}, {"expected_runtime_source": "a" * 40}):
                with self.subTest(kwargs=kwargs), self.assertRaisesRegex(RuntimeError, "selected Runtime source identity"):
                    support.qualification_ssh(args, private, output, environment, **kwargs)
            local.assert_not_called()
            self.assertIs(support.qualification_ssh(args, private, output, environment,
                runtime_source=runtime, expected_runtime_source="a" * 40), local.return_value)
            local.assert_called_once_with(runtime, "a" * 40, private, output, environment)
            local.return_value.start.assert_not_called()
            existing.assert_not_called()
            disposable.assert_not_called()

    def test_private_selection_is_rechecked_before_and_after_each_original_mcp_call(self):
        tree = ast.parse(Path(support.__file__).read_bytes())
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        nodes = [node for node in main.body if isinstance(node, ast.FunctionDef)
                 and node.name in {"check_import_sources", "checked_call"}]
        self.assertEqual(len(nodes), 2)
        for fail_after_dispatch in (False, True):
            ssh, transport = Mock(), Mock()
            ssh.check_selection.side_effect = ([None, RuntimeError("private selection changed")]
                if fail_after_dispatch else RuntimeError("private selection changed"))
            namespace = {"args": SimpleNamespace(environment_profile=fixture.PROFILE),
                "ssh": ssh, "transport": transport,
                "source_import_inventory": Mock(return_value={"source": "unchanged"}),
                "hepta": "source-one", "runtime_source": "source-two",
                "report": {"python_source_imports": [{"source": "unchanged"}, {"source": "unchanged"}]},
                "EXISTING_DEV_ENVIRONMENT": support.EXISTING_DEV_ENVIRONMENT,
                "PRIVATE_LOCAL_ENVIRONMENT": support.PRIVATE_LOCAL_ENVIRONMENT, "require": support.require}
            with tempfile.TemporaryFile(mode="w+b") as timing_journal:
                namespace.update(timed_checked_call=support.timed_checked_call,
                                 timing_journal=timing_journal)
                exec(compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])),
                             "original_private_checked_call", "exec"), namespace)
                with self.subTest(fail_after_dispatch=fail_after_dispatch), self.assertRaisesRegex(
                        RuntimeError, "private selection changed"):
                    namespace["checked_call"]("hia_describe", {})
                self.assertEqual(transport.call.call_count, int(fail_after_dispatch))
                self.assertEqual(ssh.check_selection.call_count, 1 + int(fail_after_dispatch))

    def test_common_cli_preserves_private_selection_before_any_process(self):
        class SelectionObserved(Exception):
            pass

        selected = []

        def observe(args, environment):
            selected.append(vars(args).copy())
            raise SelectionObserved()

        argv = []
        for name in ("runtime", "runtime-source", "hepta", "cold-report", "output"):
            argv.extend(["--" + name, "/unexecuted/" + name])
        argv.extend(["--expected-runtime-source", "a" * 40, "--expected-hepta-source", "b" * 40,
            "--environment-profile", fixture.PROFILE, "--allow-private-local-sshd",
            "--private-local-root", "/unexecuted"])
        with patch.object(support, "environment_workspace", side_effect=observe), \
                patch.object(support.subprocess, "run", side_effect=AssertionError("no process before selection")), \
                self.assertRaises(SelectionObserved):
            support.main(argv)
        self.assertEqual(len(selected), 1)
        self.assertEqual(selected[0]["environment_profile"], fixture.PROFILE)
        self.assertTrue(selected[0]["allow_private_local_sshd"])
        self.assertEqual(selected[0]["private_local_root"], Path("/unexecuted"))
        self.assertFalse(selected[0]["allow_disposable_sshd"])
        self.assertIsNone(selected[0]["existing_dev_ssh_target"])
        self.assertIsNone(selected[0]["existing_dev_root"])

    def instance(self, root):
        user = SimpleNamespace(pw_uid=1000, pw_name="fixture", pw_dir=str(root))
        with patch.object(fixture.os, "getuid", return_value=1000), \
                patch.object(fixture.pwd, "getpwuid", return_value=user), \
                patch.object(fixture, "workspace", return_value=root):
            return fixture.PrivateLocalSSH(root, root, {"UNRELATED_SECRET": "never-retained"},
                run_command=lambda *a, **k: None, validate_policy=lambda *a, **k: None)

    def test_private_selection_is_explicit_and_never_inherits_github_permission(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            args = SimpleNamespace(environment_profile=fixture.PROFILE,
                allow_private_local_sshd=True, allow_disposable_sshd=False,
                private_local_root=root, existing_dev_root=None, existing_dev_ssh_target=None)
            with patch.object(support.os, "getuid", return_value=root.stat().st_uid or 1000), \
                    patch.object(Path, "stat", return_value=SimpleNamespace(
                        st_uid=root.stat().st_uid or 1000, st_mode=stat.S_IFDIR | 0o700)):
                self.assertEqual(support.private_local_workspace(args, {}), root)
                for field, value in [("allow_private_local_sshd", False), ("allow_disposable_sshd", True),
                        ("environment_profile", "github-disposable-ssh-v1"),
                        ("existing_dev_ssh_target", "ssh://fixture@127.0.0.1:22")]:
                    bad = SimpleNamespace(**{**vars(args), field: value})
                    with self.subTest(field=field), self.assertRaises(RuntimeError):
                        support.private_local_workspace(bad, {"GITHUB_ACTIONS": "true",
                            "RUNNER_ENVIRONMENT": "github-hosted"})
                with self.assertRaisesRegex(RuntimeError, "inherited producer"):
                    support.private_local_workspace(args, {"HEPTA_HIA_AGENT_WORKER": "unselected"})

    def test_generated_policy_has_no_dynamic_auth_or_ambient_known_hosts(self):
        raw = fixture.client_config(Path("/private/run/ssh"), "fixture", 2222)
        rows = dict(line.split(None, 1) for line in raw.splitlines())
        self.assertEqual(rows["Host"], "*")
        self.assertEqual(rows["HostName"], "127.0.0.1")
        self.assertEqual(rows["StrictHostKeyChecking"], "yes")
        self.assertEqual(rows["IdentityAgent"], "none")
        self.assertEqual(rows["UserKnownHostsFile"], "/private/run/ssh/known_hosts")
        self.assertEqual(rows["GlobalKnownHostsFile"], "/dev/null")
        for key in ["Include", "Match", "ProxyCommand", "ProxyJump", "LocalCommand",
                    "KnownHostsCommand", "LocalForward", "RemoteForward"]:
            self.assertNotIn(key, rows)

    def test_private_argv_matches_original_runtime_flags_with_only_explicit_config_added(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            selected = self.instance(root)
            selected.target = "ssh://fixture@127.0.0.1:2222"
            expected = ["/usr/bin/ssh", "-F", str(root / "ssh/ssh_config"), "-T", "-o",
                "BatchMode=yes", "-o", "ConnectTimeout=8", "-o", "StrictHostKeyChecking=yes",
                "-o", "ForwardAgent=no", "-o", "UpdateHostKeys=no", selected.target]
            self.assertEqual(selected.argv(), expected)
            self.assertEqual(selected.argv(describe=True), ["/usr/bin/ssh", "-G", *expected[1:]])
            self.assertNotIn("UNRELATED_SECRET", selected.env)
            self.assertNotIn("SSH_AUTH_SOCK", selected.env)
            self.assertNotIn("GITHUB_ACTIONS", selected.env)

    def test_private_file_requires_single_owned_regular_inode_and_detects_mutations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "fixture"
            path.write_bytes(b"public test fixture")
            path.chmod(0o600)
            original = fixture.file_identity(path, private=True)
            path.write_bytes(b"changed fixture")
            self.assertNotEqual(original, fixture.file_identity(path, private=True))
            path.chmod(0o644)
            with self.assertRaisesRegex(RuntimeError, "ownership"):
                fixture.file_identity(path, private=True)
            path.chmod(0o600)
            alias = root / "alias"
            os.link(path, alias)
            with self.assertRaisesRegex(RuntimeError, "ownership"):
                fixture.file_identity(path, private=True)
            alias.unlink()
            alias.symlink_to(path)
            with self.assertRaisesRegex(RuntimeError, "symlink"):
                fixture.file_identity(alias, private=True)

    def test_cleanup_removes_only_created_credential_inodes_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            selected = self.instance(root)
            own = selected.directory / "client_key"
            selected.write(own, b"inert synthetic key")
            foreign = selected.directory / "host_key"
            selected.write(foreign, b"original synthetic key")
            replacement = selected.directory / "replacement"
            replacement.write_bytes(b"foreign synthetic data")
            replacement.chmod(0o600)
            os.replace(replacement, foreign)
            with patch.object(selected, "check_selection"):
                first = selected.close()
                second = selected.close()
            self.assertFalse(own.exists())
            self.assertEqual(foreign.read_bytes(), b"foreign synthetic data")
            self.assertTrue(any("different credential inode" in error for error in first))
            self.assertEqual(first, second)

    def test_failed_command_retains_original_capture_and_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            selected = self.instance(root)
            captures = []
            def run(argv, **kwargs):
                captures.append(kwargs)
                return subprocess.CompletedProcess(argv, 255, b"", b"retained failure")
            selected.run_command = run
            with self.assertRaisesRegex(RuntimeError, "prerequisite failed"):
                selected.run(["/unexecuted/fixture"], label="failure-control")
            self.assertEqual(selected.commands[0]["status"], "HOLD")
            self.assertEqual(captures[0]["timeout"], 30)
            self.assertNotIn("UNRELATED_SECRET", captures[0]["environment"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
