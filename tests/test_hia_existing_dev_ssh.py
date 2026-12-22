#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source controls for existing-dev selection; no SSH, native or MCP qualification."""
from __future__ import annotations

import ast
import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


def source_module(name, filename):
    path = Path(__file__).with_name(filename)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


support = source_module("existing_ssh_source_controls", "hia_native_helper_mcp_integration.py")
driver = source_module("existing_ssh_driver_controls", "hia_complete_pipeline_mcp_integration.py")


POLICY = {
    "user": "fixture", "hostname": "127.0.0.1", "port": "22", "batchmode": "yes",
    "stricthostkeychecking": "true", "forwardagent": "no", "updatehostkeys": "false", "checkhostip": "no",
    "permitlocalcommand": "no", "controlmaster": "false", "forwardx11": "no",
    "addkeystoagent": "false", "canonicalizehostname": "false", "tunnel": "false",
    "proxycommand": "none", "knownhostscommand": "none",
    "userknownhostsfile": "/fixture/known_hosts", "globalknownhostsfile": "/dev/null",
}


def policy(**changes):
    return "".join(key + " " + value + "\n" for key, value in {**POLICY, **changes}.items()).encode()


def arguments(**changes):
    return SimpleNamespace(**{
        "environment_profile": driver.GITHUB_ENVIRONMENT, "allow_disposable_sshd": True,
        "existing_dev_root": None, "existing_dev_ssh_target": None, **changes})


class ExistingDevSourceControls(unittest.TestCase):
    def test_target_requires_explicit_same_user_canonical_loopback(self):
        self.assertEqual(support.existing_dev_target("ssh://fixture@127.0.0.1:22", "fixture"), 22)
        for target in ("fixture@127.0.0.1", "ssh://other@127.0.0.1:22", "ssh://fixture@192.0.2.1:22",
                "ssh://fixture:fixture@127.0.0.1:22", "ssh://fixture@127.0.0.1:022",
                "ssh://fixture@127.0.0.1:22/path", "ssh://fixture@127.0.0.1:22?option=x",
                "-o anything", "ssh://fixture@127.0.0.1:70000"):
            with self.subTest(target=target), self.assertRaises(RuntimeError):
                support.existing_dev_target(target, "fixture")

    def test_effective_policy_must_already_preserve_hosts_keys_and_connections(self):
        observed = support.existing_dev_ssh_policy(policy(), user="fixture", port=22)
        self.assertEqual(observed["hostname"], ["127.0.0.1"])
        for key, value in (("updatehostkeys", "true"), ("permitlocalcommand", "yes"),
                ("controlmaster", "auto"), ("forwardagent", "yes"), ("addkeystoagent", "yes"),
                ("stricthostkeychecking", "ask"), ("checkhostip", "yes")):
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "pre-existing nonmutating policy: " + key):
                support.existing_dev_ssh_policy(policy(**{key: value}), user="fixture", port=22)
        for key in ("proxycommand", "proxyjump", "knownhostscommand", "localforward", "remotecommand"):
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "configured command or forwarding rule: " + key):
                support.existing_dev_ssh_policy(policy(**{key: "unexecuted fixture value"}), user="fixture", port=22)
        with self.assertRaisesRegex(RuntimeError, "connection sharing socket"):
            support.existing_dev_ssh_policy(policy(controlpath="/fixture/existing-socket"), user="fixture", port=22)

    def test_effective_policy_cannot_rebind_identity_or_hide_duplicate_policy(self):
        for key, value in (("user", "other"), ("hostname", "192.0.2.1"), ("port", "2222")):
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "same-host identity"):
                support.existing_dev_ssh_policy(policy(**{key: value}), user="fixture", port=22)
        with self.assertRaisesRegex(RuntimeError, "missing or ambiguous: updatehostkeys"):
            support.existing_dev_ssh_policy(policy() + b"updatehostkeys true\n", user="fixture", port=22)
        for key in ("userknownhostsfile", "globalknownhostsfile"):
            missing = "".join(name + " " + value + "\n" for name, value in POLICY.items() if name != key).encode()
            with self.subTest(missing=key), self.assertRaisesRegex(RuntimeError, "missing or ambiguous: " + key):
                support.existing_dev_ssh_policy(missing, user="fixture", port=22)

    def test_original_GitHub_requirements_are_all_required_and_not_mutated(self):
        environment = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": "/tmp"}
        self.assertEqual(driver.environment_workspace(arguments(), environment), Path("/tmp").resolve())
        for missing in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT"):
            changed = {key: value for key, value in environment.items() if key != missing}
            with self.subTest(missing=missing), self.assertRaisesRegex(RuntimeError, "GitHub-hosted SSH authorization"):
                driver.environment_workspace(arguments(), changed)
        with self.assertRaisesRegex(RuntimeError, "GitHub-hosted SSH authorization"):
            driver.environment_workspace(arguments(allow_disposable_sshd=False), environment)
        with self.assertRaisesRegex(RuntimeError, "explicit environment profile"):
            driver.environment_workspace(arguments(existing_dev_ssh_target="ssh://fixture@127.0.0.1:22"), environment)
        self.assertEqual(environment, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": "/tmp"})

    def test_dev_workspace_needs_explicit_selection_owned_root_and_no_disposable_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            selected = arguments(environment_profile=driver.EXISTING_DEV_ENVIRONMENT,
                allow_disposable_sshd=False, existing_dev_root=root,
                existing_dev_ssh_target="ssh://fixture@127.0.0.1:22")
            owner = SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o700)
            with patch.object(driver.os, "getuid", return_value=1000), patch.object(Path, "stat", return_value=owner):
                self.assertEqual(driver.environment_workspace(selected, {}), root)
                for changes in ({"allow_disposable_sshd": True}, {"existing_dev_root": None},
                                {"existing_dev_ssh_target": None}):
                    changed = SimpleNamespace(**{**vars(selected), **changes})
                    with self.subTest(changes=changes), self.assertRaisesRegex(RuntimeError, "requires its own root"):
                        driver.environment_workspace(changed, {})
                owner.st_mode = stat.S_IFDIR | 0o777
                with self.assertRaisesRegex(RuntimeError, "without other writers"):
                    driver.environment_workspace(selected, {})
                owner.st_mode, owner.st_uid = stat.S_IFDIR | 0o700, 999
                with self.assertRaisesRegex(RuntimeError, "current non-root user"):
                    driver.environment_workspace(selected, {})
            linked = root / "linked"
            linked.symlink_to(root)
            selected.existing_dev_root = linked
            with self.assertRaisesRegex(RuntimeError, "canonical directory"):
                driver.environment_workspace(selected, {})

    def instance(self, root):
        user = SimpleNamespace(pw_uid=1000, pw_name="fixture", pw_dir=str(root))
        with patch.object(support.os, "getuid", return_value=1000), \
                patch.object(support.pwd, "getpwuid", return_value=user):
            return support.ExistingDevSSH(root, root, {"PATH": "/usr/bin:/bin", "SSH_AUTH_SOCK": "kept-fixture"},
                target="ssh://fixture@127.0.0.1:22")

    def test_changed_existing_input_is_preserved_and_close_cannot_run_setup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selected = self.instance(root)
            original = root / "known_hosts_fixture"
            original.write_bytes(b"original public data")
            selected.snapshots[original] = selected.file_snapshot(original)
            original.write_bytes(b"changed by another owner")
            with patch.object(support.shutil, "which", return_value="/usr/bin/ssh"), \
                    patch.object(support.DisposableSSH, "start", side_effect=AssertionError("setup forbidden")), \
                    patch.object(support.DisposableSSH, "close", side_effect=AssertionError("restoration forbidden")), \
                    patch.object(selected, "run", side_effect=AssertionError("no SSH during close")):
                errors = selected.close()
            self.assertEqual(len(errors), 1)
            self.assertIn("changed during qualification", errors[0])
            self.assertEqual(original.read_bytes(), b"changed by another owner")
            self.assertEqual(selected.env["SSH_AUTH_SOCK"], "kept-fixture")

    def test_snapshot_detects_created_missing_file_and_refuses_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "observed"
            self.assertIsNone(support.ExistingDevSSH.file_snapshot(path))
            path.write_bytes(b"data fixture")
            first = support.ExistingDevSSH.file_snapshot(path)
            self.assertIsNotNone(first)
            linked = root / "linked"
            linked.symlink_to(path)
            with self.assertRaisesRegex(RuntimeError, "cannot be a symlink"):
                support.ExistingDevSSH.file_snapshot(linked)
            path.write_bytes(b"different fixture")
            self.assertNotEqual(support.ExistingDevSSH.file_snapshot(path), first)

    def test_probe_matches_the_actual_runtime_constructor_in_both_modes(self):
        source = (Path(__file__).resolve().parents[1] / "src/mcp/runtime/ssh.rs").read_text()
        pattern = (r'pub fn ssh_base\(host: &HostConfig\) -> Result<Command> \{\s*'
            r'let mut command = configured_ssh\(host\)\?;\s*command'
            r'((?:\s*\.arg\("[^"\\]+"\))+)\s*\.arg\(&host.ssh_target\);\s*Ok\(command\)\s*\}')
        matched = re.search(pattern, source)
        self.assertIsNotNone(matched, "reviewed Runtime constructor changed; inspect actual argument parity")
        options = re.findall(r'\.arg\("([^"\\]+)"\)', matched.group(1))
        with tempfile.TemporaryDirectory() as directory:
            selected = self.instance(Path(directory))
            self.assertEqual(selected.argv(), ["/usr/bin/ssh", *options, selected.target])
            self.assertEqual(selected.argv(describe=True), ["/usr/bin/ssh", "-G", *options, selected.target])
        self.assertEqual(options.count("UpdateHostKeys=no"), 1)

    def test_failed_probe_keeps_its_original_capture_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            selected = self.instance(root)
            seen = []

            def observed(argv, **kwargs):
                seen.append(kwargs["label"])
                return subprocess.CompletedProcess(argv, 255, b"", b"inert Source refusal")

            with patch.object(support, "retained_selfhost_command", side_effect=observed):
                for _ in range(2):
                    with self.assertRaisesRegex(RuntimeError, "prerequisite failed: source-control"):
                        selected.run(["/fixture/not-executed"], label="source-control")
            self.assertEqual(len(set(seen)), 2)
            self.assertTrue(all(event["status"] == "HOLD" for event in selected.commands))
            self.assertEqual(selected.commands[0]["capture_prefix"], seen[0])
            self.assertNotEqual(selected.commands[0]["capture_prefix"], selected.commands[1]["capture_prefix"])


class NativeHelperEnvironmentSourceControls(unittest.TestCase):
    def test_helper_preserves_every_original_GitHub_requirement(self):
        environment = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": "/tmp"}
        original = dict(environment)
        self.assertEqual(support.environment_workspace(arguments(), environment), Path("/tmp").resolve())
        for changed in ({key: value for key, value in environment.items() if key != "GITHUB_ACTIONS"},
                {key: value for key, value in environment.items() if key != "RUNNER_ENVIRONMENT"},
                {**environment, "GITHUB_ACTIONS": "false"},
                {**environment, "RUNNER_ENVIRONMENT": "self-hosted"}):
            with self.subTest(environment=changed), self.assertRaisesRegex(
                    RuntimeError, "explicitly authorized disposable GitHub-hosted"):
                support.environment_workspace(arguments(), changed)
        with self.assertRaisesRegex(RuntimeError, "explicitly authorized disposable GitHub-hosted"):
            support.environment_workspace(arguments(allow_disposable_sshd=False), environment)
        for field, value in (("existing_dev_root", Path("/tmp")),
                             ("existing_dev_ssh_target", "ssh://fixture@127.0.0.1:22")):
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "explicit environment profile"):
                support.environment_workspace(arguments(**{field: value}), environment)
        self.assertEqual(environment, original)

    def test_helper_dev_root_remains_owned_canonical_and_without_other_writers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            selected = arguments(environment_profile=support.EXISTING_DEV_ENVIRONMENT,
                allow_disposable_sshd=False, existing_dev_root=root,
                existing_dev_ssh_target="ssh://fixture@127.0.0.1:22")
            owner = SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o700)
            with patch.object(support.os, "getuid", return_value=1000), patch.object(Path, "stat", return_value=owner):
                self.assertEqual(support.environment_workspace(selected, {}), root)
                for changes in ({"allow_disposable_sshd": True}, {"existing_dev_root": None},
                                {"existing_dev_ssh_target": None}):
                    with self.subTest(changes=changes), self.assertRaisesRegex(RuntimeError, "requires its own root"):
                        support.environment_workspace(SimpleNamespace(**{**vars(selected), **changes}), {})
                for owner_id, mode in ((999, 0o700), (1000, 0o702), (1000, 0o720)):
                    owner.st_uid, owner.st_mode = owner_id, stat.S_IFDIR | mode
                    with self.subTest(owner=owner_id, mode=mode), self.assertRaisesRegex(
                            RuntimeError, "current non-root user without other writers"):
                        support.environment_workspace(selected, {})
                owner.st_uid, owner.st_mode = 1000, stat.S_IFDIR | 0o700
                with patch.object(support.os, "getuid", return_value=0), self.assertRaisesRegex(
                        RuntimeError, "current non-root user"):
                    support.environment_workspace(selected, {})
            linked = root / "linked"
            linked.symlink_to(root)
            with self.assertRaisesRegex(RuntimeError, "canonical directory"):
                support.environment_workspace(SimpleNamespace(**{**vars(selected), "existing_dev_root": linked}), {})

    def test_helper_dev_cannot_borrow_or_forge_GitHub_provenance(self):
        selected = arguments(environment_profile=support.EXISTING_DEV_ENVIRONMENT,
            allow_disposable_sshd=False, existing_dev_root=Path("/not-read"),
            existing_dev_ssh_target="ssh://fixture@127.0.0.1:22")
        for key in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT"):
            for value in ("true", "false", "github-hosted", ""):
                environment = {key: value}
                with self.subTest(key=key, value=value), self.assertRaisesRegex(
                        RuntimeError, "cannot claim GitHub runner provenance"):
                    support.environment_workspace(selected, environment)
                self.assertEqual(environment, {key: value})

    def test_original_transport_classes_are_mutually_exclusive(self):
        private, output, environment = Path("/fixture/private"), Path("/fixture/output"), {"PATH": "/usr/bin:/bin"}
        with patch.object(support, "ExistingDevSSH") as existing, patch.object(support, "DisposableSSH") as disposable:
            selected = arguments(environment_profile=support.EXISTING_DEV_ENVIRONMENT,
                allow_disposable_sshd=False, existing_dev_ssh_target="ssh://fixture@127.0.0.1:22")
            self.assertIs(support.qualification_ssh(selected, private, output, environment), existing.return_value)
            existing.assert_called_once_with(private, output, environment, target=selected.existing_dev_ssh_target)
            disposable.assert_not_called()
            existing.return_value.start.assert_not_called()
            self.assertIs(support.qualification_ssh(arguments(), private, output, environment), disposable.return_value)
            disposable.assert_called_once_with(private, output, environment)
            existing.reset_mock()
            disposable.reset_mock()
            with self.assertRaisesRegex(RuntimeError, "unknown qualification environment"):
                support.qualification_ssh(arguments(environment_profile="foreign"), private, output, environment)
            existing.assert_not_called()
            disposable.assert_not_called()

    def test_main_requires_explicit_dev_selection_and_keeps_the_GitHub_default(self):
        class SelectionObserved(Exception):
            pass

        argv = []
        for name in ("runtime", "runtime-source", "hepta", "cold-report", "output"):
            argv.extend(["--" + name, "/unexecuted/" + name])
        argv.extend(["--expected-runtime-source", "a" * 40, "--expected-hepta-source", "b" * 40])
        selected = []

        def observe(args, environment):
            selected.append(vars(args).copy())
            raise SelectionObserved()

        cases = ([], ["--environment-profile", support.EXISTING_DEV_ENVIRONMENT,
            "--existing-dev-root", "/unexecuted", "--existing-dev-ssh-target", "ssh://fixture@127.0.0.1:22"])
        for extra in cases:
            with patch.object(support, "environment_workspace", side_effect=observe), \
                    patch.object(support.subprocess, "run", side_effect=AssertionError("no process before selection")), \
                    self.assertRaises(SelectionObserved):
                support.main(argv + extra)
        self.assertEqual(selected[0]["environment_profile"], support.GITHUB_ENVIRONMENT)
        self.assertIsNone(selected[0]["existing_dev_root"])
        self.assertIsNone(selected[0]["existing_dev_ssh_target"])
        self.assertEqual(selected[1]["environment_profile"], support.EXISTING_DEV_ENVIRONMENT)
        self.assertEqual(selected[1]["existing_dev_root"], Path("/unexecuted"))
        self.assertEqual(selected[1]["existing_dev_ssh_target"], "ssh://fixture@127.0.0.1:22")
        self.assertFalse(selected[1]["allow_disposable_sshd"])

    def test_policy_drift_prevents_original_MCP_dispatch_without_changing_the_default(self):
        tree = ast.parse(Path(support.__file__).read_bytes())
        main = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "main")
        nodes = [node for node in main.body if isinstance(node, ast.FunctionDef)
                 and node.name in {"check_import_sources", "checked_call"}]
        self.assertEqual(len(nodes), 2)
        selected = SimpleNamespace(environment_profile=support.EXISTING_DEV_ENVIRONMENT)
        ssh = Mock()
        transport = Mock()
        inventory = Mock(return_value={"source": "unchanged"})
        namespace = {"args": selected, "ssh": ssh, "transport": transport,
            "source_import_inventory": inventory, "hepta": "source-one", "runtime_source": "source-two",
            "report": {"python_source_imports": [{"source": "unchanged"}, {"source": "unchanged"}]},
            "EXISTING_DEV_ENVIRONMENT": support.EXISTING_DEV_ENVIRONMENT,
            "PRIVATE_LOCAL_ENVIRONMENT": support.PRIVATE_LOCAL_ENVIRONMENT, "require": support.require}
        with tempfile.TemporaryFile(mode="w+b") as timing_journal:
            namespace.update(timed_checked_call=support.timed_checked_call,
                             timing_journal=timing_journal)
            exec(compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])),
                         "original_checked_call", "exec"), namespace)
            ssh.check_selection.side_effect = RuntimeError("original policy changed")
            with self.assertRaisesRegex(RuntimeError, "original policy changed"):
                namespace["checked_call"]("hia_describe", {})
            transport.call.assert_not_called()
            selected.environment_profile = support.GITHUB_ENVIRONMENT
            ssh.check_selection.reset_mock()
            self.assertIs(namespace["checked_call"]("hia_describe", {}), transport.call.return_value)
            transport.call.assert_called_once_with("hia_describe", {})
            ssh.check_selection.assert_not_called()


class NativeHelperEnvironmentControls(unittest.TestCase):
    def arguments(self, **changes):
        return SimpleNamespace(**{
            "environment_profile": support.GITHUB_ENVIRONMENT,
            "allow_disposable_sshd": True, "existing_dev_root": None,
            "existing_dev_ssh_target": None, "allow_private_local_sshd": False,
            "private_local_root": None, "expected_runtime_source": "a" * 40, **changes})

    def test_original_github_prerequisites_and_profile_separation(self):
        environment = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
                       "RUNNER_TEMP": "/tmp"}
        original = dict(environment)
        self.assertEqual(support.environment_workspace(self.arguments(), environment),
                         Path("/tmp").resolve())
        for missing in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT"):
            with self.subTest(missing=missing), self.assertRaisesRegex(
                    RuntimeError, "explicitly authorized disposable GitHub-hosted"):
                support.environment_workspace(self.arguments(),
                    {key: value for key, value in environment.items() if key != missing})
        for changes in ({"allow_disposable_sshd": False},
                        {"existing_dev_root": Path("/tmp")},
                        {"existing_dev_ssh_target": "ssh://fixture@127.0.0.1:22"},
                        {"allow_private_local_sshd": True},
                        {"private_local_root": Path("/tmp")}):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                support.environment_workspace(self.arguments(**changes), environment)
        self.assertEqual(environment, original)

    def test_existing_workspace_requires_explicit_unchanged_owned_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            selected = self.arguments(environment_profile=support.EXISTING_DEV_ENVIRONMENT,
                allow_disposable_sshd=False, existing_dev_root=root,
                existing_dev_ssh_target="ssh://fixture@127.0.0.1:22")
            owner = SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o700)
            environment = {"PATH": "/usr/bin:/bin", "SSH_AUTH_SOCK": "kept-fixture"}
            original = dict(environment)
            with patch.object(support.os, "getuid", return_value=1000), \
                    patch.object(Path, "stat", return_value=owner):
                self.assertEqual(support.environment_workspace(selected, environment), root)
                for changes in ({"allow_disposable_sshd": True},
                                {"existing_dev_root": None}, {"existing_dev_ssh_target": None},
                                {"allow_private_local_sshd": True}, {"private_local_root": root},
                                {"environment_profile": "unknown"}):
                    with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                        support.environment_workspace(
                            SimpleNamespace(**{**vars(selected), **changes}), environment)
                for key in ("HEPTA_HIA_AGENT_IDENTITY_MANIFEST", "HIA_TRANSPORT_SELECTED"):
                    with self.subTest(key=key), self.assertRaisesRegex(
                            RuntimeError, "rejects inherited producer overrides"):
                        support.environment_workspace(selected, {**environment, key: ""})
                owner.st_mode = stat.S_IFDIR | 0o777
                with self.assertRaisesRegex(RuntimeError, "without other writers"):
                    support.environment_workspace(selected, environment)
                owner.st_mode, owner.st_uid = stat.S_IFDIR | 0o700, 999
                with self.assertRaisesRegex(RuntimeError, "current non-root user"):
                    support.environment_workspace(selected, environment)
            self.assertEqual(environment, original)
            linked = root / "linked"
            linked.symlink_to(root)
            selected.existing_dev_root = linked
            with self.assertRaisesRegex(RuntimeError, "canonical directory"):
                support.environment_workspace(selected, environment)

    def test_existing_factory_cannot_start_or_create_disposable_authentication(self):
        args = self.arguments(environment_profile=support.EXISTING_DEV_ENVIRONMENT,
            allow_disposable_sshd=False, existing_dev_ssh_target="ssh://fixture@127.0.0.1:22")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            environment = {"PATH": "/usr/bin:/bin", "SSH_AUTH_SOCK": "kept-fixture"}
            with patch.object(support, "ExistingDevSSH") as existing, \
                    patch.object(support, "DisposableSSH", side_effect=AssertionError("no daemon")), \
                    patch.object(support, "private_local_ssh_fixture",
                                 side_effect=AssertionError("no private keys")):
                selected = support.environment_ssh(args, runtime_source=root,
                    private=root, output=root, environment=environment)
                self.assertIs(selected, existing.return_value)
                existing.assert_called_once_with(root, root, environment,
                    target="ssh://fixture@127.0.0.1:22")
                existing.return_value.start.assert_not_called()

    def test_other_factories_keep_explicit_selection_and_unknown_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            environment = {"PATH": "/usr/bin:/bin"}
            with patch.object(support, "DisposableSSH") as disposable, \
                    patch.object(support, "ExistingDevSSH", side_effect=AssertionError("not selected")), \
                    patch.object(support, "private_local_ssh_fixture") as private:
                selected = support.environment_ssh(self.arguments(), runtime_source=root,
                    private=root, output=root, environment=environment)
                self.assertIs(selected, disposable.return_value)
                disposable.assert_called_once_with(root, root, environment)
                private.assert_not_called()
                args = self.arguments(environment_profile=support.PRIVATE_LOCAL_ENVIRONMENT,
                    allow_disposable_sshd=False, allow_private_local_sshd=True)
                selected = support.environment_ssh(args, runtime_source=root,
                    private=root, output=root, environment=environment)
                self.assertIs(selected, private.return_value)
                private.assert_called_once_with(root, "a" * 40, root, root, environment)
                with self.assertRaisesRegex(RuntimeError, "unknown qualification SSH environment"):
                    support.environment_ssh(self.arguments(environment_profile="unknown"),
                        runtime_source=root, private=root, output=root, environment=environment)


if __name__ == "__main__":
    unittest.main(verbosity=2)
