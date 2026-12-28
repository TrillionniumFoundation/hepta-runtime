#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source controls for existing-dev selection; no SSH, native or MCP qualification."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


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


class NativeCommonEnvironmentControls(unittest.TestCase):
    """Exercise the explicit common/Typed entry without any SSH or workload."""

    def selected(self, root, **changes):
        return SimpleNamespace(**{
            "environment_profile": support.NATIVE_EXISTING_DEV_ENVIRONMENT,
            "allow_disposable_sshd": False, "existing_dev_root": root,
            "existing_dev_ssh_target": "ssh://fixture@127.0.0.1:22", **changes})

    def test_default_hosted_entry_retains_every_original_requirement(self):
        selected = self.selected(None, environment_profile=support.NATIVE_GITHUB_ENVIRONMENT,
            allow_disposable_sshd=True, existing_dev_ssh_target=None)
        env = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": "/tmp"}
        original = dict(env)
        self.assertEqual(support.native_environment_workspace(selected, env,
            typed_selection=None), Path("/tmp").resolve())
        for key in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT"):
            changed = {name: value for name, value in env.items() if name != key}
            with self.subTest(missing=key), self.assertRaisesRegex(RuntimeError, "explicitly authorized disposable"):
                support.native_environment_workspace(selected, changed, typed_selection=None)
        selected.allow_disposable_sshd = False
        with self.assertRaisesRegex(RuntimeError, "explicitly authorized disposable"):
            support.native_environment_workspace(selected, env, typed_selection=None)
        selected.allow_disposable_sshd = True
        for field, value in (("existing_dev_root", Path("/tmp")),
                             ("existing_dev_ssh_target", "ssh://fixture@127.0.0.1:22")):
            mixed = SimpleNamespace(**{**vars(selected), field: value})
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "explicit environment profile"):
                support.native_environment_workspace(mixed, env, typed_selection=None)
        self.assertEqual(env, original)

    def test_existing_common_requires_explicit_typed_and_preserves_environment(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            selected = self.selected(root)
            user = SimpleNamespace(pw_uid=1000, pw_name="fixture")
            owner = SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o700)
            env = {"GITHUB_ACTIONS": "false", "RUNNER_ENVIRONMENT": "self-hosted", "PATH": "/usr/bin:/bin"}
            original = dict(env)
            with patch.object(support.os, "getuid", return_value=1000), \
                    patch.object(support.pwd, "getpwuid", return_value=user), \
                    patch.object(Path, "stat", return_value=owner):
                self.assertEqual(support.native_environment_workspace(selected, env,
                    typed_selection={"reviewed": "seven-fields"}), root)
                with self.assertRaisesRegex(RuntimeError, "complete explicit Typed selection"):
                    support.native_environment_workspace(selected, env, typed_selection=None)
            self.assertEqual(env, original)
            for changes in ({"allow_disposable_sshd": True}, {"existing_dev_root": None},
                            {"existing_dev_ssh_target": None}, {"environment_profile": "unrecognized"}):
                with self.subTest(changes=changes), self.assertRaisesRegex(RuntimeError, "requires its own root"):
                    support.native_environment_workspace(self.selected(root, **changes), env,
                        typed_selection={"reviewed": "seven-fields"})

    def test_existing_common_rejects_keyed_discovery_before_output_or_ssh(self):
        selected = self.selected(Path("/unused"), keyed_discovery=True)
        with patch.object(support, "environment_workspace", return_value=selected.existing_dev_root) as base, \
                patch.object(support, "ExistingDevSSH") as ssh, patch.object(Path, "mkdir") as mkdir:
            with self.assertRaisesRegex(RuntimeError, "original common and Typed scenes"):
                support.qualification_environment_workspace(
                    selected, {}, typed_selection={"reviewed": True})
            base.assert_called_once_with(selected, {})
            ssh.assert_not_called()
            mkdir.assert_not_called()
        hosted = self.selected(None, environment_profile=support.NATIVE_GITHUB_ENVIRONMENT,
            allow_disposable_sshd=True, existing_dev_ssh_target=None, keyed_discovery=True)
        environment = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
                       "RUNNER_TEMP": "/tmp"}
        self.assertEqual(support.native_environment_workspace(
            hosted, environment, typed_selection=None), Path("/tmp").resolve())

    def test_existing_common_does_not_enable_other_scenarios_or_clear_overrides(self):
        selected = self.selected(Path("/unused"))
        for field in support.NATIVE_EXISTING_UNQUALIFIED_SCENARIOS:
            changed = SimpleNamespace(**{**vars(selected), field: True})
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "original common and Typed scenes"):
                support.native_environment_workspace(changed, {}, typed_selection={"reviewed": True})
        for key in ("HEPTA_HIA_AGENT_IDENTITY_MANIFEST", "HEPTA_HIA_WORKER", "HIA_TRANSPORT_MODE"):
            env = {key: ""}
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "inherited producer overrides"):
                support.native_environment_workspace(selected, env, typed_selection={"reviewed": True})
            self.assertEqual(env, {key: ""})

    def test_existing_workspace_and_target_cannot_rebind_owner_or_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            selected = self.selected(root)
            user = SimpleNamespace(pw_uid=1000, pw_name="fixture")
            owner = SimpleNamespace(st_uid=1000, st_mode=stat.S_IFDIR | 0o700)
            with patch.object(support.os, "getuid", return_value=1000), \
                    patch.object(support.pwd, "getpwuid", return_value=user), \
                    patch.object(Path, "stat", return_value=owner):
                for change in ("root-user", "other-owner", "group-write", "world-write"):
                    user.pw_uid, owner.st_uid, owner.st_mode = 1000, 1000, stat.S_IFDIR | 0o700
                    if change == "root-user":
                        user.pw_uid = 0
                    elif change == "other-owner":
                        owner.st_uid = 999
                    else:
                        owner.st_mode |= 0o020 if change == "group-write" else 0o002
                    with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "current non-root user"):
                        support.native_environment_workspace(selected, {}, typed_selection={"reviewed": True})
                user.pw_uid, owner.st_uid, owner.st_mode = 1000, 1000, stat.S_IFDIR | 0o700
                for target in ("ssh://other@127.0.0.1:22", "ssh://fixture@192.0.2.1:22", "fixture-alias"):
                    selected.existing_dev_ssh_target = target
                    with self.subTest(target=target), self.assertRaisesRegex(RuntimeError, "canonical loopback"):
                        support.native_environment_workspace(selected, {}, typed_selection={"reviewed": True})
            linked = root / "linked"
            linked.symlink_to(root)
            selected = self.selected(linked)
            with self.assertRaisesRegex(RuntimeError, "canonical directory"):
                support.native_environment_workspace(selected, {}, typed_selection={"reviewed": True})

    def test_adapter_selection_never_falls_back_to_disposable_setup(self):
        args = self.selected(Path("/fixture"))
        with patch.object(support, "ExistingDevSSH") as existing, \
                patch.object(support, "DisposableSSH") as disposable:
            selected = support.native_environment_ssh(args, "private", "output", {"PATH": "/usr/bin"})
            self.assertIs(selected, existing.return_value)
            existing.assert_called_once_with("private", "output", {"PATH": "/usr/bin"},
                target="ssh://fixture@127.0.0.1:22")
            existing.return_value.start.assert_not_called()
            disposable.assert_not_called()
            existing.side_effect = RuntimeError("existing route refused")
            with self.assertRaisesRegex(RuntimeError, "existing route refused"):
                support.native_environment_ssh(args, "private", "output", {})
            disposable.assert_not_called()
        args.environment_profile = support.NATIVE_GITHUB_ENVIRONMENT
        with patch.object(support, "ExistingDevSSH") as existing, \
                patch.object(support, "DisposableSSH") as disposable:
            self.assertIs(support.native_environment_ssh(args, "private", "output", {}), disposable.return_value)
            existing.assert_not_called()
            disposable.assert_called_once_with("private", "output", {})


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


class ComposedEnvironmentControls(unittest.TestCase):
    """Actual entry must preserve both original independently reviewed guards."""

    def test_existing_route_requires_both_guards_in_order(self):
        args = SimpleNamespace(environment_profile=support.EXISTING_DEV_ENVIRONMENT)
        environment, selected, calls = {"PATH": "/usr/bin"}, {"typed": "fixed"}, []
        root = Path("/original")
        def main_guard(a, e):
            self.assertIs(a, args); self.assertIs(e, environment)
            calls.append("selected-host"); return root
        def original_guard(a, e, *, typed_selection):
            self.assertIs(a, args); self.assertIs(e, environment)
            self.assertIs(typed_selection, selected)
            calls.append("finite-scene"); return root
        with patch.object(support, "environment_workspace", side_effect=main_guard), \
                patch.object(support, "native_environment_workspace", side_effect=original_guard):
            self.assertEqual(support.qualification_environment_workspace(
                args, environment, typed_selection=selected), root)
        self.assertEqual(calls, ["selected-host", "finite-scene"])

    def test_original_missing_typed_refusal_propagates(self):
        args = SimpleNamespace(environment_profile=support.EXISTING_DEV_ENVIRONMENT)
        with patch.object(support, "environment_workspace", return_value=Path("/original")), \
                patch.object(support, "native_environment_workspace",
                    side_effect=RuntimeError("complete explicit Typed selection")) as original:
            with self.assertRaisesRegex(RuntimeError, "complete explicit Typed selection"):
                support.qualification_environment_workspace(args, {}, typed_selection=None)
            original.assert_called_once_with(args, {}, typed_selection=None)

    def test_private_and_github_never_fall_back_to_existing_dev(self):
        for profile in (support.PRIVATE_LOCAL_ENVIRONMENT, support.GITHUB_ENVIRONMENT):
            args = SimpleNamespace(environment_profile=profile)
            with self.subTest(profile=profile), \
                    patch.object(support, "environment_workspace", return_value=Path("/selected")) as host, \
                    patch.object(support, "native_environment_workspace",
                        side_effect=AssertionError("unselected existing-dev policy")) as original:
                self.assertEqual(support.qualification_environment_workspace(
                    args, {}, typed_selection=None), Path("/selected"))
                host.assert_called_once_with(args, {})
                original.assert_not_called()

    def test_different_selected_roots_are_refused(self):
        args = SimpleNamespace(environment_profile=support.EXISTING_DEV_ENVIRONMENT)
        with patch.object(support, "environment_workspace", return_value=Path("/new")), \
                patch.object(support, "native_environment_workspace", return_value=Path("/old")):
            with self.assertRaisesRegex(RuntimeError, "selections disagree"):
                support.qualification_environment_workspace(args, {}, typed_selection={"typed": True})


if __name__ == "__main__":
    unittest.main(verbosity=2)
