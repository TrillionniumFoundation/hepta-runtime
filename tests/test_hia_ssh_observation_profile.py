#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source controls for selection and evidence; never an SSH/MCP qualification.

The local socket and public-key text are deliberate metadata fixtures. No
Runtime binary, agent protocol, authenticated connection or native owner runs.
The only SSH invocation is -G, which reads effective configuration without
connecting. Original Runtime owner/lease/restart tests remain independently
required, as do both real qualification routes with their original limits.
"""
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


def module(name):
    path = Path(__file__).with_name(name + ".py")
    result = importlib.util.module_from_spec(importlib.util.spec_from_file_location(name, path))
    exec(compile(path.read_bytes(), str(path), "exec"), result.__dict__)
    return result


profile = module("hia_ssh_observation_profile")
integration = module("hia_native_helper_mcp_integration")
export = module("hia_arm64_subject_export")


class SelectionControls(unittest.TestCase):
    def test_default_is_off_and_only_explicit_disposable_route_can_select(self):
        for environment in (profile.GITHUB_ENVIRONMENT, "existing-dev-ssh-v1", "private-local-ssh-v1"):
            self.assertFalse(profile.selected(False, environment, False))
        self.assertTrue(profile.selected(True, profile.GITHUB_ENVIRONMENT, True))
        for values in ((True, profile.GITHUB_ENVIRONMENT, False),
                       (True, "existing-dev-ssh-v1", True), (True, "private-local-ssh-v1", True),
                       (1, profile.GITHUB_ENVIRONMENT, True)):
            with self.subTest(values=values), self.assertRaises(RuntimeError):
                profile.selected(*values)
        args = ["--" + name + "=/unused" for name in ("runtime", "runtime-source", "hepta", "cold-report", "output")]
        args += ["--expected-" + name + "=unused" for name in
                 ("runtime-source", "runtime-binary-sha256", "hepta-source", "cold-report-sha256")]
        self.assertFalse(export.argument_parser().parse_args(args).disposable_observation_pool)
        self.assertTrue(export.argument_parser().parse_args(args + ["--disposable-observation-pool"]).disposable_observation_pool)

    def test_canonical_uri_preserves_the_exact_original_authority(self):
        self.assertEqual(profile.canonical_target("ssh://runner@127.0.0.1:1024"), ("runner", 1024))
        self.assertEqual(profile.canonical_target("ssh://test_user-1@127.0.0.1:65535"), ("test_user-1", 65535))
        invalid = ["ssh://root@127.0.0.1:2222", "ssh://@127.0.0.1:2222", "runner@127.0.0.1",
            "ssh://runner@localhost:2222", "ssh://runner@127.0.0.2:2222", "ssh://runner@[::1]:2222",
            "ssh://runner@example.com:2222", "ssh://runner@127.0.0.1:22", "ssh://runner@127.0.0.1:1023",
            "ssh://runner@127.0.0.1:0", "ssh://runner@127.0.0.1:65536", "ssh://runner@127.0.0.1:02222",
            "ssh://runner@127.0.0.1:+2222", "ssh://runner@127.0.0.1:2222/", "ssh://runner@127.0.0.1:2222/path",
            "ssh://runner@127.0.0.1:2222?command=true", "ssh://runner@127.0.0.1:2222#other",
            "SSH://runner@127.0.0.1:2222", "ssh://runner%40other@127.0.0.1:2222",
            "ssh://runner:password@127.0.0.1:2222", "ssh://runner\n@127.0.0.1:2222",
            "ssh://" + "x" * 65 + "@127.0.0.1:2222", None]
        for target in invalid:
            with self.subTest(target=target), self.assertRaises(RuntimeError):
                profile.canonical_target(target)

    def test_duplicate_and_nonfinite_profile_json_never_become_selected_metadata(self):
        for raw in (b'{"x":1,"x":2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(RuntimeError):
                profile.document(raw)


class PrivateBindingControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hio-control-")
        self.root = Path(self.temp.name)
        self.private, self.output = self.root / "private", self.root / "output"
        self.private.mkdir(mode=0o700)
        self.output.mkdir(mode=0o700)
        key = self.private / "host_key.pub"
        key.write_bytes(b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureOnly source-control\n")
        key.chmod(0o644)
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.bind(str(self.private / "agent.sock"))
        self.environment = {"SSH_AUTH_SOCK": str(self.private / "agent.sock")}
        self.ssh = SimpleNamespace(target="ssh://fixture@127.0.0.1:2222", port=2222,
            private=self.private, env=self.environment, agent=SimpleNamespace(poll=lambda: None))
        # Only the account-name lookup is metadata here; no fake agent response
        # or authentication is presented to any Runtime owner.
        with patch.object(profile.pwd, "getpwuid", return_value=SimpleNamespace(pw_uid=1234, pw_name="fixture")):
            self.binding = profile.prepare(self.ssh, self.output)
        self.parent = Path(self.binding["socket_parent"]["path"])
        self.config = self.output / "runtime.json"
        self.configuration = {"state_dir": str(self.private / "state"), "hosts": {
            "loopback": {"execution_mode": "operator", "ssh_target": self.ssh.target}}}
        self.write_config(self.configuration)

    def tearDown(self):
        self.socket.close()
        # Only these source controls create the explicitly named fixture child.
        if self.parent.exists():
            for name in ("unknown-control-fixture", "owner-root-fixture"):
                child = self.parent / name
                if child.is_dir():
                    child.rmdir()
                elif child.is_file():
                    child.unlink()
            self.parent.rmdir()
        self.temp.cleanup()

    def write_config(self, value):
        self.config.write_bytes(json.dumps(value).encode())
        self.config.chmod(0o600)

    def test_private_files_are_exact_and_no_launch_or_file_pool_is_selected(self):
        expected = ["--runtime-observation-pool-profile", str(self.output / "observation-ssh/profile.json")]
        before = self.config.read_bytes()
        self.assertEqual(profile.arguments(self.binding, self.config, self.environment), expected)
        self.assertEqual(profile.arguments(deepcopy(self.binding), self.config, self.environment), expected)
        self.assertEqual(self.config.read_bytes(), before)
        self.assertNotIn("--runtime-file-observation-pool", expected)
        for row in self.binding["files"].values():
            path = Path(row["path"])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(sha256(path.read_bytes()).hexdigest(), row["sha256"])
        self.assertEqual(Path(self.binding["files"]["known_hosts"]["path"]).read_bytes(),
            b"[127.0.0.1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureOnly\n")

    def test_actual_openssh_g_keeps_original_user_host_port_without_connecting(self):
        result = subprocess.run(["/usr/bin/ssh", "-F", self.binding["files"]["ssh_config"]["path"],
            "-G", "--", self.ssh.target], env=self.environment, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        fields = dict(line.split(" ", 1) for line in result.stdout.decode().splitlines() if " " in line)
        self.assertEqual((fields["user"], fields["hostname"], fields["port"]), ("fixture", "127.0.0.1", "2222"))
        self.assertNotIn("hostkeyalias", fields)
        self.assertEqual(fields["userknownhostsfile"], self.binding["files"]["known_hosts"]["path"])

    def test_runtime_host_and_request_selection_drift_are_refused(self):
        alternatives = []
        for target in ("ssh://other@127.0.0.1:2222", "ssh://fixture@127.0.0.1:2223", "fixture-alias"):
            changed = deepcopy(self.configuration)
            changed["hosts"]["loopback"]["ssh_target"] = target
            alternatives.append(changed)
        changed = deepcopy(self.configuration)
        changed["hosts"]["other"] = deepcopy(changed["hosts"]["loopback"])
        alternatives.append(changed)
        for key, value in (("execution_mode", "readonly"), ("ssh_config_file", "/another/config")):
            changed = deepcopy(self.configuration)
            changed["hosts"]["loopback"][key] = value
            alternatives.append(changed)
        for value in alternatives:
            self.write_config(value)
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                profile.arguments(self.binding, self.config, self.environment)
        self.write_config(self.configuration)
        changed = deepcopy(self.binding)
        changed["target"] = "ssh://other@127.0.0.1:2222"
        with self.assertRaises(RuntimeError):
            profile.arguments(changed, self.config, self.environment)

    def test_changed_profile_bytes_fail_before_a_reopened_transport(self):
        path = Path(self.binding["files"]["ssh_config"]["path"])
        path.write_bytes(path.read_bytes() + b"HostName 127.0.0.2\n")
        with self.assertRaises(RuntimeError):
            profile.arguments(self.binding, self.config, self.environment)

    def test_equal_bytes_on_another_inode_are_not_the_original_profile(self):
        path = Path(self.binding["files"]["profile.json"]["path"])
        raw = path.read_bytes()
        replacement = path.with_name("replacement")
        replacement.write_bytes(raw)
        replacement.chmod(0o600)
        replacement.replace(path)
        with self.assertRaises(RuntimeError):
            profile.check(self.binding, self.environment)

    def test_profile_permissions_and_hardlinks_are_refused(self):
        path = Path(self.binding["files"]["known_hosts"]["path"])
        path.chmod(0o644)
        with self.assertRaises(RuntimeError):
            profile.check(self.binding, self.environment)
        path.chmod(0o600)
        os.link(path, path.with_name("additional-link"))
        with self.assertRaises(RuntimeError):
            profile.check(self.binding, self.environment)

    def test_symlink_profile_cannot_retarget_the_original_input(self):
        path = Path(self.binding["files"]["known_hosts"]["path"])
        original = path.with_name("original-known")
        path.rename(original)
        path.symlink_to(original)
        with self.assertRaises(RuntimeError):
            profile.check(self.binding, self.environment)

    def test_original_agent_and_closed_source_binding_are_required(self):
        with self.assertRaises(RuntimeError):
            profile.check(self.binding, {"SSH_AUTH_SOCK": "/tmp/another-agent"})
        for change in ({"source_sha256": "f" * 64}, {"unreviewed": True}, {"schema": "other"}):
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                profile.check({**deepcopy(self.binding), **change}, self.environment)
        missing = deepcopy(self.binding)
        del missing["files"]["profile.json"]
        with self.assertRaises(RuntimeError):
            profile.check(missing, self.environment)

    def test_removed_original_agent_is_not_replaced_by_an_equal_path(self):
        self.socket.close()
        Path(self.environment["SSH_AUTH_SOCK"]).unlink()
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.bind(self.environment["SSH_AUTH_SOCK"])
        with self.assertRaises(RuntimeError):
            profile.check(self.binding, self.environment)

    def test_active_owner_root_prevents_cleanup_but_does_not_retarget_restarts(self):
        owner = self.parent / "owner-root-fixture"
        owner.mkdir(mode=0o700)
        self.assertEqual(profile.arguments(self.binding, self.config, self.environment)[0],
                         "--runtime-observation-pool-profile")
        with self.assertRaises(OSError):
            profile.close(self.binding, self.environment)
        self.assertTrue(owner.exists())
        owner.rmdir()
        result = profile.close(self.binding, self.environment)
        self.assertEqual(result["status"], "EMPTY_ORIGINAL_PARENT_REMOVED")
        self.assertFalse(self.parent.exists())
        self.assertTrue(Path(self.binding["files"]["profile.json"]["path"]).is_file())

    def test_unknown_parent_entries_are_preserved_without_recursive_cleanup(self):
        unknown = self.parent / "unknown-control-fixture"
        unknown.write_bytes(b"unrelated to any owned Runtime")
        with self.assertRaises(OSError):
            profile.close(self.binding, self.environment)
        self.assertEqual(unknown.read_bytes(), b"unrelated to any owned Runtime")


class CheckedCallTimingControls(unittest.TestCase):
    def exercise(self, failed_phase=None):
        events = []
        original_arguments = {"private_argument": "not retained by diagnostic"}
        original_response = object()
        checks = 0

        def check():
            nonlocal checks
            checks += 1
            phase = "pre_source_check" if checks == 1 else "post_source_check"
            events.append(phase)
            if phase == failed_phase:
                raise ValueError(phase)

        def call(tool, arguments):
            events.append("transport_call")
            self.assertEqual(tool, "hia_read")
            self.assertIs(arguments, original_arguments)
            if failed_phase == "transport_call":
                raise ValueError(failed_phase)
            return original_response

        with tempfile.TemporaryFile("w+b") as stream:
            if failed_phase:
                with self.assertRaisesRegex(ValueError, failed_phase):
                    integration.timed_checked_call(check, call, stream, "hia_read", original_arguments)
            else:
                self.assertIs(integration.timed_checked_call(check, call, stream, "hia_read", original_arguments),
                              original_response)
            stream.seek(0)
            raw = stream.read()
        self.assertEqual(raw.count(b"\n"), 1)
        self.assertNotIn(b"private_argument", raw)
        observed = json.loads(raw)
        self.assertEqual(set(observed["phases"]), set(events))
        for value in observed["phases"].values():
            self.assertGreaterEqual(int(value["elapsed_ns"]), 0)
        self.assertGreaterEqual(int(observed["elapsed_before_diagnostic_write_ns"]),
                                sum(int(value["elapsed_ns"]) for value in observed["phases"].values()))
        return events, observed

    def test_both_original_source_guards_execute_and_three_stages_are_distinct(self):
        events, result = self.exercise()
        self.assertEqual(events, ["pre_source_check", "transport_call", "post_source_check"])
        self.assertEqual(result["outcome"], "returned")
        self.assertTrue(all(value["completed"] for value in result["phases"].values()))

    def test_pre_source_failure_never_reaches_the_transport(self):
        events, result = self.exercise("pre_source_check")
        self.assertEqual(events, ["pre_source_check"])
        self.assertFalse(result["phases"]["pre_source_check"]["completed"])

    def test_transport_failure_retains_the_original_no_postcheck_control_flow(self):
        events, result = self.exercise("transport_call")
        self.assertEqual(events, ["pre_source_check", "transport_call"])
        self.assertEqual(result["failed_phase"], "transport_call")

    def test_post_source_failure_never_returns_the_business_result(self):
        events, result = self.exercise("post_source_check")
        self.assertEqual(events, ["pre_source_check", "transport_call", "post_source_check"])
        self.assertEqual(result["outcome"], "raised")
        self.assertEqual(result["failed_phase"], "post_source_check")


class ReviewedAdapterControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hio-git-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / profile.SOURCE
        self.path.parent.mkdir()
        self.path.write_bytes(Path(profile.__file__).read_bytes())
        self.path.chmod(0o644)
        self.git("init", "-q")
        self.git("add", "--", profile.SOURCE)
        self.git("-c", "user.name=Source control", "-c", "user.email=source@example.invalid",
                 "commit", "-qm", "original source fixture")

    def git(self, *args):
        try:
            return subprocess.check_output(["git", "-C", str(self.root), *args], stderr=subprocess.STDOUT)
        except subprocess.CalledProcessError as exc:
            self.fail("original Git fixture failed: " + exc.output.decode("utf-8", "replace"))

    def test_loader_uses_tracked_raw_source_even_with_a_hostile_cache(self):
        cache = self.path.parent / "__pycache__"
        cache.mkdir()
        (cache / "hia_ssh_observation_profile.cpython-314.pyc").write_bytes(b"not executable reviewed source")
        loaded = integration.load_reviewed_observation_profile(self.root)
        self.assertEqual(loaded.canonical_target("ssh://runner@127.0.0.1:2222"), ("runner", 2222))
        self.assertEqual(Path(loaded.__file__), self.path)

    def test_unchanged_git_flag_cannot_hide_changed_raw_adapter_or_mode(self):
        self.git("update-index", "--assume-unchanged", profile.SOURCE)
        original = self.path.read_bytes()
        self.path.write_bytes(original + b"\n# changed despite clean status\n")
        self.assertEqual(self.git("status", "--porcelain"), b"")
        with self.assertRaisesRegex(RuntimeError, "differs from current Git"):
            integration.load_reviewed_observation_profile(self.root)
        self.path.write_bytes(original)
        self.path.chmod(0o755)
        with self.assertRaisesRegex(RuntimeError, "differs from current Git"):
            integration.load_reviewed_observation_profile(self.root)

    def test_adapter_symlink_cannot_substitute_an_untracked_equal_copy(self):
        alternate = self.root / "equal-source.py"
        alternate.write_bytes(self.path.read_bytes())
        self.path.unlink()
        self.path.symlink_to(alternate)
        with self.assertRaisesRegex(RuntimeError, "original observation support path"):
            integration.load_reviewed_observation_profile(self.root)


if __name__ == "__main__":
    unittest.main()
