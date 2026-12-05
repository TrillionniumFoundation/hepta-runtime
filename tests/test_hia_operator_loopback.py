#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Operator transport admission controls; these never run sshd or a HIA lane."""
from __future__ import annotations

from contextlib import contextmanager
from copy import deepcopy
from hashlib import sha256
import ast
import json
import os
from pathlib import Path
import pwd
import signal
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def load(name):
    path = ROOT / "tests" / name
    module = types.ModuleType(name[:-3] + "_under_test")
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


subject = load("hia_operator_loopback.py")
client = load("hia_installed_worker_mcp_integration.py")
read_regular = client._native_inputs.read_regular


def rewrite_private_fixture(path, raw):
    """Mutate our own fixture, then restore its exact admitted mode before capture."""
    mode = stat.S_IMODE(path.stat().st_mode)
    path.chmod(mode | 0o200)
    try:
        path.write_bytes(raw)
    finally:
        path.chmod(mode)


class OperatorAuthorizationTests(unittest.TestCase):
    @contextmanager
    def fixture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            machine = b"operator-control-machine\n"
            def reader(path, limit):
                self.assertEqual(path, Path("/etc/machine-id"))
                self.assertEqual(limit, 128)
                return machine
            yield root, root / "audit", sha256(machine).hexdigest(), reader

    def admit(self, root, output, machine, reader, **kwargs):
        return subject.admit(root, output, machine, kwargs.get("uid", os.getuid()),
                             kwargs.get("environment", {}), reader)

    def test_explicit_private_host_identity_is_operator_only(self):
        with self.fixture() as args:
            result = self.admit(*args)
            self.assertEqual(result["schema"], "hepta.runtime.hia-operator-host.v1")
            self.assertEqual(result["uid"], os.getuid())
            self.assertEqual(result["user"], pwd.getpwuid(os.getuid()).pw_name)
            self.assertFalse(result["github_actions_qualification"])
            self.assertEqual(result["namespace"]["mode"], 0o700)

    def test_wrong_host_uid_root_and_missing_explicit_pin_are_rejected(self):
        with self.fixture() as (root, output, machine, reader):
            for uid in (0, True, os.getuid() + 1):
                with self.subTest(uid=uid), self.assertRaises(RuntimeError):
                    self.admit(root, output, machine, reader, uid=uid)
            for digest in (None, "A" * 64, "0" * 64, "short"):
                with self.subTest(digest=digest), self.assertRaises(RuntimeError):
                    self.admit(root, output, digest, reader)

    def test_github_identity_is_never_accepted_as_an_operator_alias(self):
        with self.fixture() as args:
            for env in ({"GITHUB_ACTIONS": "true"}, {"GITHUB_RUN_ID": "1"},
                        {"RUNNER_ENVIRONMENT": "github-hosted"}):
                with self.subTest(environment=env), self.assertRaisesRegex(RuntimeError, "GitHub"):
                    self.admit(*args, environment=env)

    def test_ambient_loader_import_and_git_overrides_are_rejected(self):
        with self.fixture() as args:
            for key in ("LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "PYTHONPATH",
                        "PYTHONHOME", "PYTHONPYCACHEPREFIX", "BASH_ENV", "ENV", "GIT_DIR",
                        "GIT_CONFIG_COUNT", "GIT_SSH_COMMAND", "GIT_NO_LAZY_FETCH"):
                with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "ambient"):
                    self.admit(*args, environment={key: "wrong"})
            result = self.admit(*args, environment={"GIT_NO_LAZY_FETCH": "1",
                "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"})
            self.assertFalse(result["github_actions_qualification"])

    def test_namespace_mode_existing_outputs_and_parent_alias_are_rejected(self):
        with self.fixture() as (root, output, machine, reader):
            root.chmod(0o755)
            with self.assertRaises(RuntimeError):
                self.admit(root, output, machine, reader)
            root.chmod(0o700)
            for path in (output, output.with_name(output.name + ".private")):
                path.mkdir()
                with self.assertRaises(RuntimeError):
                    self.admit(root, output, machine, reader)
                path.rmdir()
            alias = root / "alias"
            alias.symlink_to(root, target_is_directory=True)
            with self.assertRaises((RuntimeError, OSError)):
                self.admit(alias, alias / "run", machine, reader)
            with self.assertRaises(RuntimeError):
                self.admit(root, root / "nested" / "run", machine, reader)

    def arguments(self, **kwargs):
        return types.SimpleNamespace(allow_operator_loopback_sshd=False, allow_disposable_sshd=True,
            operator_root=kwargs.get("root"), operator_machine_id_sha256=kwargs.get("machine"),
            operator_uid=kwargs.get("uid"), output=kwargs.get("output"))

    def test_original_github_route_stays_explicit_and_does_not_load_operator_helper(self):
        args = self.arguments()
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}, clear=True):
            with patch.object(client, "_operator_helpers", side_effect=AssertionError("operator was loaded")):
                self.assertEqual(client.execution_authorization(args), (None, None))
            args.allow_disposable_sshd = False
            with self.assertRaisesRegex(RuntimeError, "disposable GitHub"):
                client.execution_authorization(args)
        args.allow_disposable_sshd = True
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(RuntimeError, "disposable GitHub"):
            client.execution_authorization(args)

    def test_operator_requires_own_flag_and_cannot_combine_authorizations(self):
        with self.fixture() as (root, output, machine, reader):
            args = self.arguments(root=root, output=output, machine=machine, uid=os.getuid())
            with patch.dict(os.environ, {}, clear=True):
                with self.assertRaisesRegex(RuntimeError, "explicit operator"):
                    client.execution_authorization(args)
                args.allow_operator_loopback_sshd = True
                with self.assertRaisesRegex(RuntimeError, "distinct"):
                    client.execution_authorization(args)
                args.allow_disposable_sshd = False
                with patch.object(client, "_operator_helpers", return_value=subject), \
                        patch.object(client._native_inputs, "read_regular", side_effect=reader):
                    loaded, identity = client.execution_authorization(args)
                self.assertIs(loaded, subject)
                self.assertFalse(identity["github_actions_qualification"])

    def test_changed_operator_source_is_rejected_before_execution(self):
        raw = (ROOT / "tests/hia_operator_loopback.py").read_bytes()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "hia_operator_loopback.py"
            path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            self.assertEqual(path.stat().st_size, len(raw))
            with patch.object(client, "__file__", str(root / "client.py")):
                with self.assertRaisesRegex(RuntimeError, "differs from the reviewed source"):
                    client._operator_helpers()


class FixedAdapterTests(unittest.TestCase):
    def test_actual_emitted_sshd_config_disables_user_rc_and_user_environment(self):
        source = (ROOT / "tests/hia_operator_loopback.py").read_bytes()
        tree = ast.parse(source)
        cls = next(node for node in tree.body if isinstance(node, ast.ClassDef)
                   and node.name == "OperatorLoopbackSSH")
        start = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "start")
        assignments = [node for node in start.body if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == "server" for target in node.targets)]
        self.assertEqual(len(assignments), 1)
        namespace = {"self": types.SimpleNamespace(port=12345, private=Path("/tmp/private-control"),
                     identity={"user": "operator"})}
        exec(compile(ast.Module(body=assignments, type_ignores=[]), "actual-sshd-config-expression", "exec"), namespace)
        rows = [line.split(None, 1) for line in namespace["server"].decode().splitlines() if line.strip()]
        for key in ("PermitUserRC", "PermitUserEnvironment"):
            self.assertEqual([value for name, value in rows if name.casefold() == key.casefold()], ["no"])

    def pins(self, config):
        return {str(path): {"bytes": 1, "sha256": "0" * 64, "uid": os.getuid(), "mode": 0o400}
                for path in (Path("/usr/bin/ssh"), Path(subject.SYSTEM_PYTHON), config,
                             config.with_name("known_hosts"), config.with_name("client_key"))}

    def adapter(self):
        config = Path("/tmp/operator-control/ssh_config")
        target = "ssh://operator@127.0.0.1:12345"
        raw = subject.adapter_source(target, config, self.pins(config))
        module = types.ModuleType("generated_operator_ssh_adapter_control")
        exec(compile(raw, "generated-private-ssh", "exec"), module.__dict__)
        return module, raw, target, config

    def test_exact_runtime_argv_uses_only_the_fixed_private_configuration(self):
        module, raw, target, config = self.adapter()
        command = "python3 -c 'print(1)'"
        result = module.checked_argv([*subject.RUNTIME_SSH_PREFIX, target, command])
        self.assertEqual(result, ["/usr/bin/ssh", "-F", str(config),
                                 *subject.RUNTIME_SSH_PREFIX, target, command])
        self.assertTrue(raw.startswith(b"#!/usr/bin/python3.12 -I\n"))

    def test_no_options_target_port_or_command_position_override_survives(self):
        module, _, target, _ = self.adapter()
        baseline = [*subject.RUNTIME_SSH_PREFIX, target, "/usr/bin/true"]
        mutations = [baseline + ["-o", "UserKnownHostsFile=/tmp/forged"],
            ["-F", "/tmp/forged", *baseline], [*baseline[:-2], "evil.example", baseline[-1]],
            [*baseline[:-2], "ssh://operator@127.0.0.1:12346", baseline[-1]],
            [*baseline[:-1], "-oProxyCommand=evil"], [*baseline[:-1], " -F /tmp/forged"],
            [*baseline[:-1], ""], [*baseline[:-1], "x\0y"], [*baseline[:-1], "x" * 1048577],
            [*baseline[:-1], "/usr/bin/true", "extra-remote-argument"]]
        for index in (2, 4, 6, 8):
            changed = list(baseline)
            changed[index] = "StrictHostKeyChecking=no"
            mutations.append(changed)
        for arguments in mutations:
            with self.subTest(arguments=[value[:80] for value in arguments]), self.assertRaises(RuntimeError):
                module.checked_argv(arguments)

    def test_adapter_source_requires_all_fixed_pins_and_a_literal_loopback_target(self):
        _, _, target, config = self.adapter()
        pins = self.pins(config)
        for path in pins:
            changed = deepcopy(pins)
            del changed[path]
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                subject.adapter_source(target, config, changed)
        for target in ("operator@localhost", "ssh://operator@evil:22", "ssh://operator@127.0.0.1:0",
                       "ssh://operator@127.0.0.1:65536", "ssh://operator@127.0.0.1:12345 -o evil"):
            with self.subTest(target=target), self.assertRaises(RuntimeError):
                subject.adapter_source(target, config, pins)
        for field, value in (("bytes", True), ("uid", True), ("mode", 0o666), ("sha256", "A" * 64)):
            changed = deepcopy(pins)
            changed[str(config)][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                subject.adapter_source("ssh://operator@127.0.0.1:12345", config, changed)

    def test_real_generated_adapter_refuses_overrides_before_any_ssh_execution(self):
        _, raw, target, _ = self.adapter()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "ssh"
            path.write_bytes(raw)
            result = subprocess.run([sys.executable, "-I", "-B", str(path), "-F", "/tmp/forged",
                *subject.RUNTIME_SSH_PREFIX, target, "/usr/bin/true"], capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"exact fixed runtime options", result.stderr)
            self.assertNotIn(b"pinned SSH input", result.stderr)
            self.assertEqual(result.stdout, b"")

    def file_pin(self, path):
        raw = path.read_bytes()
        observed = path.stat()
        return {"bytes": len(raw), "sha256": sha256(raw).hexdigest(),
                "uid": observed.st_uid, "mode": stat.S_IMODE(observed.st_mode)}

    def test_actual_adapter_capture_rejects_changed_same_size_bytes_and_metadata(self):
        module, _, _, _ = self.adapter()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "input"
            path.write_bytes(b"original")
            path.chmod(0o400)
            pin = self.file_pin(path)
            module.capture(str(path), pin)
            rewrite_private_fixture(path, b"mutating")
            self.assertEqual(path.stat().st_size, pin["bytes"])
            with self.assertRaisesRegex(RuntimeError, "bytes changed"):
                module.capture(str(path), pin)
            rewrite_private_fixture(path, b"original")
            path.chmod(0o600)
            with self.assertRaisesRegex(RuntimeError, "mode changed"):
                module.capture(str(path), pin)
            path.chmod(0o400)
            wrong = dict(pin, uid=pin["uid"] + 1)
            with self.assertRaisesRegex(RuntimeError, "ownership"):
                module.capture(str(path), wrong)

    def test_actual_adapter_capture_refuses_hardlinks_symlinks_fifo_and_extent(self):
        module, _, _, _ = self.adapter()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "input"
            path.write_bytes(b"original")
            path.chmod(0o400)
            pin = self.file_pin(path)
            os.link(path, root / "hardlink")
            with self.assertRaisesRegex(RuntimeError, "extent"):
                module.capture(str(path), pin)
            (root / "hardlink").unlink()
            alias = root / "symlink"
            alias.symlink_to(path)
            with self.assertRaises(OSError):
                module.capture(str(alias), pin)
            fifo = root / "fifo"
            os.mkfifo(fifo, 0o400)
            with self.assertRaisesRegex(RuntimeError, "extent"):
                module.capture(str(fifo), pin)
            rewrite_private_fixture(path, b"longer-than-original")
            with self.assertRaisesRegex(RuntimeError, "extent"):
                module.capture(str(path), pin)

    def test_fresh_absolute_parent_read_detects_replacement_during_file_capture(self):
        module, _, _, _ = self.adapter()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            parent = root / "live"
            parent.mkdir()
            path = parent / "input"
            path.write_bytes(b"original")
            path.chmod(0o400)
            pin = self.file_pin(path)
            original = os.read
            mutated = False
            def replaced(descriptor, count):
                nonlocal mutated
                raw = original(descriptor, count)
                if raw and not mutated:
                    mutated = True
                    parent.rename(root / "old")
                    parent.mkdir()
                    path.write_bytes(b"original")
                    path.chmod(0o400)
                return raw
            with patch.object(module.os, "read", side_effect=replaced):
                with self.assertRaisesRegex(RuntimeError, "parent binding changed"):
                    module.capture(str(path), pin)
            self.assertTrue(mutated)


class OwnedOperatorDaemonTests(unittest.TestCase):
    @contextmanager
    def transport(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            private, output = root / "private", root / "output"
            private.mkdir(mode=0o700)
            output.mkdir(mode=0o700)
            value = subject.OperatorLoopbackSSH(private, output, {},
                identity={"uid": os.getuid()}, reader=read_regular)
            yield value

    def test_owner_input_readback_detects_same_size_source_and_actual_mode_changes(self):
        with self.transport() as transport:
            path = transport.private / "source"
            path.write_bytes(b"original")
            path.chmod(0o400)
            transport.capture(path)
            transport.unchanged()
            rewrite_private_fixture(path, b"mutating")
            with self.assertRaises(RuntimeError):
                transport.unchanged()
            rewrite_private_fixture(path, b"original")
            path.chmod(0o600)
            with self.assertRaises(RuntimeError):
                transport.unchanged()

    def reap_control(self, with_pidfd):
        with self.transport() as transport:
            transport.daemon = subprocess.Popen([sys.executable, "-I", "-B", "-c",
                "import time;time.sleep(30)"], start_new_session=True,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            transport.daemon_cleanup["started"] = True
            if with_pidfd:
                transport.pidfd = os.pidfd_open(transport.daemon.pid)
            signals = []
            original = os.killpg
            def observed(pgid, signum):
                if signum:
                    self.assertIsNone(transport.daemon.returncode)
                    signals.append(signum)
                return original(pgid, signum)
            try:
                with patch.object(subject.os, "killpg", side_effect=observed):
                    errors = transport.close()
                self.assertEqual(errors, [])
                self.assertTrue(transport.daemon_cleanup["leader_reaped"])
                self.assertTrue(transport.daemon_cleanup["group_absent"])
                self.assertTrue(transport.daemon_cleanup["outer_owner_required"])
                self.assertIn(signal.SIGTERM, signals)
                actual = json.loads((transport.output / "operator-ssh-setup.json").read_bytes())
                self.assertTrue(actual["daemon_cleanup"]["leader_reaped"])
            finally:
                if transport.daemon.returncode is None:
                    transport.daemon.kill()
                    transport.daemon.wait(timeout=5)

    def test_actual_owned_leader_is_signalled_before_reap_with_pidfd(self):
        self.reap_control(True)

    def test_actual_owned_leader_cleanup_covers_pidfd_open_failure(self):
        self.reap_control(False)


if __name__ == "__main__":
    unittest.main()
