#!/usr/bin/env python3
"""No-model controls for the explicit remote Agent observer.

Fixture parent/preparation records are structural counterexamples only. They do
not assert that a cold build, installation, model or business MCP task passed.
"""
from __future__ import annotations
import copy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("remote_agent", ROOT / "tests/hia_current_native_remote_agent.py")
remote = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(remote)


class RemoteAgentTransportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-remote-agent-control-")
        self.base = Path(self.temporary.name)
        self.output = self.base / "service-output"
        self.output.mkdir(mode=0o700)

    def tearDown(self):
        self.temporary.cleanup()

    def fixture(self):
        parent = self.base / "original" / "report.json"
        installation = parent.parent / "private/native-installation"
        controller = installation / "controller" / ("a" * 64)
        config = str(self.output / "private/runtime-config.json")
        manifest = str(controller / "hia-controller.json")
        image = {"bytes": 128, "sha256": "1" * 64}
        config_pin = {"bytes": 32, "sha256": "2" * 64}
        manifest_pin = {"bytes": 48, "sha256": "3" * 64}
        namespace = {"output": str(self.output), "runtime": "a" * 40, "hepta": "b" * 40, "nonce": "a" * 32}
        digest = sha256(remote.encoded(namespace)).hexdigest()
        namespace.update(request_prefix="fresh-agent-" + digest + "/", target_slot="fresh-agent-" + digest)
        descriptor = {"schema": "hepta.runtime.fresh-agent-proxy.v1",
            "command": [str(self.base / "depot/hia-mcp-service"), config, config_pin["sha256"],
                        manifest, manifest_pin["sha256"]],
            "cwd": str(self.base / "hepta"), "output": str(self.output / "proxy"), "service": image,
            "bound_inputs": {config: config_pin, manifest: manifest_pin},
            "catalog_sha256": "4" * 64, "namespace": namespace, "request_prefix": namespace["request_prefix"],
            "target_slot": namespace["target_slot"],
            "environment": {"DO_NOT_EXPORT_SECRET": "synthetic-sensitive-sentinel"}}
        value = {"schema": remote.SERVICE_SCHEMA, "status": "PREPARED", "model_invoked": False,
            "original_local_profile_pass": False, "checks": {key: True for key in (
                "original_parent_pass_revalidated", "same_source_original_cold_package_and_installed_roles",
                "original_paths_and_authority_preserved", "original_inputs_unchanged")},
            "observer": {"path": "/service/observer.py", "sha256": "6" * 64, "commit": "c" * 40},
            "service_host": {"configured_host": "rog", "boot_id_sha256": "7" * 64},
            "python": {"path": "/service/python"}, "runtime_root": str(self.base / "runtime"),
            "hepta_root": str(self.base / "hepta"), "output": str(self.output),
            "sources": {"runtime": {"commit": "a" * 40}, "hepta": {"commit": "b" * 40}},
            "catalogs": {}, "parent": {"path": str(parent), "bytes": 99, "sha256": "8" * 64},
            "selected_distribution": {"depot": str(self.base / "depot"), "members": {"hia-mcp-service": image}},
            "installed_binding": {"controller_directory": str(controller), "controller_manifest_sha256": "3" * 64},
            "original_installation": str(installation), "original_worker_target": "original-existing-target",
            "namespace": namespace, "descriptor": descriptor,
            "descriptor_file": {"path": str(self.output / "private/proxy-descriptor.json"), "bytes": 1, "sha256": "9" * 64},
            "task": {"path": str(self.output / "task.json"), "bytes": 1, "sha256": "a" * 64},
            "captured_inputs": {config: config_pin, manifest: manifest_pin}}
        return value

    def records(self, client=b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n',
                native=b'{"jsonrpc":"2.0","id":1,"result":{}}\n'):
        value = {"status": "PASS", "service_returncode": 0, "pending_request_count": 0,
            "raw_forwarding": True, "response_synthesis": False, "tool_calls": 0,
            "read_bytes": {"client": len(client), "native": len(native)},
            "forwarded_bytes": {"client": len(client), "native": len(native)},
            "queued_bytes": {"client": 0, "native": 0},
            "files": {"client.raw": remote.pin(client), "native.raw": remote.pin(native),
                      "native.stderr": remote.pin(b"")}}
        return copy.deepcopy(value), copy.deepcopy(value), client, native

    def test_private_service_environment_never_crosses_public_boundary(self):
        private = self.fixture()
        public = remote.public_preparation(private, self.output / "prepared.json", {"bytes": 123, "sha256": "b" * 64})
        encoded = remote.encoded(public)
        self.assertNotIn(b"synthetic-sensitive-sentinel", encoded)
        self.assertNotIn(b"DO_NOT_EXPORT_SECRET", encoded)
        self.assertNotIn("environment", public["descriptor"])
        remote.validate_public_preparation(public)
        with self.assertRaises(ValueError):
            remote.validate_prepared(public)
        public["descriptor"]["environment"] = {}
        with self.assertRaises(ValueError):
            remote.validate_public_preparation(public)

    def test_native_parent_and_all_command_paths_cannot_be_rewritten(self):
        remote.validate_prepared(self.fixture())
        changes = [
            lambda r: r.update(original_installation="/different/installation"),
            lambda r: r["descriptor"].update(cwd="/different/source"),
            lambda r: r["descriptor"]["command"].__setitem__(0, "/usr/bin/ssh"),
            lambda r: r["descriptor"]["command"].__setitem__(1, "/different/config"),
            lambda r: r["descriptor"]["command"].__setitem__(2, "f" * 64),
            lambda r: r["descriptor"]["command"].__setitem__(3, "/different/controller.json"),
            lambda r: r["descriptor"]["command"].__setitem__(4, "f" * 64),
            lambda r: r["descriptor"].update(target_slot="another-slot"),
            lambda r: r["checks"].update(original_parent_pass_revalidated=False),
            lambda r: r.update(original_local_profile_pass=True),
            lambda r: r.update(model_invoked=True),
        ]
        for change in changes:
            value = copy.deepcopy(self.fixture())
            change(value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                remote.validate_prepared(value)

    def test_namespace_binds_exact_original_sources_path_and_nonce(self):
        value = self.fixture()
        remote.validate_namespace(value["namespace"], self.output, "a" * 40, "b" * 40)
        for key in ("runtime", "hepta", "output", "nonce", "request_prefix", "target_slot"):
            bad = copy.deepcopy(value["namespace"])
            bad[key] = "changed"
            with self.subTest(field=key), self.assertRaises(ValueError):
                remote.validate_namespace(bad, self.output, "a" * 40, "b" * 40)

    def test_complete_raw_bytes_not_decoded_json_equivalence(self):
        first, second, client, native = self.records()
        self.assertTrue(remote.compare_wire(first, second, client, native, client, native)["byte_identical"])
        spaced = native.replace(b'"result":', b'"result" :')
        self.assertEqual(json.loads(spaced), json.loads(native))
        for local, distant in ((client + b" ", client), (client, client[:-1])):
            with self.assertRaises(ValueError):
                remote.compare_wire(first, second, local, native, distant, native)
        with self.assertRaises(ValueError):
            remote.compare_wire(first, second, client, native, client, spaced)

    def test_partial_forwarding_missing_counts_pending_and_error_refused(self):
        first, second, client, native = self.records()
        edits = [
            lambda r: r.update(read_bytes={}),
            lambda r: r.update(forwarded_bytes={"client": len(client)-1, "native": len(native)}),
            lambda r: r.update(queued_bytes={}),
            lambda r: r.update(pending_request_count=1),
            lambda r: r.update(cleanup_error="unreaped"),
            lambda r: r.update(service_returncode=74),
            lambda r: r.update(response_synthesis=True),
            lambda r: r.update(tool_calls=1),
            lambda r: r["files"].update({"native.stderr": remote.pin(b"error")}),
        ]
        for edit in edits:
            altered = copy.deepcopy(second)
            edit(altered)
            with self.subTest(record=altered), self.assertRaises(ValueError):
                remote.compare_wire(first, altered, client, native, client, native)

    def test_ssh_argv_has_no_shell_interpolation_or_implicit_forwarding(self):
        arguments = ["/literal path/python", "-I", "-B", "/path/with'quote", "x;$(literal)"]
        command = remote.ssh_command("/usr/bin/ssh", "rog", arguments)
        self.assertEqual(shlex.split(command[-1]), arguments)
        for option in ("BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no",
                       "ClearAllForwardings=yes", "PermitLocalCommand=no", "SendEnv=-*"):
            self.assertIn(option, command)
        for value in ("-oProxyCommand=bad", "rog;bad", "rog\nbad", "rog bad", ""):
            with self.subTest(target=value), self.assertRaises(ValueError):
                remote.ssh_command("/usr/bin/ssh", value, ["/usr/bin/true"])

    def test_remote_bootstrap_executes_only_exact_pinned_ordinary_bytes(self):
        script = self.base / "literal space's observer.py"
        original = b'import json,sys\nprint(json.dumps({"arguments":sys.argv[1:]}))\n'
        script.write_bytes(original)
        digest = sha256(original).hexdigest()
        args = remote.remote_bootstrap_argv(sys.executable, str(script), digest, ["literal;$(never-run)", "two words"])
        positive = subprocess.run(args, capture_output=True, timeout=5)
        self.assertEqual(positive.returncode, 0, positive.stderr)
        self.assertEqual(json.loads(positive.stdout)["arguments"], ["literal;$(never-run)", "two words"])
        script.write_bytes(original + b'print("changed")\n')
        negative = subprocess.run(args, capture_output=True, timeout=5)
        self.assertNotEqual(negative.returncode, 0)
        self.assertEqual(negative.stdout, b"")

        script.unlink()
        target = self.base / "real.py"
        target.write_bytes(original)
        script.symlink_to(target)
        negative = subprocess.run(args, capture_output=True, timeout=5)
        self.assertNotEqual(negative.returncode, 0)
        self.assertEqual(negative.stdout, b"")

    def test_only_explicit_C_locale_crosses_existing_ssh_configuration(self):
        environment = {"HOME": "/private/home", "SSH_AUTH_SOCK": "/private/socket",
                       "LANG": "C", "LC_ALL": "C"}
        self.assertEqual(remote.admitted_forwarded_environment(["LANG", "LC_*"], [], environment),
                         {"LANG": "C", "LC_ALL": "C"})
        for patterns, fixed, changed in ((["*"], [], environment), (["SSH_*"], [], environment),
                (["HOME"], [], environment), (["LANG"], [], {**environment, "LANG": "changed"}),
                (["LANG"], ["PRIVATE_TOKEN"], environment), (["[A-Z]*"], [], environment)):
            with self.subTest(patterns=patterns, fixed=fixed), self.assertRaises(ValueError):
                remote.admitted_forwarded_environment(patterns, fixed, changed)

    def test_ordinary_custody_refuses_symlink_hardlink_and_wrong_mode(self):
        path = self.base / "input"
        path.write_bytes(b"original")
        path.chmod(0o600)
        self.assertEqual(remote.ordinary(path, 100, 0o600), b"original")
        link = self.base / "link"
        link.symlink_to(path)
        with self.assertRaises(ValueError):
            remote.ordinary(link)
        link.unlink()
        os.link(path, link)
        with self.assertRaises(ValueError):
            remote.ordinary(path)
        link.unlink()
        with self.assertRaises(ValueError):
            remote.ordinary(path, 100, 0o400)

    def test_transport_status_cannot_be_promoted_to_original_agent_pass(self):
        record = {"model_invoked": False, "real_fresh_agent": False, "original_local_profile_pass": False}
        remote.require_transport_only(record)
        for key in record:
            altered = {**record, key: True}
            with self.assertRaises(ValueError):
                remote.require_transport_only(altered)

    def test_git_reference_reader_uses_actual_selected_blob(self):
        repo = self.base / "source"
        (repo / "tests").mkdir(parents=True)
        path = repo / "tests/reference.py"
        path.write_text("VALUE = 17\n")
        def git(*args):
            return subprocess.check_output(["git", "-C", str(repo), *args], stderr=subprocess.PIPE)
        git("init", "-q")
        git("add", "tests/reference.py")
        git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-qm", "synthetic immutable reference control")
        head = git("rev-parse", "HEAD").decode().strip()
        captured = {}
        module = remote.load_reference(repo, "reference.py", head, captured)
        self.assertEqual(module.VALUE, 17)
        self.assertEqual(captured[str(path)], remote.pin(path.read_bytes()))
        path.write_text("VALUE = 18\n")
        with self.assertRaises(ValueError):
            remote.load_reference(repo, "reference.py", head)


if __name__ == "__main__":
    unittest.main(verbosity=2)
