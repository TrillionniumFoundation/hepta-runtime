#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Data/source controls for the MCP qualifier; no native compiler or MCP PASS."""
from __future__ import annotations

from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location("complete_pipeline_mcp_controls",
    Path(__file__).with_name("hia_complete_pipeline_mcp_integration.py"))
integration = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(integration)
PREPARED_SPEC = importlib.util.spec_from_file_location("complete_pipeline_prepared_controls",
    Path(__file__).with_name("hia_complete_pipeline_prepared_context.py"))
prepared = importlib.util.module_from_spec(PREPARED_SPEC)
PREPARED_SPEC.loader.exec_module(prepared)


def ref(raw, label="data-fixture"):
    return {"id": label, "sha256": integration.digest(raw), "uri": "hia://artifacts/" + label}


class SourceBoundaryTests(unittest.TestCase):
    def test_environment_is_preserved_and_even_empty_producer_selectors_are_refused(self):
        original = {"PATH": "/bin", "PYTHONPATH": "/irrelevant-with-I", "HIA_TRANSPORT_TEST": "unchanged",
                    "HEPTA_HIA_SELFHOST_NATIVE": "1"}
        result = integration.preserved_environment(original)
        self.assertEqual(result, original)
        self.assertIsNot(result, original)
        for value in ("", "/original/operator.json"):
            dirty = {**original, "HEPTA_HIA_CONTROL_MANIFEST": value}
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "inherit a producer manifest"):
                integration.preserved_environment(dirty)
            self.assertEqual(dirty["HEPTA_HIA_CONTROL_MANIFEST"], value)

    def test_selection_uses_original_canonical_files_and_fixed_isolated_launcher(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source = root / "source"
            source.mkdir()
            manifest, cold = root / "build.json", root / "cold.json"
            manifest.write_bytes(b"data-only operator fixture")
            cold.write_bytes(b"data-only cold fixture")
            (root / "hia-workspace-compile").write_bytes(b"data only, never executed")
            fields = integration.selection_fields(source, manifest, cold)
            self.assertEqual(fields[integration.FIELDS[3]], integration.digest(manifest.read_bytes()))
            self.assertEqual(fields[integration.FIELDS[5]], integration.digest(cold.read_bytes()))
            argv = integration.installation_command("/test/python", source, fields)
            self.assertEqual(argv[:4], ["/test/python", "-I", "-B",
                str(source / "tools/run_hia_complete_pipeline_source_worker.py")])
            self.assertEqual(dict(zip(argv[4:-1:2], argv[5:-1:2])),
                {"--" + key.replace("_", "-"): value for key, value in fields.items()})
            self.assertEqual(argv[-1], "--installation-manifest")
            linked = root / "linked.json"
            linked.symlink_to(manifest)
            with self.assertRaisesRegex(RuntimeError, "canonical nonsymlink"):
                integration.selection_fields(source, linked, cold)
            with self.assertRaisesRegex(RuntimeError, "distinct"):
                integration.selection_fields(source, manifest, manifest)
            for missing in integration.FIELDS:
                with self.subTest(missing=missing), self.assertRaisesRegex(RuntimeError, "all six"):
                    integration.installation_command("/test/python", source,
                        {key: value for key, value in fields.items() if key != missing})

    def test_git_source_bytes_cannot_hide_behind_assume_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "tests").mkdir()
            driver = root / "tests/hia_complete_pipeline_mcp_integration.py"
            support = driver.with_name("hia_native_helper_mcp_integration.py")
            driver.write_bytes(b"# data-only test driver identity\n")
            support.write_bytes(b"SOURCE_CONTROL_ONLY = True\n")

            def git(*args):
                return subprocess.check_output(["git", "-C", str(root), *args], text=True).strip()

            git("init", "-q", "--template=", "--initial-branch=fixture")
            git("add", "tests")
            git("-c", "user.name=HIA source control", "-c", "user.email=fixture@example.invalid",
                "-c", "commit.gpgsign=false", "commit", "-qm", "source fixture")
            commit = git("rev-parse", "HEAD")
            with patch.object(integration, "__file__", str(driver)):
                # The admitted source must run even when every import-cache
                # execution path is unavailable before private cache setup.
                with patch("importlib.machinery.SourceFileLoader.exec_module",
                           side_effect=AssertionError("support consulted the bytecode cache loader")):
                    self.assertIs(integration.load_reviewed_support(root, commit).SOURCE_CONTROL_ONLY, True)
                git("update-index", "--assume-unchanged", "tests/hia_native_helper_mcp_integration.py")
                support.write_bytes(b"raise AssertionError('modified support must never load')\n")
                self.assertEqual(git("status", "--porcelain", "--untracked-files=no"), "")
                with self.assertRaisesRegex(RuntimeError, "qualification code differs from Git"):
                    integration.load_reviewed_support(root, commit)

    def test_complete_readback_is_saved_as_bytes_and_wrong_digest_cannot_publish(self):
        raw = b"binary\x00data\xff fixture; never executed"

        class SourceSession:
            def read(self, artifact, *, max_bytes):
                return raw

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            reader = integration.ToolReadback(SourceSession(), output)
            self.assertEqual(reader.read(ref(raw), "object-fixture"), raw)
            row = json.loads((output / "readback.json").read_bytes())[0]
            self.assertEqual((output / row["path"]).read_bytes(), raw)
            self.assertEqual(row["bytes"], len(raw))
            before = set(output.iterdir())
            with self.assertRaisesRegex(RuntimeError, "digest differs"):
                reader.read(ref(b"another original"), "wrong")
            with self.assertRaisesRegex(RuntimeError, "invalid retained artifact label"):
                reader.read(ref(raw), "../outside")
            self.assertEqual(set(output.iterdir()), before)


class PrivateSSHControls(unittest.TestCase):
    """Inert data and selection controls. No SSH, Worker or MCP server runs."""

    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name).resolve()
        self.base = ["--runtime", str(self.root / "runtime"), "--runtime-source", str(self.root),
                     "--hepta", str(self.root), "--cold-report", str(self.root / "cold.json"),
                     "--output", str(self.root / "output"), "--expected-runtime-source", "a" * 40,
                     "--expected-hepta-source", "b" * 40]
        self.options = ["--environment-profile", integration.PRIVATE_LOCAL_ENVIRONMENT,
                        "--allow-private-local-sshd", "--private-local-root", str(self.root)]
        self.parser = integration.argument_parser()
        self.args = self.parser.parse_args(self.base + self.options)
        path = Path(__file__).with_name("hia_native_helper_mcp_integration.py")
        spec = importlib.util.spec_from_file_location("pipeline_support_controls", path)
        self.support = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), self.support.__dict__)

    def test_default_is_preserved_and_private_options_never_select_a_fallback(self):
        original = self.parser.parse_args(self.base)
        self.assertEqual(original.environment_profile, integration.GITHUB_ENVIRONMENT)
        self.assertFalse(original.allow_private_local_sshd)
        self.assertIsNone(original.private_local_root)
        runner = {"RUNNER_TEMP": str(self.root), "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"}
        original.allow_disposable_sshd = True
        self.assertEqual(integration.environment_workspace(original, runner), self.root)
        for profile in (integration.GITHUB_ENVIRONMENT, integration.EXISTING_DEV_ENVIRONMENT):
            for enabled, root in ((True, None), (False, self.root), (True, self.root)):
                args = deepcopy(self.args)
                args.environment_profile = profile
                args.allow_private_local_sshd, args.private_local_root = enabled, root
                with self.subTest(profile=profile, enabled=enabled, root=root), self.assertRaisesRegex(
                        RuntimeError, "private local fields require"):
                    integration.environment_workspace(args, runner, self.support)
        self.args.allow_private_local_sshd = False
        with self.assertRaisesRegex(RuntimeError, "explicit profile and authorization"):
            integration.environment_workspace(self.args, runner, self.support)

    def test_private_profile_rejects_other_authority_and_inherited_overrides(self):
        with self.assertRaisesRegex(RuntimeError, "admitted Runtime support"):
            integration.environment_workspace(self.args, {})
        for field, value in (("allow_disposable_sshd", True), ("existing_dev_root", self.root),
                             ("existing_dev_ssh_target", "ssh://fixture@127.0.0.1:2222")):
            args = deepcopy(self.args)
            setattr(args, field, value)
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "other SSH selections"):
                integration.environment_workspace(args, {}, self.support)
        for name in ("HEPTA_HIA_CONTROL_MANIFEST", "HEPTA_HIA_AGENT_WORKER", "HIA_TRANSPORT_CONFIGURATION"):
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, "inherited producer"):
                integration.environment_workspace(self.args, {name: ""}, self.support)
        self.assertFalse((self.root / "output").exists())

    def test_private_workspace_retains_real_owner_and_canonical_path_requirements(self):
        if os.getuid() == 0:
            with self.assertRaisesRegex(RuntimeError, "non-root"):
                integration.environment_workspace(self.args, {}, self.support)
        else:
            self.assertEqual(integration.environment_workspace(self.args, {}, self.support), self.root)
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        ordinary = self.root / "file"
        ordinary.write_bytes(b"inert")
        for path in (alias, ordinary, None, Path("relative")):
            self.args.private_local_root = path
            with self.subTest(path=path), self.assertRaisesRegex(RuntimeError, "canonical directory"):
                integration.environment_workspace(self.args, {}, self.support)
        self.args.private_local_root = self.root
        self.root.chmod(0o722)
        with self.assertRaisesRegex(RuntimeError, "without other writers"):
            integration.environment_workspace(self.args, {}, self.support)

    def test_private_ssh_fixture_bytes_must_match_selected_git_source(self):
        path = self.root / self.support.PRIVATE_LOCAL_FIXTURE
        path.parent.mkdir()
        path.write_bytes(b"# inert fixture\n")
        def git(*args):
            return subprocess.check_output(["git", "-C", str(self.root), *args], text=True).strip()
        git("init", "-q", "--template=", "--initial-branch=fixture")
        git("add", "tests")
        git("-c", "user.name=HIA source control", "-c", "user.email=fixture@example.invalid",
            "-c", "commit.gpgsign=false", "commit", "-qm", "source fixture")
        git("update-index", "--assume-unchanged", self.support.PRIVATE_LOCAL_FIXTURE)
        path.write_bytes(b"raise AssertionError('changed fixture must never load')\n")
        self.assertEqual(git("status", "--porcelain", "--untracked-files=no"), "")
        with self.assertRaisesRegex(RuntimeError, "differs from selected Git bytes"):
            self.support.private_local_ssh_fixture(self.root, git("rev-parse", "HEAD"), self.root, self.root, {})

    def test_private_config_is_mandatory_and_no_ambient_auth_or_detached_fallback_is_allowed(self):
        path = self.root / "ssh" / "ssh_config"
        path.parent.mkdir()
        path.write_bytes(b"inert private config")
        target = "ssh://fixture@127.0.0.1:2222"
        ssh = SimpleNamespace(ssh_config_file=path, started=True, port=2222, user=SimpleNamespace(pw_name="fixture"),
                              target=target, env={}, check_selection=Mock())
        host = {"ssh_target": target, "allow_detached_fallback": False}
        for field, value in (("target", "ssh://fixture@example.invalid:2222"), ("started", False),
                             ("ssh_config_file", self.root / "other"), ("env", {"SSH_AUTH_SOCK": "/inert"}),
                             ("env", {"SSH_ASKPASS": "inert"}), ("env", {"GIT_SSH_COMMAND": "inert"})):
            with self.subTest(field=field, value=value), patch.object(ssh, field, value), self.assertRaises(RuntimeError):
                integration.bind_private_ssh(ssh, self.root, host)
            self.assertNotIn("ssh_config_file", host)
        with self.assertRaisesRegex(RuntimeError, "owner selection"):
            integration.bind_private_ssh(ssh, self.root, dict(host, allow_detached_fallback=True))
        integration.bind_private_ssh(ssh, self.root, host)
        self.assertEqual(host["ssh_config_file"], str(path))
        ssh.check_selection.assert_called()
        other = path.with_name("other")
        path.rename(other)
        path.symlink_to(other)
        with self.assertRaisesRegex(RuntimeError, "original client config"):
            integration.bind_private_ssh(ssh, self.root, host)

    def test_failed_private_start_is_closed_and_never_retries_another_route(self):
        # Reach the driver's failure path with inert files and prohibited process
        # launch. The fixture never starts and this run can only return HOLD.
        for name in ("runtime", "cold.json", "build.json", "hia-workspace-compile",
                     "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", "src/mcp/hia_tool_catalog.json"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"inert")
        pins = dict(worker_sha256="1" * 64, backend_sha256="2" * 64, catalog_sha256=integration.digest(b"inert"))
        owner = Mock(source_sha256="3" * 64)
        owner.start.side_effect = RuntimeError("inert private setup failure")
        owner.close.return_value = ["inert cleanup observation"]
        support = Mock(prepared_context=None)
        support.private_local_workspace.return_value = self.root
        support.source_identity.return_value = {}
        support.prepare_source_imports.return_value = []
        support.admit_cold_compiler.return_value = (None, b"inert", {})
        support.retained_selfhost_command.return_value = subprocess.CompletedProcess(
            [], 0, stdout=integration.encoded(pins), stderr=b"")
        support.private_local_ssh_fixture.return_value = owner
        builder = Mock()
        builder.current_sources.return_value = {}
        builder.build.return_value = self.root / "hia-workspace-compile"
        modules = {"tools": SimpleNamespace(build_hia_core_workspace_pipeline=builder),
            "tools.hia_agent_native_qualification": SimpleNamespace(ToolClient=None, Session=None),
            "tools.hia_agent_native_transport": SimpleNamespace(MCPStdio=None)}
        local = SimpleNamespace(flags=SimpleNamespace(isolated=1), dont_write_bytecode=True,
            platform="linux", executable="/inert/python", version="fixture", path=[])
        with patch.object(integration, "sys", local), patch.dict(sys.modules, modules), \
                patch.object(integration, "load_reviewed_support", return_value=support), \
                patch.object(subprocess, "Popen", side_effect=AssertionError("process launch prohibited")), \
                patch.object(os, "uname", return_value=SimpleNamespace(machine="x86_64")), \
                patch.object(os, "umask"), patch.dict(os.environ, {}, clear=True), patch("builtins.print"):
            self.assertEqual(integration.main(self.base + self.options), 1)
        report = json.loads((self.root / "output/report.json").read_bytes())
        self.assertEqual(report["status"], "HOLD")
        self.assertEqual(report["error"]["message"], "inert private setup failure")
        self.assertEqual(report["cleanup_errors"], ["inert cleanup observation"])
        self.assertEqual(report["private_local_ssh_fixture_sha256"], owner.source_sha256)
        support.private_local_ssh_fixture.assert_called_once_with(
            self.root, "a" * 40, self.root / "output.private", self.root / "output", {})
        owner.start.assert_called_once_with()
        owner.close.assert_called_once_with()
        support.DisposableSSH.assert_not_called()
        support.ExistingDevSSH.assert_not_called()

    def test_private_owner_rpc_and_discovery_stop_before_or_after_a_changed_selection(self):
        for name, args in (("list_tools", ()), ("rpc", ("tools/call", {})), ("call", ("hia_read", {}))):
            for side in ("before", "after"):
                changed = RuntimeError("changed selection")
                check = Mock(side_effect=[changed] if side == "before" else [None, changed])
                endpoint = Mock()
                transport = integration.PrivateTransport(endpoint, check)
                with self.subTest(name=name, side=side), self.assertRaisesRegex(RuntimeError, "changed selection"):
                    getattr(transport, name)(*args)
                self.assertEqual(getattr(endpoint, name).call_count, int(side == "after"))
                transport.close()
                endpoint.close.assert_called_once_with()


class ReceiptDataControls(unittest.TestCase):
    """Synthetic immutable data only: these are not successful native receipts."""

    def setUp(self):
        self.pins = {key + "_sha256": integration.digest((key + " fixture").encode())
                     for key in ("worker", "backend", "catalog")}
        self.context, self.candidate = ref(b"context"), ref(b"canonical Core fixture")
        self.binding, self.verification = ref(b"binding"), ref(b"Core receipt fixture")
        self.operator = {"executable_sha256": integration.digest(b"unexecuted fixture compiler")}
        source_context = {"loaded_source_paths": ["fixture.py"], "exports": ["entry"]}
        self.observations = {"workspace.json": b"data-only workspace fixture",
            "operator-build.json": integration.encoded(self.operator),
            "source-context.json": integration.encoded(source_context),
            "source-manifest.json": integration.encoded({"fixture.py": integration.digest(b"fixture source")})}
        data = bytearray(64)
        data[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", data, 16, 1, 62)
        self.object = bytes(data)  # Header-only inert data, never loaded or invoked.
        wire = self.observations["workspace.json"]
        capture = {"data_fixture_only": True, "execution": "sealed-memfd-exec",
            "runtime_executable_dependencies": [], "returncode": 0, "stdin_bytes": len(wire),
            "stdin_written_bytes": len(wire), "stdin_sha256": integration.digest(wire),
            "stdout_bytes": len(data), "stdout_sha256": integration.digest(data), "stderr_bytes": 0,
            "stderr_sha256": integration.digest(b""), "stdout_complete": True, "stderr_complete": True,
            "leader_reaped": True, "wall_seconds": 0.01}
        source = {"context": source_context, "loaded_source_sha256": json.loads(self.observations["source-manifest.json"]),
            **dict.fromkeys(("hosted_Core_admission_and_workspace_framing", "inner_native_payload_scope_only",
                            "source_export_only", "object_only"), True),
            **dict.fromkeys(("generated_object_executed", "operator_pin_is_correctness_proof",
                "machine_refinement_proved", "installed_worker_qualified", "Agent_MCP_integrated"), False)}
        self.inner = {"schema": "hepta.hia.core-workspace-pipeline-compilation.v1", "data_fixture_only": True,
            "status": "NATIVE_LINKED_CORE_COMPILED", "workspace_sha256": integration.digest(wire),
            "output_sha256": integration.digest(self.object), "operator_manifest": self.operator,
            "manifest_sha256": integration.digest(self.observations["operator-build.json"]),
            "executable_sha256": self.operator["executable_sha256"], "source_export": source, "capture": capture,
            **dict.fromkeys(("mandatory_native_semantic_compiler", "sealed_code_descriptor",
                "mandatory_complete_primitive_Core_admission", "host_filesystem_build_install_custody"), True),
            **dict.fromkeys(("host_payload_decoder_materializer_renderer_and_semantic_checker",
                            "whole_native_delivery_qualified", "production_activated"), False)}
        self.emission = {"candidate": self.candidate, "native_artifact": ref(self.object),
            "backend_profile": ref(b"backend"), "target_profile": ref(b"target"),
            "codegen_backend": "hia-native-complete-pipeline-source",
            "complete_pipeline_source_profile": integration.PROFILE,
            "target_triple": integration.TARGET, "object_format": "elf",
            **dict.fromkeys(("llvm_codegen_used", "external_assembler_used", "linker_used",
                            "native_execution_observed", "adopted"), False)}
        self.build = {**self.emission, "schema": "hepta.hia.agent.complete-pipeline-build.v1",
            "installation": self.pins, "context": self.context, "core_sha256": self.candidate["sha256"],
            "complete_pipeline_binding": self.binding, "source_scope": integration.SOURCE_SCOPE,
            "output_kind": "object", "codegen": {"kind": "canonical"},
            "verification_receipts": [self.verification], "target_executed": False,
            "machine_refinement_proved": False, "inner_stream_bodies_retained": False,
            "inner_stream_evidence": "original pipeline capture metadata only; no invented stderr body"}
        self.retain()

    def retain(self):
        self.files = {"core.o": self.object, "workspace.receipt.json": integration.encoded(self.inner)}
        self.inventory = {"schema": "hepta.hia.agent.complete-pipeline-build-files.v1",
            "installation": self.pins, "complete": True,
            "files": {name: {"artifact": ref(raw, name), "sha256": integration.digest(raw),
                "byte_length": str(len(raw))} for name, raw in self.files.items()}}
        self.build["producer_receipt"] = deepcopy(self.inner)
        self.build["producer_receipt_artifact"] = self.inventory["files"]["workspace.receipt.json"]["artifact"]

    def validate(self):
        return integration.validate_delivery(self.emission, self.build, self.inventory, self.files,
            pins=self.pins, context=self.context, candidate=self.candidate, binding_ref=self.binding,
            observations=self.observations, verification=self.verification)

    def test_consistent_data_can_be_compared_without_any_native_execution(self):
        self.assertEqual(self.validate(), self.inner)
        self.assertIs(self.inner["data_fixture_only"], True)

    def test_self_consistent_outer_rehash_cannot_promote_inner_MCP_qualification(self):
        self.inner["source_export"]["Agent_MCP_integrated"] = True
        self.retain()
        with self.assertRaisesRegex(RuntimeError, "original limitations"):
            self.validate()

    def test_source_control_capture_cannot_qualify_actual_native_execution(self):
        self.inner["capture"]["source_control_observation"] = True
        self.retain()
        with self.assertRaisesRegex(RuntimeError, "original completed native compiler capture"):
            self.validate()

    def test_rehashed_changed_object_still_requires_the_original_process_capture(self):
        self.object += b"changed object bytes"
        self.emission["native_artifact"] = self.build["native_artifact"] = ref(self.object)
        self.inner["output_sha256"] = integration.digest(self.object)
        self.retain()
        with self.assertRaisesRegex(RuntimeError, "original completed native compiler capture"):
            self.validate()

    def test_missing_or_extra_originals_and_incomplete_inventory_are_rejected(self):
        for change in ("missing", "extra", "incomplete"):
            self.retain()
            if change == "missing":
                self.files.pop("workspace.receipt.json")
            elif change == "extra":
                self.files["invented.stderr"] = b""
            else:
                self.inventory["complete"] = False
            with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "complete original object"):
                self.validate()

    def test_same_subject_and_required_loaded_sources_cannot_be_dropped(self):
        self.build["verification_receipts"] = [ref(b"other subject")]
        with self.assertRaisesRegex(RuntimeError, "original proof, bytes, subject"):
            self.validate()
        self.build["verification_receipts"] = [self.verification]
        self.inner["source_export"]["loaded_source_sha256"] = {}
        self.retain()
        with self.assertRaisesRegex(RuntimeError, "complete original loaded source closure"):
            self.validate()

    def test_completed_capture_requires_exact_types_full_streams_and_finite_wall_time(self):
        original = deepcopy(self.inner["capture"])
        for field, value in (("leader_reaped", 1), ("stdout_complete", False), ("stderr_complete", False),
                ("runtime_executable_dependencies", ["unreviewed"]),
                ("wall_seconds", -1.0), ("wall_seconds", 20.001)):
            self.inner["capture"] = {**original, field: value}
            self.retain()
            with self.subTest(field=field, value=value), self.assertRaisesRegex(RuntimeError, "native compiler capture"):
                self.validate()

    def test_original_JSON_nonfinite_numbers_and_duplicate_keys_are_refused(self):
        self.inner["capture"]["wall_seconds"] = float("nan")
        self.retain()
        with self.assertRaisesRegex(RuntimeError, "retained original JSON contains a nonfinite number"):
            self.validate()
        with self.assertRaisesRegex(RuntimeError, "retained original JSON contains a duplicate key"):
            integration.decode_json(b'{"approved":false,"approved":true}')


class PreparedOriginalByteControls(unittest.TestCase):
    """Inert retained-byte controls; no producer, owner or qualification is invented."""

    def test_public_selection_cannot_drop_default_scene_or_omit_original_digest(self):
        base = ["--runtime", "/inert/runtime", "--runtime-source", "/inert/runtime-source",
                "--hepta", "/inert/hepta", "--cold-report", "/inert/cold.json", "--output", "/inert/output",
                "--expected-runtime-source", "1" * 40, "--expected-hepta-source", "2" * 40]
        for options, message in ((["--prepare-reviewed-continuation", "--execute-reviewed-object"], "default identity"),
                (["--prepared-context", "/inert/prepared-context.json", "--execute-reviewed-object"], "original SHA256"),
                (["--prepared-context", "/inert/prepared-context.json",
                  "--expected-prepared-context-sha256", "3" * 64], "reviewed object consumer")):
            with self.subTest(options=options), self.assertRaisesRegex(RuntimeError, message):
                integration.main(base + options)

    def test_a_PASS_label_cannot_substitute_changed_source_cold_binary_or_interpreter(self):
        current = {"sources": {"runtime": "inert source", "hepta": "inert source"},
            "runtime_binary_sha256": "1" * 64, "python_source_imports": ["inert closure"],
            "cold_source_binding": {"inert": "cold original"}, "python": {"executable": "/inert/python"},
            "environment_profile": integration.EXISTING_DEV_ENVIRONMENT}
        report = {"schema": "hepta.runtime.complete-pipeline-source-mcp.v1", "status": "PASS",
            "cleanup_errors": [], "checks": dict.fromkeys(prepared.CHECKS, True),
            "sources_after": current["sources"], **deepcopy(current), "data_fixture_only": True}
        for key in prepared.CURRENT_FIELDS:
            changed = {**current, key: "changed current identity"}
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "identity differs"):
                prepared.validate_report(integration, report, {}, current=changed, sources={},
                    cold_path=Path("/inert/cold.json"), cold_raw=b"inert cold")
        with self.assertRaisesRegex(RuntimeError, "completed original MCP/restart"):
            prepared.validate_report(integration, {**report, "status": "STARTED"}, {}, current=current,
                sources={}, cold_path=Path("/inert/cold.json"), cold_raw=b"inert cold")

    def test_shared_readback_reuses_only_matching_original_bytes_and_keeps_origin(self):
        raw = b"inert catalog fixture, not a tool catalog"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            original = root / "read-003-catalog.bin"
            original.write_bytes(raw)
            original.chmod(0o600)
            output = root / "new-readback"
            output.mkdir()
            # Exercise the cache after its admission boundary. This is not a
            # PreparedContext construction and cannot publish a qualification.
            context = prepared.PreparedContext.__new__(prepared.PreparedContext)
            context.root, context.sha256, context.hits = root, "7" * 64, []
            context.by_label = {"catalog": (raw, {"path": original.name, "sha256": integration.digest(raw),
                                                  "artifact": ref(raw, "old-catalog")})}
            class Session:
                def __init__(self):
                    self.reads = []
                def read(self, artifact, *, max_bytes):
                    self.reads.append(artifact)
                    return raw
            session = Session()
            reader = integration.ToolReadback(session, output, context)
            new_ref = ref(raw, "new-catalog-reference")
            self.assertEqual(reader.read(new_ref, "catalog"), raw)
            self.assertEqual(session.reads, [])
            self.assertEqual(reader.rows[0]["artifact"], new_ref)
            self.assertEqual(reader.rows[0]["retained_origin"]["original_artifact"], ref(raw, "old-catalog"))
            # Equal bytes do not authorize caching a newly issued Core/proof or object.
            for label in ("canonical-core", "core-verification", "output-core.o", "native-object", "context"):
                self.assertEqual(reader.read(new_ref, label), raw)
                self.assertNotIn("retained_origin", reader.rows[-1])
            self.assertEqual(len(session.reads), 5)
            original.write_bytes(b"changed original")
            with self.assertRaisesRegex(RuntimeError, "changed before continuation"):
                reader.read(new_ref, "catalog")
            self.assertEqual(len(session.reads), 5)

    def test_new_shared_digest_requires_actual_read_and_never_relabels_old_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            context = prepared.PreparedContext.__new__(prepared.PreparedContext)
            context.root, context.sha256, context.hits = root, "7" * 64, []
            context.by_label = {"catalog": (b"old inert data", {"sha256": integration.digest(b"old inert data")})}
            class Session:
                def read(self, artifact, *, max_bytes):
                    return b"new inert data"
            reader = integration.ToolReadback(Session(), root, context)
            self.assertEqual(reader.read(ref(b"new inert data"), "catalog"), b"new inert data")
            self.assertNotIn("retained_origin", reader.rows[0])
            self.assertEqual(context.hits, [])

    def test_original_symlink_hardlink_and_writable_custody_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            path = root / "original.bin"
            path.write_bytes(b"data-only original")
            path.chmod(0o600)
            self.assertEqual(prepared.read_original(path), b"data-only original")
            linked = root / "linked.bin"
            linked.symlink_to(path)
            with self.assertRaisesRegex(RuntimeError, "canonical nonsymlink"):
                prepared.read_original(linked)
            linked.unlink()
            os.link(path, linked)
            with self.assertRaisesRegex(RuntimeError, "owned bounded regular"):
                prepared.read_original(path)
            linked.unlink()
            path.chmod(0o622)
            with self.assertRaisesRegex(RuntimeError, "owned bounded regular"):
                prepared.read_original(path)

    def test_inventory_stops_at_file_and_directory_caps_during_enumeration(self):
        report = {"scene": {"readback": [{"path": "inert-read-%d.bin" % i}
                                         for i in range(len(prepared.READBACK_LABELS))]}}
        for kind, count, message in (("file", prepared.MAX_FILES, "original inventory exceeds"),
                ("directory", prepared.MAX_DIRECTORIES, "directory inventory exceeds")):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                for name in ("native-pipeline", *("worker-" + tool for tool in prepared.TOOLS)):
                    (root / name).mkdir(mode=0o700)
                for index in range(count):
                    path = root / "native-pipeline" / ("inert-%d" % index)
                    if kind == "file":
                        path.write_bytes(b"inert data")
                        path.chmod(0o600)
                    else:
                        path.mkdir(mode=0o700)
                with self.assertRaisesRegex(RuntimeError, message):
                    prepared.retained_names(root, report)

    def test_publication_rejects_escape_before_reading_any_named_original(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for bad in ("../outside", "/absolute/outside"):
                report = {"scene": {"readback": [{"path": bad}] + [{"path": "inert-%d.bin" % i}
                    for i in range(len(prepared.READBACK_LABELS) - 1)]}}
                path = root / "report.json"
                path.write_bytes(integration.encoded(report))
                path.chmod(0o600)
                with patch.object(prepared, "read_original", wraps=prepared.read_original) as reads:
                    with self.subTest(bad=bad), self.assertRaisesRegex(RuntimeError, "readback inventory path"):
                        prepared.publish(integration, root, current={}, sources={},
                            cold_path=root / "cold.json", cold_raw=b"inert cold")
                    self.assertEqual([call.args[0] for call in reads.call_args_list], [path])
                self.assertFalse((root / prepared.NAME).exists())

    def test_descriptor_requires_external_digest_and_closed_schema_before_use(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            path = root / prepared.NAME
            data = integration.encoded({"schema": prepared.SCHEMA, "root": str(root),
                "report_sha256": "0" * 64, "files": [], "unreviewed": True})
            path.write_bytes(data)
            path.chmod(0o600)
            kwargs = {"current": {}, "sources": {}, "cold_path": root / "cold.json", "cold_raw": b"{}"}
            with self.assertRaisesRegex(RuntimeError, "descriptor digest differs"):
                prepared.PreparedContext(integration, path, "0" * 64, **kwargs)
            with self.assertRaisesRegex(RuntimeError, "closed original schema"):
                prepared.PreparedContext(integration, path, integration.digest(data), **kwargs)

    def test_descriptor_rejects_path_escape_duplicate_and_changed_original(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            path = root / prepared.NAME
            item = root / "original.bin"
            item.write_bytes(b"inert original")
            item.chmod(0o600)
            row = {"path": "original.bin", "bytes": len(item.read_bytes()),
                   "sha256": integration.digest(item.read_bytes()), "mode": 0o600}
            kwargs = {"current": {}, "sources": {}, "cold_path": root / "cold.json", "cold_raw": b"{}"}
            cases = [([{**row, "path": "../outside"}], "escapes"),
                     ([row, row], "duplicates"),
                     ([{**row, "sha256": "0" * 64}], "bytes, mode")]
            for files, message in cases:
                data = integration.encoded({"schema": prepared.SCHEMA, "root": str(root),
                    "report_sha256": "0" * 64, "files": files})
                path.write_bytes(data)
                path.chmod(0o600)
                with self.subTest(message=message), self.assertRaisesRegex(RuntimeError, message):
                    prepared.PreparedContext(integration, path, integration.digest(data), **kwargs)


class PreparedOwnerDataControls(unittest.TestCase):
    """Structured data controls only; fixture records never launch a worker."""

    def setUp(self):
        self.pins = {key + "_sha256": integration.digest((key + " data fixture").encode())
                     for key in ("worker", "backend", "catalog")}
        selection = dict(zip(integration.FIELDS, (integration.PROFILE, "/inert/source",
            "/inert/prepared/native-pipeline/build.json", "1" * 64, "/inert/cold.json", "2" * 64)))
        self.config = {"hosts": {"loopback": {"remote_state_dir": "/inert/owners"}},
            "hia_worker": {"working_directory": "/inert/source", "python_executable": "/inert/python",
                "state_root": "/inert/worker", "artifact_roots": ["/inert/inputs"],
                "timeout_seconds": 120, "memory_max_bytes": 1073741824, **self.pins, **selection}}
        profile = self.config["hia_worker"]
        self.original = {"tool": "hia_candidate", "arguments": {"request_key": "data-control-only"},
                         "response": {"status": "completed", "result": {"data_fixture_only": True}}}
        self.request = {"schema": "hia-agent-worker-request-v1", "tool": self.original["tool"],
            "arguments": deepcopy(self.original["arguments"]),
            "profile_sha256": integration.digest(integration.encoded(profile)),
            "catalog_sha256": self.pins["catalog_sha256"]}
        self.request["request_sha256"] = integration.digest(integration.encoded(self.request))
        self.worker = {"schema": "hia-agent-worker-report-v1", "complete": True,
            "data_fixture_only": True, **{key: self.request[key] for key in
                ("tool", "profile_sha256", "catalog_sha256", "request_sha256")},
            "response": deepcopy(self.original["response"]), **self.pins}
        flags = {"--state-root": profile["state_root"],
            "--expected-worker-sha256": self.pins["worker_sha256"],
            "--expected-backend-sha256": self.pins["backend_sha256"],
            "--expected-catalog-sha256": self.pins["catalog_sha256"],
            **{"--" + key.replace("_", "-"): value for key, value in selection.items()},
            "--artifact-root": "/inert/inputs"}
        args = ["-I", "-B", "/inert/source/tools/run_hia_complete_pipeline_source_worker.py",
                *[value for pair in flags.items() for value in pair], "--request-json-stdin"]
        env = {"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256":
               integration.digest(integration.encoded(self.original["arguments"]))}
        self.process = {"args": args, "executable": "/inert/python", "cwd": "/inert/source", "env": env,
            "timeout_seconds": 120, "memory_max_bytes": 1073741824, "cpu_quota_percent": 100, "nice": 0,
            "job_id": "data-owner", "job_dir": "/inert/owners/jobs/data-owner",
            "stdin_path": "/inert/owners/jobs/data-owner/stdin.bin", "unit": "inert-unit",
            "execution_mode": "operator", "platform": "linux",
            "launch_nonce": "1" * 32, "terminal_publication_protocol": 1}
        self.owner = {"id": "data-owner", "host": "loopback", "execution_mode": "operator",
            "idempotency_key": "hia-agent-" + integration.digest(integration.encoded(
                {"tool": self.original["tool"], "key": self.original["arguments"]["request_key"]})),
            "launch_state": "launched", "remote_job_dir": self.process["job_dir"],
            "unit": self.process["unit"], "args": deepcopy(args), "env_keys": sorted(env),
            "executable": "/inert/python", "cwd": "/inert/source"}
        self.rebind_process()

    def rebind_process(self):
        binding = {key: self.process[key] for key in ("args", "cpu_quota_percent", "cwd", "env", "executable",
                                                     "memory_max_bytes", "nice", "timeout_seconds")}
        binding.update(host="loopback", stdin=(integration.encoded(self.request) + b"\n").decode())
        self.owner["request_digest"] = self.process["request_digest"] = integration.digest(integration.encoded(binding))

    def validate(self):
        return prepared.validate_worker(integration, self.original, self.config, self.pins, self.owner,
            integration.encoded(self.request) + b"\n", integration.encoded(self.process) + b"\n",
            integration.encoded(self.worker) + b"\n")

    def test_consistent_inert_records_only_establish_a_data_binding(self):
        self.assertIs(self.validate()["data_fixture_only"], True)

    def test_swapped_owner_and_request_keys_cannot_be_rebound_as_original(self):
        self.owner["id"] = "another-data-owner"
        with self.assertRaisesRegex(RuntimeError, "belongs to another owner"):
            self.validate()
        self.owner["id"] = "data-owner"
        self.original["arguments"]["request_key"] = "new-key"
        with self.assertRaisesRegex(RuntimeError, "original MCP request"):
            self.validate()

    def test_rehashed_process_cannot_change_original_worker_limit_or_source_pin(self):
        self.process["timeout_seconds"] = 121
        self.rebind_process()
        with self.assertRaisesRegex(RuntimeError, "original limits"):
            self.validate()
        self.process["timeout_seconds"] = 120
        index = self.process["args"].index("--complete-pipeline-source-manifest-sha256") + 1
        self.process["args"][index] = self.owner["args"][index] = "3" * 64
        self.rebind_process()
        with self.assertRaisesRegex(RuntimeError, "six source selections"):
            self.validate()

    def test_report_result_and_installation_must_remain_the_actual_request_subject(self):
        self.worker["response"] = {"status": "completed", "result": {"other": "inert fixture"}}
        with self.assertRaisesRegex(RuntimeError, "original result or installation"):
            self.validate()
        self.worker["response"] = deepcopy(self.original["response"])
        self.worker["backend_sha256"] = "4" * 64
        with self.assertRaisesRegex(RuntimeError, "original result or installation"):
            self.validate()

    def test_old_process_digest_cannot_accept_rewritten_stdin_bytes(self):
        self.process["request_digest"] = "5" * 64
        with self.assertRaisesRegex(RuntimeError, "original request bytes"):
            self.validate()

    def successful_terminal(self):
        return {"job_id": "data-owner", "state": "succeeded", "exit_code": 0,
            "launch_nonce": "1" * 32, "terminal_publication_protocol": 1,
            **dict.fromkeys(("terminal_publication_confirmed", "output_complete", "output_durable"), True),
            **dict.fromkeys(("automatic_retry", "cancelled", "timed_out"), False),
            "log_synced": {"stdout": True, "stderr": True},
            "log_truncated": {"stdout": False, "stderr": False},
            "log_errors": {"stdout": None, "stderr": None}}

    def test_terminal_requires_complete_original_durable_output_after_restart(self):
        status = self.successful_terminal()
        prepared.validate_terminal(status, "data-owner", self.process["launch_nonce"])
        for key in ("terminal_publication_confirmed", "output_complete", "output_durable"):
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "original complete durable"):
                prepared.validate_terminal({**status, key: False}, "data-owner", self.process["launch_nonce"])
        with self.assertRaisesRegex(RuntimeError, "original complete durable"):
            prepared.validate_terminal({**status, "exit_code": False}, "data-owner", self.process["launch_nonce"])
        with self.assertRaisesRegex(RuntimeError, "original complete durable"):
            prepared.validate_terminal({**status, "log_errors": {}}, "data-owner", self.process["launch_nonce"])

    def test_process_protocol_is_exact_and_terminal_nonce_cannot_be_swapped(self):
        for value in (0, True, 2, "1", None):
            self.process["terminal_publication_protocol"] = value
            with self.subTest(protocol=value), self.assertRaisesRegex(RuntimeError, "publication protocol"):
                self.validate()
        self.process["terminal_publication_protocol"] = 1
        self.assertIs(self.validate()["data_fixture_only"], True)
        status = self.successful_terminal()
        for label, changed in (("first-nonce", {**status, "launch_nonce": "2" * 32}),
                ("restart-nonce", {**status, "launch_nonce": "3" * 32}),
                ("first-protocol", {**status, "terminal_publication_protocol": 0}),
                ("restart-protocol", {**status, "terminal_publication_protocol": True})):
            with self.subTest(label=label), self.assertRaisesRegex(RuntimeError, "original complete durable"):
                prepared.validate_terminal(changed, "data-owner", self.process["launch_nonce"])
        self.process["launch_nonce"] = "invalid"
        with self.assertRaisesRegex(RuntimeError, "original nonce"):
            self.validate()


if __name__ == "__main__":
    unittest.main(verbosity=2)
