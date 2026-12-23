#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Offline installed-object controls; no Runtime, HIA, SSH or model execution.

Native bytes are explicitly inert. Real Python subprocesses exercise the
installed entry's isolation and byte-forwarding boundary using fake modules.
"""
from __future__ import annotations

import ast
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stderr
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))
import package_private_release as base
import package_hia_release_pair as pair
import hia_installed_worker_entry as entry
import qualify_hia_installed_mcp as original_gate
import prepare_hia_installed_object_compiler as preparation
import qualify_hia_installed_object_mcp as gate


def load_original():
    spec = importlib.util.spec_from_file_location("object_original_installed_controls",
        ROOT / "tests/test_hia_installed_mcp.py")
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


original = load_original()


class CompilerPreparationControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-object-offline-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.native, self.compiler, self.output = [self.root / name for name in ("native", "compiler", "out")]
        self.native.mkdir(mode=0o700)
        self.compiler.mkdir(mode=0o700)
        source_names = ["examples/hia_bootstrap/selfhost.hepta",
            "examples/hia_bootstrap/core_json_frontend.hepta",
            "examples/hia_bootstrap/core_json_cli_packer.hepta", "docs/HIA_SELFHOST_CORE_SUPPORT.json"]
        self.declaration = {"schema": "hepta.hia.program-selfhost-compiler.v1",
            "profile": "hepta.hia.program.selfhost-elf-linux-x86_64.v1",
            "target": "x86_64-unknown-linux-gnu", "source_files": source_names,
            "agent_core_schemas": ["hepta.hia.program.v8"]}
        self.sources = {"commit": "1" * 40, "tree": "2" * 40, "files": {}}
        self.installed_files, source_sha = {}, {}
        for name in source_names:
            raw = ("INERT original source " + name).encode()
            row = {"sha256": base.sha256(raw), "bytes": len(raw), "mode": "0644"}
            self.sources["files"][name] = dict(row)
            self.installed_files["hepta/_data/" + name] = dict(row)
            source_sha[name] = row["sha256"]
        self.cold_raw, self.cold_binding = b"ORIGINAL INERT COLD RECEIPT", {"compiler_sha256": "3" * 64}
        self.executable = self.compiler / "hia-core-json"
        base.write_new(self.executable, b"INERT-NOT-ELF-NEVER-EXECUTED\n" * 10, 0o700)
        identity = base.capture(self.executable)[1]
        self.manifest = {name: self.declaration[name] for name in ("schema", "profile", "target")}
        self.manifest.update(output_profile="elf", executable_path="hia-core-json",
            executable_sha256=identity["sha256"], executable_bytes=identity["bytes"],
            compiler_sha256=self.cold_binding["compiler_sha256"], frontend_sha256="4" * 64,
            packer_sha256="5" * 64, source_sha256=source_sha, cold_report_sha256=base.sha256(self.cold_raw))
        self.build = {"schema": "hepta.hia.core-json-cli-build.v1", "status": "NATIVE_JSON_CLI_BUILT",
            "output_profile": "elf", **{name: self.manifest[name] for name in (
                "compiler_sha256", "frontend_sha256", "packer_sha256", "cold_report_sha256")},
            "runtime_Python_or_host_payload_parser_required": False,
            "host_filesystem_build_and_evidence_driver": True, "production_activated": False,
            "whole_production_cli_replaced": False, "whole_stack_rewritten_in_hia": False,
            "retained_historical_path": "/old/source/export/is-not-execution-authority"}
        self.rewrite_compiler()
        self.source_report = {"native_build": {}}
        rows = []
        for role, _, selector, kind, source in pair.COMPONENTS:
            image = b"INERT HELPER " + role.encode()
            base.write_new(self.native / role / "image.bin", image, 0o400)
            manifest = {"schema": "hepta.hia." + kind + "-native.v1", "image_path": "image.bin",
                "image_sha256": base.sha256(image), "source_sha256": base.sha256(source.encode()),
                "compiler_sha256": "3" * 64}
            raw = base.canonical(manifest) + b"\n"
            base.write_new(self.native / role / "manifest.json", raw)
            build_raw = base.canonical({"produced_image": "/historical/" + role})
            base.write_new(self.native / role / "build.json", build_raw)
            rows.append({"selector": selector, "manifest_path": role + "/manifest.json",
                         "manifest_sha256": base.sha256(raw)})
            if role == "identity":
                self.source_report["native_build"]["manifest"] = manifest
            else:
                field = "native_assembly_component" if role == "assembly-core" else "native_assembly_renderer_component"
                self.source_report[field] = {**manifest, "manifest_sha256": base.sha256(raw),
                    "build_sha256": base.sha256(build_raw)}
        bundle = {"schema": "hepta.hia.native-helpers.v1", "target": "linux-x86_64-lp64",
                  "abi": "hia-byte-six-argument-v1", "helpers": rows}
        base.write_json(self.native / "native-helpers.json", bundle)
        self.wheel = {"discovery": {"installation": {"native_helpers_sha256":
            base.capture(self.native / "native-helpers.json")[1]["sha256"]}}}

    def rewrite_compiler(self):
        for name, value in (("compiler-manifest.json", self.manifest), ("build.json", self.build)):
            path = self.compiler / name
            path.write_bytes(base.canonical(value) + b"\n")
            path.chmod(0o600)

    def arguments(self):
        return {"source_report": self.source_report, "wheel": self.wheel, "sources": self.sources,
            "installed_files": self.installed_files, "cold_binding": self.cold_binding,
            "cold_raw": self.cold_raw, "declaration": self.declaration}

    def prepare(self):
        return preparation.prepare(self.native, self.compiler, self.output, **self.arguments())

    def test_exact_original_bytes_relocated_but_not_qualified_or_activated(self):
        before, compiler_before = entry.inventory(self.native), entry.inventory(self.compiler)
        result = self.prepare()
        self.assertEqual(result["status"], "PREPARED")
        self.assertFalse(result["default_selected"])
        self.assertFalse(result["available"])
        for name in ("installed_MCP_verified", "target_program_executed", "complete_pipeline_verified",
                     "whole_worker_native", "production_activated"):
            self.assertIs(result[name], False)
        self.assertEqual(entry.inventory(self.native), before)
        self.assertEqual(entry.inventory(self.compiler), compiler_before)
        self.assertEqual((self.output / "original-compiler-build.json").read_bytes(),
                         (self.compiler / "build.json").read_bytes())
        for name, identity in before.items():
            self.assertEqual(base.capture(self.output / "native" / name)[1], identity)
        binding = result["object_compiler"]
        self.assertEqual(binding["source_tree"], self.sources["tree"])
        self.assertEqual(Path(binding["executable_path"]).read_bytes(), self.executable.read_bytes())
        self.assertTrue(Path(binding["manifest_path"]).is_relative_to(self.output))
        self.assertEqual(json.loads(Path(binding["manifest_path"]).read_bytes()), self.manifest)

    def test_existing_output_cannot_be_reused(self):
        self.output.mkdir()
        with self.assertRaisesRegex(ValueError, "fresh canonical"):
            self.prepare()

    def test_absolute_parent_and_nested_compiler_paths_refused(self):
        for name in ("/tmp/compiler", "../compiler", "nested/compiler"):
            self.manifest["executable_path"] = name
            self.rewrite_compiler()
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.prepare()
        self.assertFalse(self.output.exists())

    def test_other_manifest_schema_profile_target_output_or_extra_authority_refused(self):
        original_manifest = copy.deepcopy(self.manifest)
        for name, value in (("schema", "other"), ("profile", "complete-pipeline"),
                            ("target", "aarch64-linux-android"), ("output_profile", "shared"),
                            ("execution_authority", True)):
            self.manifest = {**copy.deepcopy(original_manifest), name: value}
            self.rewrite_compiler()
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.prepare()
        self.assertFalse(self.output.exists())

    def test_wrong_original_cold_or_compiler_hash_refused(self):
        for name in ("compiler_sha256", "cold_report_sha256"):
            saved = self.manifest[name]
            self.manifest[name] = "0" * 64
            self.rewrite_compiler()
            with self.assertRaisesRegex(ValueError, "admitted original cold"):
                self.prepare()
            self.manifest[name] = saved
        self.assertFalse(self.output.exists())

    def test_compiler_length_is_strict_bounded_integer(self):
        for value in (True, 0, 176, self.executable.stat().st_size + 1):
            self.manifest["executable_bytes"] = value
            self.rewrite_compiler()
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.prepare()

    def test_actual_compiler_bytes_and_execute_mode_are_bound(self):
        original_bytes = self.executable.read_bytes()
        self.executable.write_bytes(original_bytes + b"changed")
        with self.assertRaises(ValueError):
            self.prepare()
        self.executable.write_bytes(original_bytes)
        self.executable.chmod(0o600)
        with self.assertRaises(ValueError):
            self.prepare()

    def test_unloaded_installed_compiler_resource_cannot_differ(self):
        name = next(iter(self.installed_files))
        self.installed_files[name]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "installed resource"):
            self.prepare()

    def test_missing_and_extra_source_binding_refused(self):
        original_hashes = dict(self.manifest["source_sha256"])
        for hashes in ({}, {**original_hashes, "foreign.py": "0" * 64}):
            self.manifest["source_sha256"] = hashes
            self.rewrite_compiler()
            with self.assertRaisesRegex(ValueError, "source inventory"):
                self.prepare()

    def test_build_receipt_cannot_claim_host_parser_or_activation(self):
        original_build = dict(self.build)
        for key, value in (("runtime_Python_or_host_payload_parser_required", True),
                           ("production_activated", True), ("whole_stack_rewritten_in_hia", True),
                           ("host_filesystem_build_and_evidence_driver", 1)):
            self.build = {**original_build, key: value}
            self.rewrite_compiler()
            with self.assertRaisesRegex(ValueError, "build receipt"):
                self.prepare()

    def test_helper_bundle_pin_is_required_before_copy(self):
        self.wheel["discovery"]["installation"]["native_helpers_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            self.prepare()
        self.assertFalse(self.output.exists())

    def test_declared_core_expansion_is_not_inferred_from_manifest(self):
        self.declaration["agent_core_schemas"].append("hepta.hia.program.v9")
        with self.assertRaisesRegex(ValueError, "primitive v8"):
            self.prepare()

    def test_original_helper_changed_after_first_copy_has_no_prepared_receipt(self):
        original_write = base.write_new
        changed = []
        def writing(path, raw, mode=0o600):
            original_write(path, raw, mode)
            if Path(path).is_relative_to(self.output / "native") and not changed:
                changed.append(True)
                victim = self.native / "assembly-core/image.bin"
                victim.chmod(0o600)
                victim.write_bytes(b"changed original helper")
        with mock.patch.object(base, "write_new", side_effect=writing):
            with self.assertRaises(ValueError):
                self.prepare()
        self.assertTrue(changed)
        self.assertFalse((self.output / "preparation.json").exists())

    def test_original_build_changed_during_copy_does_not_publish_prepared_receipt(self):
        original_write = base.write_new
        changed = []
        def writing(path, raw, mode=0o600):
            original_write(path, raw, mode)
            if Path(path).is_relative_to(self.output / "native") and not changed:
                changed.append(True)
                self.build["production_activated"] = True
                self.rewrite_compiler()
        with mock.patch.object(base, "write_new", side_effect=writing):
            with self.assertRaisesRegex(ValueError, "build receipt"):
                self.prepare()
        self.assertTrue(changed)
        self.assertFalse((self.output / "preparation.json").exists())


class InstalledSelectionControls(unittest.TestCase):
    def setUp(self):
        self.fixture = original.InstalledEntryControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        fixture = self.fixture
        compiler = fixture.native / "compiler"
        base.write_new(compiler / "compiler-manifest.json", b'{"INERT":"manifest"}\n')
        base.write_new(compiler / "hia-core-json", b"INERT NEVER EXECUTED\n" * 12, 0o700)
        source = "examples/hia_bootstrap/selfhost.hepta"
        base.write_new(fixture.installed / "hepta/_data" / source, b"INERT original source", 0o644)
        self.binding = {"profile": preparation.PROFILE,
            "manifest_path": str(compiler / "compiler-manifest.json"),
            "manifest_identity": base.capture(compiler / "compiler-manifest.json")[1],
            "executable_path": str(compiler / "hia-core-json"),
            "executable_identity": base.capture(compiler / "hia-core-json")[1],
            "source_commit": "1" * 40, "source_tree": "2" * 40,
            "source_sha256": {source: base.sha256(b"INERT original source")},
            "cold_report_sha256": "3" * 64}

    def setup_launcher(self, body=None, mode="worker"):
        self.launcher = self.fixture.prepare(body=body, changes={"object_compiler": self.binding, "mode": mode,
            "bundle_sha256": base.capture(self.fixture.native / "fixture.bin")[1]["sha256"]})
        config = self.launcher["configuration"]
        self.profile = original.OriginalProfileControls().profile()
        self.profile.update(python_executable=self.launcher["path"], working_directory=str(self.fixture.cwd),
            state_root=config["state_root"], artifact_roots=[config["artifact_root"]],
            native_helpers_manifest=config["bundle"],
            native_helpers_sha256=base.capture(Path(config["bundle"]))[1]["sha256"],
            selfhost_compiler_manifest=self.binding["manifest_path"],
            selfhost_compiler_sha256=self.binding["manifest_identity"]["sha256"])
        return gate.worker_argv(self.profile)

    def refusal(self, argv):
        result = self.fixture.execute(command=argv)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        return result

    def test_actual_isolated_installed_entry_preserves_raw_v2_request_and_origins(self):
        argv = self.setup_launcher()
        raw = ' { "original": "原始", "request_key": "same" } \n'.encode()
        result = self.fixture.execute(raw, command=argv)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, raw, b""))
        _, (row, streams) = self.fixture.observation()
        self.assertEqual(streams, {"stdin": raw, "stdout": raw})
        self.assertEqual(row["argv"], argv)
        self.assertEqual(set(row["hepta_origins"]), {"hepta", "hepta.hia_agent_worker"})
        self.assertEqual(row["python_flags"], {"isolated": 1, "no_site": 1, "dont_write_bytecode": True})

    def test_actual_discovery_keeps_compiler_and_all_helper_arguments(self):
        self.setup_launcher()
        argv = gate.discovery_argv(self.launcher)
        result = self.fixture.execute(b"", command=argv)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))
        self.assertIn(self.binding["manifest_path"], argv)
        self.assertIn("--native-helpers-manifest", argv)

    def test_removed_compiler_selection_cannot_fall_back_to_hosted(self):
        argv = self.setup_launcher()
        index = argv.index("--selfhost-compiler-manifest")
        del argv[index:index + 2]
        self.assertIn(b"explicitly selected", self.refusal(argv).stderr)

    def test_missing_or_duplicate_compiler_pin_is_refused(self):
        argv = self.setup_launcher()
        for changed in (argv[:-3] + [argv[-1]], argv[:-1] + ["--selfhost-compiler-sha256", "0" * 64, argv[-1]]):
            self.refusal(changed)

    def test_other_producers_execution_delivery_and_inline_requests_are_refused(self):
        argv = self.setup_launcher()
        for option in ("--selfhost-module-compiler-manifest", "--selfhost-delivery-profile",
                       "--selfhost-execution-profile", "--complete-pipeline-source",
                       "--typed-workspace-manifest", "--hosted-scalar-profile", "--request-json"):
            with self.subTest(option=option):
                self.refusal([*argv[:-1], option, "unreviewed", argv[-1]])

    def test_foreign_source_export_compiler_or_helper_path_refused(self):
        argv = self.setup_launcher()
        for option in ("--selfhost-compiler-manifest", "--native-helpers-manifest"):
            changed = list(argv)
            changed[changed.index(option) + 1] = str(self.fixture.checkout / "manifest.json")
            self.refusal(changed)

    def test_compiler_inventory_tamper_is_rejected_before_fake_worker(self):
        argv = self.setup_launcher()
        Path(self.binding["executable_path"]).write_bytes(b"changed")
        self.assertIn(b"complete installed payload", self.refusal(argv).stderr)

    def test_well_formed_wrong_pin_reaches_public_refusal_then_raw_stdin_is_retained(self):
        argv = self.setup_launcher("def main(argv):\n    return 2\n")
        argv[argv.index("--selfhost-compiler-sha256") + 1] = "0" * 64
        raw = b'{ "request_key":"original-untouched" }\n'
        result = self.fixture.execute(raw, command=argv)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b"", b""))
        _, (row, streams) = self.fixture.observation()
        self.assertEqual(streams["stdin"], raw)
        self.assertEqual(row["stdin_product_bytes"], 0)
        self.assertEqual(row["stdin_after_product_bytes"], len(raw))

    def test_original_ordinary_profile_still_refuses_compiler_fields(self):
        self.setup_launcher()
        with self.assertRaises(ValueError):
            original_gate.worker_argv(self.profile)

    def test_state_or_artifact_root_cannot_expand_authority(self):
        argv = self.setup_launcher()
        for option in ("--state-root", "--artifact-root"):
            changed = list(argv)
            changed[changed.index(option) + 1] = str(self.fixture.checkout)
            self.refusal(changed)

    def test_object_selection_does_not_authorize_consumer_entry(self):
        self.setup_launcher(mode="consumer")
        result = self.fixture.execute(command=[self.launcher["path"]])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"does not authorize a consumer", result.stderr)


class DiscoveryControls(unittest.TestCase):
    def fixture(self):
        compiler = {"manifest_identity": {"sha256": "1" * 64},
            "executable_identity": {"sha256": "2" * 64},
            "source_sha256": {"original": "3" * 64}, "cold_report_sha256": "4" * 64}
        registry = {"registry_sha256": "5" * 64, "capability_layers": {"schema": "capabilities.v1"},
            "grammar": {"accepted_headers": ["hia-asm.v1", "hia-asm.v2"],
                        "core_schemas": ["hepta.hia.program.v8", "hepta.hia.program.v9"]}}
        selected = {"schema": "capabilities.v1", "registry_sha256": registry["registry_sha256"],
            "frontend": {"source_formats": ["core-json", "hia-asm.v1", "hia-asm.v2"],
                "core_schemas": ["hepta.hia.program.v8"], "assembly_core_schemas": ["hepta.hia.program.v8"],
                "native_assembly_core_selected": True, "native_assembly_renderer_selected": True,
                "assembly_parser_owner": "hia-native", "assembly_renderer_owner": "hia-native"},
            "compiler": {"backend": "hia-selfhost", "core_schemas": ["hepta.hia.program.v8"],
                "whole_worker_self_hosted": False,
                "producer": {"compiler_manifest_sha256": compiler["manifest_identity"]["sha256"],
                    "compiler_executable_sha256": compiler["executable_identity"]["sha256"],
                    "compiler_source_sha256": compiler["source_sha256"],
                    "compiler_cold_report_sha256": compiler["cold_report_sha256"]}},
            "backend": {"target": "x86_64-unknown-linux-gnu", "core_schemas": ["hepta.hia.program.v8"],
                "output_kinds": ["object"], "machine_plan_schemas": [], "machine_plan_target": None,
                "universal_refinement_proved": False},
            "execution": {"selected_profile_permits_target_execution": False,
                "execution_authority_granted": False, "whole_native_delivery_qualified": False},
            "proof": {"validation": {"declaration": {"canonical_core_to_machine_refinement": "unsupported",
                "independent_native_refinement": {"available": False}, "sample_tests_are_proofs": False}}}}
        return {"selected_capabilities": selected}, {"compiler": compiler,
            "registry": registry, "target": "x86_64-unknown-linux-gnu"}

    def test_projection_returns_actual_issued_data_without_an_invented_capability_table(self):
        manifest, arguments = self.fixture()
        actual = preparation.project_selected_capabilities(manifest, **arguments)
        self.assertEqual(actual, manifest["selected_capabilities"])
        actual["frontend"]["source_formats"].append("foreign")
        self.assertNotEqual(actual, manifest["selected_capabilities"])

    def test_wider_source_core_plans_target_proofs_or_execution_are_refused(self):
        original_manifest, arguments = self.fixture()
        mutations = (
            lambda s: s["frontend"]["source_formats"].append("complete-pipeline-source"),
            lambda s: s["backend"]["core_schemas"].append("hepta.hia.program.v9"),
            lambda s: s["backend"].update(machine_plan_schemas=["foreign"]),
            lambda s: s["backend"].update(target="aarch64-linux-android"),
            lambda s: s["execution"].update(execution_authority_granted=True),
            lambda s: s["proof"]["validation"]["declaration"].update(canonical_core_to_machine_refinement="proved"),
            lambda s: s["frontend"].update(assembly_parser_owner="hosted-python"),
            lambda s: s["compiler"].update(whole_worker_self_hosted=True))
        for mutate in mutations:
            manifest = copy.deepcopy(original_manifest)
            mutate(manifest["selected_capabilities"])
            with self.assertRaises(ValueError):
                preparation.project_selected_capabilities(manifest, **arguments)

    def test_foreign_registry_manifest_executable_or_cold_is_refused(self):
        original_manifest, arguments = self.fixture()
        for name in ("compiler_manifest_sha256", "compiler_executable_sha256", "compiler_cold_report_sha256"):
            manifest = copy.deepcopy(original_manifest)
            manifest["selected_capabilities"]["compiler"]["producer"][name] = "0" * 64
            with self.assertRaises(ValueError):
                preparation.project_selected_capabilities(manifest, **arguments)
        original_manifest["selected_capabilities"]["registry_sha256"] = "0" * 64
        with self.assertRaises(ValueError):
            preparation.project_selected_capabilities(original_manifest, **arguments)

    def test_completed_candidate_is_inactive_and_omits_host_authority(self):
        manifest, _ = self.fixture()
        candidate = preparation.inactive_candidate({"host": "loopback", "timeout_seconds": 120},
            manifest["selected_capabilities"], qualification_sha256="f" * 64)
        self.assertIs(candidate["available"], True)
        self.assertIs(candidate["default_selected"], False)
        self.assertIs(candidate["host_authority_included"], False)
        self.assertIs(candidate["production_activated"], False)
        self.assertNotIn("host", candidate["hia_worker"])
        with self.assertRaises(ValueError):
            preparation.inactive_candidate({}, {}, qualification_sha256="short")


class ObjectOwnerJoinControls(unittest.TestCase):
    def setUp(self):
        self.fixture = original.OriginalOwnerJoinControls()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f = self.fixture
        profile = f.config["hia_worker"]
        profile.update(selfhost_compiler_manifest="/private/native/compiler/manifest.json",
                       selfhost_compiler_sha256="e" * 64)
        f.call["profile_sha256"] = base.sha256(base.canonical(profile))
        request = json.loads(f.observations["worker.json"][1]["stdin"])
        request["profile_sha256"] = f.call["profile_sha256"]
        request.pop("request_sha256")
        request["request_sha256"] = base.sha256(base.canonical(request))
        worker = json.loads(f.stdout)
        worker.update(profile_sha256=request["profile_sha256"], request_sha256=request["request_sha256"])
        f.stdout = base.canonical(worker) + b"\n"
        f.observations["worker.json"][0]["argv"] = gate.worker_argv(profile)
        f.observations["worker.json"][1].update(stdin=base.canonical(request) + b"\n", stdout=f.stdout)
        self.launchers = {"worker": {"path": profile["python_executable"], "configuration": {
            "bundle": profile["native_helpers_manifest"], "bundle_sha256": profile["native_helpers_sha256"],
            "object_compiler": {"manifest_path": profile["selfhost_compiler_manifest"],
                "manifest_identity": {"sha256": profile["selfhost_compiler_sha256"]}}}}}
        discovery = b'{"fixture":"original discovery"}\n'
        base.write_new(f.output / "installation.stdout.json", discovery)
        f.observations["discovery.json"] = ({"mode": "worker", "returncode": 0,
            "argv": gate.discovery_argv(self.launchers["worker"])}, {"stdin": b"", "stdout": discovery})
        del f.observations["consumer.json"]
        (f.output / "entry-observations/consumer.json").unlink()

    def join(self):
        f = self.fixture
        with mock.patch.object(original_gate, "verify_entry_observation",
                               side_effect=lambda path, _: f.observations[path.name]):
            return original_gate.bind_all_worker_origins(f.helper, object(), f.config, f.output, object(),
                self.launchers, [f.call], worker_arguments=gate.worker_argv,
                support_validator=gate.bind_support_processes)

    def test_original_owner_request_profile_argv_stdout_and_terminal_join_without_consumer(self):
        result = self.join()
        self.assertEqual(result["worker_count"], 1)
        self.assertEqual(result["workers"][0]["owner"], self.fixture.owner)
        self.assertEqual(result["consumer_processes"], 0)
        self.assertEqual(result["consumer_protocol_messages"], 0)

    def test_extra_unobserved_original_owner_cannot_hide(self):
        f = self.fixture
        base.write_json(f.state / "jobs/extra.json", {"id": "extra", "idempotency_key": "hia-agent-extra"})
        with self.assertRaisesRegex(ValueError, "not every original Worker"):
            self.join()

    def test_compiler_argument_mismatch_cannot_reuse_another_profile_report(self):
        argv = self.fixture.observations["worker.json"][0]["argv"]
        argv[argv.index("--selfhost-compiler-sha256") + 1] = "0" * 64
        with self.assertRaisesRegex(ValueError, "original selected profile"):
            self.join()

    def test_unconfirmed_terminal_and_unexpected_consumer_are_refused(self):
        self.fixture.helper.generic_call.return_value["terminal_publication_confirmed"] = False
        with self.assertRaisesRegex(ValueError, "authoritative terminal"):
            self.join()
        with self.assertRaisesRegex(ValueError, "cannot acquire a consumer"):
            gate.bind_support_processes([(None, {"mode": "consumer"}, {})],
                self.launchers, self.fixture.output, self.fixture.helper)

    def test_discovery_raw_bytes_cannot_be_substituted(self):
        self.fixture.observations["discovery.json"][1]["stdout"] = b"substitute"
        with self.assertRaisesRegex(ValueError, "raw stdout"):
            self.join()


class GateAdmissionControls(unittest.TestCase):
    def test_original_installed_gate_is_required_with_same_binary_and_all_original_controls(self):
        report, arguments = original.InstalledReportControls().fixture()
        source_before = copy.deepcopy(arguments["sources"])
        source_before["runtime"]["files"] = {"deploy/qualify_hia_installed_mcp.py":
                                             {"sha256": arguments["client_sha256"]}}
        fields = {key: value for key, value in arguments.items() if key not in ("sources", "client_sha256")}
        fields.update(source_before=source_before, environment_profile=original_gate.GITHUB_ENVIRONMENT)
        self.assertTrue(gate.admit_prior(report, **fields)["installed_MCP_verified"])
        for mutate in (lambda r: r.update(status="HOLD"),
                       lambda r: r["checks"].pop("restart_exact_replay_without_new_job"),
                       lambda r: r.update(runtime_binary_sha256="0" * 64),
                       lambda r: r.update(cleanup_errors=["unconfirmed"])):
            changed = copy.deepcopy(report)
            mutate(changed)
            with self.assertRaises(ValueError):
                gate.admit_prior(changed, **fields)

    def fixture(self):
        return {"schema": gate.SCHEMA, "status": "PASS", "profile": preparation.PROFILE,
            "cleanup_errors": [], "checks": {name: True for name in gate.CHECKS},
            "budgets": {"worker_seconds": 120, "transport_seconds": 180, "response_seconds": 30},
            "scope": {"installed_native_frontend_and_object_compiler_verified": True,
                **{name: False for name in ("generated_object_executed", "lease_or_adopt_authority",
                    "complete_pipeline_or_M3_verified", "whole_worker_native",
                    "universal_machine_refinement_proved", "fresh_model_learning_test", "production_activated")}},
            "installed_execution_origins": {"worker_count": 1, "workers": [{"inert": True}],
                "discovery_processes": 1, "consumer_processes": 0, "consumer_protocol_messages": 0,
                "source_checkout_imports": 0, "all_loaded_hepta_origins_inside_installation": True,
                "original_stdin_preserved_without_reencoding": True}}

    def test_partial_boolean_like_or_escalated_report_cannot_be_admitted(self):
        original_report = self.fixture()
        self.assertTrue(gate.admit_completed(original_report)["installed_MCP_verified"])
        for mutate in (lambda r: r.update(status="HOLD"),
                       lambda r: r["checks"].pop(next(iter(gate.CHECKS))),
                       lambda r: r["checks"].update(actual_twelve_tools_and_selected_capabilities=1),
                       lambda r: r["scope"].update(generated_object_executed=True),
                       lambda r: r["scope"].update(whole_worker_native=True),
                       lambda r: r["budgets"].update(transport_seconds=180.0),
                       lambda r: r["installed_execution_origins"].update(consumer_processes=False)):
            changed = copy.deepcopy(original_report)
            mutate(changed)
            with self.assertRaises(ValueError):
                gate.admit_completed(changed)

    def test_missing_or_unknown_explicit_profile_does_not_enter_qualifier(self):
        args = []
        for name in ("runtime", "runtime-source", "hepta", "installed-root", "native-root",
                     "common", "cold-report", "installation-report", "installed-mcp-report", "output"):
            args += ["--" + name, "/inert/" + name]
        args += ["--expected-runtime-source", "1" * 40]
        for tail in ([], ["--profile", "complete-pipeline"]):
            with mock.patch.object(gate, "qualify") as invoked, redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as caught:
                    gate.main(args + tail)
                self.assertEqual(caught.exception.code, 2)
                invoked.assert_not_called()

    def test_original_pair_upload_precedes_independent_same_binary_gate_and_raw_retention(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        self.assertLess(workflow.index("name: Retain the complete private pair artifact"),
                        workflow.index("name: Independently qualify the explicit installed primitive v8 object profile"))
        self.assertLess(workflow.index("id: installed_object"),
                        workflow.index("name: Preserve original outcomes and raw evidence even on failure"))
        self.assertEqual(workflow.count("python -I -B tests/test_hia_installed_object_compiler.py -v"), 2)
        for text in ('--profile installed-primitive-v8-object-v1',
                     '--runtime "$RUNNER_TEMP/hia-pair-runtime/bin/hepta-runtime"',
                     '--native-root "$RUNNER_TEMP/hia-pair-output/bundle/native"',
                     '--installed-mcp-report "$RUNNER_TEMP/hia-pair-output/installed-mcp/report.json"',
                     'timeout-minutes: 45', 'contents: read',
                     '$' + '{{ runner.temp }}/hia-pair-installed-object/'):
            self.assertIn(text, workflow)
        self.assertNotIn('$' + '{{ runner.temp }}/hia-pair-installed-object.private/', workflow)


class MachinePlanRequestControls(unittest.TestCase):
    """Check this catalog fragment with stdlib, not a general schema validator.

    The expression is read from the actual qualifier. No qualifier, client,
    transport or Worker is called by these two controls.
    """

    def requests(self):
        catalog = json.loads((ROOT / "src/mcp/hia_tool_catalog.json").read_bytes())
        schemas = {row["name"]: row["inputSchema"] for row in catalog["tools"]}
        profile = lambda name: {"id": name, "sha256": "a" * 64}
        artifact = lambda name: {**profile(name), "uri": "hia://artifacts/" + name}
        common = {"catalog_sha256": "b" * 64, "context": profile("inert-context"),
                  "request_key": "inert-schema-refusal"}
        session = SimpleNamespace(backend=profile("inert-selected-backend"),
            profiles={name: profile("inert-" + name) for name in ("validation", "lowering", "plan")},
            arguments=lambda **values: {**common, **values})
        bindings = {"session": session, "candidate": artifact("inert-candidate"),
            "v9_candidate": artifact("inert-v9-candidate"), "plan": artifact("inert-plan"),
            "admitted": {"verification_receipt": artifact("inert-core-receipt")},
            "v9_admitted": {"verification_receipt": artifact("inert-v9-receipt")},
            "emitted": {"native_artifact": artifact("inert-object"),
                        "build_receipt": artifact("inert-build-receipt")}}
        source = ast.parse(Path(gate.__file__).read_text())
        qualify = next(node for node in source.body
                       if isinstance(node, ast.FunctionDef) and node.name == "qualify")
        rows = {}
        for node in ast.walk(qualify):
            if not (isinstance(node, ast.Assign) and len(node.targets) == 1):
                continue
            target = node.targets[0]
            if not (isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name)
                    and target.value.id == "refusals" and isinstance(target.slice, ast.Constant)):
                continue
            call = node.value
            self.assertIsInstance(call, ast.Call)
            self.assertIsInstance(call.func, ast.Name)
            self.assertEqual(call.func.id, "refuse")
            self.assertEqual(len(call.args), 3)
            name = target.slice.value
            self.assertNotIn(name, rows)
            request = eval(compile(ast.Expression(call.args[1]), "<inert-refusal-request>", "eval"),
                           {"__builtins__": {}}, bindings)
            rows[name] = (ast.literal_eval(call.args[0]), request, ast.literal_eval(call.args[2]))
        self.assertEqual(set(rows), {"shared", "v9", "machine_plan", "execution"})
        return schemas, session, rows

    def machine_plan(self):
        schemas, session, rows = self.requests()
        tool, request, code = rows["machine_plan"]
        self.assertEqual(tool, "hia_verify")
        self.assertEqual(code, "E_HIA_SELFHOST_PROFILE")
        variants = [item for item in schemas[tool]["properties"]["subject"]["oneOf"]
                    if item.get("properties", {}).get("kind", {}).get("const")
                    == "agent_machine_plan"]
        self.assertEqual(len(variants), 1)
        subject_schema = variants[0]
        required = set(subject_schema["required"])
        self.assertEqual(required, {"kind", "backend_profile", "plan_profile", "plan"})
        self.assertEqual(set(subject_schema["properties"]), required)
        self.assertEqual(subject_schema["type"], "object")
        self.assertIs(subject_schema["additionalProperties"], False)
        return subject_schema, session, request

    def test_actual_machine_plan_request_supplies_catalog_required_selected_references(self):
        subject_schema, session, request = self.machine_plan()
        subject = request["subject"]
        self.assertEqual(set(subject), set(subject_schema["required"]))
        self.assertIs(request["subject"]["backend_profile"], session.backend)
        self.assertIs(request["subject"]["plan_profile"], session.profiles["plan"])
        self.assertEqual(request["subject"]["kind"], "agent_machine_plan")
        self.assertEqual(request["claims"], ["lowering_refinement"])
        for name in ("backend_profile", "plan_profile", "plan"):
            with self.subTest(reference=name):
                fragment = subject_schema["properties"][name]
                self.assertEqual(fragment["type"], "object")
                self.assertIs(fragment["additionalProperties"], False)
                self.assertEqual(set(fragment["required"]), set(fragment["properties"]))
                self.assertEqual(set(subject[name]), set(fragment["required"]))
                for field, value in subject[name].items():
                    self.assertEqual(fragment["properties"][field]["type"], "string")
                    self.assertIs(type(value), str)
                    self.assertIsNotNone(re.fullmatch(fragment["properties"][field]["pattern"], value))

    def test_missing_backend_fails_this_required_field_check_before_inert_dispatch(self):
        subject_schema, _, request = self.machine_plan()
        self.assertIn("backend_profile", request["subject"])
        changed = copy.deepcopy(request)
        del changed["subject"]["backend_profile"]
        dispatched = []

        def inert_dispatch(arguments):
            # Only this fragment's required-field predicate is modeled here.
            # The production ToolClient still performs its full schema check.
            missing = set(subject_schema["required"]) - set(arguments["subject"])
            if missing:
                raise ValueError("machine-plan required fields missing: " + ",".join(sorted(missing)))
            dispatched.append(arguments)

        with self.assertRaisesRegex(ValueError, "required fields missing: backend_profile"):
            inert_dispatch(changed)
        self.assertEqual(dispatched, [])
        inert_dispatch(request)
        self.assertEqual(dispatched, [request])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2 if "-v" in sys.argv else 1).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun > 0 and not result.skipped else 1)
