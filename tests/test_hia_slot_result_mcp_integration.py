#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source and hostile-data controls for the explicit three-owner slot scene.

Synthetic buffers are never mapped or invoked. Original MCP, SSH, Worker and
HIA target qualification remains a separate complete execution.
"""
from __future__ import annotations
import ast
from contextlib import redirect_stdout
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import pwd
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CURRENT = Path(__file__).with_name("hia_native_helper_mcp_integration.py")
PROOF = ROOT / "docs/qualification/slot-result-mcp-v2"
ORIGINAL = PROOF / "original/tests/hia_native_helper_mcp_integration.py"

def load(name, path):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), value.__dict__)
    return value

integration = load("slot_result_current_source", CURRENT)
original = load("slot_result_original_source", ORIGINAL)

class SlotResultMCPSourceControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-slot-result-source-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.hepta = self.root / "Hepta"
        self.hepta.mkdir()
        self.compiler_path = self.root / "compiler.image"
        self.compiler_path.write_bytes(b"synthetic compiler; not executable")
        self.compiler = integration.digest(self.compiler_path)
        self.sources, self.inputs = {}, {}
        for item in integration.native_slot_status_components(True):
            raw = ("synthetic original source " + item["role"]).encode()
            path = self.hepta / item["source"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            self.sources[item["source"]] = hashlib.sha256(raw).hexdigest()
            self.inputs[item["role"]] = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        self.cold_path = self.root / "cold.json"
        integration.write_json(self.cold_path, {"source_manifest": self.sources, "profile": "synthetic-control"})
        self.cold = integration.digest(self.cold_path)

    def component(self, parent, item, *, compiler=None):
        directory = parent / item["role"]
        directory.mkdir()
        raw = ("not executable: " + item["role"]).encode()
        image = directory / "synthetic.bin"
        image.write_bytes(raw)
        manifest = {"schema": item["schema"], "source_sha256": self.inputs[item["role"]]["sha256"],
            "compiler_sha256": compiler or self.compiler, "image_path": image.name,
            "image_sha256": hashlib.sha256(raw).hexdigest()}
        integration.write_json(directory / "manifest.json", manifest)
        receipt = {"status": "returned", "abi_status": 0, "core_u32": len(raw),
            "source_unchanged": True, "forbidden_compiler_modules_loaded": [],
            "input_sha256": self.inputs[item["role"]]["sha256"],
            "input_bytes": self.inputs[item["role"]]["bytes"],
            "artifact_sha256": compiler or self.compiler, "format": "flat-x86-64",
            "produced_image": str(image), "produced_bytes": len(raw),
            "produced_sha256": manifest["image_sha256"]}
        build = {"schema": item["build_schema"], "status": "NATIVE_CANDIDATE_BUILT",
            "manifest": manifest, "cold_report_sha256": self.cold, "profile": "synthetic-control",
            "source_manifest": self.sources, item["activation_field"]: False,
            "all_input_equivalence_proved": False, "whole_stack_rewritten_in_hia": False,
            "native_compile_receipt": receipt}
        integration.write_json(directory / "build.json", build)
        return directory / "manifest.json"

    def fixture(self, three=True):
        parent = self.root / ("three" if three else "two")
        parent.mkdir()
        for item in integration.native_slot_status_components(three):
            self.component(parent, item)
        return parent

    def inspect(self, parent, *, native_result=True):
        return integration.inspect_native_slot_status_components(parent,
            compiler_sha256=self.compiler, cold_report_sha256=self.cold,
            cold_profile="synthetic-control", source_manifest=self.sources,
            source_inputs=self.inputs, native_result=native_result)

    def preparation(self, api, *, native_result=None, label="prepare"):
        output = self.root / label
        output.mkdir()
        calls, commands = [], []
        components = {item["role"]: item for item in integration.native_slot_status_components(True)}
        def selected(role):
            def build(path, compiler, cold, **kwargs):
                self.assertEqual(Path(compiler), self.compiler_path)
                self.assertEqual(Path(cold), self.cold_path)
                if role == "journal":
                    self.assertEqual(kwargs, {"candidate": "agent-journal"})
                else:
                    self.assertEqual(kwargs, {})
                calls.append(role)
                return self.component(Path(path).parent, components[role])
            return build
        fake = {"tools": types.ModuleType("tools")}
        fake["tools"].__path__ = []
        for name, role in (("tools.build_hia_json_preflight", "journal"),
                           ("tools.build_hia_slot_ledger", "slot_ledger"),
                           ("tools.build_hia_slot_result", "slot_result")):
            fake[name] = types.ModuleType(name)
            fake[name].build = selected(role)
        def command(argv, **kwargs):
            commands.append({"argv": list(argv), "kwargs": kwargs})
            self.assertEqual(argv[1:4], ["-B", "-I", "-c"])
            self.assertGreater(kwargs["timeout"], 0)
            self.assertLessEqual(kwargs["timeout"], 57)
            self.assertEqual(kwargs["working_directory"], self.hepta)
            stream = io.StringIO()
            with mock.patch.dict(sys.modules, fake), mock.patch.object(sys, "argv", ["-c", *argv[5:]]), mock.patch.object(sys, "path", list(sys.path)), redirect_stdout(stream):
                exec(compile(argv[4], "<captured-builder-command>", "exec"), {})
            return types.SimpleNamespace(stdout=stream.getvalue().encode(), stderr=b"", returncode=0)
        with mock.patch.object(api, "retained_selfhost_command", side_effect=command):
            kwargs = {} if native_result is None else {"native_result": native_result}
            directory, report = api.prepare_native_slot_status_components(
                self.hepta, output, self.compiler_path, self.cold_path, {}, **kwargs)
        return directory, report, calls, commands

    def arguments(self, *extra):
        return ["--runtime", "unused", "--runtime-source", "unused", "--hepta", "unused",
            "--expected-runtime-source", "unused", "--expected-hepta-source", "unused",
            "--cold-report", "unused", "--output", "unused", *extra]

    def test_complete_original_source_forward_and_inverse(self):
        relation = json.loads((PROOF / "SOURCE_INVERSE.json").read_bytes())
        before, after = ORIGINAL.read_text(), CURRENT.read_text()
        self.assertEqual(hashlib.sha256(before.encode()).hexdigest(), relation["original"]["sha256"])
        forward = before
        for old, new in relation["changes"]:
            self.assertEqual(forward.count(old), 1)
            forward = forward.replace(old, new, 1)
        self.assertEqual(forward, after)
        inverse = after
        for old, new in reversed(relation["changes"]):
            self.assertEqual(inverse.count(new), 1)
            inverse = inverse.replace(new, old, 1)
        self.assertEqual(inverse, before)

    def test_all_unmodified_original_functions_and_classes_are_exact(self):
        before, after = ast.parse(ORIGINAL.read_bytes()), ast.parse(CURRENT.read_bytes())
        old = {node.name: node for node in before.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
        new = {node.name: node for node in after.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
        changed = {"inspect_native_slot_status_components", "prepare_native_slot_status_components", "main"}
        self.assertEqual(set(new) - set(old), {"native_slot_status_components"})
        for name in set(old) - changed:
            self.assertEqual(ast.dump(new[name]), ast.dump(old[name]), name)
        self.assertEqual(integration.NATIVE_SLOT_STATUS_COMPONENTS, original.NATIVE_SLOT_STATUS_COMPONENTS)

    def test_default_component_selection_is_the_original_two(self):
        self.assertEqual(integration.native_slot_status_components(), original.NATIVE_SLOT_STATUS_COMPONENTS)
        self.assertEqual(integration.native_slot_status_components(False), original.NATIVE_SLOT_STATUS_COMPONENTS)

    def test_explicit_selection_adds_only_the_fixed_result_owner(self):
        selected = integration.native_slot_status_components(True)
        self.assertEqual(selected[:2], original.NATIVE_SLOT_STATUS_COMPONENTS)
        self.assertEqual([item["role"] for item in selected], ["journal", "slot_ledger", "slot_result"])
        self.assertEqual(selected[2]["selector"], "HEPTA_HIA_SLOT_RESULT_MANIFEST")
        self.assertEqual(selected[2]["source"], "examples/hia_bootstrap/slot_status_result.hepta")

    def test_truthy_or_null_component_selections_are_refused(self):
        for value in (None, 0, 1, "true", [], {}):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "explicit boolean"):
                integration.native_slot_status_components(value)

    def test_all_three_receipts_images_and_manifests_are_bound_without_execution(self):
        directory = self.fixture()
        with mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("native execution")):
            observed = self.inspect(directory)
        self.assertEqual(set(observed["identities"]), {"journal", "slot_ledger", "slot_result"})
        self.assertEqual(len(observed["files"]), 9)
        for item in integration.native_slot_status_components(True):
            identity = observed["identities"][item["role"]]
            self.assertEqual(identity["manifest_sha256"], integration.digest(identity["manifest_path"]))
            self.assertEqual(identity["image_sha256"], integration.digest(identity["image_path"]))

    def test_missing_result_manifest_refuses_v2_and_preserves_v1(self):
        directory = self.fixture(False)
        self.assertEqual(set(self.inspect(directory, native_result=False)["identities"]),
                         {"journal", "slot_ledger"})
        with self.assertRaisesRegex(RuntimeError, "component lacks"):
            self.inspect(directory)

    def test_result_source_must_be_in_the_original_cold_map(self):
        directory = self.fixture()
        del self.sources[integration.NATIVE_SLOT_RESULT_COMPONENT["source"]]
        with self.assertRaises((KeyError, RuntimeError)):
            self.inspect(directory)

    def test_changed_result_image_is_refused(self):
        directory = self.fixture()
        image = directory / "slot_result/synthetic.bin"
        image.write_bytes(image.read_bytes() + b"changed")
        with self.assertRaisesRegex(RuntimeError, "image differs"):
            self.inspect(directory)

    def test_result_original_compile_receipt_is_not_replaced_by_manifest_hashes(self):
        directory = self.fixture()
        path = directory / "slot_result/build.json"
        original_build = json.loads(path.read_bytes())
        for field, value in (("input_sha256", "f" * 64), ("produced_bytes", True),
                             ("artifact_sha256", "f" * 64), ("source_unchanged", False),
                             ("produced_image", "/different/image.bin")):
            changed = copy.deepcopy(original_build)
            changed["native_compile_receipt"][field] = value
            integration.write_json(path, changed)
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "compile receipt"):
                self.inspect(directory)
        integration.write_json(path, original_build)

    def test_result_foreign_cold_or_activation_claim_is_refused(self):
        directory = self.fixture()
        path = directory / "slot_result/build.json"
        original_build = json.loads(path.read_bytes())
        for field, value in (("cold_report_sha256", "e" * 64),
                             ("source_selected_service_activated", True),
                             ("all_input_equivalence_proved", True),
                             ("whole_stack_rewritten_in_hia", True)):
            changed = copy.deepcopy(original_build)
            changed[field] = value
            integration.write_json(path, changed)
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "matching-source cold"):
                self.inspect(directory)

    def test_linked_result_image_is_refused(self):
        directory = self.fixture()
        image = directory / "slot_result/synthetic.bin"
        outside = self.root / "same-bytes.bin"
        outside.write_bytes(image.read_bytes())
        image.unlink()
        image.symlink_to(outside)
        with self.assertRaisesRegex(RuntimeError, "escaped"):
            self.inspect(directory)

    def test_exact_three_builder_child_code_runs_and_retains_the_original_60_second_budget(self):
        directory, report, calls, commands = self.preparation(integration, native_result=True)
        self.assertEqual(calls, ["journal", "slot_ledger", "slot_result"])
        self.assertEqual(len(commands), 1)
        self.assertEqual(report["wall_budget_seconds"], 60)
        self.assertEqual(report["schema"], "hepta.runtime.native-slot-result-preparation.v1")
        self.assertIs(report["slot_result_decision_and_serialization_built"], True)
        self.assertIs(report["slot_result_native_invocation_qualified"], False)
        self.assertIs(report["production_activated"], False)
        self.assertEqual(len(report["files"]), 9)

    def test_default_builder_child_bytes_and_two_owner_result_remain_original(self):
        _, current, current_calls, current_commands = self.preparation(integration, label="current")
        _, retained, old_calls, old_commands = self.preparation(original, label="retained")
        self.assertEqual(current_calls, old_calls)
        self.assertEqual(current_calls, ["journal", "slot_ledger"])
        self.assertEqual(current_commands[0]["argv"][4], old_commands[0]["argv"][4])
        self.assertEqual(set(current), set(retained))
        self.assertEqual(current["schema"], retained["schema"])
        self.assertEqual(len(current["files"]), 6)

    def test_result_flag_cannot_omit_the_original_slot_scene(self):
        with mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("spawn")):
            with self.assertRaisesRegex(RuntimeError, "complete original slot-status scene"):
                integration.main(self.arguments("--native-slot-result"))

    def test_existing_ssh_cannot_select_an_identity_only_or_disposable_scene(self):
        target = "ssh://" + pwd.getpwuid(integration.os.getuid()).pw_name + "@127.0.0.1:22"
        for extra in (["--existing-dev-ssh-target", target],
                      ["--native-slot-status", "--native-slot-result", "--existing-dev-ssh-target", target,
                       "--allow-disposable-sshd"]):
            with self.subTest(extra=extra), mock.patch.object(integration.subprocess, "Popen", side_effect=AssertionError("spawn")):
                with self.assertRaisesRegex(RuntimeError, "existing SSH is explicit"):
                    integration.main(self.arguments(*extra))

    def test_existing_ssh_cannot_select_foreign_targets_or_aliases(self):
        user = pwd.getpwuid(integration.os.getuid()).pw_name
        for target in ("ai395", "ssh://" + user + "@192.0.2.1:22",
                       "ssh://other-user@127.0.0.1:22", "ssh://" + user + "@127.0.0.1:22?x=1"):
            with self.subTest(target=target), self.assertRaises(RuntimeError):
                integration.main(self.arguments("--native-slot-status", "--native-slot-result",
                    "--existing-dev-ssh-target", target))

    def test_existing_ssh_cannot_enable_unrelated_optional_execution_profiles(self):
        user = pwd.getpwuid(integration.os.getuid()).pw_name
        target = "ssh://" + user + "@127.0.0.1:22"
        for flag in ("--selfhost-object-producer", "--selfhost-scalar-shared-producer",
                     "--selfhost-scalar-shared-execution", "--selfhost-scalar-leaf-execution",
                     "--hosted-arm64-objects", "--hosted-arm64-object-proofs",
                     "--hosted-arm64-native-owners", "--hosted-arm64-native-core-owners",
                     "--hosted-arm64-native-json-core-owners"):
            with self.subTest(flag=flag), self.assertRaisesRegex(RuntimeError, "only the original baseline"):
                integration.main(self.arguments("--native-slot-status", "--native-slot-result",
                    "--existing-dev-ssh-target", target, flag))

if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SlotResultMCPSourceControls)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    good = expected == 18 and result.testsRun == expected and result.wasSuccessful()
    good = good and not (result.failures or result.errors or result.skipped
                        or result.expectedFailures or result.unexpectedSuccesses)
    raise SystemExit(0 if good else 1)
