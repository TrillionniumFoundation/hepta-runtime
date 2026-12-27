#!/usr/bin/env python3
"""Independent file-consumer controls; fixtures confer no native or MCP qualification."""
from copy import deepcopy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from textwrap import dedent
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts/hia_current_module_json_ci.py"
spec = importlib.util.spec_from_file_location("json_core_ci_controls", SOURCE)
ci = importlib.util.module_from_spec(spec)
exec(compile(SOURCE.read_bytes(), str(SOURCE), "exec"), ci.__dict__)


class JsonCoreSelectionControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hia-json-ci-controls-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.checkout = {"root": str(self.root / "hepta"), "head": "a" * 40, "tree": "b" * 40, "status": ""}
        self.core = self.write("core/installation-files/module-generation-core-manifest.json", {"fixture": "original Core"})
        self.core_selection = self.write("core-selection.json", {"fixture": "original independent Core selection"})
        self.files = {}
        for relative in ("tools/hia_selfhost_process_owner.py", ci.BUILDER,
                         *(value[1] for value in ci.ROLES.values())):
            path = self.write("hepta/" + relative, ("source fixture: " + relative).encode())
            self.files[relative] = {"sha256": sha256(path.read_bytes()).hexdigest(), "bytes": path.stat().st_size}
        products = {name: ci.original_pin(self.write("m3/" + name, ("M3 fixture: " + name).encode()))
                    for name in ("compiled.elf", "compiled.linked")}
        admission = {"source_sha256": "c" * 64, "image_path": "core-admission.image.bin",
            "image_sha256": "d" * 64, "compiler_sha256": products["compiled.elf"]["sha256"]}
        self.prior = {"selected": {"manifest": ci.snapshot(self.core)[1],
                "native_helpers": {"path": str(self.root / "core/installation-files/core-helpers.json"),
                                   "sha256": "e" * 64, "bytes": 200}},
            "selection_observation": ci.snapshot(self.core_selection)[1],
            "manifest": {"checkout": self.checkout, "files": {
                "core-admission.manifest.json": {"bytes": 240, "sha256": "f" * 64}}},
            "source_files": self.files, "request": {"generation": {"generation": 3, "native_calls": 175},
                                                   "m3_candidate_pins": products},
            "native": {}, "core_admission": admission}
        self.scope = {"default_selected": False, "release_qualified": False, "execution_authority": False,
            "json_environment_selectors": False, "original_generation_records_rewritten": False,
            "retained_observation_restores_physical_custody": False, "whole_worker_self_hosted": False,
            "general_refinement_proved": False, "full_cold_qualification_inherited": False,
            "output_kinds": ["object"], "codegen_kinds": ["canonical"],
            "primitive_schemas": ["hepta.hia.program.v8", "hepta.hia.program.v9"],
            "raw_artifact_callers": ["agent_program", "agent_candidate_import"],
            "successful_raw_intake_completed_calls": {"json_decode": 3, "json_canonical": 1, "core_admission": 1},
            "raw_bytes_limit": 8 << 20, "raw_nodes_limit": 262144, "edit_depth_limit": 128,
            "core_depth_limit": 64, "native_json_owners": 2, "native_core_owners": 1,
            "baseline_m0_native_build_calls": 38, "generation_native_calls": 175,
            "generation_installation_native_calls": 16, "core_native_compile_calls": 1,
            "json_native_compile_calls": 2, "json_native_compile_wall_seconds": 20,
            "json_native_compile_cpu_seconds": 10, "json_native_compile_address_bytes": 256 << 20,
            "json_native_compile_stack_bytes": 8 << 20, "cleanup_seconds": 3,
            "worker_complete_compiler_object_executions": 0}
        self.boundary = patch.object(ci, "core_selection_from_file", return_value=self.prior)
        self.boundary.start()
        self.addCleanup(self.boundary.stop)

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(value if type(value) is bytes else (json.dumps(value, sort_keys=True) + "\n").encode())
        path.chmod(0o600)
        return path

    def read(self, path):
        return json.loads(Path(path).read_bytes())

    def records(self, interrupted):
        root = self.root / ("interrupted" if interrupted else "recovered")
        source_map = {"schema": ci.PREFIX + "source-map.v1", "files": self.files}
        before = self.write(root / "source-before.json", source_map)
        self.write(root / "source-after.json", before.read_bytes())
        request = {"schema": ci.PREFIX + "request.v1", "root": self.checkout["root"], "checkout": self.checkout,
            "source_map_sha256": sha256(before.read_bytes()).hexdigest(), "core_manifest": str(self.core),
            "core_manifest_pin": ci.original_pin(self.core), "generation": self.prior["request"]["generation"],
            "m3_candidate_pins": self.prior["request"]["m3_candidate_pins"],
            "json_source_pins": {role: ci.original_pin(Path(self.checkout["root"]) / source)
                                for role, (_, source, _) in ci.ROLES.items()}, "controlled_interrupt": interrupted}
        request_path = self.write(root / "native/request.json", request)
        request_sha = sha256(request_path.read_bytes()).hexdigest()
        process = {"schema": "hepta.hia.selfhost-process-owner.v1",
            "implementation_sha256": self.files["tools/hia_selfhost_process_owner.py"]["sha256"],
            "parent_pid": 123, "qualification_seconds": 20, "cleanup_seconds": 3,
            "started_ns": 1_000_000_000, "deadline_ns": 21_000_000_000,
            "command": ["/usr/bin/python3", "-I", "-S", "-B", str(Path(self.checkout["root"]) / ci.BUILDER),
                        "--output", str(root / "native"), "--child", "--request-sha256", request_sha],
            "cwd": str(root / "native"), "stdout_path": str(root / "native/child.stdout.raw"),
            "stderr_path": str(root / "native/child.stderr.raw"), "receipt_path": str(root / "native/owner.json"),
            "env": {"PATH": "/usr/bin:/bin"}}
        process_path = self.write(root / "native/owner.json.request.json", process)
        owner = {"schema": "hepta.hia.selfhost-process-owner.v1",
            "returncode": -15 if interrupted else 0, "qualification_started": True, "timed_out": False,
            "exit_observed_before_deadline": True, "qualification_seconds": 20, "cleanup_seconds": 3,
            "cleanup": {"observed_echild": True, "complete": True, "errors": [], "remaining_direct_children": [],
                        "leader_reaped": True},
            "status": "QUALIFICATION_FAILED" if interrupted else "OWNED_PROCESS_COMPLETED",
            "event_overflow": False, "interrupted_signals": [], "subreaper_enabled": True, "parent_pid": 123,
            "request_sha256": sha256(process_path.read_bytes()).hexdigest(),
            "implementation_sha256": process["implementation_sha256"]}
        owner_path = self.write(root / "native/owner.json", owner)
        captured = {**owner, "receipt_sha256": sha256(owner_path.read_bytes()).hexdigest(),
                    "supervisor_returncode": 1 if interrupted else 0}
        rows = []
        for index, (role, (prefix, source, _schema)) in enumerate(ci.ROLES.items()):
            source_bytes = (Path(self.checkout["root"]) / source).read_bytes()
            image = ("nonexecutable image fixture: " + role).encode()
            self.write(root / "native" / (prefix + ".input.bin"), source_bytes)
            self.write(root / "native" / (prefix + ".image.bin"), image)
            row = {"name": "m3-compile-" + prefix, "image_sha256": self.prior["core_admission"]["compiler_sha256"],
                "source_sha256": sha256(source_bytes).hexdigest(), "core_u32": len(image), "C_status": 0,
                "ABI": "three-logical-16-byte-slots-and-result", "source_unchanged": True,
                "slots_unchanged": True, "guards_unchanged": True, "actual_backings_disjoint": True,
                "Core_result_zero_extended_u32": True,
                "native_started_ns": 2_000_000_000 + index * 2_000_000_000,
                "native_finished_ns": 3_000_000_000 + index * 2_000_000_000}
            for buffer_role in ("output", "workspace"):
                name = "owned-cfg-m3-compile-" + prefix + "-" + buffer_role + ".bin"
                data = image + b"\xa5" * (ci.LIMIT - len(image)) if buffer_role == "output" else bytes(ci.LIMIT)
                path = self.write(root / "native" / name, b"\xa7" * 16 + data + b"\x7a" * 16)
                row[buffer_role + "_storage"] = name
                row[buffer_role + "_sha256"] = sha256(data).hexdigest()
                row[buffer_role + "_identity"] = dict(zip(("dev", "ino", "mode", "uid", "gid", "nlink", "size"),
                                                          ci.original_pin(path, ci.LIMIT + 32)["identity"][:7]))
            rows.append(row)
        native = {"schema": ci.PREFIX + "native.v1", "stage": "m3-json-owners-compile", "source_unchanged": True,
            "request_sha256": request_sha, "completed_native_calls": 2, "observations": rows,
            **{k: request[k] for k in ("core_manifest_pin", "generation", "m3_candidate_pins", "json_source_pins")},
            "compiler_image_sha256": self.prior["request"]["m3_candidate_pins"]["compiled.elf"]["sha256"],
            "compiler_payload_sha256": self.prior["request"]["m3_candidate_pins"]["compiled.linked"]["sha256"]}
        native_path = self.write(root / "native" / ("interrupted-json.json" if interrupted else "native-result.json"), native)
        proof = {"schema": ci.PREFIX + "build.v1",
            "status": "CONTROLLED_INTERRUPTION_OBSERVED_NOT_ADMITTED" if interrupted else "CURRENT_M3_NATIVE_JSON_BUILD_PASS",
            "checkout": self.checkout, "scope": self.scope, "core_manifest_pin": request["core_manifest_pin"],
            "generation": request["generation"], "request_sha256": request_sha,
            "native_sha256": sha256(native_path.read_bytes()).hexdigest(), "source_map_sha256": request["source_map_sha256"],
            "builder_sha256": self.files[ci.BUILDER]["sha256"], "owner": captured, "source_unchanged": True,
            "original_guarded_storage_reconciled_after_ECHILD": True, "physical_custody_restored_by_publication": False,
            **ci.COUNTS, "native_artifact_pins": {name: ci.original_pin(root / "native" / original,
                ci.LIMIT + 32 if name in ci.STORAGE else ci.LIMIT) for name, original in ci._aliases(interrupted).items()}}
        proof_path = self.write(root / "json-build.json", proof)
        result = {"schema": proof["schema"], "head": self.checkout["head"], "controlled_interrupt_requested": interrupted,
            "actual_m3_json_compiler_executed": True, "original_guarded_storage_reconciled_after_ECHILD": True,
            "full_cold_qualification_inherited": False, "worker_complete_compiler_object_executions": 0,
            "owner": captured, **ci.COUNTS, "manifest_published": not interrupted}
        if interrupted:
            result.update(status="HOLD", reason="CONTROLLED_INTERRUPTION_OBSERVED_NOT_ADMITTED")
        else:
            published = root / "installation-files"
            for name, original in ci._aliases(False).items():
                self.write(published / name, (root / "native" / original).read_bytes())
            self.write(published / "json-source-map.json", before.read_bytes())
            self.write(published / "json-build.json", proof_path.read_bytes())
            private = {}
            for role, (prefix, source, schema) in ci.ROLES.items():
                path = self.write(published / (prefix + ".manifest.json"), {
                    "schema": schema, "source_sha256": self.files[source]["sha256"],
                    "image_path": prefix + ".image.bin",
                    "image_sha256": sha256((published / (prefix + ".image.bin")).read_bytes()).hexdigest(),
                    "compiler_sha256": native["compiler_image_sha256"]})
                private[role] = {"manifest_path": path.name, "manifest_sha256": sha256(path.read_bytes()).hexdigest()}
            self.write(published / "private-json-owners.json", {"schema": "hepta.hia.m3-private-json-owners.v1",
                "target": "x86_64-unknown-linux-gnu", "json_environment_selectors": False,
                "core_manifest": str(self.core.parent / "core-admission.manifest.json"),
                "core_manifest_sha256": "f" * 64, "private_json_owners": private,
                "compiler_sha256": native["compiler_image_sha256"]})
            members = {p.name: {"bytes": p.stat().st_size, "sha256": sha256(p.read_bytes()).hexdigest()}
                       for p in published.iterdir()}
            path = self.write(published / ci.MANIFEST_NAME, {"schema": ci.PREFIX + "installation.v1",
                "profile": ci.PROFILE, "target": "x86_64-unknown-linux-gnu", "qualification": "development",
                "scope": self.scope, "checkout": self.checkout, "source_map_sha256": request["source_map_sha256"],
                "core_manifest": str(self.core), "core_manifest_pin": request["core_manifest_pin"], "files": members})
            result.update(status="CURRENT_M3_NATIVE_JSON_CORE_COMPOSITION_PUBLISHED",
                          manifest=str(path), manifest_sha256=sha256(path.read_bytes()).hexdigest())
        self.write(root / "installation-result.json", result)
        return root

    def chain(self):
        interrupted = self.records(True)
        selected = ci.select_interruption(interrupted, self.core_selection, 1)
        selected_path = self.write("json-interruption-selection.json", selected)
        recovered = self.records(False)
        return recovered, selected_path

    def select(self, recovered, interrupted):
        return ci.select_manifest(recovered / "installation-files" / ci.MANIFEST_NAME,
            recovered / "installation-result.json", self.core_selection, interrupted)

    def test_complete_original_file_selection_is_not_runtime_qualification(self):
        recovered, interrupted = self.chain()
        selected = self.select(recovered, interrupted)
        self.assertEqual(selected["kind"], ci.KIND)
        self.assertFalse(selected["mcp_qualification_inherited"])
        self.assertTrue(selected["selection_only"])
        self.assertEqual(set(selected["owner_binding"]), {"compiler_sha256", "core_admission_identity",
                                                         "json_decode_identity", "json_canonical_identity"})
        self.assertEqual(selected["native_helpers"]["sha256"], "e" * 64)
        self.assertNotEqual(selected["private_json_owner_descriptor_sha256"], "e" * 64)

    def test_compilation_target_is_not_the_private_owner_host(self):
        recovered, interrupted = self.chain()
        selected = self.select(recovered, interrupted)
        for role in ("core_admission", "json_decode", "json_canonical"):
            self.assertEqual(selected["owner_binding"][role + "_identity"]["host"], "linux-x86_64-lp64")
        self.assertEqual(self.read(recovered / "installation-files/private-json-owners.json")["target"],
                         "x86_64-unknown-linux-gnu")
        path = recovered / "installation-files" / ci.MANIFEST_NAME
        manifest = self.read(path)
        result_path = recovered / "installation-result.json"
        result = self.read(result_path)
        self.assertEqual(manifest["target"], "x86_64-unknown-linux-gnu")
        for target in ("linux-x86_64-lp64", "aarch64-unknown-linux-gnu", "x86_64-pc-windows-msvc"):
            self.write(path, {**manifest, "target": target})
            self.write(result_path, {**result, "manifest_sha256": sha256(path.read_bytes()).hexdigest()})
            with self.subTest(target=target), self.assertRaisesRegex(
                    ValueError, "private JSON manifest must be this exact completed recovery"):
                self.select(recovered, interrupted)
        self.write(path, manifest)
        self.write(result_path, result)
        self.assertEqual(self.select(recovered, interrupted)["kind"], ci.KIND)

    def test_installation_target_refuses_helper_abi_and_unknown_targets(self):
        recovered, interrupted = self.chain()
        manifest_path = recovered / "installation-files" / ci.MANIFEST_NAME
        manifest = self.read(manifest_path)
        result_path = recovered / "installation-result.json"
        result = self.read(result_path)
        for target in ("linux-x86_64-lp64", "UNKNOWN", "x86_64-linux-gnu",
                       "aarch64-unknown-linux-gnu", None, True):
            self.write(manifest_path, {**manifest, "target": target})
            self.write(result_path, {**result,
                "manifest_sha256": sha256(manifest_path.read_bytes()).hexdigest()})
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "exact completed recovery"):
                self.select(recovered, interrupted)

    def test_scope_cannot_expand_budgets_or_authority_or_coerce_booleans(self):
        ci.require_scope(self.scope)
        changes = (("json_native_compile_calls", 1), ("json_native_compile_wall_seconds", 40),
            ("json_native_compile_cpu_seconds", 20), ("raw_bytes_limit", 16 << 20),
            ("raw_nodes_limit", 524288), ("native_json_owners", True), ("execution_authority", True),
            ("json_environment_selectors", True), ("release_qualified", True),
            ("worker_complete_compiler_object_executions", False))
        for key, value in changes:
            with self.subTest(key=key), self.assertRaises(ValueError):
                ci.require_scope({**self.scope, key: value})

    def test_original_core_physical_identity_cannot_be_replaced_by_equal_bytes(self):
        recovered, interrupted = self.chain()
        old = self.core.read_bytes()
        replacement = self.write("replacement-core.json", old)
        os.replace(replacement, self.core)
        with self.assertRaisesRegex(ValueError, "physical input"):
            self.select(recovered, interrupted)

    def test_interruption_requires_both_actual_calls_and_no_publication(self):
        root = self.records(True)
        path = root / "installation-result.json"
        original = self.read(path)
        for key, value in (("json_native_calls_reconciled", 0), ("json_native_calls_reconciled", True),
                           ("actual_m3_json_compiler_executed", False), ("manifest_published", True)):
            self.write(path, {**original, key: value})
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                ci.select_interruption(root, self.core_selection, 1)
        self.write(path, original)
        (root / "installation-files").mkdir()
        with self.assertRaises(ValueError):
            ci.select_interruption(root, self.core_selection, 1)

    def test_exit_code_and_original_core_stage_selection_are_required(self):
        root = self.records(True)
        for code in (0, True, -15):
            with self.subTest(code=code), self.assertRaises(ValueError):
                ci.select_interruption(root, self.core_selection, code)
        self.boundary.stop()
        with self.assertRaisesRegex(ValueError, "original M3 Core selection"):
            ci.core_selection_from_file(self.core_selection)
        self.boundary.start()

    def test_native_call_interval_guard_bytes_and_abi_are_bound(self):
        root = self.records(False)
        path = root / "native/native-result.json"
        original = self.read(path)
        proof_path = root / "json-build.json"
        original_proof = self.read(proof_path)
        for field, value in (("C_status", True), ("ABI", "classic-six-C-arguments"),
                             ("native_finished_ns", 21_000_000_000), ("guards_unchanged", False),
                             ("core_u32", 0), ("image_sha256", "0" * 64)):
            native = deepcopy(original)
            native["observations"][0][field] = value
            self.write(path, native)
            proof = deepcopy(original_proof)
            proof["native_sha256"] = sha256(path.read_bytes()).hexdigest()
            proof["native_artifact_pins"]["json-native.json"] = ci.original_pin(path)
            self.write(proof_path, proof)
            with self.subTest(field=field), self.assertRaises(ValueError):
                ci.json_records(root, self.core_selection, False)

    def test_owner_wrapper_and_process_original_cannot_be_substituted(self):
        root = self.records(False)
        path = root / "installation-result.json"
        original = self.read(path)
        for key, value in (("receipt_sha256", "0" * 64), ("supervisor_returncode", True),
                           ("qualification_seconds", 40), ("event_overflow", True)):
            changed = deepcopy(original)
            changed["owner"][key] = value
            self.write(path, changed)
            with self.subTest(key=key), self.assertRaises(ValueError):
                ci.json_records(root, self.core_selection, False)

    def test_missing_or_equal_copy_guarded_original_refuses(self):
        root = self.records(False)
        path = root / "native" / ci.STORAGE[0]
        replacement = self.write("same-guard.bin", path.read_bytes())
        os.replace(replacement, path)
        with self.assertRaisesRegex(ValueError, "custody"):
            ci.json_records(root, self.core_selection, False)

    def test_private_owner_descriptor_cannot_be_another_core_or_external_selector(self):
        recovered, interrupted = self.chain()
        path = recovered / "installation-files/private-json-owners.json"
        original = self.read(path)
        manifest_path = recovered / "installation-files" / ci.MANIFEST_NAME
        original_manifest = self.read(manifest_path)
        result_path = recovered / "installation-result.json"
        original_result = self.read(result_path)
        for key, value in (("target", "linux-x86_64-lp64"), ("target", "aarch64-unknown-linux-gnu"),
                           ("target", "x86_64-pc-windows-msvc"), ("target", "UNKNOWN"),
                           ("json_environment_selectors", True), ("compiler_sha256", "0" * 64),
                           ("core_manifest", "/unselected/core.json")):
            self.write(path, {**original, key: value})
            manifest = deepcopy(original_manifest)
            manifest["files"][path.name] = {"bytes": path.stat().st_size, "sha256": sha256(path.read_bytes()).hexdigest()}
            self.write(manifest_path, manifest)
            self.write(result_path, {**original_result, "manifest_sha256": sha256(manifest_path.read_bytes()).hexdigest()})
            with self.subTest(key=key, value=value), self.assertRaisesRegex(
                    ValueError, "private descriptor must bind exactly these three same-M3 owners"):
                self.select(recovered, interrupted)
        self.write(path, original)
        self.write(manifest_path, original_manifest)
        self.write(result_path, original_result)
        self.assertEqual(self.select(recovered, interrupted)["kind"], ci.KIND)

    def test_recovery_requires_independent_directory_and_complete_closed_members(self):
        recovered, interrupted = self.chain()
        manifest_path = recovered / "installation-files" / ci.MANIFEST_NAME
        manifest = self.read(manifest_path)
        manifest["files"]["unissued.json"] = {"bytes": 1, "sha256": "0" * 64}
        self.write(manifest_path, manifest)
        result_path = recovered / "installation-result.json"
        result = self.read(result_path)
        self.write(result_path, {**result, "manifest_sha256": sha256(manifest_path.read_bytes()).hexdigest()})
        with self.assertRaisesRegex(ValueError, "seventeen"):
            self.select(recovered, interrupted)

    def object_records(self):
        recovered, interrupted = self.chain()
        selected = self.select(recovered, interrupted)
        selected_path = self.write("manifest-selection.json", selected)
        composition = {"schema": ci.PREFIX + "installation.v1", "profile": ci.PROFILE,
            "manifest_sha256": selected["manifest"]["sha256"],
            "source_map_sha256": "1" * 64, "qualification": "development", "scope": self.scope,
            "native_core_installation": {"native_helpers_sha256": "e" * 64},
            "private_json_owner_descriptor_sha256": selected["private_json_owner_descriptor_sha256"],
            "owner_binding": selected["owner_binding"]}
        worker_root = self.root / "worker"
        worker = {"schema": ci.PREFIX + "installed-worker-local.v1",
            "status": "ACTUAL_INSTALLED_CURRENT_V9_GENERATION_NATIVE_JSON_CORE_WORKER_TOOL_PATH_PASS",
            "manifest_sha256": selected["manifest"]["sha256"], "checks": {"record_fixture": True},
            "scope": {"object_only": True, "generated_object_invocations": 0, "rust_mcp_exercised": False},
            "complete_compiler": {"native_target_executions": 0, "complete_compiler_object_emitted": True,
                                  "fresh_worker_request_replay_equal": True},
            "native_json_installation": composition, "installation": {"native_helpers_sha256": "e" * 64}}
        report = self.write(worker_root / "report.json", worker)
        receipts = []
        for filename, receipt in (("candidate.o", "build-receipt.json"),
                                  ("complete-compiler.o", "complete-compiler-build.json")):
            raw = ("nonexecutable object fixture " + filename).encode()
            self.write(worker_root / filename, raw)
            value = {"output_kind": "object", "native_artifact": {"sha256": sha256(raw).hexdigest()},
                "native_build": {"producer_receipt": {"artifact_sha256": sha256(raw).hexdigest(),
                    "artifact_bytes": len(raw), "native_json_installation": composition}}}
            receipts.append((self.write(worker_root / receipt, value), value))
        result = ci.select_objects(selected_path, worker_root)
        return selected, selected_path, composition, worker_root, worker, report, receipts, result

    def test_objects_bind_both_original_outputs_and_three_owner_identity(self):
        selected, selected_path, composition, worker_root, worker, report, receipts, result = self.object_records()
        self.assertEqual(set(result["objects"]), {"word", "complete"})
        self.assertEqual(result["owner_binding"], selected["owner_binding"])
        self.assertTrue(result["object_pins_are_not_mcp_qualification"])
        path, original = receipts[0]
        stale = deepcopy(original)
        stale["native_build"]["producer_receipt"]["native_json_installation"]["owner_binding"]["json_decode_identity"]["manifest_sha256"] = "0" * 64
        self.write(path, stale)
        with self.assertRaisesRegex(ValueError, "three-owner"):
            ci.select_objects(selected_path, worker_root)
        self.write(path, original)
        for key, value in (("native_target_executions", False), ("native_target_executions", 1),
                           ("fresh_worker_request_replay_equal", False)):
            changed = deepcopy(worker); changed["complete_compiler"][key] = value
            self.write(report, changed)
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                ci.select_objects(selected_path, worker_root)
        self.write(report, worker)
        changed = deepcopy(worker); changed["installation"]["native_helpers_sha256"] = selected["private_json_owner_descriptor_sha256"]
        self.write(report, changed)
        with self.assertRaisesRegex(ValueError, "sole-Core"):
            ci.select_objects(selected_path, worker_root)


    def test_fifth_outcome_requires_own_mcp_original_source_and_all_stages(self):
        _, _, composition, _, _, _, _, objects = self.object_records()
        objects_path = self.write("object-selection.json", objects)
        steps = {name: {"outcome": "success"} for name in ci.STAGES}
        steps["build"] = {"outcome": "skipped"}
        steps[ci.RUNTIME_BUILD_STAGE]["outputs"] = {"runtime_binary_sha256": "c" * 64}
        mcp = {"schema": "hepta.runtime.current-v9-module-mcp.v1", "status": "PASS",
            "runtime_binary_sha256": "c" * 64,
            "checks": {"fixture": True}, "cleanup_errors": [], "scope": {"selected_profile": ci.WORKER_PROFILE,
                "object_only": True, "generated_object_invocations": 0, "production_deployed": False},
            "sources": {"runtime": {"commit": "a" * 40}, "hepta": {"commit": "b" * 40}},
            "native_json_selection": composition}
        path = self.write("mcp-record-fixture.json", mcp)
        self.assertTrue(ci.stage_outcomes(steps, path, objects_path, "a" * 40, "b" * 40)["runtime_mcp_qualified"])
        for early_status in ("success", "failure", "cancelled", "missing"):
            altered = deepcopy(steps)
            altered["build"]["outcome"] = early_status
            with self.subTest(early_status=early_status):
                self.assertFalse(ci.stage_outcomes(altered, path, objects_path, "a" * 40, "b" * 40)["runtime_mcp_qualified"])
        for digest in (None, True, "", "c" * 63, "d" * 64):
            altered = deepcopy(steps)
            altered[ci.RUNTIME_BUILD_STAGE]["outputs"] = {"runtime_binary_sha256": digest}
            with self.subTest(digest=digest):
                self.assertFalse(ci.stage_outcomes(altered, path, objects_path, "a" * 40, "b" * 40)["runtime_mcp_qualified"])
        for stage in ci.STAGES:
            altered = deepcopy(steps); altered[stage]["outcome"] = "skipped"
            with self.subTest(stage=stage):
                self.assertFalse(ci.stage_outcomes(altered, path, objects_path, "a" * 40, "b" * 40)["runtime_mcp_qualified"])
        for outcome in ("cancelled", "failure"):
            altered = deepcopy(steps)
            altered[ci.RUNTIME_BUILD_STAGE]["outcome"] = outcome
            with self.subTest(outcome=outcome):
                self.assertFalse(ci.stage_outcomes(altered, path, objects_path, "a" * 40, "b" * 40)["runtime_mcp_qualified"])
        for profile in ci.base.PROFILES.values():
            altered = deepcopy(mcp); altered["scope"]["selected_profile"] = profile
            self.write(path, altered)
            self.assertFalse(ci.stage_outcomes(steps, path, objects_path, "a" * 40, "b" * 40)["runtime_mcp_qualified"])
        self.write(path, mcp)
        self.assertFalse(ci.stage_outcomes(steps, path, objects_path, "c" * 40, "b" * 40)["runtime_mcp_qualified"])
        for role in ("core_admission_identity", "json_decode_identity", "json_canonical_identity"):
            changed = deepcopy(mcp)
            changed["native_json_selection"]["owner_binding"][role]["manifest_sha256"] = "0" * 64
            self.write(path, changed)
            with self.subTest(owner=role):
                self.assertFalse(ci.stage_outcomes(steps, path, objects_path, "a" * 40, "b" * 40)["runtime_mcp_qualified"])
        for field in ("native_json_selection",):
            changed = deepcopy(mcp); del changed[field]
            self.write(path, changed)
            self.assertFalse(ci.stage_outcomes(steps, path, objects_path, "a" * 40, "b" * 40)["runtime_mcp_qualified"])
        changed = deepcopy(mcp)
        changed["native_json_selection"]["private_json_owner_descriptor_sha256"] = "0" * 64
        self.write(path, changed)
        self.assertFalse(ci.stage_outcomes(steps, path, objects_path, "a" * 40, "b" * 40)["runtime_mcp_qualified"])
        self.write(path, mcp)
        altered = deepcopy(objects); altered["manifest"]["sha256"] = "0" * 64
        self.write(objects_path, altered)
        self.assertFalse(ci.stage_outcomes(steps, path, objects_path, "a" * 40, "b" * 40)["runtime_mcp_qualified"])


class JsonCoreWorkflowControls(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "GitHub Ubuntu shell")
    def test_parallel_runtime_build_and_worker_are_isolated_and_both_required(self):
        text = (ROOT / ".github/workflows/hia-current-module-core.yml").read_text()
        block = next(block for block in text.split("      - name: ")
                     if "        id: " + ci.RUNTIME_BUILD_STAGE + "\n" in block)
        script = dedent(block.split("        run: |\n", 1)[1])
        # Run the actual step with process probes. Each probe must observe
        # the other before it exits, even on a failed command or log sink.
        for failure in ("none", "cargo", "worker", "cargo-log", "worker-log", "stale", "missing", "changed"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as folder:
                root = Path(folder).resolve()
                workspace, runner = root / "runtime", root / "runner"
                source, logs = workspace / "hia-source", runner / "hia-current-module-core"
                binary = workspace / "target/debug/hepta-runtime"
                for directory in (source, logs, binary.parent, root / "bin"):
                    directory.mkdir(parents=True)
                if failure == "stale":
                    binary.write_bytes(b"stale")
                if failure in ("cargo-log", "worker-log"):
                    (logs / ("runtime-build.log" if failure == "cargo-log" else
                             "generation_core_json-worker.log")).mkdir()
                for name in ("cargo", "python"):
                    probe = root / "bin" / name
                    probe.write_text("""#!/usr/bin/env bash
set -euo pipefail
root=$(dirname "$(dirname "$0")")
role=$(basename "$0")
if [[ $role == cargo ]]; then
  test "$PWD" = "$root/runtime"
  test "$TMPDIR" = "$root/runner/hia-runtime-rust-tmp"
  test "$CARGO_BUILD_JOBS" = 2
  test -z "${M3_JSON_SHA256+x}${GITHUB_OUTPUT+x}"
  test "$*" = 'build --locked --all-features --bin hepta-runtime'
  other=python
else
  test "$PWD" = "$root/runtime/hia-source"
  test -z "${CARGO_BUILD_JOBS+x}${GITHUB_OUTPUT+x}${TMPDIR+x}${RUNNER_TEMP+x}"
  test "$1 $2" = '-I -B'
  test "$7" = "$(printf '%064d' 1)"
  test "$9" = "$root/runner/hia-current-module-core/generation_core_json-worker"
  other=cargo
fi
touch "$root/$role-started"
if [[ ! -f $root/stale ]]; then
  for i in {1..200}; do [[ -e $root/$other-started ]] && break; sleep .01; done
  test -e "$root/$other-started"
fi
if [[ $role == cargo && ! -f $root/missing ]]; then
  printf probe > target/debug/hepta-runtime
elif [[ $role == python && -f $root/changed ]]; then
  pin="$root/runner/hia-current-module-core/runtime-binary.sha256"
  for i in {1..200}; do [[ -s $pin ]] && break; sleep .01; done
  test -s "$pin"
  printf changed > ../target/debug/hepta-runtime
fi
touch "$root/$role-ended"
test ! -f "$root/$role"
""")
                    probe.chmod(0o755)
                (root / ("python" if failure == "worker" else failure)).touch()
                output = root / "output"
                env = {"PATH": str(root / "bin") + os.pathsep + os.environ["PATH"],
                       "GITHUB_WORKSPACE": str(workspace), "RUNNER_TEMP": str(runner),
                       "GITHUB_OUTPUT": str(output), "M3_JSON_SHA256": "0" * 63 + "1"}
                result = subprocess.run(["bash", "-e", "-c", script], env=env, cwd=source,
                                        text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode == 0, failure == "none", result.stderr)
                self.assertTrue((root / "python-ended").exists(), result.stderr)
                self.assertEqual((root / "cargo-ended").exists(), failure != "stale", result.stderr)
                status = (logs / "runtime-worker-status.txt").read_text()
                self.assertRegex(status, r"^cargo=\d+ worker=\d+\n$")
                self.assertEqual("cargo=0 " in status, failure in ("none", "worker", "worker-log", "changed"))
                self.assertEqual("worker=0" in status, failure not in ("worker", "worker-log"))
                if failure == "none":
                    self.assertEqual(output.read_text(), "runtime_binary_sha256=" + sha256(b"probe").hexdigest() + "\n")
                else:
                    self.assertFalse(output.exists())
                if failure == "stale":
                    self.assertEqual(binary.read_bytes(), b"stale")

    def test_fifth_workflow_uses_original_core_fresh_owners_and_own_mcp_outcome(self):
        text = (ROOT / ".github/workflows/hia-current-module-core.yml").read_text()
        blocks = {}
        for block in text.split("      - name: "):
            found = re.search(r"^        id: ([a-z_]+)$", block, re.MULTILINE)
            if found:
                blocks[found[1]] = block
        prefix = "generation_core_json_"
        suffixes = ("source_controls", "interrupt", "build", "manifest", "controls", "worker", "objects", "mcp")
        previous = "generation_core_worker"
        for suffix in suffixes:
            self.assertIn("!cancelled() && steps." + previous + ".outcome == 'success'", blocks[prefix + suffix])
            previous = prefix + suffix
        self.assertIn("timeout-minutes: 60", text)
        for suffix in ("interrupt", "build"):
            block = blocks[prefix + suffix]
            self.assertIn("python -I -S -B " + ci.BUILDER, block)
            self.assertIn("--core-manifest-sha256", block)
            self.assertIn("/generation_core-build/installation-files/module-generation-core-manifest.json", block)
            self.assertIn("steps.generation_core_manifest.outputs.manifest_sha256", block)
            self.assertNotIn("/module-build/", block)
        self.assertIn('--observed-exit-code "${statuses[0]}"', blocks[prefix + "interrupt"])
        self.assertIn("--interrupt-after-native", blocks[prefix + "interrupt"])
        self.assertNotIn("--interrupt-after-native", blocks[prefix + "build"])
        self.assertIn("--core-manifest-selection", blocks[prefix + "manifest"])
        self.assertIn("--interruption-selection", blocks[prefix + "manifest"])
        self.assertIn("python -I -S -B experiments/hia_compiler_modules_v9_generations/run_json_core_controls.py", blocks[prefix + "controls"])
        self.assertIn("python -I -B experiments/hia_compiler_modules_v9_generations/run_json_core_worker_qualification.py", blocks[prefix + "worker"])
        self.assertNotIn("-I -S", blocks[prefix + "worker"])
        self.assertIn("--manifest-selection", blocks[prefix + "objects"])
        mcp = blocks[prefix + "mcp"]
        self.assertIn("--worker-profile " + ci.WORKER_PROFILE, mcp)
        self.assertIn("experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py", mcp)
        for subject in ("word", "complete"):
            for field in ("sha256", "bytes"):
                self.assertIn("steps." + prefix + "objects.outputs." + subject + "_object_" + field, mcp)
        outcome = next(block for block in text.split("      - name: ")
                       if block.startswith("Preserve the fifth outcome "))
        self.assertIn("if: always()", outcome)
        self.assertIn("scripts/hia_current_module_json_ci.py outcomes", outcome)
        self.assertIn("--object-selection", outcome)
        self.assertIn("--mcp-report", outcome)
        self.assertIn("/generation_core_json-mcp/report.json", outcome)
        self.assertNotIn("/generation_core-mcp/report.json", outcome)


if __name__ == "__main__":
    unittest.main()

