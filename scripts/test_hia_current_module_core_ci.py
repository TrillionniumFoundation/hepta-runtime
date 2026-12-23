#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Selection/summary boundary controls, never simulated native or MCP success."""
from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "scripts/hia_current_module_core_ci.py"
spec = importlib.util.spec_from_file_location("current_module_core_ci_controls", SOURCE)
ci = importlib.util.module_from_spec(spec)
exec(compile(SOURCE.read_bytes(), str(SOURCE), "exec"), ci.__dict__)


class SelectionControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-module-ci-controls-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def write(self, name, value):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if isinstance(value, bytes) else json.dumps(value).encode())
        return path

    def test_source_pair_requires_a_complete_commit(self):
        pair = self.write("pair.json", {"hepta_source_sha": "a" * 40})
        self.assertEqual(ci.select_source(pair)["hepta_source_sha"], "a" * 40)
        for value in ("main", "a" * 39, "A" * 40, None):
            self.write("pair.json", {"hepta_source_sha": value})
            with self.subTest(value=value), self.assertRaises(ValueError):
                ci.select_source(pair)

    def test_duplicate_pin_and_symlink_are_rejected(self):
        pair = self.write("pair.json", b'{"hepta_source_sha":"main","hepta_source_sha":"other"}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            ci.select_source(pair)
        link = self.root / "link"
        link.symlink_to(pair)
        with self.assertRaisesRegex(ValueError, "ordinary"):
            ci.snapshot(link)

    def test_manifest_requires_original_build_status_scope_and_bytes(self):
        manifest = self.write("manifest.json", {"profile": ci.BUILD_STATUSES["core"][1],
                                                "qualification": "development"})
        value = {"status": ci.BUILD_STATUSES["core"][0], "source_unchanged": True,
                 "result": {"manifest_sha256": sha256(manifest.read_bytes()).hexdigest()}}
        report = self.write("build.json", value)
        ci.select_manifest("core", manifest, report)
        for key, changed in (("status", "FAIL"), ("source_unchanged", False),
                             ("result", {"manifest_sha256": "0" * 64})):
            self.write("build.json", {**value, key: changed})
            with self.subTest(key=key), self.assertRaises(ValueError):
                ci.select_manifest("core", manifest, report)

    def test_module_manifest_binds_the_original_embedded_build_report(self):
        # The actual module builder has no report.result. Its manifest pins
        # the complete original report as build-observations.json instead.
        value = {"status": ci.BUILD_STATUSES["module"][0], "source_unchanged": True}
        report = self.write("module-build.json", value)
        raw = report.read_bytes()
        manifest = self.write("module-manifest.json", {
            "profile": ci.BUILD_STATUSES["module"][1], "qualification": "development",
            "files": {"build-observations.json": {"sha256": sha256(raw).hexdigest(), "bytes": len(raw)}}})
        selected = ci.select_manifest("module", manifest, report)
        self.assertEqual(selected["build_report"]["sha256"], sha256(raw).hexdigest())
        self.write("module-build.json", {**value, "other_build": True})
        with self.assertRaisesRegex(ValueError, "original completed build report"):
            ci.select_manifest("module", manifest, report)

    def objects(self, kind):
        # File/receipt fixtures test byte binding only; no ELF or native result.
        manifest = self.write(kind + "/manifest.json", {
            "profile": ci.BUILD_STATUSES[kind][1], "qualification": "development"})
        pin = sha256(manifest.read_bytes()).hexdigest()
        schema, status = ci.WORKER_REPORTS[kind]
        value = {"schema": schema, "status": status, "manifest_sha256": pin,
            "checks": {"fixture": True}, "scope": {"object_only": True,
                "generated_object_invocations": 0, "rust_mcp_exercised": False}}
        if kind in ("generation", "generation_core"):
            value["complete_compiler"] = {"native_target_executions": 0, "compiler_entry_f0_exported": False}
        root = self.root / kind / "worker"
        self.write(root / "report.json", value)
        installation = "native_core_installation" if kind in ("core", "generation_core") else "module_installation"
        for filename, receipt in (("candidate.o", "build-receipt.json"),
                                  ("complete-compiler.o", "complete-compiler-build.json")):
            raw = ("byte-boundary fixture " + filename).encode()
            self.write(root / filename, raw)
            object_pin = sha256(raw).hexdigest()
            self.write(root / receipt, {"output_kind": "object", "native_artifact": {"sha256": object_pin},
                "native_build": {"producer_receipt": {"artifact_sha256": object_pin, "artifact_bytes": len(raw),
                    installation: {"manifest_sha256": pin, "profile": ci.BUILD_STATUSES[kind][1]}}}})
        return manifest, root, value

    def test_each_profile_derives_pins_from_both_actual_files(self):
        for kind in ci.PROFILES:
            manifest, root, _ = self.objects(kind)
            selected = ci.select_objects(kind, manifest, root)
            with self.subTest(kind=kind):
                self.assertEqual(selected["selected_profile"], ci.PROFILES[kind])
                self.assertEqual(selected["kind"], kind)
                for name, file in (("word", "candidate.o"), ("complete", "complete-compiler.o")):
                    raw = (root / file).read_bytes()
                    self.assertEqual(selected["objects"][name]["sha256"], sha256(raw).hexdigest())
                    self.assertEqual(selected["objects"][name]["bytes"], len(raw))
                self.assertTrue(selected["object_pins_are_not_mcp_qualification"])

    def test_failed_or_incomplete_local_worker_cannot_supply_mcp_pins(self):
        for kind in ci.PROFILES:
            manifest, root, value = self.objects(kind)
            for field, changed in (("status", "FAIL"), ("schema", "other-profile"), ("checks", {}),
                                   ("checks", {"fixture": False}), ("manifest_sha256", "0" * 64), ("scope", {})):
                self.write(root / "report.json", {**value, field: changed})
                with self.subTest(kind=kind, field=field), self.assertRaises(ValueError):
                    ci.select_objects(kind, manifest, root)

    def test_profiles_cannot_substitute_each_others_worker_or_installation(self):
        for kind, other in ((kind, other) for kind in ci.PROFILES for other in ci.PROFILES if kind != other):
            manifest, root, value = self.objects(kind)
            with self.subTest(kind=kind, substituted="installation"), self.assertRaises(ValueError):
                ci.select_objects(other, manifest, root)
            schema, status = ci.WORKER_REPORTS[other]
            self.write(root / "report.json", {**value, "schema": schema, "status": status})
            with self.subTest(kind=kind, substituted="worker"), self.assertRaises(ValueError):
                ci.select_objects(kind, manifest, root)

    def test_each_original_producer_receipt_binds_its_selected_manifest(self):
        for kind in ci.PROFILES:
            for filename in ("build-receipt.json", "complete-compiler-build.json"):
                manifest, root, _ = self.objects(kind)
                receipt = json.loads((root / filename).read_bytes())
                installation = "native_core_installation" if kind in ("core", "generation_core") else "module_installation"
                receipt["native_build"]["producer_receipt"][installation]["manifest_sha256"] = "0" * 64
                self.write(root / filename, receipt)
                with self.subTest(kind=kind, file=filename), self.assertRaisesRegex(ValueError, "producer receipt"):
                    ci.select_objects(kind, manifest, root)

    def test_changed_or_missing_object_does_not_inherit_a_previous_receipt(self):
        for kind in ci.PROFILES:
            manifest, root, _ = self.objects(kind)
            (root / "complete-compiler.o").write_bytes(b"changed")
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "original producer receipt"):
                ci.select_objects(kind, manifest, root)
            (root / "candidate.o").unlink()
            with self.subTest(kind=kind), self.assertRaises(OSError):
                ci.select_objects(kind, manifest, root)

    @staticmethod
    def owner(returncode, seconds):
        return {"schema": "hepta.hia.selfhost-process-owner.v1", "returncode": returncode,
            "qualification_started": True, "timed_out": False, "exit_observed_before_deadline": True,
            "qualification_seconds": seconds, "cleanup_seconds": 3,
            "cleanup": {"observed_echild": True, "complete": True, "errors": [], "remaining_direct_children": []}}

    def generation_records(self):
        # These are record-consumer fixtures, never claims of native execution.
        source = self.root / "hepta"
        source.mkdir(exist_ok=True)
        baseline = {"root": str(source), "head": "b" * 40, "tree": "c" * 40, "status": ""}
        m0_report = self.write("m0/report.json", {"status": ci.BUILD_STATUSES["module"][0], "source_unchanged": True})
        m0_raw = m0_report.read_bytes()
        manifest = self.write("m0/installation-files/module-manifest.json", {
            "profile": ci.BUILD_STATUSES["module"][1], "qualification": "development",
            "files": {"build-observations.json": {"bytes": len(m0_raw), "sha256": sha256(m0_raw).hexdigest()}}})
        pin = sha256(manifest.read_bytes()).hexdigest()
        self.write("m0/installation-result.json", {"status": "CURRENT_V9_MODULE_WORKER_INSTALLATION_PUBLISHED",
            "native_calls": 38, "manifest_sha256": pin})
        common = {"schema": "hepta.audit.installed-v9-generations.v2",
                  "profile": "hia.experimental-installed-v9-generations.v2"}
        inputs = self.write("generations/inputs.json", {**common, "baseline": baseline,
            "implementation": {"checkout": baseline}, "module_manifest": str(manifest),
            "module_manifest_sha256": pin, "m0_selection": {"manifest_sha256": pin}})
        report = self.write("generations/report.json", {**common, "status": "PASS", "baseline": baseline,
            "inputs_sha256": sha256(inputs.read_bytes()).hexdigest(), "completed_native_calls": 175,
            "completed_transitions": 3, "all_published_products_reconciled_after_ECHILD": True,
            "stages": [{"stage": name, "native_calls": calls, "native_calls_reconciled": True,
                "admission_sha256": sha256(name.encode()).hexdigest(),
                "status": "INTERRUPTION_OBSERVED_NOT_ADMITTED" if name == "m0-interruption" else "ADMITTED"}
                for name, calls in ci.GENERATION_PLAN],
            "budgets": {"controller_wall_seconds": 180, "stage_wall_seconds": 20, "stage_cpu_seconds": 10,
                        "address_space_bytes": 256 << 20, "stack_bytes": 8 << 20, "cleanup_seconds": 3}})
        self.write("generations/result.json", {**common, "status": "EXPERIMENT_COMPLETED",
            "completed_native_calls": 175, "completed_transitions": 3,
            "report_sha256": sha256(report.read_bytes()).hexdigest(), "owner": self.owner(0, 180)})
        args = (self.root / "generations", manifest, source, "b" * 40, "c" * 40)
        selection = self.write("generation-selection.json", ci.select_generations(*args))
        return args, selection

    def installation_records(self, selection_path, interrupted):
        selected = json.loads(selection_path.read_bytes())
        root = self.root / ("interrupted" if interrupted else "recovered")
        source_raw = b"record-consumer source closure fixture"
        self.write(root / "source-before.json", source_raw)
        self.write(root / "source-after.json", source_raw)
        request = self.write(root / "native/request.json", {
            "schema": "hepta.audit.current-v9-generation-installation-request.v1",
            "root": selected["baseline"]["root"], "head": selected["baseline"]["head"],
            "generation_root": selected["generation_root"],
            "generation_inputs_sha256": selected["inputs"]["sha256"],
            "generation_result_sha256": selected["result"]["sha256"],
            "module_manifest": selected["module_manifest"]["path"],
            "module_manifest_sha256": selected["module_manifest"]["sha256"],
            "m3_admission_sha256": selected["m3_admission_sha256"],
            "source_map_sha256": sha256(source_raw).hexdigest(), "controlled_interrupt": interrupted})
        native = self.write(root / "native" / ("interrupted-installation.json" if interrupted else "native-result.json"), {
            "schema": "hepta.audit.current-v9-generation-installation-native.v1", "stage": "generation-installation",
            "source_unchanged": True, "request_sha256": sha256(request.read_bytes()).hexdigest(),
            "completed_native_calls": 16, "observations": [{"record_fixture": True}] * 16})
        result = {"schema": "hepta.audit.current-v9-generation-installation-build.v1",
            "head": selected["baseline"]["head"], "controlled_interrupt_requested": interrupted,
            "installation_native_calls_reconciled": 16, "original_generation_native_calls_reconciled": 175,
            "original_guarded_storage_reconciled_after_ECHILD": True, "worker_complete_compiler_object_executions": 0,
            "owner": self.owner(-15 if interrupted else 0, 20), "manifest_published": not interrupted}
        if interrupted:
            result.update(status="HOLD", reason="CONTROLLED_INTERRUPTION_OBSERVED_NOT_ADMITTED")
        else:
            files = {name: {key: selected[field][key] for key in ("sha256", "bytes")}
                     for name, field in (("generation.inputs.json", "inputs"),
                                         ("generation.result.json", "result"), ("generation.report.json", "report"))}
            for name, path in (("installation-request.json", request), ("installation-native.json", native),
                               ("source-map.json", root / "source-after.json")):
                raw = path.read_bytes()
                files[name] = {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
            manifest = self.write(root / "installation-files/module-generation-manifest.json", {
                "schema": "hepta.audit.current-v9-generation-worker-installation.v1",
                "profile": ci.BUILD_STATUSES["generation"][1], "qualification": "development", "files": files,
                "generation_root": selected["generation_root"],
                "baseline_module_manifest": selected["module_manifest"]["path"],
                "baseline_module_manifest_sha256": selected["module_manifest"]["sha256"],
                "generation_inputs_sha256": selected["inputs"]["sha256"],
                "generation_result_sha256": selected["result"]["sha256"],
                "scope": {"default_selected": False, "execution_authority": False, "release_qualified": False,
                    "original_generation_records_rewritten": False, "object_only_runtime": True,
                    "generation": 3, "fixed_transitions": 3, "generation_native_calls": 175,
                    "installation_native_calls": 16, "worker_complete_compiler_object_executions": 0}})
            result.update(status=ci.BUILD_STATUSES["generation"][0], manifest=str(manifest),
                          manifest_sha256=sha256(manifest.read_bytes()).hexdigest())
        self.write(root / "installation-result.json", result)
        return root

    def m3_for_core(self):
        # These files exercise record/custody consumers only, with no native execution.
        _, selection = self.generation_records()
        interrupted = self.installation_records(selection, True)
        interruption = self.write("m3-interruption-selection.json",
            ci.select_generation_interruption(interrupted, selection, 1))
        recovered = self.installation_records(selection, False)
        path = recovered / "installation-files/module-generation-manifest.json"
        manifest = json.loads(path.read_bytes())
        for name in ("compiled.elf", "compiled.linked", "compiled.abi", *(f"module-{i:03d}.o" for i in range(4))):
            product = self.write("generations/m3-modules/" + name, ("record fixture: actual M3 " + name).encode())
            manifest["files"]["generation.m3-modules." + name] = {
                "bytes": product.stat().st_size, "sha256": sha256(product.read_bytes()).hexdigest()}
        self.write(path, manifest)
        result_path = recovered / "installation-result.json"
        result = json.loads(result_path.read_bytes())
        result["manifest_sha256"] = sha256(path.read_bytes()).hexdigest()
        self.write(result_path, result)
        return self.write("m3-manifest-selection.json",
            ci.select_generation_manifest(path, result_path, selection, interruption))

    def core_records(self, selection, interrupted):
        selected, _, _manifest, lineage, generation = ci.generation_manifest_selection_from_file(selection)
        root = self.root / ("core-interrupted" if interrupted else "core-recovered")
        scope = {"default_selected": False, "release_qualified": False, "execution_authority": False,
            "original_generation_records_rewritten": False, "retained_observation_restores_physical_custody": False,
            "full_cold_qualification_inherited": False, "output_kinds": ["object"], "codegen_kinds": ["canonical"],
            "native_core_helpers": 1, "baseline_m0_native_build_calls": 38, "generation_native_calls": 175,
            "generation_installation_native_calls": 16, "core_native_compile_calls": 1,
            "core_native_compile_wall_seconds": 20, "core_native_compile_cpu_seconds": 10,
            "core_native_compile_address_bytes": 256 << 20, "core_native_compile_stack_bytes": 8 << 20,
            "cleanup_seconds": 3, "worker_complete_compiler_object_executions": 0}
        source_raw = b"independent Core source closure record fixture"
        self.write(root / "source-before.json", source_raw)
        self.write(root / "source-after.json", source_raw)
        module_pin = ci.original_pin(selected["manifest"]["path"])
        candidates = {p.name: ci.original_pin(p) for p in sorted((self.root / "generations/m3-modules").iterdir())}
        core_source = self.root / "hepta/core-source-fixture.bin"
        if not core_source.exists():
            self.write(core_source, b"complete Core source record fixture")
        core_source_pin = ci.original_pin(core_source)
        request_value = {"schema": "hepta.audit.current-v9-generation-native-core-request.v1",
            "root": lineage["baseline"]["root"], "checkout": lineage["baseline"],
            "source_map_sha256": sha256(source_raw).hexdigest(), "module_manifest": selected["manifest"]["path"],
            "module_manifest_pin": module_pin, "generation": generation, "m3_candidate_pins": candidates,
            "core_source_pin": core_source_pin, "controlled_interrupt": interrupted}
        request = self.write(root / "native/request.json", request_value)
        native = self.write(root / "native" / ("interrupted-core.json" if interrupted else "native-result.json"), {
            "schema": "hepta.audit.current-v9-generation-native-core-native.v1", "stage": "m3-core-admission-compile",
            "source_unchanged": True, "request_sha256": sha256(request.read_bytes()).hexdigest(),
            "completed_native_calls": 1, "observations": [{"record_fixture": True}], "module_manifest_pin": module_pin,
            "generation": generation, "m3_candidate_pins": candidates, "core_source_pin": core_source_pin,
            "compiler_image_sha256": candidates["compiled.elf"]["sha256"],
            "compiler_payload_sha256": candidates["compiled.linked"]["sha256"]})
        source_root = Path(lineage["baseline"]["root"])
        implementation = source_root / "tools/hia_selfhost_process_owner.py"
        if not implementation.exists():
            self.write(implementation, b"# inert original process-owner source fixture\n")
        implementation_pin = sha256(implementation.read_bytes()).hexdigest()
        process = self.write(root / "native/owner.json.request.json", {
            "schema": "hepta.hia.selfhost-process-owner.v1", "cwd": str(root / "native"),
            "command": ["/inert-fixture/python", "-I", "-S", "-B",
                str(source_root / "experiments/hia_compiler_modules_v9_generations/build_core_profile.py"),
                "--output", str(root / "native"), "--child", "--request-sha256", sha256(request.read_bytes()).hexdigest()],
            "qualification_seconds": 20, "cleanup_seconds": 3, "parent_pid": 123,
            "started_ns": 10, "deadline_ns": 20_000_000_010, "implementation_sha256": implementation_pin,
            "stdout_path": str(root / "native/child.stdout.raw"), "stderr_path": str(root / "native/child.stderr.raw"),
            "receipt_path": str(root / "native/owner.json"), "env": {"PATH": "/usr/bin:/bin",
                "LANG": "C", "LC_ALL": "C", "TZ": "UTC", "PYTHONDONTWRITEBYTECODE": "1"}})
        owner = self.owner(-15 if interrupted else 0, 20)
        owner.update(status="QUALIFICATION_FAILED" if interrupted else "OWNED_PROCESS_COMPLETED",
                     event_overflow=False, interrupted_signals=[], subreaper_enabled=True, parent_pid=123,
                     implementation_sha256=implementation_pin, request_sha256=sha256(process.read_bytes()).hexdigest())
        owner["cleanup"]["leader_reaped"] = True
        owner_path = self.write(root / "native/owner.json", owner)
        owner = {**owner, "receipt_sha256": sha256(owner_path.read_bytes()).hexdigest(),
                 "supervisor_returncode": 1 if interrupted else 0}
        self.write(root / "native/core-admission.input.bin", core_source.read_bytes())
        self.write(root / "native/core-admission.image.bin", b"actual M3-produced Core image record fixture")
        aliases = {"core-request.json": "request.json", "core-native.json": native.name,
            "core-owner.json": "owner.json", "core-process-request.json": "owner.json.request.json",
            "core-admission.input.bin": "core-admission.input.bin", "core-admission.image.bin": "core-admission.image.bin"}
        for role in ("output", "workspace"):
            name = "owned-cfg-m3-compile-core-admission-" + role + ".bin"
            self.write(root / "native" / name, ("guarded storage record fixture: " + role).encode())
            aliases[name] = name
        proof = {"schema": "hepta.audit.current-v9-generation-native-core-build.v1",
            "status": "CONTROLLED_INTERRUPTION_OBSERVED_NOT_ADMITTED" if interrupted else "CURRENT_M3_NATIVE_CORE_BUILD_PASS",
            "checkout": lineage["baseline"], "scope": scope, "source_map_sha256": sha256(source_raw).hexdigest(),
            "module_manifest_pin": module_pin, "generation": generation,
            "request_sha256": sha256(request.read_bytes()).hexdigest(), "native_sha256": sha256(native.read_bytes()).hexdigest(),
            "owner": owner, "source_unchanged": True, "original_guarded_storage_reconciled_after_ECHILD": True,
            "physical_custody_restored_by_publication": False, "original_generation_native_calls_reconciled": 175,
            "original_installation_native_calls_reconciled": 16, "core_native_calls_reconciled": 1,
            "native_artifact_pins": {name: ci.original_pin(root / "native" / original) for name, original in aliases.items()}}
        proof_path = self.write(root / "core-build.json", proof)
        result = {"schema": proof["schema"], "head": lineage["baseline"]["head"], "controlled_interrupt_requested": interrupted,
            "actual_m3_core_compiler_executed": True, "original_guarded_storage_reconciled_after_ECHILD": True,
            "full_cold_qualification_inherited": False, "original_generation_native_calls_reconciled": 175,
            "original_installation_native_calls_reconciled": 16, "core_native_calls_reconciled": 1,
            "worker_complete_compiler_object_executions": 0, "owner": owner, "manifest_published": not interrupted}
        if interrupted:
            result.update(status="HOLD", reason="CONTROLLED_INTERRUPTION_OBSERVED_NOT_ADMITTED")
        else:
            published = root / "installation-files"
            for name, original in aliases.items():
                self.write(published / name, (root / "native" / original).read_bytes())
            self.write(published / "core-source-map.json", source_raw)
            self.write(published / "core-build.json", proof_path.read_bytes())
            core = self.write(published / "core-admission.manifest.json", {
                "schema": "hepta.hia.core-admission-native.v1", "source_sha256": core_source_pin["sha256"],
                "image_path": "core-admission.image.bin", "image_sha256": sha256((published / "core-admission.image.bin").read_bytes()).hexdigest(),
                "compiler_sha256": candidates["compiled.elf"]["sha256"]})
            self.write(published / "core-helpers.json", {"schema": "hepta.hia.native-helpers.v1",
                "target": "linux-x86_64-lp64", "abi": "hia-byte-six-argument-v1",
                "helpers": [{"selector": "HEPTA_HIA_CORE_ADMISSION_MANIFEST", "manifest_path": "core-admission.manifest.json",
                             "manifest_sha256": sha256(core.read_bytes()).hexdigest()}]})
            members = {p.name: {"bytes": p.stat().st_size, "sha256": sha256(p.read_bytes()).hexdigest()} for p in published.iterdir()}
            manifest = self.write(published / "module-generation-core-manifest.json", {
                "schema": "hepta.audit.current-v9-generation-native-core-installation.v1",
                "profile": ci.BUILD_STATUSES["generation_core"][1], "qualification": "development", "scope": scope,
                "checkout": lineage["baseline"], "source_map_sha256": sha256(source_raw).hexdigest(),
                "module_manifest": selected["manifest"]["path"], "module_manifest_pin": module_pin, "files": members})
            result.update(status=ci.BUILD_STATUSES["generation_core"][0], manifest=str(manifest),
                          manifest_sha256=sha256(manifest.read_bytes()).hexdigest())
        self.write(root / "installation-result.json", result)
        return root

    def core_chain(self):
        selected = self.m3_for_core()
        interrupted = self.core_records(selected, True)
        interruption = self.write("core-interruption-selection.json",
            ci.select_generation_core_interruption(interrupted, selected, 1))
        recovered = self.core_records(selected, False)
        return selected, interruption, recovered

    def test_generation_requires_fresh_m0_publication_and_exact_source(self):
        args, _ = self.generation_records()
        publication = self.root / "m0/installation-result.json"
        original = json.loads(publication.read_bytes())
        for key, value in (("native_calls", 0), ("native_calls", True), ("status", "HOLD"), ("manifest_sha256", "0" * 64)):
            self.write(publication, {**original, key: value})
            with self.subTest(field=key, value=value), self.assertRaises(ValueError):
                ci.select_generations(*args)
        self.write(publication, original)
        for index, value in ((2, self.root), (3, "a" * 40), (4, "d" * 40)):
            changed = list(args)
            changed[index] = value
            with self.subTest(argument=index), self.assertRaises(ValueError):
                ci.select_generations(*changed)

    def test_generation_requires_each_original_admission_and_bound_report(self):
        args, _ = self.generation_records()
        path = args[0] / "report.json"
        original = json.loads(path.read_bytes())
        result_path = args[0] / "result.json"
        original_result = json.loads(result_path.read_bytes())
        for change in ("missing_stage", "wrong_count", "unreconciled", "wrong_order", "changed_budget", "stale_input"):
            value = deepcopy(original)
            if change == "missing_stage": value["stages"].pop()
            if change == "wrong_count": value["stages"][15]["native_calls"] = 0
            if change == "unreconciled": value["stages"][15]["native_calls_reconciled"] = False
            if change == "wrong_order": value["stages"][1], value["stages"][2] = value["stages"][2], value["stages"][1]
            if change == "changed_budget": value["budgets"]["controller_wall_seconds"] = 360
            if change == "stale_input": value["inputs_sha256"] = "0" * 64
            self.write(path, value)
            self.write(result_path, {**original_result, "report_sha256": sha256(path.read_bytes()).hexdigest()})
            with self.subTest(change=change), self.assertRaises(ValueError):
                ci.select_generations(*args)
        self.write(path, original)
        self.write(result_path, {**original_result, "report_sha256": "0" * 64})
        with self.assertRaises(ValueError):
            ci.select_generations(*args)

    def test_interruption_exit_one_does_not_accept_zero_calls_or_failed_cleanup(self):
        _, selection = self.generation_records()
        root = self.installation_records(selection, True)
        selected = ci.select_generation_interruption(root, selection, 1)
        self.assertEqual(selected["status"], "PASS_EXPECTED_REFUSAL")
        self.assertFalse(selected["mcp_qualification_inherited"])
        with self.assertRaises(ValueError):
            ci.select_generation_interruption(root, selection, 0)
        path = root / "installation-result.json"
        original = json.loads(path.read_bytes())
        for change in ("zero_calls", "ordinary_failure", "missing_echild", "timeout", "published"):
            value = deepcopy(original)
            if change == "zero_calls": value["installation_native_calls_reconciled"] = 0
            if change == "ordinary_failure": value["owner"]["returncode"] = 1
            if change == "missing_echild": value["owner"]["cleanup"]["observed_echild"] = False
            if change == "timeout": value["owner"]["timed_out"] = True
            if change == "published": value["manifest_published"] = True
            self.write(path, value)
            with self.subTest(change=change), self.assertRaises(ValueError):
                ci.select_generation_interruption(root, selection, 1)
        self.write(path, original)
        (root / "installation-files").mkdir()
        with self.assertRaises(ValueError):
            ci.select_generation_interruption(root, selection, 1)

    def test_interrupted_native_record_must_bind_the_actual_generation_request(self):
        _, selection = self.generation_records()
        root = self.installation_records(selection, True)
        request_path = root / "native/request.json"
        request = json.loads(request_path.read_bytes())
        request["generation_result_sha256"] = "0" * 64
        self.write(request_path, request)
        native_path = root / "native/interrupted-installation.json"
        native = json.loads(native_path.read_bytes())
        native["request_sha256"] = sha256(request_path.read_bytes()).hexdigest()
        self.write(native_path, native)
        with self.assertRaisesRegex(ValueError, "exact generation"):
            ci.select_generation_interruption(root, selection, 1)

    def test_m3_recovery_requires_distinct_complete_interruption_and_exact_manifest(self):
        _, selection = self.generation_records()
        interrupted = self.installation_records(selection, True)
        interrupted_selection = self.write("interruption-selection.json",
            ci.select_generation_interruption(interrupted, selection, 1))
        recovered = self.installation_records(selection, False)
        manifest = recovered / "installation-files/module-generation-manifest.json"
        report = recovered / "installation-result.json"
        kwargs = {"generation_selection": selection, "interruption_selection": interrupted_selection}
        selected = ci.select_manifest("generation", manifest, report, **kwargs)
        self.assertEqual(selected["manifest"]["sha256"], sha256(manifest.read_bytes()).hexdigest())
        self.assertFalse(selected["mcp_qualification_inherited"])
        with self.assertRaises(ValueError):
            ci.select_manifest("generation", manifest, report)
        with self.assertRaises(ValueError):
            ci.select_manifest("generation", manifest, interrupted / "installation-result.json", **kwargs)
        original = json.loads(manifest.read_bytes())
        original_report = json.loads(report.read_bytes())
        for change in ("m0_profile", "other_lineage", "wrong_record_pin", "execution_permission"):
            value = deepcopy(original)
            if change == "m0_profile": value["profile"] = ci.BUILD_STATUSES["module"][1]
            if change == "other_lineage": value["generation_result_sha256"] = "0" * 64
            if change == "wrong_record_pin": value["files"]["installation-native.json"]["sha256"] = "0" * 64
            if change == "execution_permission": value["scope"]["execution_authority"] = True
            self.write(manifest, value)
            self.write(report, {**original_report, "manifest_sha256": sha256(manifest.read_bytes()).hexdigest()})
            with self.subTest(change=change), self.assertRaises(ValueError):
                ci.select_manifest("generation", manifest, report, **kwargs)

    def test_selected_generation_files_are_rechecked_before_installation_consumption(self):
        args, selection = self.generation_records()
        root = self.installation_records(selection, True)
        value = json.loads((args[0] / "inputs.json").read_bytes())
        value["other_run"] = True
        self.write(args[0] / "inputs.json", value)
        with self.assertRaises(ValueError):
            ci.select_generation_interruption(root, selection, 1)

    def test_m3_object_pins_cannot_grant_f0_execution_or_use_an_m0_identity(self):
        manifest, root, value = self.objects("generation")
        for changed in ({"native_target_executions": 1, "compiler_entry_f0_exported": False},
                        {"native_target_executions": 0, "compiler_entry_f0_exported": True}):
            self.write(root / "report.json", {**value, "complete_compiler": changed})
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                ci.select_objects("generation", manifest, root)
        self.write(root / "report.json", value)
        path = root / "complete-compiler-build.json"
        receipt = json.loads(path.read_bytes())
        receipt["native_build"]["producer_receipt"]["module_installation"]["profile"] = ci.BUILD_STATUSES["module"][1]
        self.write(path, receipt)
        with self.assertRaisesRegex(ValueError, "generational producer"):
            ci.select_objects("generation", manifest, root)

    def test_core_interruption_requires_one_actual_call_and_original_cleanup(self):
        selection = self.m3_for_core()
        root = self.core_records(selection, True)
        accepted = ci.select_generation_core_interruption(root, selection, 1)
        self.assertEqual(accepted["kind"], "generation_core")
        self.assertFalse(accepted["mcp_qualification_inherited"])
        path = root / "installation-result.json"
        original = json.loads(path.read_bytes())
        for key, value in (("core_native_calls_reconciled", 0), ("core_native_calls_reconciled", True),
                ("original_installation_native_calls_reconciled", 0), ("original_generation_native_calls_reconciled", 174),
                ("actual_m3_core_compiler_executed", False), ("manifest_published", True),
                ("full_cold_qualification_inherited", True), ("worker_complete_compiler_object_executions", 1)):
            self.write(path, {**original, key: value})
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                ci.select_generation_core_interruption(root, selection, 1)
        changed = deepcopy(original)
        changed["owner"]["cleanup"]["observed_echild"] = False
        self.write(path, changed)
        with self.assertRaises(ValueError):
            ci.select_generation_core_interruption(root, selection, 1)
        self.write(path, original)
        for exit_code in (0, 2, True):
            with self.subTest(exit_code=exit_code), self.assertRaises(ValueError):
                ci.select_generation_core_interruption(root, selection, exit_code)
        (root / "installation-files").mkdir()
        with self.assertRaisesRegex(ValueError, "every publication"):
            ci.select_generation_core_interruption(root, selection, 1)

    def test_core_owner_result_must_bind_original_receipt_and_exact_supervisor_status(self):
        selection = self.m3_for_core()
        root = self.core_records(selection, True)
        path = root / "installation-result.json"
        original = json.loads(path.read_bytes())
        for field, value in (("receipt_sha256", "0" * 64), ("supervisor_returncode", 0),
                             ("supervisor_returncode", True), ("unissued_owner_field", "unknown")):
            changed = deepcopy(original)
            changed["owner"][field] = value
            self.write(path, changed)
            with self.subTest(field=field, value=value), self.assertRaisesRegex(ValueError, "original Core owner result"):
                ci.select_generation_core_interruption(root, selection, 1)

    def test_core_consumer_requires_original_m3_custody_even_for_identical_bytes(self):
        selection = self.m3_for_core()
        root = self.core_records(selection, True)
        ci.select_generation_core_interruption(root, selection, 1)
        m3 = Path(json.loads(selection.read_bytes())["manifest"]["path"])
        raw = m3.read_bytes()
        m3.unlink()
        self.write(m3, raw)
        with self.assertRaisesRegex(ValueError, "nine-field custody"):
            ci.select_generation_core_interruption(root, selection, 1)

    def test_core_request_does_not_coerce_boolean_custody_fields(self):
        selection = self.m3_for_core()
        root = self.core_records(selection, True)
        path = root / "native/request.json"
        value = json.loads(path.read_bytes())
        # nlink is always integer one; true must not compare equal to it.
        value["module_manifest_pin"]["identity"][5] = True
        self.write(path, value)
        with self.assertRaisesRegex(ValueError, "nine-field custody"):
            ci.select_generation_core_interruption(root, selection, 1)

    def test_core_compiler_identity_cannot_substitute_a_cold_or_other_image(self):
        selection = self.m3_for_core()
        root = self.core_records(selection, True)
        path = root / "native/interrupted-core.json"
        original = json.loads(path.read_bytes())
        for key, value in (("compiler_image_sha256", "0" * 64), ("compiler_payload_sha256", "1" * 64),
                           ("completed_native_calls", True), ("completed_native_calls", 0)):
            self.write(path, {**original, key: value})
            with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, "actual Core call"):
                ci.select_generation_core_interruption(root, selection, 1)

    def test_core_recovery_requires_its_fresh_bound_publication_and_paired_helper(self):
        selection, interruption, root = self.core_chain()
        manifest = root / "installation-files/module-generation-core-manifest.json"
        report = root / "installation-result.json"
        result = ci.select_manifest("generation_core", manifest, report,
            generation_manifest_selection=selection, interruption_selection=interruption)
        self.assertEqual(result["kind"], "generation_core")
        self.assertFalse(result["mcp_qualification_inherited"])
        self.assertEqual(result["native_helpers"]["sha256"], sha256((manifest.parent / "core-helpers.json").read_bytes()).hexdigest())
        with self.assertRaises(ValueError):
            ci.select_manifest("generation_core", manifest, report)
        changed = json.loads(report.read_bytes())
        changed["manifest_sha256"] = "0" * 64
        self.write(report, changed)
        with self.assertRaisesRegex(ValueError, "fresh exact M3"):
            ci.select_generation_core_manifest(manifest, report, selection, interruption)

    def test_core_scope_and_published_native_bytes_are_not_optional(self):
        selection, interruption, root = self.core_chain()
        manifest = root / "installation-files/module-generation-core-manifest.json"
        report = root / "installation-result.json"
        original = json.loads((root / "core-build.json").read_bytes())
        for key, value in (("execution_authority", True), ("native_core_helpers", True),
                           ("core_native_compile_wall_seconds", 21), ("core_native_compile_calls", 0)):
            changed = deepcopy(original)
            changed["scope"][key] = value
            self.write(root / "core-build.json", changed)
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "original lineage"):
                ci.select_generation_core_manifest(manifest, report, selection, interruption)
        self.write(root / "core-build.json", original)
        self.write(manifest.parent / "core-admission.image.bin", b"different image")
        with self.assertRaisesRegex(ValueError, "artifact bytes changed"):
            ci.select_generation_core_manifest(manifest, report, selection, interruption)

    def test_fourth_worker_objects_do_not_grant_execution_or_accept_an_older_profile(self):
        manifest, root, worker = self.objects("generation_core")
        for complete in ({"native_target_executions": 1, "compiler_entry_f0_exported": False},
                         {"native_target_executions": 0, "compiler_entry_f0_exported": True}):
            self.write(root / "report.json", {**worker, "complete_compiler": complete})
            with self.subTest(complete=complete), self.assertRaises(ValueError):
                ci.select_objects("generation_core", manifest, root)
        self.write(root / "report.json", worker)
        path = root / "complete-compiler-build.json"
        original = json.loads(path.read_bytes())
        for older in ("module", "core", "generation"):
            changed = deepcopy(original)
            changed["native_build"]["producer_receipt"]["native_core_installation"]["profile"] = ci.BUILD_STATUSES[older][1]
            self.write(path, changed)
            with self.subTest(older=older), self.assertRaises(ValueError):
                ci.select_objects("generation_core", manifest, root)

    def summary_fixture(self):
        steps = {name: {"outcome": "success"} for name in ci.STAGES}
        reports, paths = {}, {}
        for kind in ("module", "core"):
            profile = ci.PROFILES[kind]
            report = {"schema": "hepta.runtime.current-v9-module-mcp.v1",
                "status": "PASS", "checks": {"predicate_fixture": True}, "cleanup_errors": [],
                "scope": {"selected_profile": profile, "object_only": True,
                          "generated_object_invocations": 0, "production_deployed": False},
                "sources": {"runtime": {"commit": "a" * 40}, "hepta": {"commit": "b" * 40}}}
            reports[kind] = report
            paths[kind] = self.write(kind + "-mcp.json", report)
        return steps, reports, paths

    def outcomes(self, steps, paths):
        return ci.stage_outcomes(steps, paths["module"], paths["core"], "a" * 40, "b" * 40)

    def test_summary_needs_both_independent_reports_and_the_shared_chain(self):
        steps, _, paths = self.summary_fixture()
        result = self.outcomes(steps, paths)
        self.assertEqual(result["schema"], "hepta.runtime.current-module-core-ci-stages.v2")
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["runtime_mcp_qualified"])
        self.assertEqual(set(result["profile_outcomes"]), {"module", "core"})
        for outcome in ("failure", "skipped", "cancelled", "missing"):
            changed = deepcopy(steps)
            changed["cold"]["outcome"] = outcome
            result = self.outcomes(changed, paths)
            with self.subTest(outcome=outcome):
                self.assertEqual(result["status"], "HOLD")
                self.assertFalse(result["runtime_mcp_qualified"])
                self.assertTrue(all(not row["runtime_mcp_qualified"]
                                    for row in result["profile_outcomes"].values()))

    def test_one_profile_failure_preserves_only_the_other_completed_profile(self):
        steps, _, paths = self.summary_fixture()
        for kind, other in (("module", "core"), ("core", "module")):
            for stage in ci.PROFILE_STAGES[kind]:
                changed = deepcopy(steps)
                del changed[stage]
                result = self.outcomes(changed, paths)
                with self.subTest(kind=kind, missing_stage=stage):
                    self.assertEqual(result["status"], "HOLD")
                    self.assertFalse(result["runtime_mcp_qualified"])
                    self.assertFalse(result["profile_outcomes"][kind]["runtime_mcp_qualified"])
                    self.assertTrue(result["profile_outcomes"][other]["runtime_mcp_qualified"])

    def test_wrong_mcp_scope_source_or_cleanup_never_passes(self):
        steps, reports, paths = self.summary_fixture()
        for kind, report in reports.items():
            variants = [{**report, "status": "HOLD"}, {**report, "cleanup_errors": ["unreaped"]},
                        {**report, "sources": {}}, {**report, "checks": {"fixture": False}}]
            for field, value in (("selected_profile", ci.PROFILES["core" if kind == "module" else "module"]),
                                 ("generated_object_invocations", 1), ("object_only", False),
                                 ("production_deployed", True)):
                variants.append({**report, "scope": {**report["scope"], field: value}})
            for index, value in enumerate(variants):
                self.write(paths[kind], value)
                result = self.outcomes(steps, paths)
                with self.subTest(kind=kind, index=index):
                    self.assertEqual(result["status"], "HOLD")
                    self.assertFalse(result["profile_outcomes"][kind]["runtime_mcp_qualified"])
            self.write(paths[kind], report)

    def test_swapped_reports_cannot_qualify_either_profile(self):
        steps, _, paths = self.summary_fixture()
        result = self.outcomes(steps, {"module": paths["core"], "core": paths["module"]})
        self.assertEqual(result["status"], "HOLD")
        self.assertTrue(all(not row["runtime_mcp_qualified"] for row in result["profile_outcomes"].values()))

    def test_missing_mcp_still_writes_hold_and_preserves_the_other_result(self):
        steps, _, paths = self.summary_fixture()
        paths["core"].unlink()
        output = self.root / "outcomes.json"
        with patch.dict(os.environ, {"HIA_CI_STEPS_JSON": json.dumps(steps)}), redirect_stdout(io.StringIO()):
            result = ci.main(["outcomes", "--module-mcp-report", str(paths["module"]),
                "--core-mcp-report", str(paths["core"]), "--runtime-sha", "a" * 40,
                "--hepta-sha", "b" * 40, "--output", str(output)])
        self.assertEqual(result, 1)
        document = json.loads(output.read_text())
        self.assertEqual(document["status"], "HOLD")
        self.assertTrue(document["profile_outcomes"]["module"]["runtime_mcp_qualified"])
        self.assertFalse(document["profile_outcomes"]["core"]["runtime_mcp_qualified"])
        self.assertIsNotNone(document["profile_outcomes"]["core"]["mcp_report_read_error"])

    def test_complete_report_is_not_limited_to_one_tool_input(self):
        steps, reports, paths = self.summary_fixture()
        reports["core"]["multiple_tool_observations_fixture"] = "x" * (8 << 20)
        self.write(paths["core"], reports["core"])
        result = self.outcomes(steps, paths)
        self.assertEqual(result["status"], "PASS")
        self.assertGreater(result["profile_outcomes"]["core"]["mcp_report"]["bytes"], 8 << 20)

    def test_generation_outcome_needs_its_whole_chain_and_does_not_relabel_m0(self):
        steps, reports, paths = self.summary_fixture()
        mcp = deepcopy(reports["module"])
        mcp["scope"]["selected_profile"] = ci.PROFILES["generation"]
        path = self.write("generation-mcp.json", mcp)
        outcome = lambda values, report=path: ci.generation_stage_outcomes(values, report, "a" * 40, "b" * 40)
        self.assertEqual(self.outcomes(steps, paths)["status"], "PASS")
        self.assertEqual(outcome(steps)["status"], "HOLD")
        steps.update({name: {"outcome": "success"} for name in ci.PROFILE_STAGES["generation"]})
        self.assertEqual(outcome(steps)["status"], "PASS")
        self.assertEqual(outcome(steps, paths["module"])["status"], "HOLD")
        self.assertEqual(outcome(steps, paths["core"])["status"], "HOLD")
        for name in ci.PROFILE_STAGES["generation"]:
            for status in ("failure", "skipped", "cancelled", "missing"):
                changed = deepcopy(steps)
                changed[name]["outcome"] = status
                with self.subTest(stage=name, status=status):
                    self.assertFalse(outcome(changed)["runtime_mcp_qualified"])
                    self.assertEqual(self.outcomes(changed, paths)["status"], "PASS")

    def test_generation_outcome_records_missing_report_without_claiming_calls(self):
        steps, _, _ = self.summary_fixture()
        steps.update({name: {"outcome": "success"} for name in ci.PROFILE_STAGES["generation"]})
        output = self.root / "generation-outcomes.json"
        with patch.dict(os.environ, {"HIA_CI_STEPS_JSON": json.dumps(steps)}), redirect_stdout(io.StringIO()):
            status = ci.main(["generation-outcomes", "--generation-mcp-report", str(self.root / "missing.json"),
                "--runtime-sha", "a" * 40, "--hepta-sha", "b" * 40, "--output", str(output)])
        self.assertEqual(status, 1)
        value = json.loads(output.read_bytes())
        self.assertEqual(value["status"], "HOLD")
        self.assertFalse(value["runtime_mcp_qualified"])
        self.assertIsNotNone(value["profile_outcome"]["mcp_report_read_error"])
        self.assertEqual(value["required_native_calls"], {"generation": 175, "interruption": 16, "recovery": 16})


    def test_fourth_outcome_needs_its_original_lineage_and_independent_mcp(self):
        steps, reports, paths = self.summary_fixture()
        steps.update({name: {"outcome": "success"} for name in ci.PROFILE_STAGES["generation"]})
        mcp = deepcopy(reports["module"])
        mcp["scope"]["selected_profile"] = ci.PROFILES["generation_core"]
        mcp["scope"].update({"generational_native_core_composition_selected": True,
                           "previous_generation_qualification_inherited": False})
        path = self.write("generation_core-mcp.json", mcp)
        outcome = lambda values, report=path: ci.generation_core_stage_outcomes(values, report, "a" * 40, "b" * 40)
        self.assertEqual(outcome(steps)["status"], "HOLD")
        steps.update({name: {"outcome": "success"} for name in ci.PROFILE_STAGES["generation_core"]})
        self.assertEqual(outcome(steps)["status"], "PASS")
        for older in ("module", "core", "generation"):
            wrong = deepcopy(mcp)
            wrong["scope"]["selected_profile"] = ci.PROFILES[older]
            wrong_path = self.write(older + "-for-fourth.json", wrong)
            self.assertEqual(outcome(steps, wrong_path)["status"], "HOLD")
        for stage in ci.required_stages("generation_core"):
            changed = deepcopy(steps)
            changed[stage]["outcome"] = "skipped"
            with self.subTest(stage=stage):
                self.assertFalse(outcome(changed)["runtime_mcp_qualified"])
        # Its M3 lineage is mandatory; another MCP scene is not borrowed as proof.
        steps["generation_mcp"]["outcome"] = "failure"
        self.assertEqual(outcome(steps)["status"], "PASS")
        self.assertEqual(self.outcomes(steps, paths)["status"], "PASS")

    def test_fourth_outcome_missing_report_is_retained_as_hold(self):
        steps = {name: {"outcome": "success"} for name in ci.required_stages("generation_core")}
        output = self.root / "fourth-outcomes.json"
        with patch.dict(os.environ, {"HIA_CI_STEPS_JSON": json.dumps(steps)}), redirect_stdout(io.StringIO()):
            status = ci.main(["generation-core-outcomes", "--generation-core-mcp-report", str(self.root / "missing.json"),
                "--runtime-sha", "a" * 40, "--hepta-sha", "b" * 40, "--output", str(output)])
        self.assertEqual(status, 1)
        value = json.loads(output.read_bytes())
        self.assertFalse(value["runtime_mcp_qualified"])
        self.assertIsNotNone(value["profile_outcome"]["mcp_report_read_error"])
        self.assertEqual(value["required_native_calls"], {
            "generation": 175, "interruption": 16, "recovery": 16, "core_interruption": 1, "core_recovery": 1})



    def test_explicit_private_prefix_requires_its_stage_and_retained_join(self):
        steps, _, paths = self.summary_fixture()
        self.assertEqual(self.outcomes(steps, paths)["status"], "PASS")
        selected = lambda values: ci.stage_outcomes(values, paths["module"], paths["core"],
            "a" * 40, "b" * 40, require_private_python=True)
        value = selected(steps)
        self.assertEqual(value["status"], "HOLD")
        self.assertEqual(value["required_stage_outcomes"]["python_prefix"], "missing")
        steps["python_prefix"] = {"outcome": "success"}
        value = selected(steps)
        self.assertEqual(value["status"], "HOLD")
        self.assertTrue(all(row["private_python_capture_required"] for row in value["profile_outcomes"].values()))
        self.assertTrue(all(row["mcp_report_passed"] is False for row in value["profile_outcomes"].values()))
        with patch.object(ci, "private_python_capture", return_value={"inert_join_fixture": True}) as join:
            self.assertEqual(selected(steps)["status"], "PASS")
            self.assertEqual(join.call_count, 2)
            for outcome in ("failure", "cancelled", "skipped", "missing"):
                changed = deepcopy(steps)
                changed["python_prefix"]["outcome"] = outcome
                self.assertEqual(selected(changed)["status"], "HOLD")
        self.assertNotIn("python_prefix", self.outcomes(steps, paths)["required_stage_outcomes"])
        self.assertNotIn("private_python_capture_required",
                         self.outcomes(steps, paths)["profile_outcomes"]["module"])

    def test_each_explicit_profile_keeps_the_original_stage_order_and_failures(self):
        for kind in ci.PROFILES:
            old = ci.required_stages(kind)
            new = ci.required_stages(kind, require_private_python=True)
            self.assertEqual(tuple(name for name in new if name != "python_prefix"), old)
            self.assertEqual(new.index("python_prefix"), new.index("dependencies") + 1)
            self.assertEqual(new.count("python_prefix"), 1)
        steps, reports, paths = self.summary_fixture()
        for kind in ("generation", "generation_core"):
            report = deepcopy(reports["module"])
            report["scope"]["selected_profile"] = ci.PROFILES[kind]
            if kind == "generation_core":
                report["scope"].update(generational_native_core_composition_selected=True,
                                      previous_generation_qualification_inherited=False)
            path = self.write(kind + "-explicit-mcp.json", report)
            outcomes = {name: {"outcome": "success"} for name in ci.required_stages(
                kind, require_private_python=True)}
            function = ci.generation_stage_outcomes if kind == "generation" else ci.generation_core_stage_outcomes
            with patch.object(ci, "private_python_capture", return_value={"inert_join_fixture": True}) as join:
                value = function(outcomes, path, "a" * 40, "b" * 40, require_private_python=True)
                self.assertEqual(value["status"], "PASS")
                self.assertEqual(join.call_args.args[0], kind)
                outcomes["python_prefix"]["outcome"] = "cancelled"
                value = function(outcomes, path, "a" * 40, "b" * 40, require_private_python=True)
                self.assertEqual(value["status"], "HOLD")

    def test_explicit_cli_requires_prefix_join_without_changing_old_default(self):
        steps, _, paths = self.summary_fixture()
        steps["python_prefix"] = {"outcome": "success"}
        for command, option, report in (
                ("outcomes", "--module-mcp-report", paths["module"]),
                ("generation-outcomes", "--generation-mcp-report", paths["module"]),
                ("generation-core-outcomes", "--generation-core-mcp-report", paths["module"])):
            output = self.root / (command + "-private.json")
            arguments = [command, "--require-private-python", option, str(report),
                         "--runtime-sha", "a" * 40, "--hepta-sha", "b" * 40,
                         "--output", str(output)]
            if command == "outcomes":
                arguments += ["--core-mcp-report", str(paths["core"])]
            with patch.dict(os.environ, {"HIA_CI_STEPS_JSON": json.dumps(steps)}), redirect_stdout(io.StringIO()):
                self.assertEqual(ci.main(arguments), 1)
            result = json.loads(output.read_bytes())
            self.assertEqual(result["status"], "HOLD")
            self.assertIn("python_prefix", result["required_stage_outcomes"])
            self.assertFalse(result["runtime_mcp_qualified"])

    def test_private_outcome_selection_rejects_boolean_aliases(self):
        with self.assertRaises(ValueError):
            ci.mcp_outcome("module", self.root / "absent", {}, "a" * 40, "b" * 40,
                           require_private_python=1)


class OwnedOverlapOutcomeControls(unittest.TestCase):
    """Adapter fixtures do not claim that an original child or product ran."""
    setUp = SelectionControls.setUp
    write = SelectionControls.write
    summary_fixture = SelectionControls.summary_fixture

    def fixtures(self):
        steps, reports, paths = self.summary_fixture()
        steps["python_prefix"] = {"outcome": "success"}
        for launcher, roles in ci.OWNED_OVERLAP_PAIRS.values():
            steps.update({name: {"outcome": "success"} for name in (launcher, *roles)})
        for kind in ("generation", "generation_core"):
            steps.update({name: {"outcome": "success"} for name in ci.PROFILE_STAGES[kind]})
            report = deepcopy(reports["module"])
            report["scope"]["selected_profile"] = ci.PROFILES[kind]
            if kind == "generation_core":
                report["scope"].update(generational_native_core_composition_selected=True,
                                      previous_generation_qualification_inherited=False)
            reports[kind] = report
            paths[kind] = self.write(kind + "-mcp.json", report)
        return steps, reports, paths

    @staticmethod
    def admitted_fixture():
        # This is only a value returned across the separately tested reader seam.
        return {"schema": "hepta.runtime.module-owned-overlap-join.v1", "status": "PASS",
                "passed": True, "runtime_source": "a" * 40, "hepta_source": "b" * 40,
                "pairs": {name: {"inert_projection_fixture": True} for name in ci.OWNED_OVERLAP_PAIRS},
                "record_pins": {"inert_projection_fixture": True}}

    def selected(self, kind, steps, paths, **changes):
        options = {"require_private_python": True,
                   "owned_overlap_root": self.root / "owned-pairs"}
        options.update(changes)
        if kind == "module_core":
            return ci.stage_outcomes(steps, paths["module"], paths["core"],
                                     "a" * 40, "b" * 40, **options)
        function = (ci.generation_stage_outcomes if kind == "generation"
                    else ci.generation_core_stage_outcomes)
        return function(steps, paths[kind], "a" * 40, "b" * 40, **options)

    @staticmethod
    def profiles(value):
        return (list(value["profile_outcomes"].values()) if "profile_outcomes" in value
                else [value["profile_outcome"]])

    def test_unselected_old_calls_do_not_load_owned_evidence_or_change_shape(self):
        steps, _, paths = self.fixtures()
        with patch.object(ci, "owned_overlap_admission", side_effect=AssertionError("must not read owned evidence")) as join:
            for kind in ("module_core", "generation", "generation_core"):
                with self.subTest(kind=kind):
                    result = self.selected(kind, steps, paths, owned_overlap_root=None,
                                           require_private_python=False)
                    self.assertEqual(result["status"], "PASS")
                    self.assertNotIn("owned_overlap_required", result)
                    self.assertNotIn("owned_overlap_admission", result)
                    self.assertTrue(all("owned_overlap_required" not in row for row in self.profiles(result)))
            join.assert_not_called()

    def test_explicit_overlap_does_not_remove_private_python_admission(self):
        steps, _, paths = self.fixtures()
        with patch.object(ci, "owned_overlap_admission") as join:
            for kind in ("module_core", "generation", "generation_core"):
                with self.subTest(kind=kind):
                    result = self.selected(kind, steps, paths, require_private_python=False)
                    self.assertEqual(result["status"], "HOLD")
                    self.assertFalse(result["runtime_mcp_qualified"])
                    self.assertIn("private Python", result["owned_overlap_read_error"]["message"])
                    self.assertTrue(all(row["mcp_report_passed"] for row in self.profiles(result)))
                    self.assertTrue(all(row["runtime_mcp_qualified"] is False for row in self.profiles(result)))
            join.assert_not_called()

    def test_six_old_success_ids_and_reports_cannot_replace_missing_pair_evidence(self):
        steps, _, paths = self.fixtures()
        for name in ("module_mcp", "core_worker", "core_mcp", "generation_worker",
                     "generation_mcp", "generation_core_worker"):
            self.assertEqual(steps[name]["outcome"], "success")
        before = deepcopy(steps)
        with patch.object(ci, "private_python_capture", return_value={"inert_join_fixture": True}):
            for kind in ("module_core", "generation", "generation_core"):
                with self.subTest(kind=kind):
                    result = self.selected(kind, steps, paths)
                    self.assertEqual(result["status"], "HOLD")
                    self.assertFalse(result["runtime_mcp_qualified"])
                    self.assertIsNotNone(result["owned_overlap_read_error"])
                    self.assertTrue(all(row["mcp_report_passed"] for row in self.profiles(result)))
                    self.assertTrue(all(row["runtime_mcp_qualified"] is False for row in self.profiles(result)))
        self.assertEqual(steps, before)


    def test_versioned_projection_requires_exact_sources_all_pairs_and_strict_success(self):
        steps, _, _ = self.fixtures()
        original = self.admitted_fixture()
        self.assertIsNone(ci.require_owned_overlap_projection(original, steps, "a" * 40, "b" * 40))
        variants = []
        for field, values in (
                ("schema", ("other", None)),
                ("status", ("HOLD", None)),
                ("passed", (False, 1, 1.0, "true", None)),
                ("runtime_source", ("c" * 40, None)),
                ("hepta_source", ("c" * 40, None)),
                ("pairs", ({}, [], {"module_core": {}},
                           {**original["pairs"], "unexpected_pair": {}}))):
            for changed in values:
                variants.append((field, {**original, field: changed}))
        for missing in original["pairs"]:
            variants.append(("missing pair " + missing, {
                **original, "pairs": {key: row for key, row in original["pairs"].items() if key != missing}}))
        for label, value in variants:
            with self.subTest(variant=label, value=value), self.assertRaises(ValueError):
                ci.require_owned_overlap_projection(value, steps, "a" * 40, "b" * 40)
        for source in ("main", "a" * 39, "A" * 40, None):
            with self.subTest(source=source), self.assertRaises(ValueError):
                ci.require_owned_overlap_projection({**original, "runtime_source": source},
                                                    steps, source, "b" * 40)

    def test_all_nine_actual_launcher_and_role_outcomes_are_mandatory(self):
        steps, _, _ = self.fixtures()
        original = self.admitted_fixture()
        required = [name for launcher, roles in ci.OWNED_OVERLAP_PAIRS.values()
                    for name in (launcher, *roles)]
        self.assertEqual(len(required), 9)
        self.assertEqual(len(set(required)), 9)
        for name in required:
            for state in ("failure", "cancelled", "skipped", "missing", None, True):
                changed = deepcopy(steps)
                changed[name] = {"outcome": state, "conclusion": "success"}
                with self.subTest(stage=name, outcome=state), self.assertRaisesRegex(ValueError, "actual owned"):
                    ci.require_owned_overlap_projection(original, changed, "a" * 40, "b" * 40)
            changed = deepcopy(steps)
            del changed[name]
            with self.subTest(stage=name, absent=True), self.assertRaises(ValueError):
                ci.require_owned_overlap_projection(original, changed, "a" * 40, "b" * 40)
        steps["unrelated_original_observation"] = {"outcome": "skipped"}
        self.assertIsNone(ci.require_owned_overlap_projection(original, steps, "a" * 40, "b" * 40))


    def test_each_consumer_passes_the_full_original_step_map_to_its_owned_join(self):
        steps, _, paths = self.fixtures()
        steps["unrelated_original_observation"] = {"outcome": "skipped", "conclusion": "skipped"}
        evidence = self.admitted_fixture()
        for kind in ("module_core", "generation", "generation_core"):
            with self.subTest(kind=kind), patch.object(ci, "private_python_capture", return_value={"inert_join_fixture": True}), \
                    patch.object(ci, "owned_overlap_admission", return_value=evidence) as join:
                result = self.selected(kind, steps, paths)
                self.assertEqual(result["status"], "PASS")
                self.assertTrue(result["owned_overlap_required"])
                self.assertEqual(result["owned_overlap_admission"], evidence)
                self.assertIsNone(result["owned_overlap_read_error"])
                self.assertEqual(join.call_count, 1)
                self.assertEqual(join.call_args.args[0], self.root / "owned-pairs")
                self.assertIs(join.call_args.args[1], steps)
                self.assertEqual(join.call_args.args[2:], ("a" * 40, "b" * 40))
                self.assertTrue(all(row["owned_overlap_admitted"] is True for row in self.profiles(result)))
                self.assertEqual(result["owned_overlap_scope"], {
                    "all_three_pairs_required": True, "all_six_roles_must_actually_succeed": True,
                    "original_independent_report_results_preserved": True,
                    "owner_integrity_alone_grants_product_qualification": False,
                    "old_default_outcome_contract_changed": False})

    def test_owned_join_failure_preserves_report_facts_without_inner_qualification(self):
        steps, _, paths = self.fixtures()
        for error in (FileNotFoundError("missing original terminal"), ValueError("child cleanup incomplete"),
                      OSError("original admission changed")):
            for kind in ("module_core", "generation", "generation_core"):
                with self.subTest(kind=kind, error=type(error).__name__), \
                        patch.object(ci, "private_python_capture", return_value={"inert_join_fixture": True}), \
                        patch.object(ci, "owned_overlap_admission", side_effect=error):
                    result = self.selected(kind, steps, paths)
                    self.assertEqual(result["status"], "HOLD")
                    self.assertFalse(result["runtime_mcp_qualified"])
                    self.assertEqual(result["owned_overlap_read_error"]["type"], type(error).__name__)
                    self.assertIsNone(result["owned_overlap_admission"])
                    for row in self.profiles(result):
                        self.assertTrue(row["mcp_report_passed"])
                        self.assertFalse(row["owned_overlap_admitted"])
                        self.assertFalse(row["runtime_mcp_qualified"])
                        self.assertEqual(row["status"], "HOLD")

    def test_valid_owned_projection_cannot_waive_original_stage_failures(self):
        steps, _, paths = self.fixtures()
        with patch.object(ci, "private_python_capture", return_value={"inert_join_fixture": True}), \
                patch.object(ci, "owned_overlap_admission", return_value=self.admitted_fixture()):
            for kind in ("module_core", "generation", "generation_core"):
                profile = "module" if kind == "module_core" else kind
                for stage in ("cold", "python_prefix", profile + "_mcp"):
                    for status in ("failure", "skipped", "cancelled", "missing"):
                        changed = deepcopy(steps)
                        changed[stage] = {"outcome": status, "conclusion": "success"}
                        with self.subTest(kind=kind, stage=stage, status=status):
                            result = self.selected(kind, changed, paths)
                            self.assertEqual(result["status"], "HOLD")
                            self.assertFalse(result["runtime_mcp_qualified"])
                            self.assertEqual(result["required_stage_outcomes"][stage], status)
                            self.assertEqual(changed[stage]["outcome"], status)


    def test_owned_projection_cannot_replace_original_product_checks_scope_or_source(self):
        steps, reports, paths = self.fixtures()
        with patch.object(ci, "private_python_capture", return_value={"inert_join_fixture": True}), \
                patch.object(ci, "owned_overlap_admission", return_value=self.admitted_fixture()):
            for kind in ("module_core", "generation", "generation_core"):
                profile = "module" if kind == "module_core" else kind
                original = reports[profile]
                changed_values = [dict(original, checks={"predicate_fixture": False}),
                                  dict(original, cleanup_errors=["not reaped"]),
                                  dict(original, sources={"runtime": {"commit": "c" * 40},
                                                          "hepta": {"commit": "b" * 40}}),
                                  dict(original, scope={**original["scope"], "object_only": False})]
                for index, changed in enumerate(changed_values):
                    self.write(paths[profile], changed)
                    with self.subTest(kind=kind, changed=index):
                        result = self.selected(kind, steps, paths)
                        self.assertEqual(result["status"], "HOLD")
                        self.assertFalse(result["runtime_mcp_qualified"])
                self.write(paths[profile], original)

    def test_owned_root_must_be_an_explicit_absolute_path_before_loading_a_reader(self):
        for value in (None, False, 0, {}, [], "", "relative-root"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "absolute owned overlap root"):
                ci.owned_overlap_admission(value, {}, "a" * 40, "b" * 40)

    def test_all_three_cli_commands_select_owned_admission_explicitly(self):
        steps, _, paths = self.fixtures()
        choices = (("outcomes", "module", "--module-mcp-report"),
                   ("generation-outcomes", "generation", "--generation-mcp-report"),
                   ("generation-core-outcomes", "generation_core", "--generation-core-mcp-report"))
        for command, kind, option in choices:
            output = self.root / (command + "-owned.json")
            arguments = [command, "--require-private-python", "--owned-overlap-root", str(self.root / "owned-pairs"),
                         option, str(paths[kind]), "--runtime-sha", "a" * 40,
                         "--hepta-sha", "b" * 40, "--output", str(output)]
            if command == "outcomes":
                arguments += ["--core-mcp-report", str(paths["core"])]
            with self.subTest(command=command), patch.dict(os.environ, {"HIA_CI_STEPS_JSON": json.dumps(steps)}), \
                    patch.object(ci, "private_python_capture", return_value={"inert_join_fixture": True}), \
                    patch.object(ci, "owned_overlap_admission", return_value=self.admitted_fixture()) as join, \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(ci.main(arguments), 0)
                self.assertEqual(join.call_count, 1)
            result = json.loads(output.read_bytes())
            self.assertEqual(result["status"], "PASS")
            self.assertTrue(result["owned_overlap_required"])

    def test_failed_read_after_a_previous_adapter_success_cannot_reuse_admission(self):
        steps, _, paths = self.fixtures()
        with patch.object(ci, "private_python_capture", return_value={"inert_join_fixture": True}), \
                patch.object(ci, "owned_overlap_admission", side_effect=[
                    self.admitted_fixture(), ValueError("second original terminal is unavailable")]):
            first = self.selected("module_core", steps, paths)
            second = self.selected("module_core", steps, paths)
        self.assertEqual(first["status"], "PASS")
        self.assertEqual(second["status"], "HOLD")
        self.assertFalse(second["runtime_mcp_qualified"])
        self.assertIsNone(second["owned_overlap_admission"])
        self.assertTrue(all(row["mcp_report_passed"] for row in self.profiles(second)))
        self.assertTrue(all(row["runtime_mcp_qualified"] is False for row in self.profiles(second)))


class WorkflowControls(unittest.TestCase):
    def workflow(self):
        workflow = (ROOT / ".github/workflows/hia-current-module-core.yml").read_text()
        if "pair-run" not in workflow and "--owned-overlap-root" not in workflow:
            return workflow
        # Keep the original 51 assertions on an exact inverse, while the new
        # topology and original-child argv are checked against the real source.
        source = ROOT / "scripts/test_hia_module_mcp_capture.py"
        selected = importlib.util.spec_from_file_location("owned_workflow_projection_controls", source)
        module = importlib.util.module_from_spec(selected)
        exec(compile(source.read_bytes(), str(source), "exec"), module.__dict__)
        original = module.pre_overlap_workflow(workflow)
        self.assertIs(type(original), str)
        self.assertEqual(sha256(original.encode()).hexdigest(),
                         "8fe5ea582cb36306fcb97e1f81cd2a1ac6496c07958f232db3712a15a3a1118c")
        return original

    def test_all_required_stages_exist_without_replacing_original_budgets(self):
        workflow = self.workflow()
        ids = re.findall(r"^        id: ([a-z_]+)$", workflow, re.MULTILINE)
        self.assertEqual(ids, list(ci.private_stage_order(ci.STAGES + ci.PROFILE_STAGES["generation"]
                                                        + ci.PROFILE_STAGES["generation_core"])))
        ids.remove("python_prefix")
        self.assertEqual(ids, list(ci.STAGES + ci.PROFILE_STAGES["generation"] + ci.PROFILE_STAGES["generation_core"]))
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertIn("python-version: '3.14'", workflow)
        self.assertIn("rustup toolchain install 1.95.0 --profile minimal", workflow)
        self.assertIn("ref: " + "$" + "{{ github.sha }}", workflow)
        self.assertIn("--pair config/hia-source-pair.json", workflow)
        self.assertEqual(workflow.count("--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd"), 4)
        self.assertNotIn("GITHUB_ACTIONS:", workflow)
        self.assertNotIn("RUNNER_ENVIRONMENT:", workflow)
        self.assertNotIn("--timeout", workflow)
        self.assertEqual(workflow.count("if: always()"), 4)
        self.assertNotIn(".private/", workflow)

    def test_each_profile_uses_its_own_worker_objects_manifest_and_original_observer(self):
        workflow = self.workflow()
        blocks = {}
        for block in workflow.split("      - name: "):
            found = re.search(r"^        id: ([a-z_]+)$", block, re.MULTILINE)
            if found:
                blocks[found[1]] = block
        for kind in ci.PROFILES:
            with self.subTest(kind=kind):
                objects, mcp = blocks[kind + "_objects"], blocks[kind + "_mcp"]
                self.assertIn("objects --kind " + kind, objects)
                self.assertIn("/" + kind + "-worker", objects)
                manifest = {"core": "/core-build/installation-files/module-core-manifest.json",
                            "module": "/module-build/installation-files/module-manifest.json",
                            "generation": "/generation-build/installation-files/module-generation-manifest.json",
                            "generation_core": "/generation_core-build/installation-files/module-generation-core-manifest.json"}[kind]
                self.assertIn(manifest, objects)
                self.assertIn(manifest, mcp)
                self.assertIn("--worker-profile " + ci.PROFILES[kind], mcp)
                self.assertIn("experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py", mcp)
                self.assertIn("/" + kind + "-mcp", mcp)
                for subject in ("word", "complete"):
                    for field in ("sha256", "bytes"):
                        self.assertIn("steps." + kind + "_objects.outputs." + subject + "_object_" + field, mcp)
                self.assertIn("--" + kind.replace("_", "-") + "-mcp-report", workflow)
                self.assertIn("/" + kind + "-mcp/", workflow)
        self.assertIn("!cancelled() && steps.module_worker.outcome == 'success'", blocks["module_objects"])
        self.assertIn("!cancelled() && steps.module_objects.outcome == 'success'", blocks["module_mcp"])
        self.assertNotIn("steps.core_", blocks["module_mcp"])

    def test_generation_uses_original_trusted_entries_and_dependency_capable_host_observer(self):
        workflow = self.workflow()
        blocks = {}
        for block in workflow.split("      - name: "):
            found = re.search(r"^        id: ([a-z_]+)$", block, re.MULTILINE)
            if found:
                blocks[found[1]] = block
        for name in ("generation_run", "generation_interrupt", "generation_build"):
            self.assertIn("env -i PATH=", blocks[name])
            self.assertIn("python -I -S -B experiments/hia_compiler_modules_v9_generations/", blocks[name])
        worker = blocks["generation_worker"]
        self.assertIn("python -I -B experiments/hia_compiler_modules_v9_generations/run_worker_qualification.py", worker)
        self.assertNotIn("-I -S", worker)
        self.assertIn("env -i PATH=", worker)
        interrupted = blocks["generation_interrupt"]
        self.assertIn("--interrupt-after-native", interrupted)
        self.assertIn('statuses=("${PIPESTATUS[@]}")', interrupted)
        self.assertIn('--observed-exit-code "${statuses[0]}"', interrupted)
        self.assertIn("--interruption-selection", blocks["generation_manifest"])
        self.assertNotIn("--interrupt-after-native", blocks["generation_build"])

    def test_fourth_profile_reuses_actual_m3_and_keeps_native_and_host_interpreters(self):
        blocks = {}
        for block in self.workflow().split("      - name: "):
            found = re.search(r"^        id: ([a-z_]+)$", block, re.MULTILINE)
            if found:
                blocks[found[1]] = block
        m3_path = "/generation-build/installation-files/module-generation-manifest.json"
        for name in ("generation_core_interrupt", "generation_core_build"):
            self.assertIn("python -I -S -B experiments/hia_compiler_modules_v9_generations/build_core_profile.py", blocks[name])
            self.assertIn(m3_path, blocks[name])
            self.assertIn("steps.generation_manifest.outputs.manifest_sha256", blocks[name])
            self.assertNotIn("/module-build/", blocks[name])
            self.assertIn("env -i PATH=", blocks[name])
        self.assertIn("--interrupt-after-native", blocks["generation_core_interrupt"])
        self.assertIn('statuses=("${PIPESTATUS[@]}")', blocks["generation_core_interrupt"])
        self.assertIn('--observed-exit-code "${statuses[0]}"', blocks["generation_core_interrupt"])
        self.assertNotIn("--interrupt-after-native", blocks["generation_core_build"])
        self.assertIn("--generation-manifest-selection", blocks["generation_core_manifest"])
        self.assertIn("--interruption-selection", blocks["generation_core_manifest"])
        self.assertIn("python -I -S -B experiments/hia_compiler_modules_v9_generations/run_core_controls.py", blocks["generation_core_controls"])
        self.assertIn("python -I -B experiments/hia_compiler_modules_v9_generations/run_core_worker_qualification.py", blocks["generation_core_worker"])
        self.assertNotIn("-I -S", blocks["generation_core_worker"])


class OwnedOverlapWorkflowControls(unittest.TestCase):
    def workflow(self):
        return (ROOT / ".github/workflows/hia-current-module-core.yml").read_text()

    def test_actual_topology_keeps_all_original_ids_and_closed_three_pair_preconditions(self):
        workflow = self.workflow()
        ids = re.findall(r"^        id: ([a-z_]+)$", workflow, re.MULTILINE)
        old = ci.private_stage_order(ci.STAGES + ci.PROFILE_STAGES["generation"]
                                     + ci.PROFILE_STAGES["generation_core"])
        launchers = {row[0] for row in ci.OWNED_OVERLAP_PAIRS.values()}
        self.assertEqual(set(ids), set(old) | launchers)
        self.assertEqual(len(ids), 47)
        self.assertEqual(len(ids), len(set(ids)))
        for launcher, roles in ci.OWNED_OVERLAP_PAIRS.values():
            for role in roles:
                with self.subTest(launcher=launcher, role=role):
                    self.assertLess(ids.index(launcher), ids.index(role))
        for earlier, later in (
                ("module_worker", "module_objects"), ("module_objects", "owned_module_core"),
                ("core_controls", "owned_module_core"), ("core_worker", "core_objects"),
                ("core_objects", "owned_core_generation"),
                ("generation_manifest", "owned_core_generation"),
                ("generation_worker", "generation_objects"),
                ("generation_objects", "owned_generation_generation_core"),
                ("generation_core_controls", "owned_generation_generation_core"),
                ("generation_core_worker", "generation_core_objects"),
                ("generation_core_objects", "generation_core_mcp")):
            with self.subTest(before=earlier, after=later):
                self.assertLess(ids.index(earlier), ids.index(later))
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertNotIn("GITHUB_ACTIONS:", workflow)
        self.assertNotIn("RUNNER_ENVIRONMENT:", workflow)

    def test_all_actual_final_consumers_require_owned_and_original_private_capture(self):
        workflow = self.workflow()
        consumers = {}
        for block in workflow.split("      - name: "):
            match = re.search(r"hia_current_module_core_ci\.py (outcomes|generation-outcomes|generation-core-outcomes)\b", block)
            if match:
                self.assertNotIn(match[1], consumers)
                consumers[match[1]] = block
        self.assertEqual(set(consumers), {"outcomes", "generation-outcomes", "generation-core-outcomes"})
        for name, block in consumers.items():
            with self.subTest(consumer=name):
                self.assertEqual(block.count("--owned-overlap-root"), 1)
                self.assertEqual(block.count("--require-private-python"), 1)
                self.assertIn("$RUNNER_TEMP/hia-current-module-core/owned-overlap", block)
                self.assertIn("HIA_CI_STEPS_JSON:", block)
                self.assertIn("toJSON(steps)", block)
                self.assertIn("--runtime-sha", block)
                self.assertIn("--hepta-sha", block)
                self.assertIn("if: always()", block)


if __name__ == "__main__":
    unittest.main()
