#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Selection/summary boundary controls, never simulated native or MCP success."""
from contextlib import redirect_stdout
import argparse
from copy import deepcopy
from hashlib import sha256
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import sys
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

    def test_default_manifest_and_explicit_candidate_keep_distinct_source_scope(self):
        pair = self.write("pair.json", {"hepta_source_sha": "a" * 40})
        for requested in (None, "", "a" * 40, "b" * 40):
            explicit = requested not in (None, "")
            selected = ci.select_source(pair, hepta_source_sha=requested)
            self.assertEqual(selected["hepta_source_sha"], requested if explicit else "a" * 40)
            self.assertEqual(selected["manifest_hepta_source_sha"], "a" * 40)
            self.assertEqual(selected["selection_source"], "explicit_argument" if explicit else "runtime_manifest")
            self.assertIs(selected["default_source_pair_selected"], not explicit)
            self.assertIs(selected["qualification_inherited"], False)
        for requested in ("main", "A" * 40, "a" * 39, "a" * 40 + "\nOTHER=1", True):
            with self.subTest(requested=requested), self.assertRaisesRegex(ValueError, "explicit candidate"):
                ci.select_source(pair, hepta_source_sha=requested)

    def test_source_cli_exports_the_admitted_default_or_explicit_candidate(self):
        pair = self.write("pair.json", {"hepta_source_sha": "a" * 40})
        for index, requested in enumerate((None, "a" * 40, "b" * 40)):
            output = self.root / f"selection-{index}.json"
            environment = self.root / f"github-env-{index}"
            github_output = self.root / f"github-output-{index}"
            environment.write_text("ORIGINAL=preserved\n")
            arguments = ["source", "--pair", str(pair), "--github-env", "--output", str(output)]
            if requested is not None:
                arguments += ["--hepta-source-sha", requested]
            with patch.dict(os.environ, {"GITHUB_ENV": str(environment),
                                         "GITHUB_OUTPUT": str(github_output)}, clear=True), redirect_stdout(io.StringIO()):
                self.assertEqual(ci.main(arguments), 0)
            selected = json.loads(output.read_bytes())
            selected_pin = requested if requested is not None else "a" * 40
            self.assertEqual(selected["pair"]["sha256"], sha256(pair.read_bytes()).hexdigest())
            self.assertEqual(environment.read_text(), "ORIGINAL=preserved\nHEPTA_SOURCE_SHA=" + selected_pin + "\n")
            self.assertEqual(github_output.read_text(), "hepta_source_sha=" + selected_pin + "\n")
            self.assertIs(selected["default_source_pair_selected"], requested is None)
            self.assertIs(selected["qualification_inherited"], False)

    def test_malformed_caller_cannot_write_selection_or_github_channels(self):
        pair = self.write("pair.json", {"hepta_source_sha": "a" * 40})
        output = self.root / "selection.json"
        environment = self.write("github-env", b"unchanged\n")
        github_output = self.write("github-output", b"unchanged\n")
        for requested in ("main", "A" * 40, "a" * 40 + "\nOTHER=1"):
            with patch.dict(os.environ, {"GITHUB_ENV": str(environment),
                                         "GITHUB_OUTPUT": str(github_output)}, clear=True):
                with self.assertRaisesRegex(ValueError, "explicit candidate"):
                    ci.main(["source", "--pair", str(pair), "--github-env",
                        "--hepta-source-sha", requested, "--output", str(output)])
            self.assertFalse(output.exists())
            self.assertEqual(environment.read_bytes(), b"unchanged\n")
            self.assertEqual(github_output.read_bytes(), b"unchanged\n")

    def test_source_export_requires_the_explicit_github_environment(self):
        pair = self.write("pair.json", {"hepta_source_sha": "a" * 40})
        output = self.root / "selection.json"
        with patch.dict(os.environ, {}, clear=True), self.assertRaisesRegex(ValueError, "environment output"):
            ci.main(["source", "--pair", str(pair), "--github-env", "--output", str(output)])
        self.assertFalse(output.exists())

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
        owner = self.owner(-15 if interrupted else 0, 20)
        owner.update(status="QUALIFICATION_FAILED" if interrupted else "OWNED_PROCESS_COMPLETED",
                     event_overflow=False, interrupted_signals=[])
        owner["cleanup"]["leader_reaped"] = True
        owner_path = self.write(root / "native/owner.json", owner)
        owner = {**owner, "receipt_sha256": sha256(owner_path.read_bytes()).hexdigest(),
                 "supervisor_returncode": 1 if interrupted else 0}
        self.write(root / "native/owner.json.request.json", {"record_fixture": True})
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



    def current_core_records(self):
        """Record-consumer fixtures; their bytes grant no native qualification."""
        contract = deepcopy(ci.CORE_SOURCE_COUNT_V3)
        names = ("docs/HIA_SELFHOST_CORE_SUPPORT.json",
                 "examples/hia_bootstrap/core_admission.hepta", "tools/source.py")
        files = {name: {"bytes": index + 1, "sha256": sha256(name.encode()).hexdigest()}
                 for index, name in enumerate(names)}
        module_names = [names[0], names[2]]
        cold_names = [names[1], names[2]]
        graph = {"schema": "hepta.audit.current-v9-module-native-core-source-map.v3",
            "source_count_contract": contract, "files": files,
            "source_domains": {
                "module": {"members": module_names, "files": len(module_names),
                           "bytes": sum(files[name]["bytes"] for name in module_names)},
                "cold": {"members": cold_names, "files": len(cold_names),
                         "bytes": sum(files[name]["bytes"] for name in cold_names)},
                "generated_contract": {"path": names[0], **files[names[0]]},
                "complete_capture": {"files": len(files), "bytes": sum(row["bytes"] for row in files.values())}}}
        paths = {}
        for name, value in (("core-source-map.json", graph), ("source-map.json", {
                "schema": "hepta.audit.current-v9-module-source-map.v1",
                "files": {name: files[name] for name in module_names}})):
            path = self.write("current-core/" + name, value)
            raw = path.read_bytes()
            paths[name] = {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
        manifest_value = {"schema": ci.CORE_V3_SCHEMA, "profile": ci.CORE_V3_PROFILE,
            "target": "x86_64-unknown-linux-gnu", "qualification": "development",
            "source_count_contract": contract,
            "source_map_sha256": paths["core-source-map.json"]["sha256"], "files": paths}
        manifest = self.write("current-core/module-core-manifest.json", manifest_value)
        identity = {"schema": ci.CORE_V3_SCHEMA, "profile": ci.CORE_V3_PROFILE,
            "qualification": "development", "manifest_sha256": sha256(manifest.read_bytes()).hexdigest(),
            "source_map_sha256": manifest_value["source_map_sha256"],
            "source_count_contract": contract, "scope": {"source_count_contract": contract}}
        build_value = {"schema": "hepta.audit.current-v9-module-native-core-build.v3",
            "status": ci.BUILD_STATUSES["core"][0], "source_unchanged": True,
            "scope": {"source_count_contract": contract},
            "result": {"manifest_sha256": identity["manifest_sha256"], "composition": identity}}
        report = self.write("current-core/build.json", build_value)
        return manifest, report, manifest_value, build_value, graph

    def rebind_current_core_report(self, manifest, report):
        """Keep unrelated outer pins valid when testing a specific inner guard."""
        value = json.loads(manifest.read_bytes())
        build = json.loads(report.read_bytes())
        pin = sha256(manifest.read_bytes()).hexdigest()
        build["result"]["manifest_sha256"] = pin
        build["result"]["composition"]["manifest_sha256"] = pin
        build["result"]["composition"]["source_map_sha256"] = value["source_map_sha256"]
        self.write(report, build)

    def test_current_v3_requires_explicit_selection_and_preserves_legacy_default(self):
        manifest, report, _, _, _ = self.current_core_records()
        with self.assertRaises(ValueError):
            ci.select_manifest("core", manifest, report)
        selected = ci.select_manifest("core", manifest, report,
                                      source_count_contract=ci.CORE_SOURCE_COUNT_V3["selection"])
        self.assertTrue(selected["selection_only"])
        self.assertFalse(selected["mcp_qualification_inherited"])
        for kind in ("module", "generation", "generation_core"):
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                ci.select_manifest(kind, manifest, report,
                                   source_count_contract=ci.CORE_SOURCE_COUNT_V3["selection"])

    def test_current_v3_rejects_schema_profile_target_and_extra_manifest_fields(self):
        for field, value in (("schema", "other"), ("profile", ci.BUILD_STATUSES["core"][1]),
                             ("target", "aarch64-unknown-linux-gnu"), ("qualification", "release"),
                             ("unexpected", True)):
            manifest, report, original, _, _ = self.current_core_records()
            self.write(manifest, {**original, field: value})
            self.rebind_current_core_report(manifest, report)
            with self.subTest(field=field), self.assertRaises(ValueError):
                ci.select_manifest("core", manifest, report,
                                   source_count_contract=ci.CORE_SOURCE_COUNT_V3["selection"])

    def test_current_v3_contract_is_closed_and_every_field_and_type_is_bound(self):
        for field in ci.CORE_SOURCE_COUNT_V3:
            manifest, report, original, _, _ = self.current_core_records()
            value = deepcopy(original)
            del value["source_count_contract"][field]
            self.write(manifest, value)
            self.rebind_current_core_report(manifest, report)
            with self.subTest(field=field, change="missing"), self.assertRaises(ValueError):
                ci.select_manifest("core", manifest, report,
                                   source_count_contract=ci.CORE_SOURCE_COUNT_V3["selection"])
            value = deepcopy(original)
            old = value["source_count_contract"][field]
            value["source_count_contract"][field] = (int(old) if type(old) is bool else
                                                    float(old) if type(old) is int else "other")
            self.write(manifest, value)
            self.rebind_current_core_report(manifest, report)
            with self.subTest(field=field, change="type-or-value"), self.assertRaises(ValueError):
                ci.select_manifest("core", manifest, report,
                                   source_count_contract=ci.CORE_SOURCE_COUNT_V3["selection"])
        value = deepcopy(original)
        value["source_count_contract"]["unknown"] = True
        self.write(manifest, value)
        self.rebind_current_core_report(manifest, report)
        with self.assertRaises(ValueError):
            ci.select_manifest("core", manifest, report,
                               source_count_contract=ci.CORE_SOURCE_COUNT_V3["selection"])

    def test_current_v3_binds_both_source_map_files_and_refuses_replacement(self):
        for name in ("core-source-map.json", "source-map.json"):
            for change in ("remove", "same-length-replace"):
                manifest, report, _, _, _ = self.current_core_records()
                path = manifest.parent / name
                raw = path.read_bytes()
                if change == "remove":
                    path.unlink()
                else:
                    at = raw.index(b"sha256") + len(b"sha256")
                    self.write(path, raw[:at] + raw[at:].replace(b"a", b"b", 1))
                    if path.read_bytes() == raw:
                        self.write(path, b" " + raw[1:])
                with self.subTest(name=name, change=change), self.assertRaises((ValueError, OSError)):
                    ci.select_manifest("core", manifest, report,
                                       source_count_contract=ci.CORE_SOURCE_COUNT_V3["selection"])

    def test_current_v3_rejects_rebound_incomplete_or_mismatched_source_domains(self):
        mutations = (
            lambda v: v["files"].pop("tools/source.py"),
            lambda v: v["source_domains"]["module"].update(files=True),
            lambda v: v["source_domains"]["cold"]["members"].append("docs/HIA_SELFHOST_CORE_SUPPORT.json"),
            lambda v: v["source_domains"]["complete_capture"].update(bytes=0),
            lambda v: v["source_domains"]["generated_contract"].update(path="other"),
            lambda v: v["source_domains"]["module"].update(members=["docs/HIA_SELFHOST_CORE_SUPPORT.json"]),
            lambda v: v["source_count_contract"].update(complete_capture_maximum_files=4097),
            lambda v: v.update(schema="hepta.audit.current-v9-module-native-core-source-map.v2"),
            lambda v: v.update(extra=True),
        )
        for number, mutate in enumerate(mutations):
            manifest, report, value, _, graph = self.current_core_records()
            mutate(graph)
            path = self.write(manifest.parent / "core-source-map.json", graph)
            raw = path.read_bytes()
            value["files"]["core-source-map.json"] = {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
            value["source_map_sha256"] = sha256(raw).hexdigest()
            self.write(manifest, value)
            self.rebind_current_core_report(manifest, report)
            with self.subTest(number=number), self.assertRaises(ValueError):
                ci.select_manifest("core", manifest, report,
                                   source_count_contract=ci.CORE_SOURCE_COUNT_V3["selection"])

    def test_current_v3_build_requires_matching_schema_scope_and_composition(self):
        for field, changed in (("schema", "other"), ("scope", {}), ("composition", {}),
                               ("source_map_sha256", "0" * 64)):
            manifest, report, _, build, _ = self.current_core_records()
            if field == "composition":
                build["result"]["composition"] = changed
            elif field == "source_map_sha256":
                build["result"]["composition"][field] = changed
            else:
                build[field] = changed
            self.write(report, build)
            with self.subTest(field=field), self.assertRaises(ValueError):
                ci.select_manifest("core", manifest, report,
                                   source_count_contract=ci.CORE_SOURCE_COUNT_V3["selection"])

    def current_core_objects(self):
        _, root, worker = self.objects("core")
        manifest, report, _, build, _ = self.current_core_records()
        worker["manifest_sha256"] = sha256(manifest.read_bytes()).hexdigest()
        self.write(root / "report.json", worker)
        for name in ("build-receipt.json", "complete-compiler-build.json"):
            value = json.loads((root / name).read_bytes())
            value["native_build"]["producer_receipt"]["native_core_installation"] = deepcopy(build["result"]["composition"])
            self.write(root / name, value)
        return manifest, root, report

    def test_current_v3_objects_retain_both_receipts_and_object_only_authority(self):
        manifest, root, _ = self.current_core_objects()
        value = ci.select_objects("core", manifest, root,
                                  source_count_contract=ci.CORE_SOURCE_COUNT_V3["selection"])
        self.assertEqual(set(value["objects"]), {"word", "complete"})
        self.assertTrue(value["object_only"])
        self.assertEqual(value["generated_object_invocations"], 0)
        self.assertTrue(value["object_pins_are_not_mcp_qualification"])
        with self.assertRaises(ValueError):
            ci.select_objects("core", manifest, root)

    def test_current_v3_object_identity_cannot_substitute_contract_or_source_map(self):
        for filename in ("build-receipt.json", "complete-compiler-build.json"):
            for field, changed in (("schema", "other"), ("profile", ci.BUILD_STATUSES["core"][1]),
                                   ("source_count_contract", {}), ("source_map_sha256", "0" * 64),
                                   ("manifest_sha256", "0" * 64), ("scope", {})):
                manifest, root, _ = self.current_core_objects()
                value = json.loads((root / filename).read_bytes())
                value["native_build"]["producer_receipt"]["native_core_installation"][field] = changed
                self.write(root / filename, value)
                with self.subTest(filename=filename, field=field), self.assertRaises(ValueError):
                    ci.select_objects("core", manifest, root,
                                      source_count_contract=ci.CORE_SOURCE_COUNT_V3["selection"])

    def test_current_v3_object_bytes_still_require_the_original_producer_receipt(self):
        for filename in ("candidate.o", "complete-compiler.o"):
            manifest, root, _ = self.current_core_objects()
            self.write(root / filename, b"substituted object")
            with self.subTest(filename=filename), self.assertRaisesRegex(ValueError, "original producer receipt"):
                ci.select_objects("core", manifest, root,
                                  source_count_contract=ci.CORE_SOURCE_COUNT_V3["selection"])

    def test_current_v3_cli_passes_only_the_explicit_contract_to_both_selectors(self):
        manifest, root, report = self.current_core_objects()
        with patch.dict(os.environ, {}, clear=True), redirect_stdout(io.StringIO()):
            for command, arguments in (
                    ("manifest", ["--path", str(manifest), "--build-report", str(report)]),
                    ("objects", ["--manifest", str(manifest), "--worker-root", str(root)])):
                with self.subTest(command=command):
                    self.assertEqual(ci.main([command, "--kind", "core",
                        "--source-count-contract", ci.CORE_SOURCE_COUNT_V3["selection"],
                        *arguments, "--output", str(self.root / (command + "-selected.json"))]), 0)


class WorkflowControls(unittest.TestCase):
    def workflow(self):
        return (ROOT / ".github/workflows/hia-current-module-core.yml").read_text()


    def require_current_registry_gate(self, workflow):
        blocks = {}
        for block in workflow.split("      - name: "):
            found = re.search(r"^        id: ([a-z_]+)$", block, re.MULTILINE)
            if found:
                blocks[found[1]] = block
        commands = [shlex.split(line.strip()) for line in blocks["ci_controls"].splitlines()
                    if line.lstrip().startswith("python ")
                    and "scripts/test_hia_current_module_core_ci.py" in line]
        self.assertEqual(len(commands), 1)
        argv = commands[0]
        self.assertEqual(argv[:4], ["python", "-I", "-B", "scripts/test_hia_current_module_core_ci.py"])
        self.assertEqual(argv.count("--current-core-root"), 1)
        at = argv.index("--current-core-root")
        self.assertEqual(argv[at:at + 2], ["--current-core-root", "hia-source"])

    def test_current_core_registry_gate_cannot_be_silently_omitted(self):
        workflow = self.workflow()
        self.require_current_registry_gate(workflow)
        removed = workflow.replace(" --current-core-root hia-source", "")
        changed = workflow.replace("--current-core-root hia-source", "--current-core-root ../other")
        duplicated = workflow.replace("--current-core-root hia-source",
                                      "--current-core-root hia-source --current-core-root hia-source")
        commented = removed.replace("python -I -B scripts/test_hia_current_module_core_ci.py",
            "# python -I -B scripts/test_hia_current_module_core_ci.py --current-core-root hia-source\n"
            "          python -I -B scripts/test_hia_current_module_core_ci.py")
        for label, value in (("removed", removed), ("changed", changed),
                             ("duplicated", duplicated), ("comment-only", commented)):
            self.assertNotEqual(value, workflow)
            with self.subTest(label=label), self.assertRaises(AssertionError):
                self.require_current_registry_gate(value)

    def test_retained_independent_source_pair_keeps_only_its_original_profiles(self):
        workflow = (ROOT / ".github/workflows/hia-m3-native-core-source-pair.yml").read_text()
        self.assertIn("M3_RUNTIME_SOURCE_SHA: 'b8a4cf5a86c02bc153b885eefc3faac570ea2b33'", workflow)
        self.assertIn("M3_CORE_SOURCE_SHA: 'd0be133fa5ba249fcf48f7793f8cda4b7cbd6bb8'", workflow)
        self.assertIn("scope=independent retained d0be M3 native Core source pair", workflow)
        self.assertIn("ref: " + "$" + "{{ env.M3_RUNTIME_SOURCE_SHA }}", workflow)
        self.assertIn("on:\n  workflow_dispatch:\n", workflow)
        self.assertNotIn("  push:", workflow)
        self.assertNotIn("generation_core_json", workflow)
        ids = re.findall(r"^        id: ([a-z_]+)$", workflow, re.MULTILINE)
        self.assertEqual(ids, list(ci.STAGES + ci.PROFILE_STAGES["generation"]
                                  + ci.PROFILE_STAGES["generation_core"]))
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(workflow.count("--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd"), 4)
        self.assertEqual(workflow.count("if: always()"), 4)
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertIn("python-version: '3.14'", workflow)
        self.assertIn("rustup toolchain install 1.95.0 --profile minimal", workflow)
        self.assertNotIn("--timeout", workflow)
        self.assertNotIn("GITHUB_ACTIONS:", workflow)
        self.assertNotIn("RUNNER_ENVIRONMENT:", workflow)
        for kind, profile in ci.PROFILES.items():
            self.assertIn("--worker-profile " + profile, workflow)
            self.assertIn("--" + kind.replace("_", "-") + "-mcp-report", workflow)
            self.assertIn("/" + kind + "-mcp/", workflow)


    def test_parallel_lanes_keep_every_original_dependency_and_separate_outcomes(self):
        workflow = self.workflow()
        lanes = ("module_core", "generation", "generation_core", "generation_core_json")
        self.assertIn("    strategy:\n      fail-fast: false\n      matrix:\n"
                      "        lane: [" + ", ".join(lanes) + "]", workflow)
        selected = {lane: set() for lane in lanes}
        guards = {
            "matrix.lane == 'module_core'": {"module_core"},
            "matrix.lane != 'module_core'": set(lanes[1:]),
            "matrix.lane == 'generation'": {"generation"},
            "(matrix.lane == 'generation_core' || matrix.lane == 'generation_core_json')": set(lanes[2:]),
            "matrix.lane == 'generation_core'": {"generation_core"},
            "matrix.lane == 'generation_core_json'": {"generation_core_json"},
        }
        outcome_commands = {
            "module_core": "scripts/hia_current_module_core_ci.py outcomes",
            "generation": "scripts/hia_current_module_core_ci.py generation-outcomes",
            "generation_core": "scripts/hia_current_module_core_ci.py generation-core-outcomes",
            "generation_core_json": "scripts/hia_current_module_json_ci.py outcomes",
        }
        observed_outcomes = {}
        for block in workflow.split("      - name: "):
            found = re.search(r"^        id: ([a-z_]+)$", block, re.MULTILINE)
            condition = re.search(r"^        if: (.+)$", block, re.MULTILINE)
            if found:
                identity = found[1]
                if condition is None:
                    self.assertIn(identity, ci.COMMON_STAGES)
                    owners = set(lanes)
                else:
                    matches = [owners for guard, owners in guards.items()
                               if condition[1].startswith("${{ " + guard + " && ")]
                    self.assertEqual(len(matches), 1, identity)
                    owners = matches[0]
                    self.assertNotIn(identity, ci.COMMON_STAGES)
                for lane in owners:
                    selected[lane].add(identity)
            elif condition and condition[1].startswith("always() && matrix.lane == "):
                lane = condition[1].removeprefix("always() && matrix.lane == ").strip("'")
                self.assertIn(lane, lanes)
                self.assertNotIn(lane, observed_outcomes)
                self.assertIn(outcome_commands[lane], block)
                self.assertIn("HIA_CI_STEPS_JSON: ${{ toJSON(steps) }}", block)
                observed_outcomes[lane] = True
        fifth = {"generation_core_json_" + suffix for suffix in
                 ("source_controls", "interrupt", "build", "manifest", "controls", "worker", "objects", "mcp")}
        expected = {
            "module_core": set(ci.STAGES),
            "generation": set(ci.required_stages("generation")),
            "generation_core": set(ci.required_stages("generation_core")),
            "generation_core_json": set(ci.COMMON_STAGES)
                | set(ci.PROFILE_STAGES["generation"][:-1])
                | set(ci.PROFILE_STAGES["generation_core"][:-1]) | fifth,
        }
        self.assertEqual(selected, expected)
        self.assertEqual(set(observed_outcomes), set(lanes))
        self.assertIn("name: hia-current-module-core-${{ matrix.lane }}-${{ github.sha }}-${{ github.run_attempt }}",
                      workflow)

    def test_all_required_stages_exist_without_replacing_original_budgets(self):
        workflow = self.workflow()
        ids = re.findall(r"^        id: ([a-z_]+)$", workflow, re.MULTILINE)
        fifth = tuple("generation_core_json_" + suffix for suffix in (
            "source_controls", "interrupt", "build", "manifest", "controls", "worker", "objects", "mcp"))
        self.assertEqual(ids, list(ci.STAGES + ci.PROFILE_STAGES["generation"] + ci.PROFILE_STAGES["generation_core"] + fifth))
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(re.findall(r"^    timeout-minutes: (.+)$", workflow, re.MULTILINE),
                         ["${{ matrix.lane == 'generation_core_json' && 90 || 60 }}"])
        self.assertIn("python-version: '3.14'", workflow)
        self.assertIn("rustup toolchain install 1.95.0 --profile minimal", workflow)
        self.assertIn("ref: " + "$" + "{{ github.sha }}", workflow)
        self.assertIn("--pair config/hia-source-pair.json", workflow)
        self.assertEqual(workflow.count("--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd"), 5)
        self.assertNotIn("GITHUB_ACTIONS:", workflow)
        self.assertNotIn("RUNNER_ENVIRONMENT:", workflow)
        self.assertNotIn("--timeout", workflow)
        self.assertEqual(workflow.count("if: always()"), 5)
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



def current_core_registry_controls(core_root):
    """Opt-in cross-repository checks for the workflow's actual paired checkout."""
    class CurrentCoreRegistryControls(unittest.TestCase):
        @classmethod
        def setUpClass(cls):
            cls.core_root = Path(core_root).resolve(strict=True)
            path = cls.core_root / "hepta/hia_current_module_sources.py"
            raw, _ = ci.snapshot(path, 65536)
            spec = importlib.util.spec_from_file_location("paired_core_source_declaration", path)
            cls.declaration = importlib.util.module_from_spec(spec)
            exec(compile(raw, str(path), "exec"), cls.declaration.__dict__)
            cls.profile = cls.declaration.module_profile_for_producer("hia_module_compiler_v9_core_producer")
            cls.workflow = (ROOT / ".github/workflows/hia-current-module-core.yml").read_text()

        def test_current_workflow_matches_declared_build_arguments(self):
            declared = self.profile["current_native_core_build_arguments"]
            self.assertEqual(len(declared), 2)
            self.assertEqual(declared[0], "--source-count-contract")
            self.assertEqual(declared[1], self.profile["current_native_core_build_source_count_contract"])
            blocks = {}
            for block in self.workflow.split("      - name: "):
                found = re.search(r"^        id: ([a-z_]+)$", block, re.MULTILINE)
                if found:
                    blocks[found[1]] = block
            for identity in ("core_build", "core_controls", "core_pin", "core_objects"):
                lines = blocks[identity].splitlines()
                start = next(i for i, line in enumerate(lines) if line.lstrip().startswith("python -I -B "))
                command = []
                for line in lines[start:]:
                    command.append(line.rstrip().removesuffix("\\"))
                    if not line.rstrip().endswith("\\"):
                        break
                argv = shlex.split(" ".join(command))
                with self.subTest(step=identity):
                    self.assertEqual(argv.count(declared[0]), 1)
                    at = argv.index(declared[0])
                    self.assertEqual(argv[at:at + 2], declared)
            controls = blocks["ci_controls"]
            self.assertIn("test_hia_current_module_core_ci.py --current-core-root hia-source", controls)

        def test_runtime_intake_matches_the_complete_paired_core_declaration(self):
            selected = self.profile["current_native_core_build_source_count_contract"]
            actual = self.declaration.module_native_core_source_count_contract(selected)
            self.assertEqual(json.dumps(ci.CORE_SOURCE_COUNT_V3, sort_keys=True),
                             json.dumps(actual, sort_keys=True))
            self.assertIn(actual, self.profile["native_core_source_count_contracts"])
            self.assertFalse(actual["source_declaration_is_qualification"])

    return CurrentCoreRegistryControls


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--current-core-root", type=Path)
    known, remaining = parser.parse_known_args()
    if known.current_core_root is not None:
        CurrentCoreRegistryControls = current_core_registry_controls(known.current_core_root)
    unittest.main(argv=[sys.argv[0], *remaining])
