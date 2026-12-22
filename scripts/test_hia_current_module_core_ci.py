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
        if kind == "generation":
            value["complete_compiler"] = {"native_target_executions": 0, "compiler_entry_f0_exported": False}
        root = self.root / kind / "worker"
        self.write(root / "report.json", value)
        installation = "native_core_installation" if kind == "core" else "module_installation"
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
                installation = "native_core_installation" if kind == "core" else "module_installation"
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


class WorkflowControls(unittest.TestCase):
    def workflow(self):
        return (ROOT / ".github/workflows/hia-m3-generational-source-pair.yml").read_text()

    def test_all_required_stages_exist_without_replacing_original_budgets(self):
        workflow = self.workflow()
        ids = re.findall(r"^        id: ([a-z_]+)$", workflow, re.MULTILINE)
        self.assertEqual(ids, list(ci.STAGES + ci.PROFILE_STAGES["generation"]))
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertIn("python-version: '3.14'", workflow)
        self.assertIn("rustup toolchain install 1.95.0 --profile minimal", workflow)
        self.assertIn("ref: " + "$" + "{{ env.M3_RUNTIME_SOURCE_SHA }}", workflow)
        self.assertIn("--pair config/hia-source-pair.json", workflow)
        self.assertEqual(workflow.count("--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd"), 3)
        self.assertNotIn("GITHUB_ACTIONS:", workflow)
        self.assertNotIn("RUNNER_ENVIRONMENT:", workflow)
        self.assertNotIn("--timeout", workflow)
        self.assertEqual(workflow.count("if: always()"), 3)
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
                            "generation": "/generation-build/installation-files/module-generation-manifest.json"}[kind]
                self.assertIn(manifest, objects)
                self.assertIn(manifest, mcp)
                self.assertIn("--worker-profile " + ci.PROFILES[kind], mcp)
                self.assertIn("experiments/hia_compiler_modules_v9_worker/run_mcp_qualification.py", mcp)
                self.assertIn("/" + kind + "-mcp", mcp)
                for subject in ("word", "complete"):
                    for field in ("sha256", "bytes"):
                        self.assertIn("steps." + kind + "_objects.outputs." + subject + "_object_" + field, mcp)
                self.assertIn("--" + kind + "-mcp-report", workflow)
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


if __name__ == "__main__":
    unittest.main()
