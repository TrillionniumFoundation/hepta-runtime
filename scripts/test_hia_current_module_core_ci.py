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
                    installation: {"manifest_sha256": pin}}}})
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
        for kind, other in (("module", "core"), ("core", "module")):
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

    def summary_fixture(self):
        steps = {name: {"outcome": "success"} for name in ci.STAGES}
        reports, paths = {}, {}
        for kind, profile in ci.PROFILES.items():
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


class WorkflowControls(unittest.TestCase):
    def workflow(self):
        return (ROOT / ".github/workflows/hia-current-module-core.yml").read_text()

    def test_all_required_stages_exist_without_replacing_original_budgets(self):
        workflow = self.workflow()
        ids = re.findall(r"^        id: ([a-z_]+)$", workflow, re.MULTILINE)
        self.assertEqual(ids, list(ci.STAGES))
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertIn("python-version: '3.14'", workflow)
        self.assertIn("rustup toolchain install 1.95.0 --profile minimal", workflow)
        self.assertIn("ref: " + "$" + "{{ github.sha }}", workflow)
        self.assertIn("--pair config/hia-source-pair.json", workflow)
        self.assertEqual(workflow.count("--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd"), 2)
        self.assertNotIn("GITHUB_ACTIONS:", workflow)
        self.assertNotIn("RUNNER_ENVIRONMENT:", workflow)
        self.assertNotIn("--timeout", workflow)
        self.assertEqual(workflow.count("if: always()"), 2)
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
                manifest = "/core-build/installation-files/module-core-manifest.json" if kind == "core" else (
                    "/module-build/installation-files/module-manifest.json")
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


if __name__ == "__main__":
    unittest.main()
