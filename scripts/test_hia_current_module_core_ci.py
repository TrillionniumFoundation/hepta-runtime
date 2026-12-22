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

    def objects(self):
        # File/receipt fixtures test byte binding only; no ELF or native result.
        manifest = self.write("manifest.json", {"fixture": "selection only"})
        value = {"status": "ACTUAL_INSTALLED_CURRENT_V9_MODULE_NATIVE_CORE_WORKER_TOOL_PATH_PASS",
            "manifest_sha256": sha256(manifest.read_bytes()).hexdigest(), "checks": {"fixture": True},
            "scope": {"object_only": True, "generated_object_invocations": 0, "rust_mcp_exercised": False}}
        self.write("worker/report.json", value)
        for filename, receipt in (("candidate.o", "build-receipt.json"),
                                  ("complete-compiler.o", "complete-compiler-build.json")):
            raw = ("byte-boundary fixture " + filename).encode()
            self.write("worker/" + filename, raw)
            pin = sha256(raw).hexdigest()
            self.write("worker/" + receipt, {"output_kind": "object", "native_artifact": {"sha256": pin},
                "native_build": {"producer_receipt": {"artifact_sha256": pin, "artifact_bytes": len(raw)}}})
        return manifest, self.root / "worker", value

    def test_object_pins_are_derived_from_both_actual_files(self):
        manifest, root, _ = self.objects()
        selected = ci.select_objects(manifest, root)
        for name, file in (("word", "candidate.o"), ("complete", "complete-compiler.o")):
            raw = (root / file).read_bytes()
            self.assertEqual(selected["objects"][name]["sha256"], sha256(raw).hexdigest())
            self.assertEqual(selected["objects"][name]["bytes"], len(raw))
        self.assertTrue(selected["object_pins_are_not_mcp_qualification"])

    def test_failed_or_incomplete_local_worker_cannot_supply_mcp_pins(self):
        manifest, root, value = self.objects()
        for field, changed in (("status", "FAIL"), ("checks", {}), ("checks", {"fixture": False}),
                               ("manifest_sha256", "0" * 64), ("scope", {})):
            self.write("worker/report.json", {**value, field: changed})
            with self.subTest(field=field), self.assertRaises(ValueError):
                ci.select_objects(manifest, root)

    def test_changed_or_missing_object_does_not_inherit_a_previous_receipt(self):
        manifest, root, _ = self.objects()
        (root / "complete-compiler.o").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "original producer receipt"):
            ci.select_objects(manifest, root)
        (root / "candidate.o").unlink()
        with self.assertRaises(OSError):
            ci.select_objects(manifest, root)

    def summary_fixture(self):
        steps = {name: {"outcome": "success"} for name in ci.STAGES}
        mcp = {"schema": "hepta.runtime.current-v9-module-mcp.v1",
            "status": "PASS", "checks": {"predicate_fixture": True}, "cleanup_errors": [],
            "scope": {"selected_profile": ci.PROFILE, "object_only": True,
                      "generated_object_invocations": 0, "production_deployed": False},
            "sources": {"runtime": {"commit": "a" * 40}, "hepta": {"commit": "b" * 40}}}
        return steps, mcp, self.write("mcp.json", mcp)

    def test_summary_needs_every_stage_and_a_matching_mcp_report(self):
        steps, _, path = self.summary_fixture()
        self.assertEqual(ci.stage_outcomes(steps, path, "a" * 40, "b" * 40)["status"], "PASS")
        for outcome in ("failure", "skipped", "cancelled", "missing"):
            changed = deepcopy(steps)
            changed["cold"]["outcome"] = outcome
            result = ci.stage_outcomes(changed, path, "a" * 40, "b" * 40)
            with self.subTest(outcome=outcome):
                self.assertEqual(result["status"], "HOLD")
                self.assertFalse(result["runtime_mcp_qualified"])
        del steps["core_worker"]
        self.assertEqual(ci.stage_outcomes(steps, path, "a" * 40, "b" * 40)["status"], "HOLD")

    def test_wrong_mcp_scope_source_or_cleanup_never_passes(self):
        steps, mcp, path = self.summary_fixture()
        variants = [{**mcp, "status": "HOLD"}, {**mcp, "cleanup_errors": ["unreaped"]},
                    {**mcp, "sources": {}}, {**mcp, "checks": {"fixture": False}}]
        for field, value in (("selected_profile", "module-only"), ("generated_object_invocations", 1),
                             ("object_only", False), ("production_deployed", True)):
            variants.append({**mcp, "scope": {**mcp["scope"], field: value}})
        for index, value in enumerate(variants):
            self.write("mcp.json", value)
            with self.subTest(index=index):
                self.assertEqual(ci.stage_outcomes(steps, path, "a" * 40, "b" * 40)["status"], "HOLD")

    def test_missing_mcp_still_writes_hold_and_returns_failure(self):
        output = self.root / "outcomes.json"
        with patch.dict(os.environ, {"HIA_CI_STEPS_JSON": "{}"}), redirect_stdout(io.StringIO()):
            result = ci.main(["outcomes", "--mcp-report", str(self.root / "missing.json"),
                "--runtime-sha", "a" * 40, "--hepta-sha", "", "--output", str(output)])
        self.assertEqual(result, 1)
        self.assertEqual(json.loads(output.read_text())["status"], "HOLD")

    def test_complete_report_is_not_limited_to_one_tool_input(self):
        steps, mcp, path = self.summary_fixture()
        mcp["multiple_tool_observations_fixture"] = "x" * (8 << 20)
        self.write("mcp.json", mcp)
        result = ci.stage_outcomes(steps, path, "a" * 40, "b" * 40)
        self.assertEqual(result["status"], "PASS")
        self.assertGreater(result["mcp_report"]["bytes"], 8 << 20)


class WorkflowControls(unittest.TestCase):
    def test_all_required_stages_exist_without_replacing_original_budgets(self):
        workflow = (ROOT / ".github/workflows/hia-current-module-core.yml").read_text()
        ids = re.findall(r"^        id: ([a-z_]+)$", workflow, re.MULTILINE)
        self.assertEqual(ids, list(ci.STAGES))
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("timeout-minutes: 60", workflow)
        self.assertIn("python-version: '3.14'", workflow)
        self.assertIn("rustup toolchain install 1.95.0 --profile minimal", workflow)
        self.assertIn("ref: ${{ github.sha }}", workflow)
        self.assertIn("--pair config/hia-source-pair.json", workflow)
        self.assertIn("--environment-profile github-disposable-ssh-v1 --allow-disposable-sshd", workflow)
        self.assertNotIn("GITHUB_ACTIONS:", workflow)
        self.assertNotIn("RUNNER_ENVIRONMENT:", workflow)
        self.assertNotIn("--timeout", workflow)
        self.assertEqual(workflow.count("if: always()"), 2)
        self.assertNotIn("/mcp.private/", workflow)


if __name__ == "__main__":
    unittest.main()
