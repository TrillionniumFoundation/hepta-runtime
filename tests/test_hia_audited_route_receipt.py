#!/usr/bin/env python3
"""Offline controls for source-bound HIA route aggregation; no native execution."""

import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("audited_receipts", ROOT / "scripts/hia_audited_route_receipt.py")
receipt = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(receipt)


class RouteReceiptControls(unittest.TestCase):
    def setUp(self):
        self.cov, self.cov_id = receipt.coverage(ROOT)
        self.ctx = {"repository": receipt.REPOSITORY, "run_id": "12345", "run_attempt": "2",
                    "runtime": {"commit": "1" * 40, "tree": "2" * 40}, "hepta_commit": "3" * 40}
        self.binary = b"\x7fELF synthetic receipt-control fixture, never executed"
        self.lock = b"synthetic Cargo.lock\n"
        self.manifest = {"schema": "hepta.runtime.audited-shared-build.v1", "context": self.ctx,
                         "build_command": receipt.BUILD_COMMAND, "coverage": self.cov_id,
                         "cargo_lock_sha256": sha256(self.lock).hexdigest(),
                         "binary": {"name": "hepta-runtime", "bytes": len(self.binary),
                                    "sha256": sha256(self.binary).hexdigest(), "executable_mode": "0755"}}
        self.manifest_sha = sha256(receipt.encoded(self.manifest)).hexdigest()
        self.hepta = {"commit": "3" * 40, "tree": "4" * 40}

    def outcomes(self, route):
        omitted = {"integration"} if route == "complete-pipeline" else {
            "complete_pipeline_mcp", "complete_pipeline_object_consumer"}
        return {key: "skipped" if key in omitted else "success" for key in receipt.STAGES}

    def stage(self, route):
        outcomes = self.outcomes(route)
        common = {"build", "cold", "language", "integration", "source_controls"}
        typed = {"typed_installed", "typed_agent", "typed_selection"}
        return {"schema": "hepta.runtime.common-candidate-route-stages.v3", "route": route, "status": "PASS",
                "runtime_source": self.ctx["runtime"]["commit"], "hepta_source": self.ctx["hepta_commit"],
                "original_job_timeout_minutes": 60,
                "original_stage_outcomes": {key: outcomes[key] for key in common},
                "typed_stage_outcomes": {key: outcomes[key] for key in typed},
                "complete_pipeline_stage_outcomes": {key: outcomes[key] for key in receipt.STAGES - common - typed}}

    def native_report(self, route="native-main"):
        return {"schema": "hepta.runtime.hia-native-helper-integration.v1", "status": "PASS",
                "cleanup_errors": [], "sources": {"runtime": self.ctx["runtime"], "hepta": self.hepta},
                "sources_after": {"runtime": self.ctx["runtime"], "hepta": self.hepta},
                "runtime_binary_sha256": self.manifest["binary"]["sha256"],
                "client_sha256": self.cov["native_driver_sha256"],
                "checks": dict.fromkeys(self.cov["native_route_checks"][route], True)}

    def rows(self):
        result = []
        for route in receipt.ROUTES:
            checks = self.cov["pipeline_report_checks"] if route == "complete-pipeline" else {
                "hia-common-native": self.cov["native_route_checks"][route]}
            result.append({"schema": "hepta.runtime.audited-route-receipt.v1", "status": "PASS", "route": route,
                "build_manifest": copy.deepcopy(self.manifest), "build_manifest_sha256": self.manifest_sha,
                "coverage": self.cov_id, "hepta": copy.deepcopy(self.hepta),
                "original_reports": {key: {"bytes": 1, "sha256": "5" * 64, "checks": sorted(value)}
                                     for key, value in checks.items()}, "stage_outcomes": self.outcomes(route),
                "native_features": self.cov["native_route_features"].get(route, [])})
        return result

    def aggregate(self, rows):
        return receipt.aggregate_receipts(rows, self.manifest_sha, self.ctx, self.cov, self.cov_id)

    def test_complete_coverage_uses_three_routes_and_preserves_original_scope(self):
        result = self.aggregate(self.rows())
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["native_original_assertion_union"], 123)
        self.assertFalse(result["single_runner_monolith_replayed"])
        self.assertFalse(result["historical_failures_reclassified"])
        for route in receipt.ROUTES:
            self.assertEqual(receipt.check_stages(self.stage(route), route, self.ctx), self.outcomes(route))
        for route in receipt.ROUTES[:2]:
            self.assertEqual(receipt.check_report(self.native_report(route), self.cov["native_route_checks"][route],
                self.ctx, self.manifest, native=True, driver_sha=self.cov["native_driver_sha256"]), self.hepta)

    def test_missing_duplicate_and_foreign_routes_are_rejected(self):
        cases = [self.rows()[:2], self.rows() + [self.rows()[0]], [self.rows()[0], self.rows()[0], self.rows()[2]]]
        other = self.rows(); other[1]["route"] = "native"; cases.append(other)
        for rows in cases:
            with self.subTest(routes=[row["route"] for row in rows]), self.assertRaises(ValueError):
                self.aggregate(rows)

    def test_wrong_run_attempt_source_tree_binary_and_manifest_are_rejected(self):
        mutations = [lambda row: row["build_manifest"]["context"].update(run_attempt="1"),
                     lambda row: row["build_manifest"]["context"]["runtime"].update(tree="9" * 40),
                     lambda row: row["build_manifest"]["binary"].update(sha256="9" * 64),
                     lambda row: row.update(build_manifest_sha256="9" * 64),
                     lambda row: row["hepta"].update(tree="9" * 40),
                     lambda row: row.update(status="HOLD")]
        for index, mutate in enumerate(mutations):
            rows = self.rows(); mutate(rows[1])
            with self.subTest(index=index), self.assertRaises(ValueError):
                self.aggregate(rows)

    def test_each_original_gate_and_feature_is_required(self):
        for route in receipt.ROUTES:
            for key, value in self.outcomes(route).items():
                if value != "success":
                    continue
                rows = self.rows(); row = next(r for r in rows if r["route"] == route)
                row["stage_outcomes"][key] = "skipped"
                with self.subTest(route=route, stage=key), self.assertRaises(ValueError):
                    self.aggregate(rows)
        rows = self.rows(); rows[0]["native_features"] = rows[0]["native_features"][:-1]
        with self.assertRaises(ValueError):
            self.aggregate(rows)

    def test_cross_section_duplicate_cannot_hide_a_failed_original_stage(self):
        stage = self.stage("native-main")
        stage["original_stage_outcomes"]["build"] = "failure"
        stage["typed_stage_outcomes"]["build"] = "success"
        with self.assertRaisesRegex(ValueError, "duplicate or missing stage"):
            receipt.check_stages(stage, "native-main", self.ctx)
        for key in ("original_stage_outcomes", "typed_stage_outcomes", "complete_pipeline_stage_outcomes"):
            stage = self.stage("native-main"); stage[key] = []
            with self.subTest(section=key), self.assertRaisesRegex(ValueError, "sections must be objects"):
                receipt.check_stages(stage, "native-main", self.ctx)

    def test_each_native_assertion_cannot_be_dropped_or_truthy_instead_of_true(self):
        for route in receipt.ROUTES[:2]:
            for key in self.cov["native_route_checks"][route]:
                for replacement in (None, 1, "true", False):
                    report = self.native_report(route)
                    if replacement is None:
                        del report["checks"][key]
                    else:
                        report["checks"][key] = replacement
                    with self.subTest(route=route, check=key, replacement=replacement), self.assertRaises(ValueError):
                        receipt.check_report(report, self.cov["native_route_checks"][route], self.ctx,
                                             self.manifest, native=True, driver_sha=self.cov["native_driver_sha256"])
        rows = self.rows(); rows[0]["original_reports"]["hia-common-native"]["checks"].pop()
        with self.assertRaises(ValueError):
            self.aggregate(rows)

    def test_report_cleanup_binary_sources_and_driver_are_bound(self):
        mutations = [lambda r: r.update(cleanup_errors=["unconfirmed owner"]),
                     lambda r: r.update(status="HOLD"),
                     lambda r: r.update(runtime_binary_sha256="8" * 64),
                     lambda r: r.update(client_sha256="8" * 64),
                     lambda r: r.update(sources_after={})]
        for mutate in mutations:
            r = self.native_report(); mutate(r)
            with self.assertRaises(ValueError):
                receipt.check_report(r, self.cov["native_route_checks"]["native-main"], self.ctx,
                                     self.manifest, native=True, driver_sha=self.cov["native_driver_sha256"])

    def test_changed_downloaded_binary_is_refused_before_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root / "Cargo.lock").write_bytes(self.lock)
            binary = root / "hepta-runtime"; binary.write_bytes(self.binary)
            manifest = root / "manifest.json"; manifest.write_bytes(receipt.encoded(self.manifest))
            args = SimpleNamespace(source=root, manifest=manifest, binary=binary, expected_manifest=self.manifest_sha)
            with patch.object(receipt, "context", return_value=self.ctx), patch.object(receipt, "coverage", return_value=(self.cov, self.cov_id)):
                receipt.verify_build(args)
                binary.write_bytes(self.binary[:-1] + b"!")
                with self.assertRaisesRegex(ValueError, "Runtime binary changed"):
                    receipt.verify_build(args)

    def test_route_files_join_only_after_actual_consumer_flag_and_full_coverage(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root / "Cargo.lock").write_bytes(self.lock)
            binary = root / "hepta-runtime"; binary.write_bytes(self.binary)
            manifest = root / "manifest.json"; manifest.write_bytes(receipt.encoded(self.manifest))
            rows = []
            for route in receipt.ROUTES:
                evidence = root / route; stage = evidence / "hia-common-stage"; stage.mkdir(parents=True)
                (stage / "stage-outcomes.json").write_bytes(receipt.encoded(self.stage(route)))
                selections = self.cov["pipeline_report_checks"] if route == "complete-pipeline" else {
                    "hia-common-native": self.cov["native_route_checks"][route]}
                for directory, checks in selections.items():
                    folder = evidence / directory; folder.mkdir()
                    report = self.native_report("native-main" if route == "complete-pipeline" else route)
                    if route == "complete-pipeline":
                        report.update(schema="hepta.runtime.complete-pipeline-source-mcp.v1",
                                      checks=dict.fromkeys(checks, True),
                                      external_object_consumer={"status": "PASS", "generated_object_executed": True})
                    (folder / "report.json").write_bytes(receipt.encoded(report))
                args = SimpleNamespace(source=root, manifest=manifest, binary=binary, expected_manifest=self.manifest_sha,
                                       route=route, evidence=evidence, output=stage / "route-receipt.json")
                with patch.object(receipt, "context", return_value=self.ctx), patch.object(receipt, "coverage", return_value=(self.cov, self.cov_id)):
                    receipt.route_receipt(args)
                rows.append(json.loads(args.output.read_bytes()))
            self.assertEqual(self.aggregate(rows)["status"], "PASS")
            consumer = root / "complete-pipeline/hia-complete-pipeline-object-consumer/report.json"
            report = json.loads(consumer.read_bytes()); report["external_object_consumer"]["generated_object_executed"] = False
            consumer.write_bytes(receipt.encoded(report)); args.output = root / "rejected-receipt.json"
            with patch.object(receipt, "context", return_value=self.ctx), patch.object(receipt, "coverage", return_value=(self.cov, self.cov_id)):
                with self.assertRaisesRegex(ValueError, "consumer did not execute"):
                    receipt.route_receipt(args)
            self.assertFalse(args.output.exists())


if __name__ == "__main__":
    unittest.main()
