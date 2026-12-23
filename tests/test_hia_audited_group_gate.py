#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Offline admission/refusal controls; these fixtures do not execute native code."""
from __future__ import annotations
import argparse
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "scripts/hia_audited_group_gate.py"
gate = types.ModuleType("hia_audited_group_gate")
gate.__file__ = str(HELPER)
exec(compile(HELPER.read_bytes(), str(HELPER), "exec"), gate.__dict__)
ORIGINAL_STAGE_SHA256 = {
    "Bind the original successful Agent fixture manifests for Typed MCP": "53e303152a31f7c01ddb83694ca315a7b7cf8f34accb16b8b1417636f2f998f1",
    "Build the exact Runtime candidate": "ffae6cd028ae1c3b3f22146dffb3dc7674d319eecdcd1ef51fef4367189c84af",
    "Checkout exact Runtime candidate": "2b1249e3adcf363875533020852fd18afc42181fb24b73b02b620f57efab295e",
    "Checkout the frozen Hepta candidate": "96944ac62783aef0c51cf0b5de2bd6f20b5ad0c7f8efe69ceda10029b9c109a3",
    "Complete source pipeline through actual MCP and original SSH owners": "6f98ca4c6e680ca2260f0511be0ce81baa3d024c111f35bab6f0218bcd61aed5",
    "Complete source pipeline through original isolated Agent workers": "1ae36f1675dcf1891ab9821fa976bc77de8afd1a3773baa122cf842546e0ed5f",
    "Complete source pipeline through the original public API and CLI": "42b609e9fed13cf466105f7303a40a5ebe8ca47c3194736169c1a8471ba2c09a",
    "Execute the reviewed MCP object through the same-source HIA linker": "693d831bf67beb1f0f27c60ecf009c65b7c0c30ba3b237a32dd6c6a313a2289a",
    "Install native prerequisites and real OpenSSH": "05d71083bf66190c87b4f15275d314d8367407715770a729e44f87cad50caea2",
    "Install pinned Runtime toolchain": "77a56d340579a2d87ef366ac8f5e31652cfd6855dc48e0b9a7d1e382ee6c1b26",
    "Install qualification Python": "b78fd5a6287eeae3850b4fb53e36f2ef2ee7ab36741facf8cfedf6eda3caa1d5",
    "Language qualification from the same Hepta source": "2bdcb9752830106c8cb191aac57a71b022b7779820159be0ba19a918a64801b2",
    "Original Typed Agent and installed worker controls from the same cold": "3c528f3b5e990fd06a4a22325dadd9445fb543d65682bd1164962e81da277cad",
    "Original Typed installed pipeline controls from the same cold": "2ef4bcfd3b10883b75db1dd72b2af4a6007eb752d4035ae8094be45316b544c2",
    "Original source-only cold replay with unchanged 180-second budget": "403983c190f22a1ec78857397e66152651b0b2dcc7c7559f1b57698078c8bc6f",
    "Preserve candidate source identities": "0327606129fd0bf1ff0f05b92eed44331d33e7470b7d4348a6bef68ba448d9c3",
    "Preserve complete source-pipeline custody and refusal controls": "32280d55d63f422f725313c8ef76dfb0861b38add324e4f3bc9d1f9179672150",
    "Require an exact Hepta source commit": "5d1b4623425651a19c9df26f359bb98b0684d5098554644e1202e1a8e34ada35",
    "Require the complete generated catalog from the exact Hepta checkout": "e86d5ebc6502edb8f9ab82f7ea4913b8e01a9196a58b4c70eea9719968f05d90",
    "Restore original reviewed catalog checker source": "a5f342e607ea5dc22d2de713f4dfa7174e08d7ba7ad2b144979f9b10fbdb0cae",
    "Retain raw qualification reports, source exports and MCP records": "6e1519f7c5852241f4def91c3a73e685ebf4ec3babec344f8cd3561b5c3f2719"
}
RUNTIME = "1" * 40
CORE = "2" * 40
SOURCES = {"runtime": {"commit": RUNTIME, "tree": "3" * 40},
           "hepta": {"commit": CORE, "tree": "4" * 40}}
RUN_ID = "12345"
ATTEMPT = "1"
PIN = {"bytes": 1, "sha256": "5" * 64}

def stage_values(route):
    omitted = {"integration"} if route == "complete-pipeline" else {
        "complete_pipeline_mcp", "complete_pipeline_object_consumer"}
    return {name: "skipped" if name in omitted else "success" for name in gate.STAGES}

def stage_report(route):
    values = stage_values(route)
    return {"status": "PASS", "route": route,
            "runtime_source": RUNTIME, "hepta_source": CORE,
            "original_job_timeout_minutes": 60, "cold_wall_seconds": 180,
            "cold_cleanup_seconds": 3,
            "original_stage_outcomes": {k: v for k, v in values.items()
                                        if not k.startswith(("typed_", "complete_pipeline_"))},
            "typed_stage_outcomes": {k: v for k, v in values.items() if k.startswith("typed_")},
            "complete_pipeline_stage_outcomes": {
                k: v for k, v in values.items() if k.startswith("complete_pipeline_")}}

def report_fixture(route, consumer=False):
    checks = (gate.PIPELINE_CHECKS["consumer" if consumer else "mcp"]
              if route == "complete-pipeline" else gate.GROUPS[route]["checks"])
    result = {"status": "PASS", "cleanup_errors": [], "sources": copy.deepcopy(SOURCES),
              "sources_after": copy.deepcopy(SOURCES),
              "checks": {name: True for name in checks},
              "client_sha256": gate.NATIVE_SOURCE[2]}
    if consumer:
        result["external_object_consumer"] = {
            "status": "PASS", "generated_object_executed": True, "cases_passed": 3,
            "cases": [{"entry": entry, "execution_attempted": True,
                       "execution": {"status": "PASS", "returncode": code, "expected_exit": code,
                                     "wall_limit_seconds": 5, "executable_process_observed": True,
                                     "leader_reaped": True,
                                     "owned_process_group_cleanup_returned": True,
                                     "exact_sealed_bytes_before_and_after": True}}
                      for entry, code in zip(("probe_zero", "probe_five", "probe_eight"), (37, 47, 65))]}
    return result

def group_fixture(route):
    reports = [{"path": "hia-common-native/report.json", **PIN,
                "checks": gate.GROUPS[route]["checks"], "status": "PASS"}]
    if route == "complete-pipeline":
        reports = [{"path": "hia-complete-pipeline-mcp/report.json", **PIN,
                    "checks": gate.PIPELINE_CHECKS["mcp"], "status": "PASS"},
                   {"path": "hia-complete-pipeline-object-consumer/report.json", **PIN,
                    "checks": gate.PIPELINE_CHECKS["consumer"], "status": "PASS"}]
    return {"schema": gate.SCHEMA, "status": "PASS", "route": route,
            "runtime_commit": RUNTIME, "hepta_commit": CORE,
            "run_id": RUN_ID, "run_attempt": ATTEMPT,
            "budgets": copy.deepcopy(gate.BUDGETS), "native_flags": gate.GROUPS[route]["flags"],
            "sources": copy.deepcopy(SOURCES), "catalog_sha256": "6" * 64,
            "stage_report": copy.deepcopy(PIN), "stages": stage_values(route),
            "reports": copy.deepcopy(reports), "error": None,
            "single_original_native_sequence_qualified": False,
            "whole_worker_native": False, "production_activated": False}

def group_fixtures():
    return [group_fixture(route) for route in gate.GROUPS]

def validate(records):
    return gate.validate_records(records, RUNTIME, CORE, RUN_ID, ATTEMPT)

def json_file(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value) + "\n", encoding="utf-8")

class ProfileGroupTests(unittest.TestCase):
    def test_original_harness_and_flag_union_are_preserved(self):
        gate.assert_harness(ROOT)
        expected = {
            "--assembly-v2", "--native-slot-status", "--selfhost-object-producer",
            "--selfhost-scalar-shared-producer", "--selfhost-scalar-shared-execution",
            "--selfhost-scalar-leaf-execution", "--hosted-arm64-objects",
            "--hosted-arm64-object-proofs", "--hosted-arm64-native-owners",
            "--hosted-arm64-native-core-owners", "--hosted-arm64-native-json-core-owners"}
        scalar = set(gate.native_flags("native-scalar"))
        arm = set(gate.native_flags("native-arm64"))
        self.assertEqual(scalar | arm, expected)
        self.assertFalse(scalar & arm)
        self.assertTrue({"--assembly-v2", "--native-slot-status"} <= scalar)
        self.assertEqual(arm, {name for name in expected if name.startswith("--hosted-arm64")})
        for route in ("native", "unknown", "complete-pipeline"):
            with self.subTest(route=route), self.assertRaises(ValueError):
                gate.native_flags(route)
        a = set(gate.GROUPS["native-scalar"]["checks"])
        b = set(gate.GROUPS["native-arm64"]["checks"])
        self.assertEqual((len(a), len(b), len(a & b), len(a | b)), (47, 91, 15, 123))

    def test_every_unchanged_original_workflow_step_is_byte_bound(self):
        workflow = (ROOT / ".github/workflows/hia-audited-candidate-integration.yml").read_text()
        observed = {}
        for part in re.split(r"(?m)(?=^      - name: )", workflow):
            if not part.startswith("      - name: "):
                continue
            part = re.split(r"\n  [a-z0-9-]+:", part, maxsplit=1)[0]
            name = part.splitlines()[0].split(": ", 1)[1]
            self.assertNotIn(name, observed)
            observed[name] = hashlib.sha256((part.rstrip() + "\n").encode()).hexdigest()
        self.assertGreater(len(ORIGINAL_STAGE_SHA256), 15)
        for name, digest in ORIGINAL_STAGE_SHA256.items():
            with self.subTest(step=name):
                self.assertEqual(observed.get(name), digest)
        for fragment in ("route: [native-scalar, native-arm64, complete-pipeline]",
                         "    timeout-minutes: 60\n", "mapfile -t native_args",
                         "native_args[@]", "typed_workspace_args[@]",
                         "python -I -B tests/test_hia_native_helper_mcp_integration.py -v",
                         "python -I -B tests/test_hia_audited_group_gate.py -v",
                         'test "$ORIGINAL_ROUTE_RESULT" = success',
                         "pattern: hia-audited-group-*", "github.run_id", "github.run_attempt"):
            self.assertIn(fragment, workflow)
        self.assertNotIn("continue-on-error", workflow)
        self.assertNotIn("cancel-in-progress: true", workflow)

    def test_all_original_stage_outcomes_required(self):
        for route in gate.GROUPS:
            good = stage_report(route)
            self.assertEqual(gate.validate_outcomes(route, good), stage_values(route))
            for group in ("original_stage_outcomes", "typed_stage_outcomes",
                          "complete_pipeline_stage_outcomes"):
                for stage in good[group]:
                    altered = copy.deepcopy(good)
                    altered[group][stage] = "skipped" if good[group][stage] == "success" else "success"
                    with self.subTest(route=route, stage=stage), self.assertRaises(ValueError):
                        gate.validate_outcomes(route, altered)
            for key in ("original_job_timeout_minutes", "cold_wall_seconds", "cold_cleanup_seconds"):
                altered = copy.deepcopy(good)
                altered[key] += 1
                with self.subTest(route=route, budget=key), self.assertRaises(ValueError):
                    gate.validate_outcomes(route, altered)

    def test_native_reports_require_all_checks_and_completed_source_custody(self):
        for route in ("native-scalar", "native-arm64"):
            good = report_fixture(route)
            self.assertEqual(gate.validate_report(good, SOURCES, route),
                             gate.GROUPS[route]["checks"])
            bads = []
            for key, value in (("status", "STARTED"), ("status", "HOLD"), ("status", None),
                               ("cleanup_errors", ["unreaped"]),
                               ("sources_after", {}), ("client_sha256", "0" * 64)):
                bad = copy.deepcopy(good)
                bad[key] = value
                bads.append(bad)
            bad = copy.deepcopy(good)
            bad["checks"].pop(next(iter(bad["checks"])))
            bads.append(bad)
            bad = copy.deepcopy(good)
            bad["checks"][next(iter(bad["checks"]))] = 1
            bads.append(bad)
            for bad in bads:
                with self.subTest(route=route, bad=bad.get("status")), self.assertRaises(ValueError):
                    gate.validate_report(bad, SOURCES, route)

    def test_complete_pipeline_checks_and_actual_execution_fields_required(self):
        for consumer in (False, True):
            good = report_fixture("complete-pipeline", consumer)
            self.assertTrue(gate.validate_report(good, SOURCES, "complete-pipeline", consumer=consumer))
            bad = copy.deepcopy(good)
            bad["checks"].pop(next(iter(bad["checks"])))
            with self.assertRaises(ValueError):
                gate.validate_report(bad, SOURCES, "complete-pipeline", consumer=consumer)
        good = report_fixture("complete-pipeline", True)
        for index in range(3):
            for field, value in (("returncode", 99), ("expected_exit", 99), ("wall_limit_seconds", 6),
                                 ("leader_reaped", False), ("owned_process_group_cleanup_returned", False),
                                 ("executable_process_observed", False),
                                 ("exact_sealed_bytes_before_and_after", False), ("status", "STARTED")):
                bad = copy.deepcopy(good)
                bad["external_object_consumer"]["cases"][index]["execution"][field] = value
                with self.subTest(case=index, field=field), self.assertRaises(ValueError):
                    gate.validate_report(bad, SOURCES, "complete-pipeline", consumer=True)
        bad = copy.deepcopy(good)
        bad["external_object_consumer"]["cases"].reverse()
        with self.assertRaises(ValueError):
            gate.validate_report(bad, SOURCES, "complete-pipeline", consumer=True)

    def test_aggregate_complete_same_source_groups(self):
        result = validate(group_fixtures())
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["original_native_checks"], 123)
        self.assertEqual(len(result["original_native_flags"]), 11)
        self.assertFalse(result["single_original_native_sequence_qualified"])
        self.assertFalse(result["whole_worker_native"])
        self.assertFalse(result["production_activated"])

    def test_aggregate_missing_duplicate_or_incomplete_group_refused(self):
        records = group_fixtures()
        for bad in (records[:2], records + records[:1], [records[0], records[0], records[2]]):
            with self.assertRaises(ValueError):
                validate(bad)
        for index in range(3):
            for state in ("HOLD", "STARTED", None):
                bad = copy.deepcopy(records)
                bad[index]["status"] = state
                with self.subTest(group=index, state=state), self.assertRaises(ValueError):
                    validate(bad)

    def test_aggregate_mixed_sources_catalog_run_and_attempt_refused(self):
        records = group_fixtures()
        for index in range(3):
            for field, value in (("runtime_commit", "a" * 40), ("hepta_commit", "b" * 40),
                                 ("run_id", "12346"), ("run_attempt", "2"),
                                 ("catalog_sha256", "c" * 64)):
                bad = copy.deepcopy(records)
                bad[index][field] = value
                with self.subTest(group=index, field=field), self.assertRaises(ValueError):
                    validate(bad)
            bad = copy.deepcopy(records)
            bad[index]["sources"]["runtime"]["tree"] = "d" * 40
            with self.assertRaises(ValueError):
                validate(bad)
        for runtime, core, run, attempt in (("short", CORE, RUN_ID, ATTEMPT),
                                           (RUNTIME, CORE, "0", ATTEMPT),
                                           (RUNTIME, CORE, RUN_ID, "0")):
            with self.assertRaises(ValueError):
                gate.validate_records(records, runtime, core, run, attempt)

    def test_aggregate_each_native_flag_and_check_is_required(self):
        for index in (0, 1):
            bad = copy.deepcopy(group_fixtures())
            bad[index]["native_flags"].pop()
            with self.assertRaises(ValueError):
                validate(bad)
            bad = copy.deepcopy(group_fixtures())
            bad[index]["reports"][0]["checks"].pop()
            with self.assertRaises(ValueError):
                validate(bad)
        for report_index in (0, 1):
            bad = copy.deepcopy(group_fixtures())
            bad[2]["reports"][report_index]["checks"].pop()
            with self.assertRaises(ValueError):
                validate(bad)

    def test_aggregate_original_stage_pins_budgets_and_scope_required(self):
        for index in range(3):
            for field in ("single_original_native_sequence_qualified",
                          "whole_worker_native", "production_activated"):
                bad = copy.deepcopy(group_fixtures())
                bad[index][field] = True
                with self.subTest(index=index, field=field), self.assertRaises(ValueError):
                    validate(bad)
            for key in gate.BUDGETS:
                bad = copy.deepcopy(group_fixtures())
                bad[index]["budgets"][key] += 1
                with self.assertRaises(ValueError):
                    validate(bad)
            for field in ("stage_report", "stages"):
                bad = copy.deepcopy(group_fixtures())
                bad[index][field] = {}
                with self.assertRaises(ValueError):
                    validate(bad)
            bad = copy.deepcopy(group_fixtures())
            bad[index]["reports"][0]["sha256"] = "short"
            with self.assertRaises(ValueError):
                validate(bad)

    def test_duplicate_keys_and_nonfinite_json_are_refused(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}', b'{"a":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                gate.decode(raw)

    def test_bounded_read_refuses_symlink_hardlink_and_overflow(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            path = root / "original"
            path.write_bytes(b"abc")
            self.assertEqual(gate.read(path, 3), b"abc")
            with self.assertRaises(ValueError):
                gate.read(path, 2)
            link = root / "link"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                gate.read(link)
            hard = root / "hard"
            os.link(path, hard)
            with self.assertRaises(ValueError):
                gate.read(path)
            with self.assertRaises(ValueError):
                gate.read(hard)

    def test_artifact_reader_accepts_exact_names_and_refuses_extras(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            for row in group_fixtures():
                folder = "hia-audited-group-" + row["route"] + "-" + RUN_ID + "-" + ATTEMPT
                json_file(root / folder / "profile-group.json", row)
            self.assertEqual(validate(gate.read_records(root, RUN_ID, ATTEMPT))["status"], "PASS")
            (root / "foreign").mkdir()
            with self.assertRaises(ValueError):
                gate.read_records(root, RUN_ID, ATTEMPT)
            (root / "foreign").rmdir()
            first = root / ("hia-audited-group-native-scalar-" + RUN_ID + "-" + ATTEMPT)
            (first / "extra").write_bytes(b"extra")
            with self.assertRaises(ValueError):
                gate.read_records(root, RUN_ID, ATTEMPT)
            (first / "extra").unlink()
            original = first / "profile-group.json"
            target = first / "target"
            original.rename(target)
            original.symlink_to(target)
            with self.assertRaises(ValueError):
                gate.read_records(root, RUN_ID, ATTEMPT)

    def test_group_recorder_and_aggregate_use_complete_fixture_files(self):
        # Synthetic fixtures exercise admission only. They are never native results.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            runtime = root / "Runtime"
            (runtime / "tests").mkdir(parents=True)
            (runtime / gate.NATIVE_SOURCE[0]).write_bytes((ROOT / gate.NATIVE_SOURCE[0]).read_bytes())
            catalog = b'{"offline_admission_fixture":true}\n'
            (runtime / "src/mcp").mkdir(parents=True)
            (runtime / "src/mcp/hia_tool_catalog.json").write_bytes(catalog)
            records = []
            for route in gate.GROUPS:
                parent = root / route
                stage = parent / "hia-common-stage"
                stage.mkdir(parents=True)
                for role in ("runtime", "hepta"):
                    for field in ("commit", "tree"):
                        (stage / (role + "-" + field + ".txt")).write_text(SOURCES[role][field] + "\n")
                json_file(stage / "stage-outcomes.json", stage_report(route))
                if route == "complete-pipeline":
                    for relative, consumer in (("hia-complete-pipeline-mcp", False),
                                               ("hia-complete-pipeline-object-consumer", True)):
                        report = report_fixture(route, consumer)
                        report["installation"] = {"catalog_sha256": hashlib.sha256(catalog).hexdigest()}
                        json_file(parent / relative / "report.json", report)
                else:
                    (stage / "native-profile-arguments.txt").write_text(
                        "".join(flag + "\n" for flag in gate.native_flags(route)))
                    report = report_fixture(route)
                    report["installation"] = {"catalog_sha256": hashlib.sha256(catalog).hexdigest()}
                    json_file(parent / "hia-common-native/report.json", report)
                args = argparse.Namespace(route=route, stage_dir=stage, runtime_source=runtime,
                                          runtime_sha=RUNTIME, hepta_sha=CORE,
                                          run_id=RUN_ID, attempt=ATTEMPT)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(gate.record_group(args), 0)
                records.append(gate.decode(gate.read(stage / "profile-group.json")))
                with self.assertRaises(FileExistsError), contextlib.redirect_stdout(io.StringIO()):
                    gate.record_group(args)
            self.assertEqual(validate(records)["status"], "PASS")

    def test_missing_original_report_is_recorded_as_hold(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            args = argparse.Namespace(route="native-scalar", stage_dir=root, runtime_source=ROOT,
                                      runtime_sha=RUNTIME, hepta_sha=CORE,
                                      run_id=RUN_ID, attempt=ATTEMPT)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.record_group(args), 1)
            result = gate.decode(gate.read(root / "profile-group.json"))
            self.assertEqual(result["status"], "HOLD")
            self.assertEqual(result["error"]["type"], "FileNotFoundError")

    def test_flags_cli_uses_reviewed_harness_and_create_only_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary).resolve() / "flags.txt"
            args = ["flags", "--route", "native-scalar", "--output", str(path)]
            self.assertEqual(gate.main(args), 0)
            self.assertEqual(path.read_text().splitlines(), gate.native_flags("native-scalar"))
            with self.assertRaises(FileExistsError):
                gate.main(args)

    def test_verify_cli_binds_current_run_artifacts_and_retains_result(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            records = root / "records"
            records.mkdir()
            for row in group_fixtures():
                folder = "hia-audited-group-" + row["route"] + "-" + RUN_ID + "-" + ATTEMPT
                json_file(records / folder / "profile-group.json", row)
            output = root / "aggregate.json"
            args = ["verify", "--records", str(records), "--output", str(output),
                    "--runtime-sha", RUNTIME, "--hepta-sha", CORE,
                    "--run-id", RUN_ID, "--attempt", ATTEMPT]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(gate.main(args), 0)
            self.assertEqual(gate.decode(gate.read(output))["original_native_checks"], 123)
            with self.assertRaises(FileExistsError), contextlib.redirect_stdout(io.StringIO()):
                gate.main(args)

if __name__ == "__main__":
    unittest.main()
