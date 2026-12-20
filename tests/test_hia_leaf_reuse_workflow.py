#!/usr/bin/env python3
"""CI aggregation controls; these fixtures do not execute native code or MCP."""
from __future__ import annotations

import ast
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "hia_leaf_reuse_ci_outcome", ROOT / "tests/hia_leaf_reuse_ci_outcome.py")
consumer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(consumer)
RUNTIME, HEPTA, BINARY = "1" * 40, "2" * 40, "3" * 64


def fixture():
    sources = {"runtime": {"commit": RUNTIME, "tree": "4" * 40},
               "hepta": {"commit": HEPTA, "tree": "5" * 40}}
    return {"schema": "hepta.runtime.native-leaf-reuse-mcp-qualification.v3",
            "status": "PASS", "runtime_mcp_qualified": True,
            "sources": sources, "sources_after": deepcopy(sources),
            "runtime_binary_sha256": BINARY,
            "scope": {"whole_language_soundness_proved": False,
                      "net_optimization_benefit_proved": False}}


def aggregate(report=None, stages=None, stamp=None, runtime=RUNTIME, hepta=HEPTA):
    return consumer.outcome(
        {name: "success" for name in consumer.REQUIRED} if stages is None else stages,
        fixture() if report is None else report, runtime, hepta,
        BINARY + "  target/debug/hepta-runtime\n" if stamp is None else stamp)


def inline_programs(path):
    lines = path.read_text().splitlines()
    result, index = [], 0
    while index < len(lines):
        line = lines[index]
        if line.lstrip().startswith("python -I -B - <<'PY'"):
            prefix = line[:len(line) - len(line.lstrip())]
            block = []
            index += 1
            while index < len(lines) and lines[index] != prefix + "PY":
                if not lines[index].startswith(prefix):
                    raise AssertionError("inline Python indentation differs")
                block.append(lines[index][len(prefix):])
                index += 1
            if index == len(lines):
                raise AssertionError("unterminated inline Python")
            program = "\n".join(block) + "\n"
            ast.parse(program)
            result.append(program)
        index += 1
    return result


class OriginalOutcomeControls(unittest.TestCase):
    def test_all_gates_and_original_report_bind_the_actual_pair_and_binary(self):
        report = fixture()
        saved = deepcopy(report)
        result = aggregate(report)
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(result["runtime_mcp_qualified"])
        self.assertFalse(result["whole_language_soundness_proved"])
        self.assertEqual(result["sources"], report["sources"])
        self.assertEqual(result["runtime_binary_sha256"], BINARY)
        self.assertEqual(report, saved)

    def test_each_missing_skipped_cancelled_or_failed_gate_holds(self):
        for name in consumer.REQUIRED:
            for value in (None, "skipped", "cancelled", "failure", "", True):
                with self.subTest(gate=name, value=value):
                    stages = {item: "success" for item in consumer.REQUIRED}
                    if value is None:
                        del stages[name]
                    else:
                        stages[name] = value
                    self.assertEqual(aggregate(stages=stages)["status"], "HOLD")
        stages = {item: "success" for item in consumer.REQUIRED}
        stages["SUBSTITUTE"] = "success"
        self.assertEqual(aggregate(stages=stages)["status"], "HOLD")

    def test_v1_wrong_status_and_truthy_qualification_are_not_v3_passes(self):
        for key, value in (("schema", "hepta.runtime.scalar-call-mcp-qualification.v1"),
                           ("status", "HOLD"), ("runtime_mcp_qualified", 1),
                           ("runtime_mcp_qualified", "true")):
            report = fixture()
            report[key] = value
            self.assertEqual(aggregate(report)["status"], "HOLD")
        for malformed in ({}, [], "PASS"):
            self.assertEqual(aggregate(malformed)["status"], "HOLD")

    def test_missing_or_changed_source_and_tree_identity_hold(self):
        for owner in ("runtime", "hepta"):
            for field in ("commit", "tree"):
                for value in (None, "main", "A" * 40, "6" * 39):
                    report = fixture()
                    report["sources"][owner][field] = value
                    report["sources_after"] = deepcopy(report["sources"])
                    self.assertEqual(aggregate(report)["status"], "HOLD")
            report = fixture()
            del report["sources"][owner]["tree"]
            report["sources_after"] = deepcopy(report["sources"])
            self.assertEqual(aggregate(report)["status"], "HOLD")
            report = fixture()
            report["sources_after"][owner]["tree"] = "6" * 40
            self.assertEqual(aggregate(report)["status"], "HOLD")
        self.assertEqual(aggregate(runtime="6" * 40)["status"], "HOLD")
        self.assertEqual(aggregate(hepta="6" * 40)["status"], "HOLD")

    def test_actual_build_stamp_is_required(self):
        for stamp in ("", BINARY, BINARY + " target/release/hepta-runtime",
                      "7" * 64 + " target/debug/hepta-runtime",
                      BINARY + " target/debug/hepta-runtime extra"):
            self.assertEqual(aggregate(stamp=stamp)["status"], "HOLD")
        report = fixture()
        report["runtime_binary_sha256"] = "7" * 64
        self.assertEqual(aggregate(report)["status"], "HOLD")

    def test_scope_cannot_promote_the_observation_to_soundness_or_net_benefit(self):
        for name in ("whole_language_soundness_proved", "net_optimization_benefit_proved"):
            for value in (None, True, 0, "false"):
                report = fixture()
                report["scope"][name] = value
                self.assertEqual(aggregate(report)["status"], "HOLD")

    def test_cli_records_missing_report_and_original_complete_report(self):
        with tempfile.TemporaryDirectory(prefix="hia-leaf-reuse-ci-") as folder:
            root = Path(folder)
            env = dict(os.environ, RUNNER_TEMP=folder,
                       RUNTIME_SOURCE_SHA=RUNTIME, HEPTA_SOURCE_SHA=HEPTA)
            env.update({name + "_OUTCOME": "success" for name in consumer.REQUIRED})
            command = [sys.executable, "-I", "-B", str(ROOT / "tests/hia_leaf_reuse_ci_outcome.py")]
            absent = subprocess.run(command, env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(absent.returncode, 1, absent.stderr)
            self.assertEqual(json.loads(absent.stdout)["status"], "HOLD")
            (root / "hia-leaf-reuse-mcp").mkdir()
            (root / "hia-consumer-stage").mkdir()
            (root / "hia-leaf-reuse-mcp/report.json").write_text(json.dumps(fixture()))
            (root / "hia-consumer-stage/runtime-binary.sha256").write_text(
                BINARY + "  target/debug/hepta-runtime\n")
            complete = subprocess.run(command, env=env, capture_output=True, text=True, timeout=10)
            self.assertEqual(complete.returncode, 0, complete.stderr)
            saved = json.loads((root / "hia-leaf-reuse-outcome.json").read_text())
            self.assertEqual(saved, json.loads(complete.stdout))
            self.assertEqual(saved["status"], "PASS")


class WorkflowCustodyControls(unittest.TestCase):
    def test_original_complete_source_checker_is_used_before_and_after(self):
        workflows = ROOT / ".github/workflows"
        marker = "hepta.runtime.consumer-lane-source-pair.v1"
        original = [x for x in inline_programs(workflows / "hia-explicit-product-integration.yml")
                    if marker in x]
        current = [x for x in inline_programs(workflows / "hia-scalar-leaf-reuse-integration.yml")
                   if marker in x]
        self.assertEqual(len(current), 2)
        self.assertEqual(current, original)

    def test_lane_retains_original_budget_binary_pin_cold_and_all_outcomes(self):
        text = (ROOT / ".github/workflows/hia-scalar-leaf-reuse-integration.yml").read_text()
        self.assertIn("timeout-minutes: 60", text)
        self.assertNotIn("continue-on-error", text)
        self.assertIn('rustup toolchain install 1.95.0 --profile minimal', text)
        self.assertIn('cargo build --locked --all-features --bin hepta-runtime', text)
        self.assertIn('--expected-runtime-binary-sha256 "$runtime_binary_sha256"', text)
        self.assertIn('--cold-report "$RUNNER_TEMP/hia-consumer-cold.json"', text)
        self.assertIn('python -B tools/replay_hia_selfhost_cold.py', text)
        self.assertIn('tests/hia_leaf_reuse_ci_outcome.py', text)
        for name in consumer.REQUIRED:
            self.assertIn(name + '_OUTCOME: ${{ steps.' + name.lower() + '.outcome }}', text)
        for suffix in ('hia-consumer-cold.cold/', 'hia-consumer-cold.json',
                       'hia-leaf-reuse-mcp/', 'hia-leaf-reuse-outcome.json'):
            self.assertIn('${{ runner.temp }}/' + suffix, text)
        self.assertNotIn('${{ runner.temp }}/hia-leaf-reuse-mcp.private', text)


if __name__ == "__main__":
    unittest.main()
