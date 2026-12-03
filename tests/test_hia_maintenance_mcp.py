#!/usr/bin/env python3
"""Protocol scope and provider admission controls; never call a model."""
from __future__ import annotations
import argparse
import importlib.util
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value
m = module("hia_maintenance_mcp")
b = module("hia_maintenance_provider_budget")


class ScopeControls(unittest.TestCase):
    before = "import json\nLIMIT = 17\ndef repair(x):\n    return x\ndef unrelated(x):\n    return x + LIMIT\n"

    def scope(self, after):
        m.scope_ast(self.before, after, ["repair"])

    def test_changed_registered_symbol_and_new_local_helper_allowed(self):
        self.scope(self.before.replace("    return x\n", "    return helper(x)\n", 1)
                   + "\ndef helper(x):\n    LOCAL = 4\n    return x + LOCAL\n")

    def test_new_module_constant_is_refused(self):
        with self.assertRaisesRegex(ValueError, "unrelated"):
            self.scope(self.before + "NEW_LIMIT = 4\n")

    def test_original_unrelated_function_cannot_change(self):
        with self.assertRaises(ValueError):
            self.scope(self.before.replace("x + LIMIT", "x - LIMIT"))

    def test_original_constant_cannot_change(self):
        with self.assertRaises(ValueError):
            self.scope(self.before.replace("LIMIT = 17", "LIMIT = 18"))

    def test_original_constant_cannot_be_shadowed_by_import(self):
        with self.assertRaisesRegex(ValueError, "shadows"):
            self.scope(self.before + "import os as LIMIT\n")

    def test_helper_cannot_shadow_original_import(self):
        with self.assertRaisesRegex(ValueError, "shadows"):
            self.scope(self.before + "def json():\n    return 1\n")

    def test_new_helpers_cannot_shadow_each_other(self):
        with self.assertRaises(ValueError):
            self.scope(self.before + "def helper():\n    return 1\nimport os as helper\n")

    def test_star_import_cannot_escape_scope(self):
        with self.assertRaisesRegex(ValueError, "shadows"):
            self.scope(self.before + "from os import *\n")

    def test_registered_symbol_cannot_be_removed(self):
        with self.assertRaises(ValueError):
            self.scope(self.before.replace("def repair(x):\n    return x\n", ""))

    def test_duplicate_registered_symbol_cannot_win_binding(self):
        with self.assertRaises(ValueError):
            self.scope(self.before + "def repair(x):\n    return 0\n")

    def test_original_nodes_cannot_be_reordered(self):
        with self.assertRaises(ValueError):
            self.scope(self.before.replace("import json\nLIMIT = 17\n", "LIMIT = 17\nimport json\n"))

    def test_private_oracle_authority_is_absent_from_all_tool_schemas(self):
        self.assertEqual(len(m.catalog()), 8)
        for tool in m.catalog():
            schema = tool["inputSchema"]
            self.assertIs(schema["additionalProperties"], False)
            self.assertFalse({"oracle", "oracle_receipt", "oracle_sha256", "source_root", "deadline"}
                             .intersection(schema["properties"]))


class PreparationBudgetControl(unittest.TestCase):
    def test_registration_and_actual_source_copy_consume_original_deadline(self):
        # The tiny source is only a setup-budget boundary fixture. The actual
        # VersionRouter copies and verifies it; no oracle success is supplied.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parent = root / "parent"; parent.mkdir()
            m.a.write_new(parent / "code.py", b"print(1)\\n", 0o644)
            inventory = m.a.source_inventory(parent)
            requirement = {"schema": "hepta.runtime.maintenance-requirement.v1",
                "public_requirement_sha256": "1" * 64, "oracle_sha256": "2" * 64,
                "parent_source_sha256": m.a.digest(inventory)}
            registered = {"tasks": [{"task_id": "setup-budget-fixture",
                "requirement": requirement, "requirement_sha256": m.a.digest(requirement),
                "source": str(parent), "inventory": inventory}]}
            entered = []
            def delayed_registration(_path, _sha256):
                entered.append(time.time_ns())
                time.sleep(.02)
                return registered
            with mock.patch.object(m.reg, "load_registration", side_effect=delayed_registration):
                prepared = m.prepare_cell(root / "fixture-registration", "0" * 64,
                    "setup-budget-fixture", "ordinary", root / "cell", origin="control")
            config = m.a.strict_json(m.a.ordinary(prepared["config"]))
            self.assertLessEqual(config["started_unix_ns"], entered[0])
            self.assertEqual(config["deadline_unix_ns"], config["started_unix_ns"] + 1800_000_000_000)
            self.assertLess(config["deadline_unix_ns"] - time.time_ns(), 1800_000_000_000)


class BudgetControls(unittest.TestCase):
    def events(self, usage, *, second=None, failure=False):
        rows = [{"type": "thread.started", "thread_id": "control-thread"},
                {"type": "turn.completed", "usage": usage}]
        if second is not None:
            rows.append({"type": "turn.completed", "usage": second})
        if failure:
            rows.append({"type": "turn.failed", "error": {"message": "fixture failure"}})
        return b"\n".join(m.a.encoded(row) for row in rows)

    def usage(self, **changes):
        return {"input_tokens": 100, "cached_input_tokens": 90,
                "output_tokens": 30, "reasoning_output_tokens": 20, **changes}

    def test_official_profile_does_not_authorize_provider_requests(self):
        value = b.official_cli_admission()
        self.assertFalse(value["provider_requests_authorized"])
        self.assertIsNone(value["largest_inflight_full_tokens_upper_bound"])
        self.assertEqual(value["tokens_per_cell"] * value["cells"], 2000000)
        self.assertEqual((value["model"], value["reasoning_effort"]), ("gpt-6.1-sol", "high"))

    def test_cache_is_not_subtracted_and_reasoning_is_retained(self):
        value = b.observe_exec_jsonl(self.events(self.usage()))
        self.assertEqual(value["conservative_observed_tokens"], 150)
        self.assertFalse(value["provider_admitted"])

    def test_within_budget_posthoc_usage_still_cannot_admit(self):
        value = b.observe_exec_jsonl(self.events(self.usage()))
        self.assertTrue(value["observed_tokens_within_cell_budget"])
        self.assertEqual(value["status"], "HOLD")
        self.assertFalse(value["strict_inflight_limit_established"])

    def test_usage_overrun_is_retained_not_clipped(self):
        value = b.observe_exec_jsonl(self.events(self.usage(input_tokens=124999)))
        self.assertEqual(value["conservative_observed_tokens"], 125049)
        self.assertTrue(value["observed_budget_violation"])

    def test_zero_default_is_not_verified_zero_spend(self):
        value = b.observe_exec_jsonl(self.events({name: 0 for name in b.USAGE_FIELDS}))
        self.assertFalse(value["usage_known"])
        self.assertIsNone(value["conservative_observed_tokens"])
        self.assertIsNone(value["money"])

    def test_missing_reasoning_is_not_silently_zero(self):
        usage = self.usage(); del usage["reasoning_output_tokens"]
        value = b.observe_exec_jsonl(self.events(usage))
        self.assertFalse(value["usage_known"])
        self.assertIsNone(value["conservative_observed_tokens"])

    def test_missing_terminal_usage_remains_unknown(self):
        raw = m.a.encoded({"type": "thread.started", "thread_id": "control-thread"})
        value = b.observe_exec_jsonl(raw)
        self.assertFalse(value["usage_known"])
        self.assertIsNone(value["observed_tokens_within_cell_budget"])

    def test_boolean_or_negative_usage_is_refused(self):
        for invalid in (True, -1, 1.5, "30"):
            with self.subTest(invalid=invalid):
                value = b.observe_exec_jsonl(self.events(self.usage(output_tokens=invalid)))
                self.assertFalse(value["usage_known"])

    def test_cached_count_cannot_exceed_all_input(self):
        value = b.observe_exec_jsonl(self.events(self.usage(cached_input_tokens=101)))
        self.assertFalse(value["usage_known"])

    def test_cumulative_snapshots_are_not_summed(self):
        value = b.observe_exec_jsonl(self.events(self.usage(), second=self.usage(input_tokens=110)))
        self.assertEqual(value["conservative_observed_tokens"], 160)

    def test_cumulative_usage_cannot_go_backwards(self):
        value = b.observe_exec_jsonl(self.events(self.usage(), second=self.usage(input_tokens=99)))
        self.assertFalse(value["usage_known"])

    def test_other_thread_cannot_replace_original_attempt(self):
        raw = self.events(self.usage()) + b"\n" + m.a.encoded({"type": "thread.started", "thread_id": "replacement"})
        self.assertFalse(b.observe_exec_jsonl(raw)["usage_known"])

    def test_failed_attempt_keeps_known_spend_and_failure(self):
        value = b.observe_exec_jsonl(self.events(self.usage(), failure=True))
        self.assertEqual(value["failure_events"], 1)
        self.assertEqual(value["conservative_observed_tokens"], 150)
        self.assertEqual(value["status"], "HOLD")
        self.assertFalse(value["full_attempt_usage_complete"])

    def test_duplicate_usage_field_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            b.observe_exec_jsonl(b'{"type":"turn.completed","usage":{"input_tokens":1,"input_tokens":0}}')


class HiddenFailureControl(unittest.TestCase):
    def test_terminal_failure_is_private_but_ledger_is_failure(self):
        # Exercise the actual invoke/journal path with an oracle exception.
        # This deliberately supplies no successful oracle or model decision.
        with tempfile.TemporaryDirectory() as directory:
            cell = object.__new__(m.Cell)
            cell.root = Path(directory)
            cell.config = {"context": "private-control"}
            cell.state = {"calls": 0, "halted": False, "terminal_requested": False}
            cell.remaining = lambda: 1_000_000_000
            cell.read_state = lambda: cell.state
            cell.save_state = lambda **values: cell.state.update(values)
            cell.ledger = m.a.Ledger(cell.root / "ledger")
            def fail(_name, _arguments, _directory):
                cell.state["terminal_requested"] = True
                raise ValueError("private independent oracle failure detail")
            cell.dispatch = fail
            result = cell.invoke("maintenance_finish", {"context": "private-control",
                "idempotency_key": "finish", "decision": "keep", "reason": "negative control"})
            self.assertEqual(result, {"terminal_decision_recorded": True, "decision": "keep",
                "independent_assessment_withheld": True, "further_feedback_rounds": 0})
            self.assertEqual(cell.ledger.events[-1]["status"], "FAIL")
            retained = cell.root / "requests" / m.a.digest(b"finish") / "independent-terminal-error.json"
            self.assertEqual(m.a.strict_json(m.a.ordinary(retained))["message"],
                             "private independent oracle failure detail")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(); args.output.mkdir(parents=True, exist_ok=False, mode=0o700)
    began = time.monotonic_ns()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    report = {"schema": "hepta.runtime.maintenance-mcp-budget-controls.v1", "tests": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors), "all_passed": result.wasSuccessful(),
        "model_requests": 0, "money": None, "wall_ns": time.monotonic_ns() - began,
        "scope": "static scope and observed-usage/admission boundaries; real MCP is tested separately"}
    m.a.save_new(args.output / "report.json", report)
    m.a.save_new(args.output / "provider-admission.json", b.official_cli_admission())
    print(m.a.encoded(report).decode())
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
