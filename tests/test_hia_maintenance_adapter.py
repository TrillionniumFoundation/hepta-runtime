#!/usr/bin/env python3
"""Boundary controls only; these tiny fixtures are not the historical cohort."""
from __future__ import annotations
import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("maintenance_adapter", ROOT / "tools/hia_maintenance_adapter.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
OUTPUT = None


class Controls(unittest.TestCase):
    def setUp(self):
        self.out = OUTPUT / self.id().rsplit(".", 1)[-1]
        self.out.mkdir(mode=0o700)
        self.parent = self.out / "parent"
        self.parent.mkdir()
        m.write_new(self.parent / "code.py", b"print(1)\n", 0o644)
        self.inventory = m.source_inventory(self.parent)
        self.requirement = {"schema": "hepta.runtime.maintenance-requirement.v1",
                            "public_requirement_sha256": "1" * 64,
                            "oracle_sha256": "2" * 64,
                            "parent_source_sha256": m.digest(self.inventory)}

    def router(self):
        return m.VersionRouter(self.out / "project", self.requirement,
                               original_source=self.parent, original_inventory=self.inventory)

    def proposal(self, router):
        return router.propose(0, [{"path": "code.py", "before_sha256": m.digest(b"print(1)\n"),
                                  "utf8": "print(2)\n"}], ["code.py"])

    def result(self, router, proposed):
        return {"schema": "hepta.runtime.maintenance-oracle-result.v1",
                "authority_sha256": router.authority, "source_sha256": proposed["source_sha256"],
                "oracle_sha256": self.requirement["oracle_sha256"], "complete": True,
                "passed": True, "termination_confirmed": True, "phase": "qualification", "fixture_only": True}

    def test_reject_duplicate_json(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            m.strict_json(b'{"x":1,"x":2}')

    def test_reject_nonfinite_json(self):
        with self.assertRaisesRegex(ValueError, "finite"):
            m.strict_json(b'{"x":NaN}')

    def test_bool_is_not_budget(self):
        with self.assertRaises(ValueError):
            m.uint(True)

    def test_path_escape(self):
        for name in ("../private", "/private", "a/../private", "a//private", "a\\private"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                m.safe_name(name)

    def test_symlink_evidence_refused(self):
        path = self.out / "alias"
        path.symlink_to(self.parent / "code.py")
        with self.assertRaises(ValueError):
            m.ordinary(path)

    def test_hardlink_evidence_refused(self):
        path = self.out / "alias"
        os.link(self.parent / "code.py", path)
        with self.assertRaises(ValueError):
            m.ordinary(path)

    def test_source_extra_file_refused(self):
        m.write_new(self.parent / "extra.py", b"x=1\n")
        with self.assertRaises(ValueError):
            m.verify_inventory(self.parent, self.inventory)

    def test_source_mode_change_refused(self):
        (self.parent / "code.py").chmod(0o600)
        with self.assertRaises(ValueError):
            m.verify_inventory(self.parent, self.inventory)

    def test_source_copy_preserves_index_modes_under_umask(self):
        previous = os.umask(0o077)
        try:
            m.copy_source(self.parent, self.out / "copied", self.inventory)
        finally:
            os.umask(previous)
        self.assertEqual(m.source_inventory(self.out / "copied"), self.inventory)

    def test_candidate_path_cannot_escape(self):
        router = self.router()
        try:
            with self.assertRaises(ValueError):
                router.propose(0, [{"path": "../oracle.py", "before_sha256": "0" * 64, "utf8": "x"}], ["code.py"])
        finally:
            router.close()

    def test_candidate_wrong_preimage(self):
        router = self.router()
        try:
            with self.assertRaisesRegex(ValueError, "preimage"):
                router.propose(0, [{"path": "code.py", "before_sha256": "0" * 64, "utf8": "print(2)\n"}], ["code.py"])
            self.assertEqual(router.snapshot()["active"], "v0")
        finally:
            router.close()

    def test_candidate_and_ndu_cannot_self_authorize(self):
        router = self.router()
        try:
            proposed = self.proposal(router)
            raw = m.encoded(self.result(router, proposed)) + b"\n"
            with self.assertRaisesRegex(ValueError, "private independent"):
                router.adopt(0, proposed["version"], "independent_requirement_oracle",
                             oracle_receipt=raw, oracle_sha256=m.digest(raw))
            self.assertEqual(router.snapshot()["active"], "v0")
        finally:
            router.close()

    def test_other_project_authorization_refused(self):
        router = self.router()
        other = m.VersionRouter(self.out / "foreign", self.requirement,
                                original_source=self.parent, original_inventory=self.inventory)
        try:
            proposed = self.proposal(router)
            raw = other._seal_oracle_result(self.result(router, proposed))
            with self.assertRaisesRegex(ValueError, "private independent"):
                router.adopt(0, proposed["version"], "independent_requirement_oracle",
                             oracle_receipt=raw, oracle_sha256=m.digest(raw))
        finally:
            router.close(); other.close()

    def test_incomplete_or_failed_oracle_refused(self):
        router = self.router()
        try:
            proposed = self.proposal(router)
            for field in ("complete", "passed", "termination_confirmed"):
                result = self.result(router, proposed)
                result[field] = False
                raw = router._seal_oracle_result(result)
                with self.subTest(field=field), self.assertRaises(ValueError):
                    router.adopt(0, proposed["version"], "independent_requirement_oracle",
                                 oracle_receipt=raw, oracle_sha256=m.digest(raw))
        finally:
            router.close()

    def test_public_cases_cannot_authorize_adoption(self):
        router = self.router()
        try:
            proposed = self.proposal(router)
            result = dict(self.result(router, proposed), phase="public")
            with self.assertRaisesRegex(ValueError, "independent oracle"):
                router._seal_oracle_result(result)
        finally:
            router.close()

    def test_changed_candidate_after_oracle_refused(self):
        router = self.router()
        try:
            proposed = self.proposal(router)
            raw = router._seal_oracle_result(self.result(router, proposed))
            path = router.root / "versions" / proposed["version"] / "source/code.py"
            path.write_text("print(999)\n")
            with self.assertRaises(ValueError):
                router.adopt(0, proposed["version"], "independent_requirement_oracle",
                             oracle_receipt=raw, oracle_sha256=m.digest(raw))
        finally:
            router.close()

    def test_new_requirement_cannot_reuse_original_root(self):
        router = self.router(); router.close()
        changed = dict(self.requirement, public_requirement_sha256="3" * 64)
        with self.assertRaisesRegex(ValueError, "authority changed"):
            m.VersionRouter(self.out / "project", changed)

    def test_rollback_requires_previously_routed_version(self):
        router = self.router()
        try:
            proposed = self.proposal(router)
            with self.assertRaisesRegex(ValueError, "actually retained"):
                router.rollback(0, proposed["version"])
        finally:
            router.close()

    def test_lost_oracle_custody_is_not_recreated(self):
        router = self.router(); router.close()
        (self.out / "project/oracle-authority.key").unlink()
        with self.assertRaisesRegex(ValueError, "lost oracle custody"):
            self.router()

    def test_actual_changed_program_use_restart_rollback(self):
        router = self.router()
        try:
            proposed = self.proposal(router)
            candidate = router.root / "versions" / proposed["version"] / "source"
            call, stdout, stderr = m.run_owned([sys.executable, "-I", "-B", str(candidate / "code.py")],
                cwd=candidate, stdin=b"", output=self.out / "independent-oracle", timeout_s=3)
            self.assertEqual((call["status"], call["returncode"], stdout, stderr), ("RETURNED", 0, b"2\n", b""))
            result = self.result(router, proposed)
            result["actual_call_receipt_sha256"] = m.digest(m.ordinary(self.out / "independent-oracle/receipt.json"))
            raw = router._seal_oracle_result(result)
            adopted = router.adopt(0, proposed["version"], "independent_requirement_oracle",
                                   oracle_receipt=raw, oracle_sha256=m.digest(raw))
            self.assertEqual(adopted["generation"], 1)
            router.close()
            router = m.VersionRouter(self.out / "project", self.requirement)
            self.assertEqual(router.snapshot()["active"], proposed["version"])
            with self.assertRaisesRegex(ValueError, "stale"):
                router.rollback(0, "v0")
            rolled = router.rollback(1, "v0")
            original = router.root / "versions/v0/source"
            call2, stdout2, stderr2 = m.run_owned([sys.executable, "-I", "-B", str(original / "code.py")],
                cwd=original, stdin=b"", output=self.out / "rolled-back-use", timeout_s=3)
            self.assertEqual((rolled["generation"], call2["returncode"], stdout2, stderr2), (2, 0, b"1\n", b""))
        finally:
            router.close()

    def test_route_history_removal_refused(self):
        router = self.router()
        try:
            router.rollback(0, "v0")
            (router.root / "route-000000.json").unlink()
            with self.assertRaisesRegex(ValueError, "history"):
                router.snapshot()
        finally:
            router.close()

    def test_missing_costs_are_unknown(self):
        ledger = m.Ledger(self.out / "ledger")
        ledger.add("controller", "PASS", start=1, end=5, receipt="1" * 64)
        summary = ledger.assessment()
        self.assertIsNone(summary["model_tokens"])
        self.assertIsNone(summary["money"])
        self.assertFalse(summary["phase_inventory_complete"])
        self.assertIn("rollback", summary["missing_phases"])

    def test_unperformed_phase_needs_explicit_evidence(self):
        ledger = m.Ledger(self.out / "ledger")
        with self.assertRaises(ValueError):
            ledger.add("rollback", "NOT_PERFORMED", performed=False, reason="unchanged")
        event = ledger.add("rollback", "NOT_PERFORMED", performed=False,
                           reason="no route changed", receipt="1" * 64)
        self.assertIsNone(event["wall_ns"])

    def test_nested_intervals_are_not_double_charged(self):
        ledger = m.Ledger(self.out / "ledger")
        ledger.add("model", "PASS", start=10, end=100, tokens=20, receipt="1" * 64)
        ledger.add("verification", "PASS", start=20, end=60, parent=0, receipt="2" * 64)
        self.assertEqual(ledger.assessment()["observed_interval_union_ns"], 90)

    def test_ledger_reopen_detects_history_change(self):
        ledger = m.Ledger(self.out / "ledger")
        ledger.add("setup", "PASS", start=1, end=2, receipt="1" * 64)
        ledger.add("controller", "PASS", start=3, end=4, receipt="2" * 64)
        path = self.out / "ledger/event-000000.json"
        changed = m.strict_json(path.read_bytes()); changed["phase"] = "model"
        path.chmod(0o600)
        path.write_bytes(m.encoded(changed))
        with self.assertRaises(ValueError):
            m.Ledger(self.out / "ledger")

    def plans(self):
        return [{"id": "diagnose", "action": "inspect", "forecast_remaining_ns": 10,
                 "uncertainty_ns": 1, "forecast_model_tokens": 2, "rationale": "resolve public uncertainty"},
                {"id": "repair", "action": "propose", "forecast_remaining_ns": 1,
                 "uncertainty_ns": 0, "forecast_model_tokens": 1, "rationale": "cheaper disclosed plan"}]

    def test_ordinary_keeps_actual_model_adaptive_choice(self):
        value = m.select_plan("ordinary", self.plans(), "diagnose", state_sha256="1" * 64,
                              generation=1, remaining_ns=100, remaining_tokens=100, stop_forecast_ns=50)
        self.assertEqual(value["selected_id"], "diagnose")
        self.assertFalse(value["native_ndu_evaluated"])

    def test_no_python_ndu_fallback(self):
        with self.assertRaisesRegex(ValueError, "no policy substitution"):
            m.select_plan("ndu", self.plans(), "diagnose", state_sha256="1" * 64,
                          generation=1, remaining_ns=100, remaining_tokens=100, stop_forecast_ns=50)

    def test_overbudget_ordinary_refused(self):
        with self.assertRaisesRegex(ValueError, "over-budget"):
            m.select_plan("ordinary", self.plans(), "diagnose", state_sha256="1" * 64,
                          generation=1, remaining_ns=2, remaining_tokens=100, stop_forecast_ns=50)

    def test_bool_or_duplicate_plan_refused(self):
        for plans in (self.plans() + [self.plans()[0]], [dict(self.plans()[0], forecast_model_tokens=True)]):
            with self.assertRaises(ValueError):
                m.validate_plans(plans, "diagnose", remaining_ns=100, remaining_tokens=100)

    def test_fake_native_evaluator_refused_before_execution(self):
        binary = self.out / "fake-native"
        m.write_new(binary, b"#!/bin/sh\ntouch should-not-exist\n", 0o700)
        receipt = self.out / "fake-receipt.json"
        m.write_new(receipt, b"{}")
        native = m.NativeNDU(binary, receipt, self.parent)
        with self.assertRaisesRegex(ValueError, "exact actual HIA-native"):
            native.admit()
        self.assertFalse((self.out / "should-not-exist").exists())

    def test_owned_timeout_retains_bytes_and_reaps(self):
        call, stdout, stderr = m.run_owned([sys.executable, "-I", "-B", "-c",
            "import sys,time;print('retained',flush=True);time.sleep(30)"], cwd=self.out,
            stdin=b"", output=self.out / "timeout", timeout_s=.1)
        self.assertEqual(call["status"], "HOLD")
        self.assertTrue(call["termination_confirmed"])
        self.assertEqual(stdout, b"retained\n")
        self.assertLess(call["cleanup_wall_ns"], 3_000_000_000)

    def test_owned_output_overflow_retains_prefix(self):
        call, stdout, stderr = m.run_owned([sys.executable, "-I", "-B", "-c",
            "import os;os.write(1,b'x'*65536)"], cwd=self.out, stdin=b"",
            output=self.out / "overflow", timeout_s=3, maximum_output=1024)
        self.assertEqual(call["status"], "HOLD")
        self.assertTrue(call["termination_confirmed"])
        self.assertGreater(len(stdout), 1024)

    def test_owned_detached_descendant_is_killed_and_reaped(self):
        program = ("import os,time\npid=os.fork()\n"
                   "if pid==0:\n os.setsid();os.close(0);os.close(1);os.close(2);time.sleep(30);os._exit(0)\n"
                   "print(pid,flush=True)\n")
        call, stdout, _stderr = m.run_owned([sys.executable, "-I", "-B", "-c", program],
            cwd=self.out, stdin=b"", output=self.out / "detached", timeout_s=2)
        self.assertEqual(call["status"], "RETURNED")
        self.assertTrue(call["termination_confirmed"])
        detached = int(stdout)
        self.assertIn(detached, [row["pid"] for row in call["owned_descendants"]["reaped"]])
        self.assertEqual(call["owned_descendants"]["remaining_pids"], [])
        self.assertLess(call["cleanup_wall_ns"], 3_000_000_000)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args, remaining = parser.parse_known_args()
    OUTPUT = args.output.resolve()
    OUTPUT.mkdir(parents=True, exist_ok=False, mode=0o700)
    unittest.main(argv=[sys.argv[0], *remaining])
