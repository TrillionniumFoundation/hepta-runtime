#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual source-custody controls; no native images or target entries are loaded."""
from __future__ import annotations
import hashlib
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent

def local_module(name, filename):
    module = types.ModuleType(name)
    path = HERE / filename
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module

executor = local_module("_protocol_custody_test_executor", "current_protocol_executor.py")
qualifier = local_module("_protocol_custody_test_qualifier", "qualify_current_protocol.py")
retained = local_module("_protocol_custody_test_retained", "qualify_slot_transactions.py")
protocol_owner = local_module("_protocol_custody_test_protocol", "qualify_protocol_transactions.py")

class CapturedSourceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.path = self.root / "selected.py"
        self.name = "_protocol_custody_case_" + self._testMethodName

    def tearDown(self):
        sys.modules.pop(self.name, None)
        self.tmp.cleanup()

    def capture(self, source):
        self.path.write_bytes(source)
        return qualifier.read_initial(self.path, 65536)

    def test_path_replacement_never_executes_replacement(self):
        original = b"VALUE = 17\n"
        raw, identity = self.capture(original)
        marker = self.root / "replacement-executed"
        replacement = self.root / "replacement.py"
        replacement.write_text("from pathlib import Path\nPath(" + repr(str(marker)) +
                               ").write_text('executed')\nVALUE = 99\n")
        replacement.replace(self.path)
        module = executor.imported(self.name, self.path, raw)
        self.assertEqual(module.VALUE, 17)
        self.assertFalse(marker.exists())
        self.assertEqual(hashlib.sha256(raw).digest(), hashlib.sha256(original).digest())
        with self.assertRaisesRegex(ValueError, "grew past its bound|source required|custody changed"):
            qualifier.recheck_initial([(self.path, raw, identity)])

    def test_removed_path_still_executes_only_captured_bytes(self):
        raw, identity = self.capture(b"VALUE = 23\n")
        self.path.unlink()
        module = executor.imported(self.name, self.path, raw)
        self.assertEqual(module.VALUE, 23)
        with self.assertRaises(FileNotFoundError):
            qualifier.recheck_initial([(self.path, raw, identity)])

    def test_dataclass_and_source_name_keep_normal_module_identity(self):
        raw, identity = self.capture(
            b"from __future__ import annotations\n"
            b"from dataclasses import dataclass\n"
            b"@dataclass\nclass Record:\n    value: int\n")
        module = executor.imported(self.name, self.path, raw)
        self.assertIs(sys.modules[self.name], module)
        self.assertEqual(module.Record(31).value, 31)
        self.assertEqual(module.Record.__module__, self.name)
        self.assertEqual(module.__file__, str(self.path))
        qualifier.recheck_initial([(self.path, raw, identity)])

    def test_failed_source_does_not_leave_half_initialized_module(self):
        raw, _identity = self.capture(b"VALUE = 17\nraise RuntimeError('retained failure')\n")
        with self.assertRaisesRegex(RuntimeError, "retained failure"):
            executor.imported(self.name, self.path, raw)
        self.assertNotIn(self.name, sys.modules)

    def test_reusing_module_name_cannot_replace_an_admitted_module(self):
        raw, _identity = self.capture(b"VALUE = 17\n")
        module = executor.imported(self.name, self.path, raw)
        with self.assertRaisesRegex(ValueError, "fresh private module"):
            executor.imported(self.name, self.path, b"VALUE = 99\n")
        self.assertIs(sys.modules[self.name], module)
        self.assertEqual(module.VALUE, 17)


class NestedCapturedSourceTests(unittest.TestCase):
    """Run the real nested derivations; stop before native or SQL execution."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.result_name = "_protocol_result_custody_" + self._testMethodName
        self.assertNotIn("slot_business_sdk_caller", sys.modules)

    def tearDown(self):
        sys.modules.pop("slot_business_sdk_caller", None)
        sys.modules.pop(self.result_name, None)
        self.tmp.cleanup()

    def sdk_capture(self):
        path = self.root / "qualify_sdk_native.py"
        source = (HERE / path.name).read_bytes()
        path.write_bytes(source)

        class Capture:
            def __init__(self, selected, limit):
                self.path = selected
                self.raw, self.identity = qualifier.read_initial(selected, limit)
                self.after_recheck = None

            def recheck(self):
                qualifier.recheck_initial([(self.path, self.raw, self.identity)])
                change, self.after_recheck = self.after_recheck, None
                if change is not None:
                    change()

        inputs = executor.Inputs(Capture)
        raw = inputs.read(path)
        self.assertEqual(raw, source)
        return path, raw, inputs, inputs.captures[str(path)]

    def replacement(self, path, raw):
        marker = self.root / "replacement-executed"
        replacement = self.root / (path.name + ".replacement")
        replacement.write_bytes(raw + ("\nfrom pathlib import Path\nPath(" + repr(str(marker)) +
                                      ").write_text('executed')\n").encode())
        replacement.replace(path)
        return marker

    def derive(self, path, raw, inputs):
        return executor.captured_derived_runner(retained.derived_runner, inputs, path, raw)

    def test_retained_runner_and_proof_do_not_change(self):
        path, raw, inputs, _capture = self.sdk_capture()
        original_import = retained.imported
        original_runner, original_proof = retained.derived_runner(inputs, path)
        runner, proof = self.derive(path, raw, inputs)
        self.assertEqual(proof, original_proof)
        self.assertEqual(runner.call.__code__.co_code, original_runner.call.__code__.co_code)
        self.assertEqual(runner.call.__code__.co_consts, original_runner.call.__code__.co_consts)
        self.assertIs(retained.imported, original_import)
        self.assertEqual(sys.modules["slot_business_sdk_caller"].__file__, str(path))
        inputs.recheck()

    def test_nested_sdk_import_never_executes_replaced_path(self):
        path, raw, inputs, capture = self.sdk_capture()
        marker = self.root / "replacement-executed"
        capture.after_recheck = lambda: self.replacement(path, raw)
        _runner, proof = self.derive(path, raw, inputs)
        self.assertEqual(proof["predecessor"], executor.pin(raw))
        self.assertTrue(proof["whole_original_runner_inverse_exact"])
        self.assertTrue(proof["all_original_guards_preserved"])
        self.assertFalse(marker.exists())
        with self.assertRaisesRegex(ValueError, "grew past its bound|source required|custody changed"):
            inputs.recheck()

    def test_nested_sdk_import_uses_capture_after_path_removal(self):
        path, raw, inputs, capture = self.sdk_capture()
        capture.after_recheck = path.unlink
        _runner, proof = self.derive(path, raw, inputs)
        self.assertEqual(proof["predecessor"], executor.pin(raw))
        with self.assertRaises(FileNotFoundError):
            inputs.recheck()

    def test_unqualified_sdk_capture_is_refused_before_import(self):
        path, raw, inputs, _capture = self.sdk_capture()
        with self.assertRaisesRegex(ValueError, "captured qualified SDK source"):
            self.derive(path, raw + b"\n", inputs)
        self.assertNotIn("slot_business_sdk_caller", sys.modules)
        inputs.recheck()

    def result_capture(self):
        path = self.root / "qualify_slot_result.py"
        path.write_bytes((HERE / path.name).read_bytes())
        raw, identity = qualifier.read_initial(path, 8 << 20)
        owner = executor.imported(self.result_name, path, raw)
        return path, raw, identity, owner

    def compose_boundary(self, owner, source):
        # The complete retained result wrapper really executes. Its hosted suite
        # boundary returns a source-only observation without invoking any case.
        package = types.ModuleType("hepta")
        ledger_module = types.ModuleType("hepta.hia_slot_ledger_native")
        service_module = types.ModuleType("hepta.hia_agent_service")
        store_module = types.ModuleType("hepta.hia_agent_store")
        ledger_module.NativeSlotLedgerStore = type("BoundaryLedger", (), {})
        service_module.HIAAgentService = type("BoundaryService", (), {"_hia_slot_status": None})
        store_module.AgentRejected = type("BoundaryRejected", (ValueError,), {})
        package.hia_slot_ledger_native = ledger_module
        fixture = types.SimpleNamespace(SlotStatusCases=type("SourceBoundaryCases", (), {
            protocol_owner.SKIP_API_CASE: None,
            **{"test_source_boundary_" + str(i): None for i in range(16)}}))
        observed = []

        def stop_before_cases(*_args):
            observed.append("actual result wrapper reached retained suite")
            return {"source_boundary_only": True}

        base = types.SimpleNamespace(transaction_suite=stop_before_cases)
        journal = types.SimpleNamespace(run=None)
        modules = {"hepta": package, ledger_module.__name__: ledger_module,
                   service_module.__name__: service_module, store_module.__name__: store_module}
        with patch.dict(sys.modules, modules):
            result = protocol_owner.compose_suite(base, owner, fixture, None, journal, None,
                self.root, types.SimpleNamespace(rows=[]), None, result_source=source)
        self.assertEqual(observed, ["actual result wrapper reached retained suite"])
        self.assertTrue(result["source_boundary_only"])
        self.assertEqual(result["result_owner"]["calls"], 0)
        self.assertEqual(result["result_owner"]["actual_transaction_results"], [])
        self.assertTrue(result["native_result_wrapper_derivation"]["whole_original_inverse_exact"])
        return result

    def test_compose_keeps_captured_result_and_original_derivation(self):
        path, raw, identity, owner = self.result_capture()
        result = self.compose_boundary(owner, raw)
        self.assertTrue(result["native_result_wrapper_derivation"][
            "actual_receipt_capture_and_native_business_function_unchanged"])
        qualifier.recheck_initial([(path, raw, identity)])

    def test_compose_uses_captured_result_after_path_replacement(self):
        path, raw, identity, owner = self.result_capture()
        stable = self.compose_boundary(owner, raw)
        marker = self.replacement(path, raw)
        self.assertEqual(self.compose_boundary(owner, raw), stable)
        self.assertFalse(marker.exists())
        with self.assertRaisesRegex(ValueError, "grew past its bound|source required|custody changed"):
            qualifier.recheck_initial([(path, raw, identity)])

    def test_compose_uses_captured_result_after_path_removal(self):
        path, raw, identity, owner = self.result_capture()
        path.unlink()
        self.compose_boundary(owner, raw)
        with self.assertRaises(FileNotFoundError):
            qualifier.recheck_initial([(path, raw, identity)])

    def test_compose_refuses_unqualified_or_mutable_capture(self):
        _path, raw, _identity, owner = self.result_capture()
        for source in (raw + b"\n", bytearray(raw), b""):
            with self.subTest(kind=type(source).__name__, size=len(source)):
                with self.assertRaisesRegex(ValueError, "captured result transaction source|qualified result transaction wrapper"):
                    self.compose_boundary(owner, source)

if __name__ == "__main__":
    unittest.main(verbosity=2)
