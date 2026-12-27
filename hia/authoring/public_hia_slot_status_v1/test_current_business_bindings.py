#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual retained-source binding controls; no business/native target executes.

Run in isolation with --compiler-root pointing to the selected complete source.
These controls do not admit a cold compiler or qualify a transaction suite.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
COMPILER_ROOT = None
RUNTIME_ROOT = None


def load(name, path, raw=None):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(path.read_bytes() if raw is None else raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


class Captures:
    def __init__(self):
        self.raw = {}

    def read(self, path):
        path = Path(path)
        raw = path.read_bytes()
        if path in self.raw and self.raw[path] != raw:
            raise ValueError("control input changed")
        self.raw[path] = raw
        return raw


def normalized_location(code):
    return code.replace(co_filename="<explicit-source-location>", co_consts=tuple(
        normalized_location(value) if isinstance(value, types.CodeType) else value for value in code.co_consts))


class CurrentBusinessBindings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if COMPILER_ROOT is None:
            raise ValueError("explicit --compiler-root required for original source controls")
        sys.path.insert(0, str(COMPILER_ROOT))
        cls.qualifier = load("business_binding_qualifier", HERE / "qualify_current_business.py")
        cls.executor = load("business_binding_executor", HERE / "current_protocol_executor.py")
        cls.base = load("business_binding_retained_base", HERE / "qualify_slot_transactions.py")
        cls.result = load("business_binding_retained_result", HERE / "qualify_slot_result.py")
        cls.products = load("business_binding_product_admission", HERE / "current_business_products.py")
        cls.fixture_path = COMPILER_ROOT / "tests/test_hia_agent_slot_status.py"
        cls.fixture_raw = cls.fixture_path.read_bytes()
        from hepta import hia_agent_journal_native
        cls.journal = hia_agent_journal_native

    def fixture(self, suffix=b""):
        raw = self.fixture_raw + suffix
        # The complete original source blocks still match. A later assignment
        # cannot borrow that result to substitute the actual executed objects.
        self.qualifier.original_case_contract(raw)
        name = "business_binding_fixture_" + self._testMethodName
        self.addCleanup(sys.modules.pop, name, None)
        module = load(name, self.fixture_path, raw)
        return module, raw

    def test_actual_original_methods_and_helpers_bound(self):
        module, raw = self.fixture()
        proof = self.qualifier.loaded_fixture_binding(module, self.fixture_path, raw)
        self.assertEqual(proof["original_methods"], 21)
        self.assertTrue(proof["loaded_original_code_and_defaults_checked"])

    def test_post_definition_method_substitution_refused(self):
        module, raw = self.fixture(b"\nSlotStatusCases.test_missing_slot_is_observed_without_domain_effects = lambda self: None\n")
        with self.assertRaisesRegex(ValueError, "was rebound"):
            self.qualifier.loaded_fixture_binding(module, self.fixture_path, raw)

    def test_post_definition_defaults_substitution_refused(self):
        module, raw = self.fixture(b'\nSlotStatusCases.invoke.__defaults__ = ("changed",)\n')
        with self.assertRaisesRegex(ValueError, "was rebound"):
            self.qualifier.loaded_fixture_binding(module, self.fixture_path, raw)

    def test_post_definition_helper_substitution_refused(self):
        module, raw = self.fixture(b'\ncanonical = lambda value: b"invented"\n')
        with self.assertRaisesRegex(ValueError, "was rebound"):
            self.qualifier.loaded_fixture_binding(module, self.fixture_path, raw)

    def test_post_definition_class_substitution_refused(self):
        module, raw = self.fixture(b'\nSlotStatusCases = type("Replacement", (), {})\n')
        with self.assertRaisesRegex(ValueError, "class identity differs"):
            self.qualifier.loaded_fixture_binding(module, self.fixture_path, raw)

    def test_explicit_current_bindings_preserve_retained_code_and_globals(self):
        legacy = self.executor
        before = dict(legacy.SOURCE_PINS), legacy.FIXTURE_SHA, legacy.CATALOG_SHA
        image, execute = self.qualifier.current_executor(legacy,
            {role: (1, "0" * 64) for role in legacy.ROLES}, "1" * 64, "2" * 64,
            fixture_loader=legacy.imported, journal_derivation=lambda function: function)
        self.assertIs(image.__init__.__code__, legacy.SealedClassicImage.__init__.__code__)
        self.assertIs(execute.__code__, legacy.execute.__code__)
        self.assertEqual((legacy.SOURCE_PINS, legacy.FIXTURE_SHA, legacy.CATALOG_SHA), before)
        self.assertEqual(execute.current_fixture_binding_records, [])

    def test_real_derived_artifact_preserves_every_instruction_and_inverse(self):
        inputs = Captures()
        original, original_proof = self.base.development_journal_entry(inputs, self.journal)
        with tempfile.TemporaryDirectory(prefix="hia-current-business-binding-") as temporary:
            observations = []
            selected = self.qualifier.captured_journal_derivation(self.base.development_journal_entry,
                root=COMPILER_ROOT, output=Path(temporary), inputs=inputs, observations=observations)
            actual, proof = selected(inputs, self.journal)
            self.assertIs(selected.__code__, self.base.development_journal_entry.__code__)
            self.assertEqual(original_proof, proof)
            self.assertEqual(normalized_location(original.__code__), normalized_location(actual.__code__))
            self.assertEqual(len(observations), 1)
            self.assertEqual(Path(actual.__code__.co_filename).read_bytes(),
                             inputs.raw[Path(actual.__code__.co_filename)])
            with self.assertRaisesRegex(ValueError, "derivation bytes or site differs"):
                selected(inputs, self.journal)

    def test_changed_derived_bytes_refused_before_source_publication(self):
        with tempfile.TemporaryDirectory(prefix="hia-current-business-binding-") as temporary:
            target = Path(temporary)
            observations = []
            selected = self.qualifier.captured_journal_derivation(self.base.development_journal_entry,
                root=COMPILER_ROOT, output=target, inputs=Captures(), observations=observations)
            with self.assertRaisesRegex(ValueError, "derivation bytes or site differs"):
                selected.__globals__["compile"]("def invented(): return True\n",
                    str(COMPILER_ROOT / "hepta/hia_agent_journal_native.py") + ":development-image-entry", "exec")
            self.assertEqual(list(target.iterdir()), [])
            self.assertEqual(observations, [])

    def reader(self, captures, inputs=None, compiler=None):
        reader = object.__new__(self.products.Products)
        reader.retained, reader._bound_retained = [], ()
        reader.inputs = reader._bound_inputs = inputs or types.SimpleNamespace(recheck=lambda: None)
        reader.compiler = reader._bound_compiler = compiler or types.SimpleNamespace(context=None, _recheck=lambda: None)
        reader._bound_context = reader.compiler.context
        reader.retain(captures)
        return reader

    def test_shared_context_checked_once_in_each_complete_boundary(self):
        counts = {"context": 0, "distinct": 0, "inputs": 0}

        class Capture:
            def __init__(self, name):
                self.name = name

            def recheck(self):
                counts[self.name] += 1

        context, distinct = Capture("context"), Capture("distinct")
        reader = self.reader([context, context, distinct, context, distinct], Capture("inputs"))
        reader.recheck()
        self.assertEqual(counts, {"context": 1, "distinct": 1, "inputs": 1})
        reader.recheck()
        self.assertEqual(counts, {"context": 2, "distinct": 2, "inputs": 2})

    def test_changed_source_is_not_hidden_by_previous_boundary(self):
        with tempfile.TemporaryDirectory(prefix="hia-current-product-recheck-") as temporary:
            path = Path(temporary) / "source"
            path.write_bytes(b"complete original source")
            original = path.read_bytes()

            class Capture:
                def recheck(self):
                    if path.read_bytes() != original:
                        raise ValueError("original capture changed")

            context = Capture()
            reader = self.reader([context, context])
            reader.recheck()
            path.write_bytes(b"changed source")
            with self.assertRaisesRegex(ValueError, "original capture changed"):
                reader.recheck()

    def test_different_capture_cannot_replace_an_admitted_capture(self):
        first = types.SimpleNamespace(recheck=lambda: None)
        second = types.SimpleNamespace(recheck=lambda: None)
        reader = self.reader([first, second, first])
        reader.recheck()
        reader.retained[1] = types.SimpleNamespace(recheck=lambda: None)
        with self.assertRaisesRegex(ValueError, "identity or inventory was replaced"):
            reader.recheck()
        with self.assertRaisesRegex(ValueError, "identity or inventory was replaced"):
            reader.retain([first])

    def test_replacement_input_capture_collection_refused(self):
        reader = self.reader([])
        reader.recheck()
        reader.inputs = types.SimpleNamespace(recheck=lambda: None)
        with self.assertRaisesRegex(ValueError, "identity or inventory was replaced"):
            reader.recheck()

    def test_compiler_and_products_share_one_fresh_context_boundary(self):
        calls = []
        context = types.SimpleNamespace(recheck=lambda: calls.append('context'))

        def compiler_recheck():
            calls.append('compiler')
            context.recheck()

        compiler = types.SimpleNamespace(context=context, _recheck=compiler_recheck)
        other = types.SimpleNamespace(recheck=lambda: calls.append('other'))
        reader = self.reader([context, other, context], compiler=compiler)
        reader.recheck(); reader.recheck()
        self.assertEqual(calls, ['compiler', 'context', 'other'] * 2)

    def test_replaced_compiler_context_cannot_supply_deduplication_identity(self):
        original = types.SimpleNamespace(recheck=lambda: None)
        compiler = types.SimpleNamespace(context=original, _recheck=lambda: None)
        reader = self.reader([original], compiler=compiler)
        reader.recheck()
        compiler.context = types.SimpleNamespace(recheck=lambda: None)
        with self.assertRaisesRegex(ValueError, 'identity or inventory was replaced'):
            reader.recheck()

    def test_replaced_compiler_object_refused_before_recheck(self):
        reader = self.reader([])
        reader.recheck()
        reader.compiler = types.SimpleNamespace(context=reader._bound_context,
            _recheck=lambda: self.fail('replacement compiler executed'))
        with self.assertRaisesRegex(ValueError, 'identity or inventory was replaced'):
            reader.recheck()

    def result_sources(self):
        return ((RUNTIME_ROOT / "native/public_hia_slot_status_result_v1.hepta").read_bytes(),
            (COMPILER_ROOT / "examples/hia_bootstrap/slot_status_result.hepta").read_bytes(),
            (COMPILER_ROOT / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes())

    def test_actual_current_result_source_preserves_every_original_instruction(self):
        legacy, current, catalog = self.result_sources()
        proof = self.products.current_slot_result_source(legacy, current, catalog)
        self.assertTrue(proof["complete_original_source_inverse_equal"])
        self.assertEqual(proof["catalog_u64_words"], 8)
        self.assertEqual(proof["actual_complete_catalog"], self.products.pin(catalog))
        self.assertFalse(proof["target_image_patched"])

    def test_current_result_body_change_refused(self):
        legacy, current, catalog = self.result_sources()
        with self.assertRaisesRegex(ValueError, "changed beyond the complete catalog identity"):
            self.products.current_slot_result_source(legacy, current + b"\n", catalog)

    def test_current_result_different_complete_catalog_refused(self):
        legacy, current, catalog = self.result_sources()
        with self.assertRaisesRegex(ValueError, "changed beyond the complete catalog identity"):
            self.products.current_slot_result_source(legacy, current, catalog + b"\n")

    def test_historical_result_cannot_borrow_current_catalog_identity(self):
        legacy, _current, catalog = self.result_sources()
        with self.assertRaisesRegex(ValueError, "changed beyond the complete catalog identity"):
            self.products.current_slot_result_source(legacy, legacy, catalog)

    def schema_sources(self, role):
        name = {"input_schema": "mcp_input_diagnostic", "output_schema": "agent_response_schema"}[role]
        return ((COMPILER_ROOT / "examples/hia_bootstrap" / (name + ".hepta")).read_bytes(),
                (COMPILER_ROOT / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes())

    def reproduce_schema(self, role, source, catalog, *, root=None):
        return self.products.current_schema_source(role, source, catalog,
            root=COMPILER_ROOT if root is None else root, capture=Captures().read)

    def test_complete_current_input_and_output_schemas_reproduced(self):
        for role in ("input_schema", "output_schema"):
            with self.subTest(role=role):
                source, catalog = self.schema_sources(role)
                proof = self.reproduce_schema(role, source, catalog)
                self.assertTrue(proof["complete_current_schema_reproduced"])
                self.assertEqual(proof["actual_complete_catalog"], self.products.pin(catalog))
                self.assertEqual(len(proof["public_schema_ordinals"]), 12)
                self.assertFalse(proof["historical_schema_body_equivalence_claimed"])

    def test_historical_schemas_cannot_borrow_current_catalog_identity(self):
        for role in ("input_schema", "output_schema"):
            with self.subTest(role=role):
                _current, catalog = self.schema_sources(role)
                legacy = (RUNTIME_ROOT / "native" / ("public_hia_slot_service_" + role + "_v1.hepta")).read_bytes()
                with self.assertRaisesRegex(ValueError, "differs from actual catalog author output"):
                    self.reproduce_schema(role, legacy, catalog)

    def test_current_schema_body_change_refused(self):
        for role in ("input_schema", "output_schema"):
            with self.subTest(role=role):
                source, catalog = self.schema_sources(role)
                with self.assertRaisesRegex(ValueError, "differs from actual catalog author output"):
                    self.reproduce_schema(role, source + b"\n", catalog)

    def test_current_schema_different_complete_catalog_refused(self):
        source, catalog = self.schema_sources("input_schema")
        with self.assertRaisesRegex(ValueError, "differs from actual catalog author output"):
            self.reproduce_schema("input_schema", source, catalog + b"\n")

    def test_current_schema_reordered_catalog_refused(self):
        source, catalog = self.schema_sources("input_schema")
        changed = json.loads(catalog)
        changed["tools"][0], changed["tools"][1] = changed["tools"][1], changed["tools"][0]
        with self.assertRaisesRegex(ValueError, "schema ordinal domain differs"):
            self.reproduce_schema("input_schema", source, json.dumps(changed).encode())

    def test_current_schema_changed_original_slot_contract_refused(self):
        source, catalog = self.schema_sources("output_schema")
        changed = json.loads(catalog)
        changed["tools"][-1]["inputSchema"]["additionalProperties"] = True
        with self.assertRaisesRegex(ValueError, "complete slot input or output contract differs"):
            self.reproduce_schema("output_schema", source, json.dumps(changed).encode())

    def test_wrong_author_path_refused_before_generator_function_executes(self):
        from tools import generate_hia_mcp_input_diagnostic as author
        source, catalog = self.schema_sources("input_schema")
        with patch.object(author, "source_program", side_effect=AssertionError("author executed")) as invoke:
            with self.assertRaisesRegex(ValueError, "author escapes admitted compiler source"):
                self.reproduce_schema("input_schema", source, catalog, root=COMPILER_ROOT / "wrong-root")
            invoke.assert_not_called()

    def reference_payload(self):
        catalog = self.products.pin((COMPILER_ROOT / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes())["sha256"]
        return {"catalog_sha256": catalog,
            "arguments": {"catalog_sha256": catalog, "request_key": "reference-binding", "target_slot": "live"},
            "snapshot": {"target_slot": "live", "current": {"generation": "0", "epoch": "0"},
                "active_artifact": None, "context": None, "in_flight_leases": 0,
                "snapshot_is_adoption_authority": False},
            "present": False, "ledger_receipt": "", "ledger_identity": {}}

    def test_current_reference_proxy_keeps_original_oracle_code(self):
        from hepta.hia_agent_service import HIAAgentService
        from hepta.hia_slot_ledger_native import SCHEMA
        observations = []
        original = self.result.foreign_oracle
        selected = self.qualifier.current_reference_oracle(original, observations)
        self.assertIs(selected.__code__, original.__code__)
        self.assertIs(original.__globals__["SimpleNamespace"], types.SimpleNamespace)
        payload = self.reference_payload()
        result = selected(HIAAgentService._hia_slot_status, payload, SCHEMA)
        self.assertIsNone(result["error"])
        self.assertEqual(result["result"]["catalog_sha256"], payload["catalog_sha256"])
        self.assertIs(result["result"]["present"], False)
        self.assertEqual(observations[0]["actual_proxy_bindings"], 1)
        self.assertFalse(observations[0]["actual_service_selector_changed"])

    def test_current_reference_proxy_preserves_actual_validation_refusal(self):
        from hepta.hia_agent_service import HIAAgentService
        from hepta.hia_slot_ledger_native import SCHEMA
        selected = self.qualifier.current_reference_oracle(self.result.foreign_oracle, [])
        payload = self.reference_payload()
        payload["snapshot"]["current"]["generation"] = "00"
        result = selected(HIAAgentService._hia_slot_status, payload, SCHEMA)
        self.assertIsNone(result["result"])
        self.assertEqual(result["error"]["code"], "E_HIA_RANGE")

    def test_current_reference_proxy_refuses_extra_native_selector(self):
        observations = []
        selected = self.qualifier.current_reference_oracle(self.result.foreign_oracle, observations)
        with self.assertRaisesRegex(ValueError, "reference proxy fields differ"):
            selected.__globals__["SimpleNamespace"](catalog_sha256="0" * 64,
                _slot_status_snapshot=None, _observe_slot=lambda *args: None, _slot_result=object())
        self.assertEqual(observations[0]["actual_proxy_bindings"], 0)

    def test_current_reference_method_replacement_refused_before_call(self):
        from hepta.hia_agent_service import HIAAgentService
        from hepta.hia_slot_ledger_native import SCHEMA
        observations = []
        selected = self.qualifier.current_reference_oracle(self.result.foreign_oracle, observations)
        with patch.object(HIAAgentService, "_reference_slot_status_result",
                          side_effect=AssertionError("replacement executed")) as replacement:
            with self.assertRaisesRegex(ValueError, "original result reference method changed"):
                selected(HIAAgentService._hia_slot_status, self.reference_payload(), SCHEMA)
            replacement.assert_not_called()
        self.assertEqual(observations[0]["actual_proxy_bindings"], 0)

    def test_current_reference_in_place_code_mutation_refused(self):
        from hepta.hia_agent_service import HIAAgentService
        from hepta.hia_slot_ledger_native import SCHEMA
        observations = []
        selected = self.qualifier.current_reference_oracle(self.result.foreign_oracle, observations)
        reference = HIAAgentService._reference_slot_status_result

        def replacement(self, args, observed):
            raise AssertionError("replacement code executed")

        original_code = reference.__code__
        try:
            reference.__code__ = replacement.__code__
            with self.assertRaisesRegex(ValueError, "original result reference method changed"):
                selected(HIAAgentService._hia_slot_status, self.reference_payload(), SCHEMA)
        finally:
            reference.__code__ = original_code
        self.assertEqual(observations[0]["actual_proxy_bindings"], 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-root", type=Path, required=True)
    parser.add_argument("--runtime-root", type=Path, required=True)
    args = parser.parse_args()
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize:
        raise ValueError("isolated nonoptimized source controls without bytecode writes required")
    COMPILER_ROOT = args.compiler_root.resolve(strict=True)
    RUNTIME_ROOT = args.runtime_root.resolve(strict=True)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(CurrentBusinessBindings)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    passed = result.wasSuccessful() and result.testsRun == 31 and not (result.skipped or result.expectedFailures or result.unexpectedSuccesses)
    print(json.dumps({"status": "PASS" if passed else "FAIL", "tests_run": result.testsRun,
        "business_or_native_targets_executed": False, "cold_qualification_inherited": False}, sort_keys=True))
    raise SystemExit(0 if passed else 1)
