#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Typed HIA catalog observations and independently mutable contract indexes.

Offline protocol controls; no installed service or native execution is claimed.
"""
import copy
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))

from hia_mcp_catalog import freeze, registered_tools, verify_native
from mcp_tool_contract import ANNOTATIONS, ToolContract, canonical, make_contract


class HiaCatalogTests(unittest.TestCase):
    def test_complete_registered_catalog_and_frozen_contract_still_match(self):
        actual = registered_tools()
        # JSON object order is not part of identity. Unrelated tool families
        # remain outside this explicit eleven-tool contract.
        reordered = json.loads(json.dumps(actual, sort_keys=True))
        self.assertEqual(verify_native({"result": {"tools": reordered}}), actual)
        extra = {"name": "unrelated_tool"}
        self.assertEqual(verify_native([extra, *reordered]), actual)
        frozen = json.loads((ROOT / "deploy/contracts/hepta-hia-agent-native-v1.json").read_bytes())
        self.assertEqual(canonical(freeze()), canonical(frozen))
        ToolContract(frozen).verify_integrity()

    def test_worker_examples_pin_the_exact_embedded_catalog(self):
        expected = sha256((ROOT / "src/mcp/hia_tool_catalog.json").read_bytes()).hexdigest()
        for name in ("hia-worker.example.json", "hia-worker-selfhost.example.json",
                     "hia-worker-selfhost-shared.example.json"):
            with self.subTest(example=name):
                worker = json.loads((ROOT / "config" / name).read_bytes())["hia_worker"]
                self.assertEqual(worker["catalog_sha256"], expected)

    def test_native_listing_cannot_omit_the_selfhost_machine_proof_method(self):
        actual = registered_tools()
        verify = next(tool for tool in actual if tool["name"] == "hia_verify")
        methods = (verify["outputSchema"]["properties"]["result"]["properties"]
                   ["checks"]["items"]["properties"]["checker"]["properties"]["method"]["enum"])
        methods.remove("independent_selfhost_scalar_machine_validation")
        with self.assertRaisesRegex(ValueError, "outputSchema"):
            verify_native(actual)

    def test_schema_boolean_cannot_be_replaced_with_equal_python_integer(self):
        for key in ("inputSchema", "outputSchema"):
            for tool in registered_tools():
                with self.subTest(tool=tool["name"], schema=key):
                    actual = registered_tools()
                    changed = next(item for item in actual if item["name"] == tool["name"])
                    original = changed[key]["additionalProperties"]
                    self.assertIs(type(original), bool)
                    changed[key]["additionalProperties"] = int(original)
                    with self.assertRaisesRegex(ValueError, key):
                        verify_native(actual)

    def test_nested_schema_number_cannot_be_replaced_with_boolean(self):
        actual = registered_tools()
        context = next(tool for tool in actual if tool["name"] == "hia_context")
        candidates = context["inputSchema"]["properties"]["budget"]["properties"]["max_candidates"]
        self.assertEqual(candidates["minimum"], 1)
        candidates["minimum"] = True
        with self.assertRaisesRegex(ValueError, "inputSchema"):
            verify_native(actual)

    def test_all_operation_hints_require_the_original_boolean_type(self):
        for tool in registered_tools():
            for key in ANNOTATIONS:
                with self.subTest(tool=tool["name"], annotation=key):
                    actual = registered_tools()
                    changed = next(item for item in actual if item["name"] == tool["name"])
                    changed["annotations"][key] = int(changed["annotations"][key])
                    with self.assertRaisesRegex(ValueError, "annotations"):
                        verify_native(actual)

    def test_missing_duplicate_or_additional_hia_routes_are_rejected(self):
        original = registered_tools()
        variants = [original[:-1], [*original, original[0]],
                    [*original, {**original[0], "name": "hia_unreviewed"}]]
        for actual in variants:
            with self.subTest(count=len(actual)), self.assertRaisesRegex(ValueError, "allowlist"):
                verify_native(actual)

    def test_nonterminal_catalog_page_is_not_a_complete_registration(self):
        for cursor in ("next-page", "", None):
            page = {"tools": registered_tools(), "nextCursor": cursor}
            for captured in (page, {"jsonrpc": "2.0", "id": 1, "result": page}):
                with self.subTest(cursor=cursor, wrapped="result" in captured):
                    with self.assertRaisesRegex(ValueError, "Complete tools/list"):
                        verify_native(captured)

    def test_complete_catalog_without_cursor_preserves_supported_capture_shapes(self):
        actual = registered_tools()
        for captured in (actual, {"tools": actual}, {"result": {"tools": actual}}):
            with self.subTest(capture_type=type(captured).__name__):
                self.assertEqual(verify_native(captured), actual)

    def test_malformed_definitions_and_annotations_fail_as_contract_errors(self):
        for invalid in (None, [], "hia_describe", {"name": 1}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                verify_native([*registered_tools(), invalid])
        for annotations in (None, [], 0):
            actual = registered_tools()
            actual[0]["annotations"] = annotations
            with self.subTest(annotations=annotations), self.assertRaisesRegex(ValueError, "annotations"):
                verify_native(actual)


class ContractIndexTests(unittest.TestCase):
    def test_independent_index_boolean_number_aliases_are_rejected(self):
        for field in ("schema", "annotation"):
            with self.subTest(field=field):
                contract = ToolContract(make_contract(registered_tools()))
                name = contract.tools[0]["name"]
                contract.by_name[name] = copy.deepcopy(contract.by_name[name])
                changed = contract.by_name[name]
                if field == "schema":
                    changed["inputSchema"]["additionalProperties"] = 0
                else:
                    changed["annotations"]["readOnlyHint"] = int(changed["annotations"]["readOnlyHint"])
                with self.assertRaisesRegex(ValueError, "in-memory tool contract drift"):
                    contract.verify_integrity()

    def test_independent_equal_typed_index_remains_valid(self):
        contract = ToolContract(make_contract(registered_tools()))
        contract.by_name = json.loads(json.dumps(contract.by_name, sort_keys=True))
        contract.verify_integrity()

    def test_contract_count_requires_integer_type(self):
        for count, tools in ((True, registered_tools()[:1]), (11.0, registered_tools())):
            value = make_contract(tools)
            value["tool_count"] = count
            with self.subTest(count=count), self.assertRaisesRegex(ValueError, "count or integrity"):
                ToolContract(value)


class NarrowSharedCatalogTests(unittest.TestCase):
    def test_narrow_example_pins_the_catalog_without_linker_authority(self):
        expected = sha256((ROOT / "src/mcp/hia_tool_catalog.json").read_bytes()).hexdigest()
        worker = json.loads((ROOT / "config/hia-worker-selfhost-narrow.example.json").read_bytes())["hia_worker"]
        self.assertEqual(worker["catalog_sha256"], expected)
        self.assertEqual(worker["selfhost_delivery_profile"], "selfhost-scalar-shared-v1")
        self.assertIn("selfhost_compiler_manifest", worker)
        self.assertIn("selfhost_compiler_sha256", worker)
        self.assertNotIn("selfhost_linker", worker)
        self.assertNotIn("selfhost_linker_sha256", worker)
        broad = json.loads((ROOT / "config/hia-worker-selfhost-broad-shared.example.json").read_bytes())["hia_worker"]
        self.assertEqual(broad["selfhost_delivery_profile"], "hepta.hia.agent.selfhost-shared-scalar.v1")
        self.assertIn("selfhost_linker", broad)
        self.assertIn("selfhost_linker_sha256", broad)
        self.assertNotEqual(worker["backend_sha256"], broad["backend_sha256"])

    def test_native_listing_cannot_omit_the_narrow_proof_method_or_marker_rules(self):
        actual = registered_tools()
        verify = next(tool for tool in actual if tool["name"] == "hia_verify")
        methods = (verify["outputSchema"]["properties"]["result"]["properties"]
                   ["checks"]["items"]["properties"]["checker"]["properties"]["method"]["enum"])
        methods.remove("independent_selfhost_scalar_shared_validation")
        with self.assertRaisesRegex(ValueError, "outputSchema"):
            verify_native(actual)
        actual = registered_tools()
        emit = next(tool for tool in actual if tool["name"] == "hia_emit")
        result = emit["outputSchema"]["properties"]["result"]
        del result["properties"]["selfhost_delivery_profile"]
        with self.assertRaisesRegex(ValueError, "outputSchema"):
            verify_native(actual)


if __name__ == "__main__":
    unittest.main()
