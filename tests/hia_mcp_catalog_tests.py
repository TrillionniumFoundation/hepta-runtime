#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Typed HIA catalog observations and independently mutable contract indexes.

Offline protocol controls; no installed service or native execution is claimed.
"""
import copy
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



class BuildContractProfileTests(unittest.TestCase):
    def test_c703_is_an_explicit_exact_catalog_not_a_union_or_default_replacement(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        # Default catalog independently frozen in Hepta
        # e8b0013834da5526935787e6220a885c31835b04 (blob dfda331c8aac736ecc10fbf004fadc21b316d091).
        # The explicit C703 build contract remains a distinct, unchanged file.
        expected = {
            "default": "270ff722fc01a64fbad8e028ac19c4c1eb1188bdce5e8d9e2525d178c371f846",
            "c703-native-v1": "5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68",
        }
        for profile, pin in expected.items():
            self.assertEqual(hashlib.sha256(catalog_path(profile).read_bytes()).hexdigest(), pin)
            tools = registered_tools(profile)
            self.assertEqual(len(tools), 11)
            self.assertEqual(verify_native({"tools": tools}, profile), tools)
            ToolContract(freeze(profile)).verify_integrity()
        self.assertEqual(freeze(), freeze("default"))

    def test_default_profile_preserves_the_reviewed_leaf_and_arm_result_contracts(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        # Canonical digests of the complete result schemas in the original
        # default catalog at 45cebfd39d0827ebcff129b039dd5678694bb39c.
        # These constants are independent of the current catalog under test.
        expected = {
            "hia_verify": "e6d8a3fcf3e9e21e887e4019890abf8a0929de6a3425a7ee144e1e552be63658",
            "hia_emit": "22fa30bf969dcb47962a8b9fa96697d4c593cf3392ab482ed6edfb84f38d2696",
        }
        # Complete then-branch digests are fixed from published Hepta e8b0013
        # (dfda331c). Its pipeline else branch is exactly the former 4b190270
        # result, preserving the three prior profile layers and both leaf pins.
        # These constants are independent of the current catalog under test.
        layers = (
            ("complete_pipeline_source_profile", {
                "hia_verify": "24b8cf96cf59e50660e2788eb642509ba966639920fbf7f4e0662599d670dfc5",
                "hia_emit": "2fd34107d38e63ecc4ce118a479bc00aea114936998b241e77adc3b5ebb447aa",
            }),
            ("compiler_owned_source_profile", {
                "hia_verify": "7de561ac546bd5aabb435a55a641441c2a57e91f3ce4757e20f25b40fac6834f",
                "hia_emit": "eb6eeb6d77212f803bb7cf133678b70df7748d4c18fea7c713a4c9845add3c06",
            }),
            ("resource_workspace_profile", {
                "hia_verify": "e7a307186a2b0f7ff9a2a59103f9f40d82989ae067d2d9018b860ed4ac479860",
                "hia_emit": "8425d8eeea61d90185e00ec8b36a92c49d0c74a4b8af830f3c27f740bb26939b",
            }),
            ("typed_scalar_workspace_profile", {
                "hia_verify": "76605dbe5d34310d61e180d44ba46151baa23d91dffaad0b0681cdc13810552f",
                "hia_emit": "c0e7b9543a3acf43fe181b49482dd025790c65df1cfcaf743841e51de6c37b1c",
            }),
        )
        tools = json.loads(catalog_path("default").read_bytes())["tools"]
        for name, pin in expected.items():
            with self.subTest(tool=name):
                result = next(tool for tool in tools if tool["name"] == name)[
                    "outputSchema"]["properties"]["result"]
                for profile, then_pins in layers:
                    with self.subTest(profile=profile):
                        branch, = result["allOf"]
                        self.assertEqual(branch["if"], {"required": [profile]})
                        self.assertEqual(
                            hashlib.sha256(canonical(branch["then"])).hexdigest(),
                            then_pins[name])
                        result = branch["else"]
                # The complete original leaf/ARM result contract stays pinned
                # below Compiler, Resource and Typed selection.
                self.assertEqual(hashlib.sha256(canonical(result)).hexdigest(), pin)

    def test_other_build_contract_cannot_pass_actual_registration_comparison(self):
        for selected, other in (("default", "c703-native-v1"), ("c703-native-v1", "default")):
            with self.subTest(selected=selected), self.assertRaisesRegex(ValueError, "differs"):
                verify_native({"tools": registered_tools(other)}, selected)

    def test_build_contract_selection_is_closed_and_does_not_read_an_arbitrary_path(self):
        from hia_mcp_catalog import catalog_path
        for value in ("", "automatic", "C703-native-v1", "/tmp/catalog.json", "../hia_tool_catalog.json"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "Unknown reviewed"):
                catalog_path(value)


if __name__ == "__main__":
    unittest.main()
