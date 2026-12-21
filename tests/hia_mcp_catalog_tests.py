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
        # remain outside the selected HIA family contract.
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
    def _without_explicit_verify_input(self, actual):
        """Recover history only after checking the entire new input schema."""
        import hashlib
        actual = copy.deepcopy(actual)
        if actual["name"] != "hia_verify":
            return actual
        self.assertEqual(
            hashlib.sha256(canonical(actual["inputSchema"])).hexdigest(),
            "c961fadbcae82134db7c8a24f60b2fc64f19e2f752c8428e2289007053dd526f")
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_6b6800_v1.json").read_bytes()
        self.assertEqual(len(raw), 451039)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18")
        old = next(tool for tool in json.loads(raw)["tools"] if tool["name"] == "hia_verify")
        actual["inputSchema"] = copy.deepcopy(old["inputSchema"])
        return actual

    def test_explicit_verify_preserves_the_complete_preceding_default_catalog(self):
        from hia_mcp_catalog import catalog_path
        old = json.loads((ROOT / "src/mcp/hia_tool_catalog_retained_6b6800_v1.json").read_bytes())
        current = json.loads(catalog_path("default").read_bytes())
        current["tools"] = [self._without_explicit_verify_input(tool)
                            for tool in current["tools"]]
        self.assertEqual(canonical(current), canonical(old))

    def test_history_projection_rejects_changed_explicit_verify_constraints(self):
        original = next(tool for tool in registered_tools() if tool["name"] == "hia_verify")
        variants = []
        bad = copy.deepcopy(original)
        bad["inputSchema"]["required"].remove("base_program")
        variants.append(bad)
        bad = copy.deepcopy(original)
        bad["inputSchema"]["oneOf"][0]["properties"]["claims"]["items"]["enum"].append("unknown")
        variants.append(bad)
        bad = copy.deepcopy(original)
        bad["inputSchema"]["additionalProperties"] = 0
        variants.append(bad)
        for bad in variants:
            with self.subTest(schema=bad["inputSchema"]), self.assertRaises(AssertionError):
                self._without_explicit_verify_input(bad)

    def _without_scalar_call_equivalence(self, actual):
        actual = self._without_explicit_verify_input(actual)
        if actual["name"] != "hia_verify":
            return actual
        method = "independent_scalar_call_core_equivalence"
        expected_guard = [{
            "if": {"properties": {"checker": {"properties": {"method": {"const": method}}}}},
            "then": {"properties": {
                "claim": {"const": "behavior_equivalence"},
                "property": {"properties": {"id": {"const": "behavior_equivalence"}}},
                "subject": {"properties": {
                    "kind": {"const": "core"},
                    "base_program": {
                        "type": "object", "properties": {
                            "id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$"},
                            "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                            "uri": {"type": "string", "pattern": "^hia://artifacts/[A-Za-z0-9][A-Za-z0-9._~-]{0,191}$"},
                        }, "required": ["id", "sha256", "uri"], "additionalProperties": False,
                    },
                    "base_core_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                }},
                "checker": {"properties": {"name": {
                    "const": "hepta.hia_scalar_call_equivalence.validate_equivalence"}}},
            }},
        }]
        result = actual["outputSchema"]["properties"]["result"]
        branches = (result, result["allOf"][0]["else"],
                    result["allOf"][0]["else"]["allOf"][0]["else"])
        for branch in branches:
            item = branch["properties"]["checks"]["items"]
            self.assertEqual(canonical(item.pop("allOf")), canonical(expected_guard))
            methods = item["properties"]["checker"]["properties"]["method"]["enum"]
            self.assertEqual(methods.count(method), 1)
            methods.remove(method)
        return actual

    def _without_scalar_call_execution(self, actual):
        actual = self._without_scalar_call_equivalence(actual)
        suffixes = {
            "hia_evaluate": " The separately selected scalar-call-loaded-execution-v1 applies original scalar-call SMT before loading and before/after complete RX observation in each owned child. No retained proof skips future same-child validation.",
            "hia_adopt": " The explicit scalar-call-loaded-execution-v1 retains the same two-subject requirement and fresh future execution checks for its finite unsigned nontrapping call DAG.",
        }
        suffix = suffixes.get(actual["name"])
        if suffix is not None:
            self.assertTrue(actual["description"].endswith(suffix))
            actual["description"] = actual["description"][:-len(suffix)]
            result = actual["outputSchema"]["properties"]["result"]
            self.assertEqual(result["properties"].pop("scalar_call_execution_profile"),
                             {"type": "string", "enum": ["scalar-call-loaded-execution-v1"]})
            self.assertEqual(result.pop("not"),
                             {"required": ["selfhost_execution_profile", "scalar_call_execution_profile"]})
        return actual

    def test_core_equivalence_preserves_every_other_field_of_the_prior_catalog(self):
        import hashlib
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_ebe_v1.json").read_bytes()
        self.assertEqual(len(raw), 440719)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "ebe67b7bc4c853efd66c2e33a22a927ffd84b0779bc5d80fee450500fd82d106")
        prior = {tool["name"]: tool for tool in json.loads(raw)["tools"]}
        current = {tool["name"]: tool for tool in registered_tools()}
        self.assertEqual(set(current), set(prior))
        self.assertEqual(len(current), 12)
        for name, original in prior.items():
            with self.subTest(tool=name):
                actual = self._without_scalar_call_equivalence(current[name])
                actual.pop("title")
                self.assertEqual(canonical(actual), canonical(original))

    def test_scalar_call_execution_preserves_the_complete_previous_catalog(self):
        import hashlib
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_4a5_v1.json").read_bytes()
        self.assertEqual(len(raw), 439593)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "4a5af01c70c6b7ff4161b9c359698aa60c591b4f34b0904aaffcd9528c398abf")
        prior = {tool["name"]: tool for tool in json.loads(raw)["tools"]}
        current = {tool["name"]: tool for tool in registered_tools()}
        self.assertEqual(set(current), set(prior))
        self.assertEqual(len(current), 12)
        for name, original in prior.items():
            with self.subTest(tool=name):
                actual = self._without_scalar_call_execution(current[name])
                actual.pop("title")
                self.assertEqual(canonical(actual), canonical(original))

    def test_current_worker_examples_match_the_default_registered_catalog(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        expected = hashlib.sha256(catalog_path("default").read_bytes()).hexdigest()
        examples = sorted((ROOT / "config").glob("hia-worker*.example.json"))
        self.assertTrue(examples, "current HIA worker examples must be present")
        for path in examples:
            with self.subTest(example=path.name):
                worker = json.loads(path.read_bytes())["hia_worker"]
                self.assertEqual(worker["catalog_sha256"], expected,
                                 "example must pass the default provider's catalog binding")

    def test_c703_is_an_explicit_exact_catalog_not_a_union_or_default_replacement(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        # The current family adds the keyed slot snapshot and the explicit
        # scoped scalar-call checker method to its reviewed output schema.
        # The explicit C703 build contract remains a distinct, unchanged file.
        expected = {
            "default": "b62a112d2a6fb258b6b7ae46a1364ca67a037e9bdaf4718eebdee5a338db12cf",
            "c703-native-v1": "5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68",
        }
        for profile, pin in expected.items():
            self.assertEqual(hashlib.sha256(catalog_path(profile).read_bytes()).hexdigest(), pin)
            tools = registered_tools(profile)
            self.assertEqual(len(tools), 12 if profile == "default" else 11)
            self.assertEqual(verify_native({"tools": tools}, profile), tools)
            ToolContract(freeze(profile)).verify_integrity()
        self.assertEqual(freeze(), freeze("default"))

    def test_slot_status_and_call_checker_preserve_original_contract_boundaries(self):
        import hashlib
        old_bytes = (ROOT / "src/mcp/hia_tool_catalog_retained_ecba_v1.json").read_bytes()
        self.assertEqual(hashlib.sha256(old_bytes).hexdigest(),
                         "ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29")
        old = json.loads(old_bytes)["tools"]
        current = {tool["name"]: tool for tool in registered_tools()}
        self.assertEqual(len(old), 11)
        for tool in old:
            with self.subTest(tool=tool["name"]):
                actual = self._without_scalar_call_execution(current[tool["name"]])
                actual.pop("title")
                expected = copy.deepcopy(tool)
                if tool["name"] == "hia_verify":
                    result = expected["outputSchema"]["properties"]["result"]
                    for branch in (result, result["allOf"][0]["else"]):
                        methods = branch["properties"]["checks"]["items"]["properties"][
                            "checker"]["properties"]["method"]["enum"]
                        method = "independent_scalar_call_supplied_elf_validation"
                        self.assertNotIn(method, methods)
                        methods.insert(methods.index("independent_selfhost_scalar_shared_validation"),
                                       method)
                if tool["name"] in {"hia_candidate", "hia_verify", "hia_emit"}:
                    self.assertTrue(actual["description"].startswith(expected["description"] + " "))
                    actual["description"] = expected["description"]
                if tool["name"] in {"hia_verify", "hia_emit"}:
                    source_branch, = actual["outputSchema"]["properties"]["result"]["allOf"]
                    self.assertEqual(source_branch["if"], {
                        "required": ["complete_pipeline_source_profile"]})
                    actual["outputSchema"]["properties"]["result"] = source_branch["else"]
                self.assertEqual(actual, expected)
        status = current["hia_slot_status"]
        self.assertEqual(set(status["inputSchema"]["required"]),
                         {"catalog_sha256", "request_key", "target_slot"})
        self.assertIs(status["inputSchema"]["additionalProperties"], False)
        self.assertIs(status["annotations"]["readOnlyHint"], True)
        self.assertIs(status["annotations"]["destructiveHint"], False)
        self.assertNotIn("hia_slot_status", {tool["name"] for tool in registered_tools("c703-native-v1")})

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
        tools = json.loads(catalog_path("default").read_bytes())["tools"]
        for name, pin in expected.items():
            with self.subTest(tool=name):
                tool = self._without_scalar_call_equivalence(
                    next(tool for tool in tools if tool["name"] == name))
                result = tool["outputSchema"]["properties"]["result"]
                source_branch, = result["allOf"]
                self.assertEqual(source_branch["if"], {
                    "required": ["complete_pipeline_source_profile"]})
                result = source_branch["else"]
                branch, = result["allOf"]
                self.assertEqual(branch["if"], {
                    "required": ["typed_scalar_workspace_profile"]})
                original = copy.deepcopy(branch["else"])
                if name == "hia_verify":
                    methods = original["properties"]["checks"]["items"]["properties"][
                        "checker"]["properties"]["method"]["enum"]
                    method = "independent_scalar_call_supplied_elf_validation"
                    self.assertEqual(methods.count(method), 1)
                    methods.remove(method)
                # Removing only the explicitly added method must recover the
                # complete original leaf/ARM schema with its independent pin.
                self.assertEqual(hashlib.sha256(canonical(original)).hexdigest(), pin)

    def test_complete_source_profile_preserves_the_exact_prior_result_branch(self):
        import hashlib
        parent_raw = (ROOT / "src/mcp/hia_tool_catalog_retained_967184_v1.json").read_bytes()
        self.assertEqual(len(parent_raw), 349477)
        self.assertEqual(hashlib.sha256(parent_raw).hexdigest(),
                         "96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771")
        parent = {tool["name"]: tool for tool in json.loads(parent_raw)["tools"]}
        current = {tool["name"]: tool for tool in registered_tools()}
        self.assertEqual(set(current), set(parent))
        self.assertEqual(len(current), 12)
        for name, old in parent.items():
            with self.subTest(tool=name):
                actual = self._without_scalar_call_execution(current[name])
                actual.pop("title")
                self.assertEqual(canonical(actual["inputSchema"]), canonical(old["inputSchema"]))
                if name in {"hia_candidate", "hia_verify", "hia_emit"}:
                    self.assertTrue(actual["description"].startswith(old["description"] + " "))
                    actual["description"] = old["description"]
                if name in {"hia_verify", "hia_emit"}:
                    original = old["outputSchema"]["properties"]["result"]
                    result = actual["outputSchema"]["properties"]["result"]
                    self.assertEqual(set(result), set(original))
                    for field in ("type", "required", "additionalProperties"):
                        self.assertEqual(canonical(result[field]), canonical(original[field]))
                    properties = copy.deepcopy(original["properties"])
                    properties["complete_pipeline_source_profile"] = {
                        "const": "hepta.hia.agent.complete-pipeline-source-object.v1"}
                    if name == "hia_emit":
                        properties["codegen_backend"]["enum"].append("hia-native-complete-pipeline-source")
                    self.assertEqual(canonical(result["properties"]), canonical(properties))
                    branch, = result["allOf"]
                    self.assertEqual(branch["if"], {"required": ["complete_pipeline_source_profile"]})
                    self.assertEqual(canonical(branch["else"]), canonical(original))
                    self.assertEqual(branch["then"]["required"], [
                        "complete_pipeline_source_profile", "target_triple", "object_format"])
                    self.assertEqual(branch["then"]["properties"]["target_triple"], {
                        "const": "x86_64-unknown-linux-gnu"})
                    self.assertEqual(branch["then"]["properties"]["object_format"], {"const": "elf"})
                    if name == "hia_emit":
                        self.assertEqual(branch["then"]["properties"]["codegen_backend"], {
                            "const": "hia-native-complete-pipeline-source"})
                        self.assertIs(branch["then"]["properties"]["linker_used"]["const"], False)
                    actual["outputSchema"]["properties"]["result"] = copy.deepcopy(original)
                self.assertEqual(canonical(actual), canonical(old))

    def test_other_build_contract_cannot_pass_actual_registration_comparison(self):
        for selected, other in (("default", "c703-native-v1"), ("c703-native-v1", "default")):
            with self.subTest(selected=selected), self.assertRaisesRegex(ValueError, "differs"):
                verify_native({"tools": registered_tools(other)}, selected)

    def test_build_contract_selection_is_closed_and_does_not_read_an_arbitrary_path(self):
        from hia_mcp_catalog import catalog_path
        for value in ("", "automatic", "C703-native-v1", "/tmp/catalog.json", "../hia_tool_catalog.json"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "Unknown reviewed"):
                catalog_path(value)


class WeightOwnedBuildContractProfileTests(unittest.TestCase):
    """Static schema/registration fixtures only; these never invoke a Worker."""

    def test_explicit_weight_profile_preserves_the_complete_original_default_prefix(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        default_raw = (ROOT / "src/mcp/hia_tool_catalog_retained_6b6800_v1.json").read_bytes()
        extended_raw = catalog_path("weight-owned-v1").read_bytes()
        self.assertEqual(len(default_raw), 451039)
        self.assertEqual(hashlib.sha256(default_raw).hexdigest(),
                         "6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18")
        self.assertEqual(len(extended_raw), 494857)
        self.assertEqual(hashlib.sha256(extended_raw).hexdigest(),
                         "fdf3aa4918d41e909fa48665d51a87584ac8ac546cc42b3ef1fd5877686fea67")
        suffix = b"\n  ]\n}\n"
        self.assertTrue(default_raw.endswith(suffix))
        self.assertEqual(extended_raw[:len(default_raw) - len(suffix)], default_raw[:-len(suffix)])
        default = json.loads(default_raw)["tools"]
        for tool in default:
            tool["title"] = tool["name"].replace("_", " ").upper()
        extended = registered_tools("weight-owned-v1")
        self.assertEqual(len(default), 12)
        self.assertEqual(len(extended), 15)
        self.assertEqual(extended[:12], default)
        self.assertEqual([tool["name"] for tool in extended[12:]],
                         ["hia_slot_acquire", "hia_slot_invoke", "hia_slot_release"])
        self.assertEqual(freeze(), freeze("default"))

    def test_weight_profile_observation_cannot_be_substituted_for_another_family(self):
        valid = registered_tools("weight-owned-v1")
        self.assertEqual(verify_native({"tools": valid}, "weight-owned-v1"), valid)
        for other in ("default", "c703-native-v1"):
            with self.subTest(selected=other), self.assertRaisesRegex(ValueError, "differs"):
                verify_native({"tools": valid}, other)
            with self.subTest(observed=other), self.assertRaisesRegex(ValueError, "differs"):
                verify_native({"tools": registered_tools(other)}, "weight-owned-v1")
        changed = copy.deepcopy(valid)
        changed[-1]["annotations"]["readOnlyHint"] = 0
        with self.assertRaisesRegex(ValueError, "annotations"):
            verify_native({"tools": changed}, "weight-owned-v1")


if __name__ == "__main__":
    unittest.main()
