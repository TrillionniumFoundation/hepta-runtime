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

from hia_mcp_catalog import (BUILD_CONTRACTS, catalog_path, freeze, registered_tools,
                             registered_tools_from_catalog, verify_native)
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



class Retained61325Tests(unittest.TestCase):
    def setUp(self):
        import hashlib
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_61325_v1.json").read_bytes()
        self.assertEqual(len(raw), 226542)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8")
        self.catalog = json.loads(raw)
        self.tools = {tool["name"]: tool for tool in self.catalog["tools"]}

    def test_original_catalog_is_not_a_current_or_c703_registration(self):
        from hia_mcp_catalog import LEGACY_TOOL_NAMES
        self.assertEqual(len(self.catalog["tools"]), 11)
        self.assertEqual(set(self.tools), LEGACY_TOOL_NAMES)
        with self.assertRaisesRegex(ValueError, "allowlist"):
            registered_tools_from_catalog(self.catalog)
        # This only constructs an eleven-tool observation for comparison. It
        # must not turn the distinct historical bytes into the C703 contract.
        observation = registered_tools_from_catalog(self.catalog, "c703-native-v1")
        for build in BUILD_CONTRACTS:
            with self.subTest(build=build), self.assertRaises(ValueError):
                verify_native(observation, build)
        self.assertNotIn("hia_slot_status", self.tools)

    def test_original_language_and_proof_scope_are_not_extended(self):
        candidate = self.tools["hia_candidate"]["inputSchema"]["properties"]
        self.assertEqual(candidate["change"]["oneOf"][0]["properties"]["format"]["enum"],
                         ["hia-asm.v1", "core-json"])
        emission = self.tools["hia_emit"]
        self.assertEqual([branch["properties"]["kind"]["const"] for branch in
                          emission["inputSchema"]["properties"]["codegen"]["oneOf"]],
                         ["canonical", "agent_plan"])
        self.assertEqual(emission["outputSchema"]["properties"]["result"][
            "properties"]["codegen_backend"], {"const": "hia-direct"})
        proof = self.tools["hia_verify"]["outputSchema"]["properties"]["result"][
            "properties"]["checks"]["items"]["properties"]
        checker = proof["checker"]
        self.assertNotIn("native_selection_sha256", checker["properties"])
        self.assertNotIn("native_selection_sha256", checker["required"])
        self.assertEqual(set(checker["properties"]["installation"]["properties"]),
                         {"worker_sha256", "backend_sha256", "catalog_sha256"})
        self.assertEqual(proof["global_safety_proved"], {"const": False})
        self.assertEqual(proof["execution_authority_granted"], {"const": False})


class BuildContractProfileTests(unittest.TestCase):
    def _before_asm_v2(self):
        import hashlib
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_6b680_v1.json").read_bytes()
        self.assertEqual(len(raw), 451039)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18")
        return registered_tools_from_catalog(json.loads(raw))

    def _before_observation_key(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        prior_raw = (ROOT / "src/mcp/hia_tool_catalog_retained_82f8_v1.json").read_bytes()
        self.assertEqual(len(prior_raw), 451319)
        self.assertEqual(hashlib.sha256(prior_raw).hexdigest(),
                         "82f8aeec4f6e9a6ad0362f73bbd6db9605ada4a9bb3804c9d9780ab4110f2957")
        prior = json.loads(prior_raw)
        current = json.loads(catalog_path("default").read_bytes())
        original = next(tool for tool in prior["tools"] if tool["name"] == "hia_describe")
        describe = next(tool for tool in current["tools"] if tool["name"] == "hia_describe")
        suffix = (" Use a new observation_key for an explicit current observation; retry the same key "
                  "with identical arguments to observe its original result. Omitting the key preserves legacy discovery replay.")
        self.assertEqual(describe["description"], original["description"] + suffix)
        self.assertEqual(describe["inputSchema"]["properties"].pop("observation_key"), {
            "type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$",
            "description": "One explicit read-only observation. ASCII identifier, 1-192 characters; no whitespace. Reuse only for an identical retry.",
        })
        self.assertEqual(describe["outputSchema"]["properties"]["result"]["properties"].pop("observation_key"), {
            "type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$",
        })
        # Undo only the checked delta, preserving the complete original byte order.
        describe["description"] = original["description"]
        restored = (json.dumps(current, ensure_ascii=False, indent=2) + "\n").encode()
        self.assertEqual(restored, prior_raw)
        self.assertEqual(hashlib.sha256(restored).hexdigest(),
                         "82f8aeec4f6e9a6ad0362f73bbd6db9605ada4a9bb3804c9d9780ab4110f2957")
        observation = registered_tools_from_catalog(prior)
        for build in BUILD_CONTRACTS:
            with self.subTest(build=build), self.assertRaises(ValueError):
                verify_native(observation, build)
        return current

    def test_asm_v2_adds_only_its_reviewed_import_format_to_the_complete_catalog(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        prior_raw = (ROOT / "src/mcp/hia_tool_catalog_retained_6b680_v1.json").read_bytes()
        self.assertEqual(len(prior_raw), 451039)
        self.assertEqual(hashlib.sha256(prior_raw).hexdigest(),
                         "6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18")
        prior = json.loads(prior_raw)
        parent_raw = (ROOT / "src/mcp/hia_tool_catalog_retained_28673_v1.json").read_bytes()
        self.assertEqual(len(parent_raw), 451075)
        self.assertEqual(hashlib.sha256(parent_raw).hexdigest(),
                         "28673df88e8a1af7403b68c200f6c39df3f63bc9b3b491e349db07326395be2f")
        parent = json.loads(parent_raw)
        current = self._before_observation_key()
        candidate = next(tool for tool in current["tools"] if tool["name"] == "hia_candidate")
        original = next(tool for tool in parent["tools"] if tool["name"] == "hia_candidate")
        formats = candidate["inputSchema"]["properties"]["change"]["oneOf"][0]["properties"][
            "format"]["enum"]
        self.assertEqual(formats, [
            "hia-asm.v1", "hia-asm.v2", "core-json", "core-workspace-json.v1",
            "module-workspace-json.v1",
        ])
        description = original["description"]
        changes = [
            ("accepts only core-workspace-json.v1 imports.",
             "accepts core-workspace-json.v1 or explicit module-workspace-json.v1 imports. "
             "The declared-module form checks exact interfaces through the same native graph "
             "and retains its original wrapper and deterministic legacy projection separately."),
            ("Other producers reject that format;", "Other producers reject those formats;"),
        ]
        for before, after in changes:
            self.assertEqual(description.count(before), 1)
            self.assertNotIn(after, description)
            description = description.replace(before, after, 1)
        self.assertEqual(candidate["description"], description)
        # Restore the old view only after checking both complete declared changes.
        candidate["description"] = original["description"]
        formats.remove("module-workspace-json.v1")
        restored = (json.dumps(current, ensure_ascii=False, indent=2) + "\n").encode()
        self.assertEqual(restored, parent_raw)
        self.assertEqual(hashlib.sha256(restored).hexdigest(),
                         "28673df88e8a1af7403b68c200f6c39df3f63bc9b3b491e349db07326395be2f")
        self.assertEqual(formats, ["hia-asm.v1", "hia-asm.v2", "core-json", "core-workspace-json.v1"])
        formats.remove("hia-asm.v2")
        self.assertEqual(canonical(current), canonical(prior))

    def _without_scalar_call_equivalence(self, actual):
        actual = copy.deepcopy(actual)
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
        current = {tool["name"]: tool for tool in self._before_asm_v2()}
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
        current = {tool["name"]: tool for tool in self._before_asm_v2()}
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

    def test_three_build_profiles_embed_separate_exact_catalogs(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        # The current family adds the keyed slot snapshot and the explicit
        # scoped scalar-call checker method to its reviewed output schema.
        # The explicit C703 build contract remains a distinct, unchanged file.
        expected = {
            "default": "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9",
            "c703-native-v1": "5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68",
            "native-collection-v1": "2a4a57178273c289c3b19435d29f9dbda5bc2b18ec967565a3b8daf4f277781e",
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
        current = {tool["name"]: tool for tool in self._before_asm_v2()}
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
        current = {tool["name"]: tool for tool in self._before_asm_v2()}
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
        for selected in BUILD_CONTRACTS:
            for other in BUILD_CONTRACTS:
                if selected == other:
                    continue
                with self.subTest(selected=selected, other=other), self.assertRaisesRegex(ValueError, "differs"):
                    verify_native({"tools": registered_tools(other)}, selected)

    def test_build_contract_selection_is_closed_and_does_not_read_an_arbitrary_path(self):
        from hia_mcp_catalog import catalog_path
        for value in ("", "automatic", "C703-native-v1", "Native-collection-v1", "native-collection-v2",
                      "/tmp/catalog.json", "../hia_tool_catalog.json"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "Unknown reviewed"):
                catalog_path(value)


class NativeCollectionCatalogTests(unittest.TestCase):
    """Explicit source contract only; no installed Worker has been executed."""

    def setUp(self):
        self.profile = "native-collection-v1"
        self.tools = {row["name"]: row for row in registered_tools(self.profile)}

    def test_native_collection_is_its_own_complete_closed_registration(self):
        from hia_mcp_catalog import LEGACY_TOOL_NAMES
        self.assertEqual(set(self.tools), LEGACY_TOOL_NAMES)
        self.assertEqual(len(self.tools), 11)
        self.assertNotIn("observation_key", self.tools["hia_describe"]["inputSchema"]["properties"])
        self.assertNotIn("hia_slot_status", self.tools)
        native = list(self.tools.values())
        self.assertEqual(verify_native({"tools": native}, self.profile), native)
        for bad in (native[:-1], native + native[:1], native + [{"name":"hia_unreviewed"}]):
            with self.subTest(count=len(bad)), self.assertRaisesRegex(ValueError, "allowlist"):
                verify_native({"tools": bad}, self.profile)
        expected = json.loads((ROOT / "deploy/contracts/hepta-hia-native-collection-v1.json").read_bytes())
        self.assertEqual(canonical(freeze(self.profile)), canonical(expected))
        ToolContract(expected).verify_integrity()

    def test_same_tool_count_cannot_substitute_c703_or_a_mixed_catalog(self):
        c703 = {row["name"]: row for row in registered_tools("c703-native-v1")}
        self.assertEqual(set(c703), set(self.tools))
        for name in ("hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt"):
            mixed = dict(self.tools); mixed[name] = c703[name]
            with self.subTest(tool=name), self.assertRaisesRegex(ValueError, "differs"):
                verify_native({"tools": list(mixed.values())}, self.profile)

    def test_native_source_formats_and_result_proofs_do_not_inherit_default_routes(self):
        formats = self.tools["hia_candidate"]["inputSchema"]["properties"]["change"]["oneOf"][0]["properties"]["format"]["enum"]
        self.assertEqual(formats, ["hia-asm.v1", "core-json", "core-workspace-json.v1",
                                   "typed-workspace-json.v3", "typed-workspace-json.v6"])
        emit = self.tools["hia_emit"]["inputSchema"]["properties"]
        self.assertEqual(emit["output_kind"]["enum"], ["object", "shared", "executable"])
        self.assertEqual([row["properties"]["kind"]["const"] for row in emit["codegen"]["oneOf"]],
                         ["canonical", "agent_plan", "explicit_scalar_leaf"])
        checker = self.tools["hia_verify"]["outputSchema"]["properties"]["result"]["properties"]["checks"]["items"]["properties"]["checker"]
        self.assertEqual(len(checker["oneOf"]), 2)
        for index, branch in enumerate(checker["oneOf"]):
            methods = branch["properties"]["method"]["enum"]
            self.assertIn("independent_selfhost_scalar_leaf_validation", methods)
            self.assertIn("arm64-scalar-supplied-object-smt-v1", methods)
            self.assertNotIn("independent_scalar_call_supplied_elf_validation", methods)
            self.assertNotIn("independent_scalar_call_core_equivalence", methods)
            self.assertIn("python" if index == 0 else "native", branch["required"])
            self.assertNotIn("native" if index == 0 else "python", branch["properties"])
            self.assertIs(branch["additionalProperties"], False)
        raw = catalog_path(self.profile).read_text()
        for later in ("complete-pipeline-source-object.v1", "module-workspace-json.v1",
                      "scalar-call-loaded-execution-v1", "agent-slot-ledger-native.v1"):
            self.assertNotIn(later, raw)


if __name__ == "__main__":
    unittest.main()
