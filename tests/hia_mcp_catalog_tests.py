#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Typed HIA catalog observations and independently mutable contract indexes.

Offline protocol controls; no installed service or native execution is claimed.
"""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "deploy"))

from hia_mcp_catalog import (freeze, registered_tools, registered_tools_from_catalog,
                             verify_native, verify_worker_profiles)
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
        for build in ("default", "c703-native-v1"):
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

    MODULE_SELFHOST_DESCRIPTIONS = {
        "hia_candidate": (
            " An exclusive operator-pinned module-selfhost-object profile accepts only declared"
            " module-workspace-json.v1. It runs the original native graph and complete"
            " interface/Core checks, retaining the original wrapper and full canonical Core."
            " Tool arguments cannot select either executable."),
        "hia_verify": (
            " Module selfhost supports only fresh graph/interface/Core admission, with"
            " subject.kind=core and no base. No machine-code, equivalence or execution"
            " proof is offered."),
        "hia_emit": (
            " Module selfhost repeats graph/interface/Core admission and compares all issued"
            " canonical bytes before the original pinned selfhost compiler emits an object."
            " No inline, direct-emitter or linker fallback occurs. Replay checks original"
            " bytes without codegen. Source maps are separate from the unimplemented machine"
            " map; execution, adoption and slots remain unavailable."),
    }

    def _with_reviewed_module_selfhost(self, original):
        """Rebuild only the reviewed layer from its complete historical preimage."""
        actual = copy.deepcopy(original)
        name = actual["name"]
        suffix = self.MODULE_SELFHOST_DESCRIPTIONS.get(name)
        if suffix is None:
            return actual
        actual["description"] += suffix
        if name == "hia_candidate":
            return actual
        original_result = original["outputSchema"]["properties"]["result"]
        self.assertNotIn("module_selfhost_profile", original_result["properties"])
        result = actual["outputSchema"]["properties"]["result"]
        result["properties"]["module_selfhost_profile"] = {
            "const": "hepta.hia.agent.module-selfhost-object.v1"}
        properties = {
            "target_triple": {"const": "x86_64-unknown-linux-gnu"},
            "object_format": {"const": "elf"},
        }
        if name == "hia_emit":
            result["properties"]["codegen_backend"]["enum"].append("hia-selfhost-module")
            properties.update(codegen_backend={"const": "hia-selfhost-module"},
                              linker_used={"const": False})
        else:
            self.assertEqual(name, "hia_verify")
            properties.update(
                subject={"type": "object", "properties": {"kind": {"const": "core"}},
                         "required": ["kind"], "additionalProperties": False},
                checks={"maxItems": 1, "items": {"properties": {
                    "claim": {"const": "core_admission"},
                    "subject": {"properties": {"kind": {"const": "core"},
                                "base_program": {"const": None},
                                "base_core_sha256": {"const": None}}},
                    "checker": {"properties": {"method": {"const": "core_admission"}}},
                }}})
        result["allOf"] = [{
            "if": {"required": ["module_selfhost_profile"]},
            "then": {
                "required": ["module_selfhost_profile", "target_triple", "object_format"],
                "properties": properties,
                "not": {"anyOf": [{"required": [field]} for field in (
                    "hosted_scalar_object_profile", "hosted_scalar_object_owner_profile",
                    "hosted_scalar_object_proof_profile", "selfhost_delivery_profile",
                    "typed_scalar_workspace_profile", "complete_pipeline_source_profile")]},
            },
            "else": copy.deepcopy(original_result),
        }]
        return actual

    def _without_module_selfhost(self, actual):
        """Require the complete new layer before exposing any historical fields."""
        original = copy.deepcopy(actual)
        name = actual["name"]
        suffix = self.MODULE_SELFHOST_DESCRIPTIONS.get(name)
        if suffix is None:
            return original
        description = actual["description"]
        self.assertIs(type(description), str)
        self.assertEqual(description.count(suffix), 1)
        self.assertTrue(description.endswith(suffix))
        original["description"] = description[:-len(suffix)]
        if name in ("hia_verify", "hia_emit"):
            result = actual["outputSchema"]["properties"]["result"]
            self.assertIs(type(result), dict)
            branches = result.get("allOf")
            self.assertIs(type(branches), list)
            self.assertEqual(len(branches), 1)
            branch = branches[0]
            self.assertIs(type(branch), dict)
            self.assertIs(type(branch.get("else")), dict)
            original["outputSchema"]["properties"]["result"] = copy.deepcopy(branch["else"])
        # Whole typed bytes bind every outer property, exclusion, copied field,
        # branch order, and the complete else preimage. This is not field deletion.
        self.assertEqual(canonical(actual),
                         canonical(self._with_reviewed_module_selfhost(original)))
        return original

    def _without_module_selfhost_catalog(self, raw):
        import hashlib
        value = json.loads(raw)
        self.assertEqual((json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode(), raw)
        for name in self.MODULE_SELFHOST_DESCRIPTIONS:
            self.assertEqual(sum(tool["name"] == name for tool in value["tools"]), 1)
        value["tools"] = [self._without_module_selfhost(tool) for tool in value["tools"]]
        restored = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
        # Independent, complete catalog before this layer. Do not update these
        # historical constants to the current producer's generated bytes.
        self.assertEqual(len(restored), 460430)
        self.assertEqual(hashlib.sha256(restored).hexdigest(),
                         "c48472aa177ddc81914cc59b10ed7a53d80d64a7aac122ad6ece1b97de0931fb")
        return restored

    def test_module_selfhost_inverse_restores_exact_whole_catalog_and_live_registration(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        raw = catalog_path("default").read_bytes()
        self.assertEqual(len(raw), 565719)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "54fb97b30be7eec5c31762178f4aa8c8fd7a14591882def388f7be22db57f573")
        current = json.loads(raw)
        before = canonical(current)
        restored = self._without_module_selfhost_catalog(raw)
        previous = json.loads(restored)
        self.assertEqual(len(current["tools"]), 12)
        self.assertEqual([tool["name"] for tool in current["tools"]],
                         [tool["name"] for tool in previous["tools"]])
        for actual, original in zip(current["tools"], previous["tools"], strict=True):
            with self.subTest(tool=actual["name"]):
                self.assertEqual(canonical(self._without_module_selfhost(actual)),
                                 canonical(original))
                self.assertEqual(canonical(self._with_reviewed_module_selfhost(original)),
                                 canonical(actual))
                if actual["name"] not in self.MODULE_SELFHOST_DESCRIPTIONS:
                    self.assertEqual(canonical(actual), canonical(original))
        previous["tools"] = [self._with_reviewed_module_selfhost(tool)
                             for tool in previous["tools"]]
        self.assertEqual((json.dumps(previous, ensure_ascii=False, indent=2) + "\n").encode(), raw)
        self.assertEqual(canonical(current), before)
        self.assertEqual(catalog_path("default").read_bytes(), raw)
        actual = registered_tools()
        self.assertEqual(verify_native({"tools": actual}), actual)
        with self.assertRaises(ValueError):
            verify_native(registered_tools_from_catalog(json.loads(restored)))

    def test_module_selfhost_description_inverse_requires_exact_suffix_type_and_extent(self):
        for name, suffix in self.MODULE_SELFHOST_DESCRIPTIONS.items():
            original = next(tool for tool in registered_tools() if tool["name"] == name)
            description = original["description"]
            for label, changed in (
                    ("missing", description[:-len(suffix)]),
                    ("duplicate", description + suffix),
                    ("misplaced", suffix + description[:-len(suffix)]),
                    ("trailing", description + " "),
                    ("changed", description[:-1] + "!"),
                    ("boolean", True), ("number", 1), ("null", None)):
                actual = copy.deepcopy(original)
                actual["description"] = changed
                before = canonical(actual)
                with self.subTest(tool=name, mutation=label):
                    with self.assertRaises(AssertionError):
                        self._without_module_selfhost(actual)
                    with self.assertRaisesRegex(ValueError, name):
                        verify_native([actual if tool["name"] == name else tool
                                       for tool in registered_tools()])
                    self.assertEqual(canonical(actual), before)

    def test_module_selfhost_result_inverse_refuses_profile_scope_and_typed_schema_drift(self):
        for name in ("hia_verify", "hia_emit"):
            original = next(tool for tool in registered_tools() if tool["name"] == name)
            common = (
                "missing_wrapper", "duplicate_wrapper", "extra_branch", "if_selector",
                "profile", "required", "required_order", "target", "format",
                "exclusion", "exclusion_order", "exclusion_extra", "outer_false_is_zero",
                "extra_result", "old_else")
            specific = (("count_true_is_one", "subject", "subject_false_is_zero",
                         "claim", "checker", "base") if name == "hia_verify" else
                        ("backend", "linker_false_is_zero", "extra_backend"))
            for mutation in (*common, *specific):
                actual = copy.deepcopy(original)
                result = actual["outputSchema"]["properties"]["result"]
                branch = result["allOf"][0]
                properties = branch["then"]["properties"]
                if mutation == "missing_wrapper":
                    result.pop("allOf")
                elif mutation == "duplicate_wrapper":
                    result["allOf"].append(copy.deepcopy(branch))
                elif mutation == "extra_branch":
                    branch["unreviewed"] = False
                elif mutation == "if_selector":
                    branch["if"]["required"] = ["complete_pipeline_source_profile"]
                elif mutation == "profile":
                    result["properties"]["module_selfhost_profile"]["const"] += "-other"
                elif mutation == "required":
                    branch["then"]["required"].remove("target_triple")
                elif mutation == "required_order":
                    branch["then"]["required"].reverse()
                elif mutation == "target":
                    properties["target_triple"]["const"] = "aarch64-unknown-linux-gnu"
                elif mutation == "format":
                    properties["object_format"]["const"] = "macho"
                elif mutation == "exclusion":
                    branch["then"]["not"]["anyOf"].pop()
                elif mutation == "exclusion_order":
                    branch["then"]["not"]["anyOf"].reverse()
                elif mutation == "exclusion_extra":
                    branch["then"]["not"]["anyOf"].append({"required": ["unreviewed"]})
                elif mutation == "outer_false_is_zero":
                    result["additionalProperties"] = 0
                elif mutation == "extra_result":
                    result["properties"]["unreviewed"] = {"type": "boolean"}
                elif mutation == "old_else":
                    branch["else"]["additionalProperties"] = 0
                elif mutation == "count_true_is_one":
                    properties["checks"]["maxItems"] = True
                elif mutation == "subject":
                    properties["subject"]["properties"]["kind"]["const"] = "native"
                elif mutation == "subject_false_is_zero":
                    properties["subject"]["additionalProperties"] = 0
                elif mutation == "claim":
                    properties["checks"]["items"]["properties"]["claim"]["const"] = "behavior_equivalence"
                elif mutation == "checker":
                    properties["checks"]["items"]["properties"]["checker"]["properties"][
                        "method"]["const"] = "independent_scalar_call_core_equivalence"
                elif mutation == "base":
                    properties["checks"]["items"]["properties"]["subject"]["properties"][
                        "base_program"]["const"] = False
                elif mutation == "backend":
                    properties["codegen_backend"]["const"] = "hia-direct"
                elif mutation == "linker_false_is_zero":
                    properties["linker_used"]["const"] = 0
                else:
                    result["properties"]["codegen_backend"]["enum"].append("unreviewed")
                before = canonical(actual)
                with self.subTest(tool=name, mutation=mutation):
                    with self.assertRaises(AssertionError):
                        self._without_module_selfhost(actual)
                    with self.assertRaisesRegex(ValueError, name):
                        verify_native([actual if tool["name"] == name else tool
                                       for tool in registered_tools()])
                    self.assertEqual(canonical(actual), before)

    def test_module_selfhost_inverse_cannot_hide_prior_or_unrelated_catalog_drift(self):
        from hia_mcp_catalog import catalog_path
        raw = catalog_path("default").read_bytes()
        original = json.loads(raw)
        duplicate_key = b'{"schema": ' + json.dumps(original["schema"]).encode() + b", " + raw[1:]
        for label, malformed in (("format", raw + b"\n"), ("duplicate_key", duplicate_key)):
            with self.subTest(mutation=label), self.assertRaises(AssertionError):
                self._without_module_selfhost_catalog(malformed)
        for mutation in ("other_tool", "prior_description", "input", "annotation",
                         "old_else_false_is_zero", "old_else_unknown",
                         "duplicate_tool", "missing_tool", "tool_order"):
            value = copy.deepcopy(original)
            emit_index = next(index for index, tool in enumerate(value["tools"])
                              if tool["name"] == "hia_emit")
            if mutation == "other_tool":
                value["tools"][0]["description"] += " unreviewed"
            elif mutation in ("prior_description", "input", "annotation",
                              "old_else_false_is_zero", "old_else_unknown"):
                previous = self._without_module_selfhost(value["tools"][emit_index])
                if mutation == "prior_description":
                    previous["description"] += " unreviewed"
                elif mutation == "input":
                    previous["inputSchema"]["additionalProperties"] = 0
                elif mutation == "annotation":
                    previous["annotations"]["readOnlyHint"] = int(
                        previous["annotations"]["readOnlyHint"])
                elif mutation == "old_else_false_is_zero":
                    previous["outputSchema"]["properties"]["result"]["additionalProperties"] = 0
                else:
                    previous["outputSchema"]["properties"]["result"]["properties"][
                        "unreviewed"] = {"type": "boolean"}
                # A fully consistent forward layer may not launder a changed
                # historical branch: the independent whole-catalog pin rejects it.
                value["tools"][emit_index] = self._with_reviewed_module_selfhost(previous)
            elif mutation == "duplicate_tool":
                value["tools"].append(copy.deepcopy(value["tools"][emit_index]))
            elif mutation == "missing_tool":
                value["tools"].pop(emit_index)
            else:
                value["tools"][0], value["tools"][1] = value["tools"][1], value["tools"][0]
            malformed = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
            with self.subTest(mutation=mutation):
                with self.assertRaises(AssertionError):
                    self._without_module_selfhost_catalog(malformed)
                # Tool list order is catalog-byte identity, not registration identity.
                if mutation != "tool_order":
                    with self.assertRaises(ValueError):
                        verify_native(registered_tools_from_catalog(value))
                self.assertEqual((json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode(),
                                 malformed)
        self.assertEqual(catalog_path("default").read_bytes(), raw)

    def _without_current_resource_migration(self, actual):
        """Remove only the exact appended v8-to-v9 resource migration branch."""
        actual = copy.deepcopy(actual)
        if actual["name"] != "hia_candidate":
            return actual
        expected = {
            "type": "object",
            "properties": {
                "kind": {"const": "migrate"},
                "adapter": {"const": "upgrade_core_v8_to_v9"},
                "source": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$"},
                        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                        "uri": {"type": "string", "pattern": "^hia://artifacts/[A-Za-z0-9][A-Za-z0-9._~-]{0,191}$"},
                    },
                    "required": ["id", "sha256", "uri"],
                    "additionalProperties": False,
                },
                "target_core_schema": {"const": "hepta.hia.program.v9"},
                "legacy_profile": {"type": "null"},
                "source_map": {"type": "boolean"},
            },
            "required": ["kind", "adapter", "source", "target_core_schema"],
            "additionalProperties": False,
        }
        branches = actual["inputSchema"]["properties"]["change"]["oneOf"]
        self.assertIs(type(branches), list)
        self.assertEqual(len(branches), 6)
        # Canonical bytes retain JSON types: False must not compare equal to 0.
        self.assertEqual(canonical(branches[-1]), canonical(expected))
        branches.pop()
        return actual

    def _without_current_resource_migration_catalog(self, raw):
        import hashlib
        raw = self._without_module_selfhost_catalog(raw)
        value = json.loads(raw)
        self.assertEqual((json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode(), raw)
        self.assertEqual(sum(tool["name"] == "hia_candidate"
                             for tool in value["tools"]), 1)
        value["tools"] = [self._without_current_resource_migration(tool)
                          for tool in value["tools"]]
        restored = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
        # The complete previous catalog still includes all three word64 enums.
        self.assertEqual(len(restored), 458748)
        self.assertEqual(hashlib.sha256(restored).hexdigest(),
                         "2e235de565e4384e36618590b9c022fd7ee3f8fff697fac04b772e458ba55a80")
        return restored

    def test_resource_migration_inverse_restores_the_exact_whole_catalog(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        live_raw = catalog_path("default").read_bytes()
        raw = self._without_module_selfhost_catalog(live_raw)
        self.assertEqual(len(raw), 460430)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "c48472aa177ddc81914cc59b10ed7a53d80d64a7aac122ad6ece1b97de0931fb")
        document = json.loads(raw)
        before = canonical(document)
        restored = self._without_current_resource_migration_catalog(live_raw)
        previous = json.loads(restored)
        self.assertEqual(len(raw) - len(restored), 1682)
        self.assertEqual(canonical(document), before)
        self.assertEqual(catalog_path("default").read_bytes(), live_raw)
        self.assertEqual([tool["name"] for tool in document["tools"]],
                         [tool["name"] for tool in previous["tools"]])
        self.assertEqual(len(document["tools"]), 12)
        for current, prior in zip(document["tools"], previous["tools"], strict=True):
            with self.subTest(tool=current["name"]):
                self.assertEqual(canonical(self._without_current_resource_migration(current)),
                                 canonical(prior))
                if current["name"] != "hia_candidate":
                    self.assertEqual(canonical(current), canonical(prior))
        actual = registered_tools()
        self.assertEqual(verify_native({"tools": actual}), actual)
        live_without_resource_migration = copy.deepcopy(previous)
        live_without_resource_migration["tools"] = [self._with_reviewed_module_selfhost(tool)
                                                    for tool in previous["tools"]]
        with self.assertRaisesRegex(ValueError, "hia_candidate inputSchema"):
            verify_native(registered_tools_from_catalog(live_without_resource_migration))

    def test_resource_migration_inverse_refuses_branch_order_type_and_extent_drift(self):
        from hia_mcp_catalog import catalog_path
        original_raw = catalog_path("default").read_bytes()
        original = json.loads(original_raw)
        for mutation in ("missing", "duplicate", "misplaced", "kind", "adapter", "target",
                         "legacy", "source_map", "missing_source_map", "required_source_map",
                         "outer_false_is_zero", "source_false_is_zero", "source_identity",
                         "extra_property", "extra_source_property", "extra_branch_member",
                         "required_order", "source_required_order"):
            value = copy.deepcopy(original)
            candidate = next(tool for tool in value["tools"] if tool["name"] == "hia_candidate")
            branches = candidate["inputSchema"]["properties"]["change"]["oneOf"]
            branch = branches[-1]
            properties = branch["properties"]
            if mutation == "missing":
                branches.pop()
            elif mutation == "duplicate":
                branches.append(copy.deepcopy(branch))
            elif mutation == "misplaced":
                branches[-1], branches[-2] = branches[-2], branches[-1]
            elif mutation == "kind":
                properties["kind"]["const"] = "import"
            elif mutation == "adapter":
                properties["adapter"]["const"] = "upgrade_core_to_v7"
            elif mutation == "target":
                properties["target_core_schema"]["const"] = "hepta.hia.program.v8"
            elif mutation == "legacy":
                properties["legacy_profile"] = {"type": "string"}
            elif mutation == "source_map":
                properties["source_map"]["type"] = "integer"
            elif mutation == "missing_source_map":
                properties.pop("source_map")
            elif mutation == "required_source_map":
                branch["required"].append("source_map")
            elif mutation == "outer_false_is_zero":
                branch["additionalProperties"] = 0
            elif mutation == "source_false_is_zero":
                properties["source"]["additionalProperties"] = 0
            elif mutation == "source_identity":
                properties["source"]["properties"]["sha256"]["pattern"] = ".*"
            elif mutation == "extra_property":
                properties["unreviewed"] = {"type": "boolean"}
            elif mutation == "extra_source_property":
                properties["source"]["properties"]["unreviewed"] = {"type": "boolean"}
            elif mutation == "extra_branch_member":
                branch["unreviewed"] = False
            elif mutation == "required_order":
                branch["required"][0], branch["required"][1] = branch["required"][1], branch["required"][0]
            else:
                properties["source"]["required"].reverse()
            before = canonical(value)
            raw = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
            with self.subTest(mutation=mutation):
                with self.assertRaises(AssertionError):
                    self._without_current_resource_migration(candidate)
                with self.assertRaises(AssertionError):
                    self._without_current_resource_migration_catalog(raw)
                with self.assertRaisesRegex(ValueError, "hia_candidate inputSchema"):
                    verify_native(registered_tools_from_catalog(value))
                self.assertEqual(canonical(value), before)
        self.assertEqual(catalog_path("default").read_bytes(), original_raw)

    def test_resource_migration_inverse_cannot_hide_unrelated_catalog_changes(self):
        from hia_mcp_catalog import catalog_path
        original_raw = catalog_path("default").read_bytes()
        original = json.loads(original_raw)
        duplicate_key = (b'{"schema": ' + json.dumps(original["schema"]).encode()
                         + b", " + original_raw[1:])
        for label, raw in (("noncanonical_bytes", original_raw + b"\n"),
                           ("duplicate_json_key", duplicate_key)):
            with self.subTest(mutation=label), self.assertRaises(AssertionError):
                self._without_current_resource_migration_catalog(raw)
        for mutation in ("other_tool", "old_import", "old_migration", "candidate_output",
                         "duplicate_candidate", "missing_candidate"):
            value = copy.deepcopy(original)
            candidate = next(tool for tool in value["tools"] if tool["name"] == "hia_candidate")
            branches = candidate["inputSchema"]["properties"]["change"]["oneOf"]
            if mutation == "other_tool":
                next(tool for tool in value["tools"] if tool["name"] == "hia_read")[
                    "description"] += " unreviewed"
            elif mutation == "old_import":
                branches[0]["properties"]["format"]["enum"].append("unreviewed")
            elif mutation == "old_migration":
                branches[2]["properties"]["adapter"]["const"] = "unreviewed"
            elif mutation == "candidate_output":
                candidate["outputSchema"]["additionalProperties"] = 0
            elif mutation == "duplicate_candidate":
                value["tools"].append(copy.deepcopy(candidate))
            else:
                value["tools"].remove(candidate)
            raw = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
            with self.subTest(mutation=mutation):
                with self.assertRaises(AssertionError):
                    self._without_current_resource_migration_catalog(raw)
                with self.assertRaises(ValueError):
                    verify_native(registered_tools_from_catalog(value))
                self.assertEqual((json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode(),
                                 raw)
        self.assertEqual(catalog_path("default").read_bytes(), original_raw)

    def _without_current_word64_validation(self, actual):
        """Restore only the three explicitly declared word64 checker enums."""
        actual = copy.deepcopy(actual)
        if actual["name"] != "hia_verify":
            return actual
        result = actual["outputSchema"]["properties"]["result"]
        branches = (result, result["allOf"][0]["else"],
                    result["allOf"][0]["else"]["allOf"][0]["else"])
        method = "independent_borrowed_word64_supplied_elf_validation"
        for branch in branches:
            methods = branch["properties"]["checks"]["items"]["properties"][
                "checker"]["properties"]["method"]["enum"]
            self.assertIs(type(methods), list)
            self.assertEqual(methods.count(method), 1)
            index = methods.index(method)
            self.assertEqual(methods[index - 1:index + 2], [
                "independent_scalar_call_supplied_elf_validation",
                method,
                "independent_scalar_call_core_equivalence",
            ])
            methods.pop(index)
        return actual

    def _without_current_word64_validation_catalog(self, raw):
        import hashlib
        value = json.loads(raw)
        self.assertEqual((json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode(), raw)
        self.assertEqual(sum(tool["name"] == "hia_verify"
                             for tool in value["tools"]), 1)
        value["tools"] = [self._without_current_word64_validation(tool)
                          for tool in value["tools"]]
        restored = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
        # The exact complete catalog before the word64 declaration. Keep this
        # independent historical identity; every unrelated byte stays bound.
        self.assertEqual(len(restored), 458481)
        self.assertEqual(hashlib.sha256(restored).hexdigest(),
                         "26e19764ac8878faf97c5f901fa6b0265db436266a09243a3d917ba1a403f493")
        return restored

    def test_word64_inverse_restores_the_exact_whole_catalog_without_changing_live_registration(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        live_raw = catalog_path("default").read_bytes()
        raw = self._without_current_resource_migration_catalog(live_raw)
        self.assertEqual(len(raw), 458748)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "2e235de565e4384e36618590b9c022fd7ee3f8fff697fac04b772e458ba55a80")
        document = json.loads(raw)
        original = canonical(document)
        restored = self._without_current_word64_validation_catalog(raw)
        prior = json.loads(restored)
        self.assertEqual(canonical(document), original)
        self.assertEqual(catalog_path("default").read_bytes(), live_raw)
        self.assertEqual(len(raw) - len(restored), 267)
        method = "independent_borrowed_word64_supplied_elf_validation"
        self.assertEqual(raw.decode().count('"' + method + '"'), 3)
        self.assertNotIn(method, restored.decode())
        for actual, previous in zip(document["tools"], prior["tools"], strict=True):
            with self.subTest(tool=actual["name"]):
                projected = self._without_current_word64_validation(actual)
                self.assertEqual(canonical(projected), canonical(previous))
                if actual["name"] != "hia_verify":
                    self.assertEqual(canonical(actual), canonical(previous))
        actual = registered_tools()
        self.assertEqual(verify_native({"tools": actual}), actual)
        live_without_word64 = json.loads(live_raw)
        live_without_word64["tools"] = [self._with_reviewed_module_selfhost(
            self._without_current_word64_validation(self._without_module_selfhost(tool)))
            for tool in live_without_word64["tools"]]
        with self.assertRaisesRegex(ValueError, "hia_verify"):
            verify_native(registered_tools_from_catalog(live_without_word64))

    def test_word64_inverse_refuses_missing_duplicate_misplaced_and_malformed_enums(self):
        method = "independent_borrowed_word64_supplied_elf_validation"
        original = next(tool for tool in registered_tools()
                        if tool["name"] == "hia_verify")
        original_bytes = canonical(original)
        for branch_index in range(3):
            for mutation in ("missing", "duplicate", "misplaced", "wrong_method", "wrong_type"):
                actual = self._without_module_selfhost(original)
                result = actual["outputSchema"]["properties"]["result"]
                for _ in range(branch_index):
                    result = result["allOf"][0]["else"]
                methods = result["properties"]["checks"]["items"]["properties"][
                    "checker"]["properties"]["method"]["enum"]
                index = methods.index(method)
                if mutation == "missing":
                    methods.pop(index)
                elif mutation == "duplicate":
                    methods.insert(index, method)
                elif mutation == "misplaced":
                    methods.insert(0, methods.pop(index))
                elif mutation == "wrong_method":
                    methods[index] = method + "_unreviewed"
                else:
                    methods[index] = True
                before = canonical(actual)
                with self.subTest(branch=branch_index, mutation=mutation):
                    with self.assertRaises(AssertionError):
                        self._without_current_word64_validation(actual)
                    self.assertEqual(canonical(actual), before)
                    tools = [self._with_reviewed_module_selfhost(actual)
                             if tool["name"] == "hia_verify" else tool
                             for tool in registered_tools()]
                    with self.assertRaisesRegex(ValueError, "hia_verify"):
                        verify_native({"tools": tools})
        self.assertEqual(canonical(original), original_bytes)

    def test_word64_inverse_cannot_hide_unrelated_catalog_or_registration_changes(self):
        from hia_mcp_catalog import catalog_path
        live_raw = catalog_path("default").read_bytes()
        live = json.loads(live_raw)
        original_raw = self._without_current_resource_migration_catalog(live_raw)
        original = json.loads(original_raw)
        duplicate_key = (b'{"schema": ' + json.dumps(original["schema"]).encode()
                         + b", " + original_raw[1:])
        for label, malformed_raw in (("noncanonical_bytes", original_raw + b"\n"),
                                     ("duplicate_json_key", duplicate_key)):
            with self.subTest(mutation=label):
                with self.assertRaises(AssertionError):
                    self._without_current_word64_validation_catalog(malformed_raw)
        for mutation in ("extra_method", "other_tool", "extra_output", "duplicate_verify",
                         "missing_verify"):
            value = copy.deepcopy(original)
            verify = next(tool for tool in value["tools"] if tool["name"] == "hia_verify")
            if mutation == "extra_method":
                verify["outputSchema"]["properties"]["result"]["properties"]["checks"][
                    "items"]["properties"]["checker"]["properties"]["method"]["enum"].append(
                        "unreviewed_checker")
            elif mutation == "other_tool":
                next(tool for tool in value["tools"] if tool["name"] == "hia_read")[
                    "description"] += " unreviewed"
            elif mutation == "extra_output":
                verify["outputSchema"]["properties"]["result"]["properties"][
                    "unreviewed_result"] = {"type": "boolean"}
            elif mutation == "duplicate_verify":
                value["tools"].append(copy.deepcopy(verify))
            else:
                value["tools"].remove(verify)
            raw = (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()
            with self.subTest(mutation=mutation):
                with self.assertRaises(AssertionError):
                    self._without_current_word64_validation_catalog(raw)
                live_value = copy.deepcopy(value)
                live_candidate = next(tool for tool in live_value["tools"]
                                      if tool["name"] == "hia_candidate")
                old_candidate = next(tool for tool in original["tools"]
                                     if tool["name"] == "hia_candidate")
                self.assertEqual(canonical(live_candidate), canonical(old_candidate))
                current_candidate = next(tool for tool in live["tools"]
                                         if tool["name"] == "hia_candidate")
                live_candidate["inputSchema"]["properties"]["change"]["oneOf"].append(
                    copy.deepcopy(current_candidate["inputSchema"]["properties"]["change"]["oneOf"][-1]))
                live_value["tools"] = [self._with_reviewed_module_selfhost(tool)
                                       for tool in live_value["tools"]]
                with self.assertRaises(ValueError):
                    verify_native(registered_tools_from_catalog(live_value))
                self.assertEqual((json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode(),
                                 raw)

    def _without_current_migration(self, actual):
        actual = self._without_module_selfhost(actual)
        return self._without_prior_migration(self._without_current_resource_migration(actual))

    def _without_prior_migration(self, actual):
        # Remove only the three exact hosted migration declarations. The
        # entire previous candidate remains bound after this inverse.
        import hashlib
        actual = copy.deepcopy(actual)
        if actual["name"] != "hia_candidate":
            return actual
        self.assertEqual(actual["description"], "Create an isolated candidate by importing source, explicitly migrating through a declared hosted adapter, or applying an exact-base structured Core patch from a retained artifact. Existing HIA patch schemas define permitted edits and interface policy. Recheck the whole resulting Core. Success means admission only; it does not prove equivalence, execute native code, or adopt the candidate. Reuse a request key only with identical arguments. Migration binds the exact original source artifact, adapter, legacy profile and target canonical Core version. It retains the original adapter relation separately from admission and proves no behavioral equivalence. Selected native or producer modes reject migration without fallback. An explicitly selected Typed workspace producer accepts core-workspace-json.v1 or explicit module-workspace-json.v1 imports. The declared-module form checks exact interfaces through the same native graph and retains its original wrapper and deterministic legacy projection separately. It retains the original workspace separately from canonical Core, binds the compile-only context entry and actual installed three-owner identity, and invokes no module-object or linker entry during admission. Other producers reject those formats; patches do not carry authority to replace this binding. A separate operator-pinned complete-pipeline source profile imports primitive-v8 core-json only and retains one closed workspace with the exact source, cold report, pipeline manifest and executable originals. No tool argument selects these paths or grants execution authority.")
        artifact = {
            "type": "object",
            "properties": {
                "id": {
                    "type": "string",
                    "pattern": "^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$"
                },
                "sha256": {
                    "type": "string",
                    "pattern": "^[0-9a-f]{64}$"
                },
                "uri": {
                    "type": "string",
                    "pattern": "^hia://artifacts/[A-Za-z0-9][A-Za-z0-9._~-]{0,191}$"
                }
            },
            "required": [
                "id",
                "sha256",
                "uri"
            ],
            "additionalProperties": False
        }
        expected = []
        for adapter, target, profiles in (
                ("upgrade_core_to_v6", "hepta.hia.program.v6",
                 ["closed-ssa-integer-byte-resources-bulk-64-v2"]),
                ("upgrade_core_to_v7", "hepta.hia.program.v7",
                 ["closed-ssa-integer-byte-resources-bulk-64-v2"]),
                ("import_legacy_composite_v2", "hepta.hia.program.v6", [])):
            legacy = ({"anyOf": [{"type": "string", "enum": profiles}, {"type": "null"}]}
                      if profiles else {"type": "null"})
            expected.append({
                "type": "object",
                "properties": {
                    "kind": {"const": "migrate"},
                    "adapter": {"const": adapter},
                    "source": copy.deepcopy(artifact),
                    "target_core_schema": {"const": target},
                    "legacy_profile": legacy,
                    "source_map": {"type": "boolean"},
                },
                "required": ["kind", "adapter", "source", "target_core_schema"],
                "additionalProperties": False,
            })
        branches = actual["inputSchema"]["properties"]["change"]["oneOf"]
        self.assertEqual(len(branches), 5)
        self.assertEqual(canonical(branches[2:]), canonical(expected))
        actual["description"] = "Create an isolated candidate by importing source or applying an exact-base structured Core patch from a retained artifact. Existing HIA patch schemas define permitted edits and interface policy. Recheck the whole resulting Core. Success means admission only; it does not prove equivalence, execute native code, or adopt the candidate. Reuse a request key only with identical arguments. An explicitly selected Typed workspace producer accepts core-workspace-json.v1 or explicit module-workspace-json.v1 imports. The declared-module form checks exact interfaces through the same native graph and retains its original wrapper and deterministic legacy projection separately. It retains the original workspace separately from canonical Core, binds the compile-only context entry and actual installed three-owner identity, and invokes no module-object or linker entry during admission. Other producers reject those formats; patches do not carry authority to replace this binding. A separate operator-pinned complete-pipeline source profile imports primitive-v8 core-json only and retains one closed workspace with the exact source, cold report, pipeline manifest and executable originals. No tool argument selects these paths or grants execution authority."
        actual["inputSchema"]["properties"]["change"]["oneOf"] = branches[:2]
        original = copy.deepcopy(actual)
        if "title" in original:
            self.assertEqual(original.pop("title"), "HIA CANDIDATE")
        self.assertEqual(hashlib.sha256(canonical(original)).hexdigest(),
                         "3c524b00dc70201aaa130d15a40d54dc527cdb3f8286e77ae92f6bf8504b4e0f")
        return actual

    def _without_current_migration_catalog(self, raw):
        value = json.loads(raw)
        value["tools"] = [self._without_prior_migration(tool) for tool in value["tools"]]
        return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()

    def test_current_migration_restores_every_byte_of_the_prior_complete_catalog(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        raw = self._without_current_word64_validation_catalog(
            self._without_current_resource_migration_catalog(catalog_path("default").read_bytes()))
        self.assertEqual(len(raw), 458481)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "26e19764ac8878faf97c5f901fa6b0265db436266a09243a3d917ba1a403f493")
        restored = self._without_current_migration_catalog(raw)
        self.assertEqual(len(restored), 452436)
        self.assertEqual(hashlib.sha256(restored).hexdigest(),
                         "a05277154cb444dafa2b986f53df6110a0949fbce15d2e0cf38e4c191ca76394")
        original, prior = json.loads(raw), json.loads(restored)
        self.assertEqual(len(original["tools"]), 12)
        for current, previous in zip(original["tools"], prior["tools"], strict=True):
            if current["name"] != "hia_candidate":
                self.assertEqual(canonical(current), canonical(previous))

    def test_current_migration_mapping_and_adapter_schema_drift_is_refused(self):
        for index in (2, 3, 4):
            for mutation in ("missing_map", "map_type", "map_required", "unknown_map_member",
                             "unknown_source_member", "source_identity", "adapter", "target",
                             "legacy_profile", "integer_additional_properties", "extra_branch"):
                rows = registered_tools()
                candidate = next(tool for tool in rows if tool["name"] == "hia_candidate")
                branches = candidate["inputSchema"]["properties"]["change"]["oneOf"]
                branch = branches[index]
                properties = branch["properties"]
                if mutation == "missing_map":
                    properties.pop("source_map")
                elif mutation == "map_type":
                    properties["source_map"] = {"type": "integer"}
                elif mutation == "map_required":
                    branch["required"].append("source_map")
                elif mutation == "unknown_map_member":
                    properties["source_map"]["source_map"] = {"type": "boolean"}
                elif mutation == "unknown_source_member":
                    properties["source"]["properties"]["source_map"] = {"type": "boolean"}
                elif mutation == "source_identity":
                    properties["source"]["properties"]["sha256"]["pattern"] = ".*"
                elif mutation == "adapter":
                    properties["adapter"]["const"] = "unknown_adapter"
                elif mutation == "target":
                    properties["target_core_schema"]["const"] = "hepta.hia.program.v8"
                elif mutation == "legacy_profile":
                    properties["legacy_profile"] = {"type": "string"}
                elif mutation == "integer_additional_properties":
                    branch["additionalProperties"] = 0
                else:
                    branches.append(copy.deepcopy(branch))
                with self.subTest(branch=index, mutation=mutation):
                    with self.assertRaises(AssertionError):
                        self._without_current_migration(candidate)
                    with self.assertRaisesRegex(ValueError, "hia_candidate inputSchema"):
                        verify_native(rows)

    def test_current_migration_cannot_hide_changes_in_existing_candidate_semantics(self):
        for mutation in ("import_format", "patch_schema", "same_named_nested_map",
                         "result_schema", "annotation", "new_existing_property"):
            rows = registered_tools()
            candidate = next(tool for tool in rows if tool["name"] == "hia_candidate")
            branches = candidate["inputSchema"]["properties"]["change"]["oneOf"]
            if mutation == "import_format":
                branches[0]["properties"]["format"]["enum"].append("unreviewed")
            elif mutation == "patch_schema":
                branches[1]["properties"]["patch_schema"]["enum"].append("hepta.hia.patch.v3")
            elif mutation == "same_named_nested_map":
                branches[1]["properties"]["patch"]["properties"]["source_map"] = {"type": "boolean"}
            elif mutation == "result_schema":
                candidate["outputSchema"]["additionalProperties"] = 0
            elif mutation == "annotation":
                candidate["annotations"]["readOnlyHint"] = int(candidate["annotations"]["readOnlyHint"])
            else:
                candidate["inputSchema"]["properties"]["source_map"] = {"type": "boolean"}
            with self.subTest(mutation=mutation):
                with self.assertRaises(AssertionError):
                    self._without_current_migration(candidate)
                with self.assertRaisesRegex(ValueError, "hia_candidate"):
                    verify_native(rows)

    def test_current_migration_description_and_branch_order_are_exact(self):
        for mutation in ("description_suffix", "description_old", "reordered", "missing", "duplicate"):
            rows = registered_tools()
            candidate = next(tool for tool in rows if tool["name"] == "hia_candidate")
            branches = candidate["inputSchema"]["properties"]["change"]["oneOf"]
            if mutation == "description_suffix":
                candidate["description"] += " "
            elif mutation == "description_old":
                candidate["description"] = "Create an isolated candidate by importing source or applying an exact-base structured Core patch from a retained artifact. Existing HIA patch schemas define permitted edits and interface policy. Recheck the whole resulting Core. Success means admission only; it does not prove equivalence, execute native code, or adopt the candidate. Reuse a request key only with identical arguments. An explicitly selected Typed workspace producer accepts core-workspace-json.v1 or explicit module-workspace-json.v1 imports. The declared-module form checks exact interfaces through the same native graph and retains its original wrapper and deterministic legacy projection separately. It retains the original workspace separately from canonical Core, binds the compile-only context entry and actual installed three-owner identity, and invokes no module-object or linker entry during admission. Other producers reject those formats; patches do not carry authority to replace this binding. A separate operator-pinned complete-pipeline source profile imports primitive-v8 core-json only and retains one closed workspace with the exact source, cold report, pipeline manifest and executable originals. No tool argument selects these paths or grants execution authority."
            elif mutation == "reordered":
                branches[2], branches[3] = branches[3], branches[2]
            elif mutation == "missing":
                branches.pop()
            else:
                branches[3] = copy.deepcopy(branches[2])
            with self.subTest(mutation=mutation):
                with self.assertRaises(AssertionError):
                    self._without_current_migration(candidate)
                with self.assertRaisesRegex(ValueError, "hia_candidate"):
                    verify_native(rows)

    def _before_asm_v2(self):
        import hashlib
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_6b680_v1.json").read_bytes()
        self.assertEqual(len(raw), 451039)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18")
        return registered_tools_from_catalog(json.loads(raw))

    def test_asm_v2_adds_only_its_reviewed_import_format_to_the_complete_catalog(self):
        import hashlib
        prior = json.loads((ROOT / "src/mcp/hia_tool_catalog_retained_6b680_v1.json").read_bytes())
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_28673_v1.json").read_bytes()
        self.assertEqual(len(raw), 451075)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "28673df88e8a1af7403b68c200f6c39df3f63bc9b3b491e349db07326395be2f")
        current = json.loads(raw)
        candidate = next(tool for tool in current["tools"] if tool["name"] == "hia_candidate")
        formats = candidate["inputSchema"]["properties"]["change"]["oneOf"][0]["properties"][
            "format"]["enum"]
        self.assertEqual(formats, ["hia-asm.v1", "hia-asm.v2", "core-json", "core-workspace-json.v1"])
        formats.remove("hia-asm.v2")
        self.assertEqual(canonical(current), canonical(prior))

    def _without_current_observation_key(self, actual):
        actual = copy.deepcopy(actual)
        if actual["name"] == "hia_describe":
            suffix = (" Use a new observation_key for an explicit current observation; retry the same key "
                      "with identical arguments to observe its original result. Omitting the key preserves legacy discovery replay.")
            self.assertEqual(actual["description"].count(suffix), 1)
            self.assertTrue(actual["description"].endswith(suffix))
            schema = actual["inputSchema"]
            self.assertNotIn("observation_key", schema.get("required", []))
            self.assertIn("observation_key", schema["properties"])
            self.assertEqual(schema["properties"].pop("observation_key"), {
                "type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$",
                "description": "One explicit read-only observation. ASCII identifier, 1-192 characters; no whitespace. Reuse only for an identical retry.",
            })
            result = actual["outputSchema"]["properties"]["result"]
            self.assertNotIn("observation_key", result.get("required", []))
            self.assertIn("observation_key", result["properties"])
            self.assertEqual(result["properties"].pop("observation_key"), {
                "type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$",
            })
            actual["description"] = actual["description"][:-len(suffix)]
        return actual

    def test_current_observation_key_changes_only_three_describe_declarations(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        prior_raw = (ROOT / "src/mcp/hia_tool_catalog_retained_12d_v1.json").read_bytes()
        self.assertEqual(len(prior_raw), 451805)
        self.assertEqual(hashlib.sha256(prior_raw).hexdigest(),
                         "12d7fa73c34905f52f8cb6b96e9830b2b71cbb19331166510af5d6bd17f650bd")
        current_raw = self._without_current_word64_validation_catalog(
            self._without_current_resource_migration_catalog(catalog_path("default").read_bytes()))
        current_raw = self._without_current_migration_catalog(current_raw)
        self.assertEqual(len(current_raw), 452436)
        self.assertEqual(hashlib.sha256(current_raw).hexdigest(),
                         "a05277154cb444dafa2b986f53df6110a0949fbce15d2e0cf38e4c191ca76394")
        current = json.loads(current_raw)
        current["tools"] = [self._without_current_observation_key(tool) for tool in current["tools"]]
        restored = (json.dumps(current, ensure_ascii=False, indent=2) + "\n").encode()
        self.assertEqual(restored, prior_raw)

    def test_current_observation_key_drift_is_refused_before_inverse_and_registration(self):
        for mutation in ("missing_input", "input_type", "input_pattern", "required_input",
                         "missing_output", "output_type", "required_output", "description"):
            rows = registered_tools()
            tool = next(tool for tool in rows if tool["name"] == "hia_describe")
            schema = tool["inputSchema"]
            result = tool["outputSchema"]["properties"]["result"]
            if mutation == "missing_input":
                schema["properties"].pop("observation_key")
            elif mutation == "input_type":
                schema["properties"]["observation_key"]["type"] = "integer"
            elif mutation == "input_pattern":
                schema["properties"]["observation_key"]["pattern"] = ".*"
            elif mutation == "required_input":
                schema.setdefault("required", []).append("observation_key")
            elif mutation == "missing_output":
                result["properties"].pop("observation_key")
            elif mutation == "output_type":
                result["properties"]["observation_key"]["type"] = "integer"
            elif mutation == "required_output":
                result.setdefault("required", []).append("observation_key")
            else:
                tool["description"] += " changed"
            with self.subTest(mutation=mutation):
                with self.assertRaises(AssertionError):
                    self._without_current_observation_key(tool)
                with self.assertRaisesRegex(ValueError, "hia_describe"):
                    verify_native({"tools": rows})

    def _without_current_candidate_description(self, actual):
        # Expose the reviewed pre-module result before its three historical word64 enums.
        actual = self._without_current_migration(actual)
        actual = self._without_current_word64_validation(actual)
        actual = self._without_current_observation_key(actual)
        if actual["name"] == "hia_candidate":
            self.assertEqual(actual["description"], "Create an isolated candidate by importing source or applying an exact-base structured Core patch from a retained artifact. Existing HIA patch schemas define permitted edits and interface policy. Recheck the whole resulting Core. Success means admission only; it does not prove equivalence, execute native code, or adopt the candidate. Reuse a request key only with identical arguments. An explicitly selected Typed workspace producer accepts core-workspace-json.v1 or explicit module-workspace-json.v1 imports. The declared-module form checks exact interfaces through the same native graph and retains its original wrapper and deterministic legacy projection separately. It retains the original workspace separately from canonical Core, binds the compile-only context entry and actual installed three-owner identity, and invokes no module-object or linker entry during admission. Other producers reject those formats; patches do not carry authority to replace this binding. A separate operator-pinned complete-pipeline source profile imports primitive-v8 core-json only and retains one closed workspace with the exact source, cold report, pipeline manifest and executable originals. No tool argument selects these paths or grants execution authority.")
            actual["description"] = "Create an isolated candidate by importing source or applying an exact-base structured Core patch from a retained artifact. Existing HIA patch schemas define permitted edits and interface policy. Recheck the whole resulting Core. Success means admission only; it does not prove equivalence, execute native code, or adopt the candidate. Reuse a request key only with identical arguments. An explicitly selected Typed workspace producer accepts core-workspace-json.v1 or explicit module-workspace-json.v1 imports. Module contracts are checked against the same selected native graph and admitted Core. The original wrapper, deterministic old-wire projection and contract receipt remain separately bound. The producer retains the original workspace separately from canonical Core, binds the compile-only context entry and actual installed three-owner identity, and invokes no module-object or linker entry during admission. Other producers reject that format; patches do not carry authority to replace this binding. A separate operator-pinned complete-pipeline source profile imports primitive-v8 core-json only and retains one closed workspace with the exact source, cold report, pipeline manifest and executable originals. No tool argument selects these paths or grants execution authority."
        return actual

    def test_current_candidate_description_is_the_only_change_from_exact_676(self):
        import hashlib
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_676_v1.json").read_bytes()
        self.assertEqual(len(raw), 451842)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "6762588b7fc910a444726ec6fe83855372ae4983ab1ddc14f53d67791d91af7b")
        prior = json.loads(raw)["tools"]
        current = registered_tools()
        self.assertEqual([tool["name"] for tool in current], [tool["name"] for tool in prior])
        self.assertEqual(len(current), 12)
        for actual, original in zip(current, prior, strict=True):
            with self.subTest(tool=actual["name"]):
                restored = self._without_current_candidate_description(actual)
                restored.pop("title")
                self.assertEqual(canonical(restored), canonical(original))

    def test_current_candidate_description_drift_is_rejected_before_inverse(self):
        current = next(tool for tool in registered_tools()
                       if tool["name"] == "hia_candidate")
        for description in ("", "Create an isolated candidate by importing source or applying an exact-base structured Core patch from a retained artifact. Existing HIA patch schemas define permitted edits and interface policy. Recheck the whole resulting Core. Success means admission only; it does not prove equivalence, execute native code, or adopt the candidate. Reuse a request key only with identical arguments. An explicitly selected Typed workspace producer accepts core-workspace-json.v1 or explicit module-workspace-json.v1 imports. Module contracts are checked against the same selected native graph and admitted Core. The original wrapper, deterministic old-wire projection and contract receipt remain separately bound. The producer retains the original workspace separately from canonical Core, binds the compile-only context entry and actual installed three-owner identity, and invokes no module-object or linker entry during admission. Other producers reject that format; patches do not carry authority to replace this binding. A separate operator-pinned complete-pipeline source profile imports primitive-v8 core-json only and retains one closed workspace with the exact source, cold report, pipeline manifest and executable originals. No tool argument selects these paths or grants execution authority.", current["description"] + " ", True):
            changed = copy.deepcopy(current)
            changed["description"] = description
            with self.subTest(description_type=type(description).__name__):
                with self.assertRaises(AssertionError):
                    self._without_current_candidate_description(changed)
                rows = registered_tools()
                rows = [changed if tool["name"] == "hia_candidate" else tool for tool in rows]
                with self.assertRaisesRegex(ValueError, "hia_candidate"):
                    verify_native({"tools": rows})

    def _without_arm64_v4_owner(self, actual):
        actual = self._without_current_candidate_description(actual)
        if actual["name"] in {"hia_verify", "hia_emit"}:
            result = actual["outputSchema"]["properties"]["result"]
            branches = (result, result["allOf"][0]["else"],
                        result["allOf"][0]["else"]["allOf"][0]["else"])
            previous = ["hepta.hia.program.arm64-scalar-hia-lowering-object.v" + str(i)
                        for i in (1, 2, 3)]
            for branch in branches:
                profiles = branch["properties"]["hosted_scalar_object_owner_profile"]["enum"]
                self.assertEqual(profiles, [*previous,
                    "hepta.hia.program.arm64-scalar-hia-lowering-object.v4"])
                profiles.pop()
        return actual

    def test_arm64_v4_owner_changes_only_six_current_output_enums(self):
        import hashlib
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_b23_v1.json").read_bytes()
        self.assertEqual(len(raw), 451356)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "b23e18a151e61b96a8cadda054bdf3eeadf8e7df6d81bedd23f0ae3197825bee")
        prior = json.loads(raw)["tools"]
        current = registered_tools()
        self.assertEqual([tool["name"] for tool in current], [tool["name"] for tool in prior])
        self.assertEqual(len(current), 12)
        for actual, original in zip(current, prior, strict=True):
            with self.subTest(tool=actual["name"]):
                restored = self._without_arm64_v4_owner(actual)
                self.assertEqual(canonical(restored["inputSchema"]), canonical(original["inputSchema"]))
                restored.pop("title")
                self.assertEqual(canonical(restored), canonical(original))

    def test_arm64_v4_enum_drift_is_rejected_in_every_result_branch(self):
        for name in ("hia_verify", "hia_emit"):
            for branch_index in range(3):
                for mutation in ("missing", "wrong_version", "wrong_type", "duplicate"):
                    actual = registered_tools()
                    tool = self._without_module_selfhost(
                        next(tool for tool in actual if tool["name"] == name))
                    result = tool["outputSchema"]["properties"]["result"]
                    branches = (result, result["allOf"][0]["else"],
                                result["allOf"][0]["else"]["allOf"][0]["else"])
                    profiles = branches[branch_index]["properties"][
                        "hosted_scalar_object_owner_profile"]["enum"]
                    if mutation == "missing":
                        profiles.pop()
                    elif mutation == "wrong_version":
                        profiles[-1] = "hepta.hia.program.arm64-scalar-hia-lowering-object.v5"
                    elif mutation == "wrong_type":
                        profiles[-1] = True
                    else:
                        profiles.append(profiles[-1])
                    with self.subTest(tool=name, branch=branch_index, mutation=mutation):
                        actual = [self._with_reviewed_module_selfhost(tool)
                                  if row["name"] == name else row for row in actual]
                        with self.assertRaisesRegex(ValueError, name):
                            verify_native({"tools": actual})

    def _without_module_workspace(self, actual):
        actual = self._without_arm64_v4_owner(actual)
        if actual["name"] == "hia_candidate":
            formats = actual["inputSchema"]["properties"]["change"]["oneOf"][0][
                "properties"]["format"]["enum"]
            self.assertEqual(formats, [
                "hia-asm.v1", "hia-asm.v2", "core-json", "core-workspace-json.v1",
                "module-workspace-json.v1"])
            formats.remove("module-workspace-json.v1")
            previous = ("An explicitly selected Typed workspace producer accepts only "
                        "core-workspace-json.v1 imports. It retains")
            current = ("An explicitly selected Typed workspace producer accepts "
                       "core-workspace-json.v1 or explicit module-workspace-json.v1 imports. "
                       "Module contracts are checked against the same selected native graph "
                       "and admitted Core. The original wrapper, deterministic old-wire "
                       "projection and contract receipt remain separately bound. "
                       "The producer retains")
            self.assertEqual(actual["description"].count(current), 1)
            actual["description"] = actual["description"].replace(current, previous)
        return actual

    def test_module_workspace_changes_only_current_import_and_its_explicit_contract(self):
        import hashlib
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_28673_v1.json").read_bytes()
        self.assertEqual(len(raw), 451075)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "28673df88e8a1af7403b68c200f6c39df3f63bc9b3b491e349db07326395be2f")
        prior = {tool["name"]: tool for tool in json.loads(raw)["tools"]}
        current = {tool["name"]: tool for tool in registered_tools()}
        self.assertEqual(set(current), set(prior))
        self.assertEqual(len(current), 12)
        for name, original in prior.items():
            with self.subTest(tool=name):
                restored = self._without_module_workspace(current[name])
                restored.pop("title")
                self.assertEqual(canonical(restored), canonical(original))
        c703 = next(tool for tool in registered_tools("c703-native-v1")
                    if tool["name"] == "hia_candidate")
        self.assertNotIn("module-workspace-json.v1", c703["inputSchema"]["properties"][
            "change"]["oneOf"][0]["properties"]["format"]["enum"])

    def test_module_workspace_live_catalog_requires_exact_format_and_description(self):
        for mutation in ("removed", "version", "typed_value", "description"):
            actual = registered_tools()
            candidate = next(tool for tool in actual if tool["name"] == "hia_candidate")
            formats = candidate["inputSchema"]["properties"]["change"]["oneOf"][0][
                "properties"]["format"]["enum"]
            self.assertIn("module-workspace-json.v1", formats)
            if mutation == "removed":
                formats.remove("module-workspace-json.v1")
            elif mutation == "version":
                formats[-1] = "module-workspace-json.v2"
            elif mutation == "typed_value":
                formats[-1] = True
            else:
                candidate["description"] = self._without_module_workspace(candidate)["description"]
            with self.subTest(mutation=mutation), self.assertRaisesRegex(ValueError, "hia_candidate"):
                verify_native({"tools": actual})

    def _without_hia_asm_v2(self, actual):
        actual = self._without_module_workspace(actual)
        if actual["name"] == "hia_candidate":
            formats = actual["inputSchema"]["properties"]["change"]["oneOf"][0][
                "properties"]["format"]["enum"]
            self.assertEqual(formats, [
                "hia-asm.v1", "hia-asm.v2", "core-json", "core-workspace-json.v1"])
            formats.remove("hia-asm.v2")
        return actual

    def test_asm_v2_changes_only_current_ordinary_import(self):
        import hashlib
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_6b68_v1.json").read_bytes()
        self.assertEqual(len(raw), 451039)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18")
        prior = {tool["name"]: tool for tool in json.loads(raw)["tools"]}
        current = {tool["name"]: tool for tool in registered_tools()}
        self.assertEqual(set(current), set(prior))
        for name, original in prior.items():
            with self.subTest(tool=name):
                restored = self._without_hia_asm_v2(current[name])
                restored.pop("title")
                self.assertEqual(canonical(restored), canonical(original))
        c703 = next(tool for tool in registered_tools("c703-native-v1")
                    if tool["name"] == "hia_candidate")
        formats = c703["inputSchema"]["properties"]["change"]["oneOf"][0][
            "properties"]["format"]["enum"]
        self.assertNotIn("hia-asm.v2", formats)

    def _without_scalar_call_equivalence(self, actual):
        actual = self._without_hia_asm_v2(actual)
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
        verify_worker_profiles([json.loads(path.read_bytes()) for path in examples])

    def test_c703_is_an_explicit_exact_catalog_not_a_union_or_default_replacement(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        # The current family adds the keyed slot snapshot and the explicit
        # scoped scalar-call checker method to its reviewed output schema.
        # Only the current ordinary import admits explicit hia-asm.v2 and module-workspace-json.v1.
        # The current output admits the explicit v4 ARM64 owner profile.
        # The explicit C703 build contract remains a distinct, unchanged file.
        expected = {
            "default": "26e19764ac8878faf97c5f901fa6b0265db436266a09243a3d917ba1a403f493",
            "c703-native-v1": "5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68",
        }
        for profile, pin in expected.items():
            raw = catalog_path(profile).read_bytes()
            if profile == "default":
                raw = self._without_current_word64_validation_catalog(
                    self._without_current_resource_migration_catalog(raw))
            self.assertEqual(hashlib.sha256(raw).hexdigest(), pin)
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


class WorkerProfileSourceTests(unittest.TestCase):
    # Small declaration fixtures exercise the checker, not a native producer.
    # The product workflow supplies the actual, separately source-checked Core.
    DECLARATIONS = {
        "hia_compiler_producer.py": {
            "SELFHOST_SCALAR_SHARED_DELIVERY": "selfhost-scalar-shared-v1",
            "SELFHOST_SCALAR_LEAF_DELIVERY": "selfhost-scalar-leaf-v1",
            "SELFHOST_SCALAR_SHARED_EXECUTION": "selfhost-scalar-shared-execution-v1",
            "SELFHOST_SCALAR_LEAF_EXECUTION": "selfhost-scalar-leaf-execution-v1",
        },
        "hia_arm64_scalar.py": {"PROFILE": "hepta.hia.program.macos-arm64-scalar-object-hosted.v1"},
        "hia_android_arm64_scalar.py": {"PROFILE": "hepta.hia.program.android-arm64-scalar-object-hosted.v1"},
        "hia_complete_pipeline_producer.py": {"PROFILE": "hepta.hia.agent.complete-pipeline-source-object.v1"},
        "hia_scalar_call_execution_scope.py": {"PROFILE": "scalar-call-loaded-execution-v1"},
    }

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.core = Path(self.temporary.name) / "core"
        (self.core / "hepta").mkdir(parents=True)
        (self.core / "docs").mkdir()
        (self.core / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").write_bytes(
            (ROOT / "src/mcp/hia_tool_catalog.json").read_bytes())
        for relative, declarations in self.DECLARATIONS.items():
            (self.core / "hepta" / relative).write_text(
                "".join(name + " = " + repr(value) + "\n" for name, value in declarations.items()))
        self.example_paths = sorted((ROOT / "config").glob("hia-worker*.example.json"))
        self.configurations = [json.loads(path.read_bytes()) for path in self.example_paths]

    def test_all_current_examples_match_the_selected_profile_declarations_without_importing_core(self):
        self.assertTrue(self.configurations)
        for path in (self.core / "hepta").glob("*.py"):
            path.write_text(path.read_text() + "\nraise AssertionError('Core must not be imported')\n")
        verify_worker_profiles(self.configurations, self.core)

    def test_profile_drift_is_rejected_even_with_the_correct_catalog_hash(self):
        for configuration in self.configurations:
            for field in configuration["hia_worker"]:
                if field.endswith("_profile"):
                    for value in ("stale-profile-v0", None, True, []):
                        changed = copy.deepcopy(configuration)
                        changed["hia_worker"][field] = value
                        with self.subTest(field=field, value=value):
                            with self.assertRaisesRegex(ValueError, "Worker profile.*" + field):
                                verify_worker_profiles([changed], self.core)

    def test_new_profile_selectors_require_an_explicit_checked_source_binding(self):
        changed = copy.deepcopy(self.configurations[0])
        changed["hia_worker"]["additional_native_profile"] = "unreviewed-v1"
        with self.assertRaisesRegex(ValueError, "additional_native_profile"):
            verify_worker_profiles([changed], self.core)

    def test_each_profile_source_dependency_is_checked_against_the_current_catalog(self):
        for relative, declarations in self.DECLARATIONS.items():
            path = self.core / "hepta" / relative
            original = path.read_text()
            for name, value in declarations.items():
                with self.subTest(source=relative, declaration=name):
                    path.write_text(original.replace(repr(value), repr(value + "-changed")))
                    with self.assertRaisesRegex(ValueError, "Selected Core profile differs"):
                        verify_worker_profiles(self.configurations, self.core)
                    path.write_text(original)

    def test_missing_duplicate_or_computed_core_profile_is_not_a_literal_binding(self):
        path = self.core / "hepta/hia_scalar_call_execution_scope.py"
        for source in ("", "PROFILE = 'scalar-call-loaded-execution-v1'\n" * 2,
                       "PROFILE = 'scalar-call-loaded-execution-v1' + ''\n"):
            with self.subTest(source=source):
                path.write_text(source)
                with self.assertRaisesRegex(ValueError, "One literal Core profile declaration"):
                    verify_worker_profiles(self.configurations, self.core)

    def test_different_catalog_bytes_or_configuration_catalog_are_rejected(self):
        changed = copy.deepcopy(self.configurations[0])
        changed["hia_worker"]["catalog_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "current catalog binding"):
            verify_worker_profiles([changed], self.core)
        catalog = self.core / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
        catalog.write_bytes(catalog.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "catalog bytes differ"):
            verify_worker_profiles(self.configurations, self.core)

    def test_cli_checks_profiles_before_writing_the_existing_frozen_contract(self):
        output = Path(self.temporary.name) / "contract.json"
        command = [sys.executable, "-B", "-E", "-s", str(ROOT / "deploy/hia_mcp_catalog.py"),
                   "--output", str(output), "--profile-core-source", str(self.core),
                   "--worker-config", *map(str, self.example_paths)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(canonical(json.loads(output.read_bytes())), canonical(freeze()))
        observation = json.loads(result.stdout)
        self.assertEqual(observation["worker_profile_configurations_checked"], len(self.example_paths))
        self.assertIs(observation["core_profile_declarations_checked"], True)
        self.assertIs(observation["actual_native_catalog_verified"], False)
        original = output.read_bytes()
        profile = self.core / "hepta/hia_scalar_call_execution_scope.py"
        profile.write_text("PROFILE = 'stale-profile-v0'\n")
        result = subprocess.run(command, capture_output=True, text=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Selected Core profile differs", result.stderr)
        self.assertEqual(output.read_bytes(), original)




class HistoricalObservationCatalogTests(unittest.TestCase):
    def _before_observation_key(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        prior_raw = (ROOT / "src/mcp/hia_tool_catalog_retained_82f8_v1.json").read_bytes()
        self.assertEqual(len(prior_raw), 451319)
        self.assertEqual(hashlib.sha256(prior_raw).hexdigest(),
                         "82f8aeec4f6e9a6ad0362f73bbd6db9605ada4a9bb3804c9d9780ab4110f2957")
        prior = json.loads(prior_raw)
        # Exact retained historical domain; the current default is checked separately.
        historical_raw = (ROOT / "src/mcp/hia_tool_catalog_retained_e2f_v1.json").read_bytes()
        self.assertEqual(len(historical_raw), 451950)
        self.assertEqual(hashlib.sha256(historical_raw).hexdigest(),
                         "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9")
        current = json.loads(historical_raw)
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
        for build in ("default", "c703-native-v1"):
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

    def test_historical_observation_domain_is_not_current_or_c703(self):
        import hashlib
        from hia_mcp_catalog import catalog_path
        raw = (ROOT / "src/mcp/hia_tool_catalog_retained_e2f_v1.json").read_bytes()
        self.assertEqual(len(raw), 451950)
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "e2f7a2377812edd8fe500e27da70aa702ca5be16fe9510f7feb405b6e5ec84a9")
        historical = registered_tools_from_catalog(json.loads(raw))
        for build in ("default", "c703-native-v1"):
            with self.subTest(build=build), self.assertRaises(ValueError):
                verify_native(historical, build)
            current = json.loads(catalog_path(build).read_bytes())
            describe = next(tool for tool in current["tools"] if tool["name"] == "hia_describe")
            self.assertEqual("observation_key" in describe["inputSchema"]["properties"],
                             build == "default")
            self.assertEqual("observation_key" in
                describe["outputSchema"]["properties"]["result"]["properties"],
                build == "default")


if __name__ == "__main__":
    unittest.main()
