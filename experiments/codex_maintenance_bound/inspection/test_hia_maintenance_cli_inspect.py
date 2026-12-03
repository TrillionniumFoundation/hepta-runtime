#!/usr/bin/env python3
"""No-provider controls for the original-CLI inspection observer."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("observer", Path(__file__).with_name("hia_maintenance_cli_inspect.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def catalog():
    return [{"name": name, "description": "Exact public tool", "inputSchema": {
        "type": "object", "properties": {"context": {"type": "string"}},
        "required": ["context"], "additionalProperties": False}} for name in m.TOOLS]


def body():
    return {"tools": [{"type": "function", "name": "mcp__hia_maintenance__" + tool["name"],
        "parameters": copy.deepcopy(tool["inputSchema"]), "description": tool["description"]} for tool in catalog()]}


def frozen_catalog():
    path = Path(__file__).resolve().parent.parent / "evidence" / "stage6-inspection-v2-mcp-schema-comparison.json"
    return json.loads(path.read_bytes())["catalog"]


def namespace_body():
    # The namespace and strict flag are the original Codex wire representation.
    # Exact parameter schemas come independently from the retained MCP catalog.
    return {"model": "gpt-6.1-sol", "reasoning": {"effort": "high"}, "tools": [{
        "type": "namespace", "name": "mcp__hia_maintenance",
        "description": "Tools in the mcp__hia_maintenance namespace.",
        "tools": [{"type": "function", "name": item["name"], "strict": False,
            "description": item["description"], "parameters": copy.deepcopy(item["inputSchema"])}
            for item in frozen_catalog()]}]}


class ObserverControls(unittest.TestCase):
    def test_complete_catalog_preserves_every_original_schema(self):
        self.assertEqual(m.captured_tools(body(), catalog())["count"], 8)

    def test_missing_or_duplicate_catalog_is_refused(self):
        for mode in ("missing", "duplicate"):
            request = body()
            if mode == "missing":
                request["tools"].pop()
            else:
                request["tools"][-1] = copy.deepcopy(request["tools"][0])
            with self.assertRaises(ValueError):
                m.captured_tools(request, catalog())

    def test_foreign_or_hosted_tool_is_refused(self):
        for key, value in (("name", "shell"), ("type", "web_search")):
            request = body()
            request["tools"][0][key] = value
            with self.assertRaises(ValueError):
                m.captured_tools(request, catalog())

    def test_changed_parameter_contract_is_refused(self):
        request = body()
        request["tools"][0]["parameters"]["additionalProperties"] = True
        with self.assertRaises(ValueError):
            m.captured_tools(request, catalog())

    def test_public_prompt_never_projects_private_authority_or_labels(self):
        task = {"task_id": "historical", "requirement": {"parent_commit": "a" * 40,
            "public": {"request": "Repair the documented boundary"},
            "allowed_existing_symbols": {"module.py": ["repair"]},
            "oracle_sha256": "private-oracle-marker", "postimage": "private-solution-marker"},
            "label": "private-decision-marker", "source": "/private/oracle-material"}
        prompt = m.public_prompt(task)
        self.assertIn("Repair the documented boundary", prompt)
        self.assertIn("125000", prompt)
        for forbidden in ("private-oracle-marker", "private-solution-marker",
                          "private-decision-marker", "/private/oracle-material"):
            self.assertNotIn(forbidden, prompt)

    def test_original_permission_and_frozen_model_arguments_are_retained(self):
        argv = m.arguments("/python", "/mcp.py", "/cell.json", "a" * 64,
            "/same-neutral-cwd", "public request",
            {"binary": "/native", "receipt": "/receipt", "source": "/source"})
        self.assertEqual(argv[argv.index("--model") + 1], "gpt-6.1-sol")
        self.assertEqual(argv[argv.index("--sandbox") + 1], "read-only")
        for name in ("--strict-config", "--ignore-user-config", "--ephemeral", "--json"):
            self.assertIn(name, argv)
        for name in ("--ignore-rules", "--dangerously-bypass-approvals-and-sandbox",
                     "--full-auto", "--oss"):
            self.assertNotIn(name, argv)
        self.assertIn('model_reasoning_effort="high"', argv)
        self.assertIn('approval_policy="never"', argv)
        for feature in m.FEATURES:
            self.assertIn("features." + feature + "=false", argv)
        self.assertEqual(argv[-1], "public request")

    def test_required_mcp_retains_exact_eight_tool_allowlist(self):
        argv = m.arguments("/python", "/mcp.py", "/cell.json", "a" * 64,
            "/same-neutral-cwd", "public request",
            {"binary": "/native", "receipt": "/receipt", "source": "/source"})
        self.assertIn("mcp_servers.hia_maintenance.required=true", argv)
        field = next(value for value in argv if value.startswith("mcp_servers.hia_maintenance.enabled_tools="))
        self.assertEqual(json.loads(field.split("=", 1)[1]), list(m.TOOLS))
        self.assertIn("mcp_servers.hia_maintenance.startup_timeout_sec=30", argv)
        self.assertIn("mcp_servers.hia_maintenance.tool_timeout_sec=180", argv)

    def test_regular_rejects_symlink_hardlink_and_oversized_members(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "source"
            path.write_bytes(b"frozen")
            self.assertEqual(m.regular(path, 6), b"frozen")
            with self.assertRaises(ValueError):
                m.regular(path, 5)
            link = Path(directory) / "link"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                m.regular(link, 6)
            hard = Path(directory) / "hard"
            os.link(path, hard)
            with self.assertRaises(ValueError):
                m.regular(path, 6)

    def test_private_authority_is_exclusive_and_cannot_be_rewritten(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "authority.json"
            expected = m.save_new(path, {"frozen": True})
            self.assertEqual(expected, m.digest(path.read_bytes()))
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
            with self.assertRaises(FileExistsError):
                m.save_new(path, {"frozen": False})
            self.assertTrue(m.strict_json(path.read_bytes())["frozen"])

    def test_duplicate_or_nonfinite_authority_is_refused(self):
        for raw in (b'{"same":1,"same":2}', b'{"cost":NaN}', b'{"cost":Infinity}'):
            with self.assertRaises(ValueError):
                m.strict_json(raw)

    def test_unregistered_source_cannot_execute_loader_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "executed"
            (root / "hia_maintenance_mcp.py").write_text("raise RuntimeError('must never execute')\n")
            (root / "registration.json").write_text('{"components":{}}')
            with self.assertRaises(ValueError):
                m.registered_mcp(root, root / "registration.json")
            self.assertFalse(marker.exists())


    def test_private_state_paths_are_bound_to_the_cell_and_keep_auth_home_untouched(self):
        for cell in ("/owned/task-00-ordinary", "/owned/task-00-ndu"):
            argv = m.arguments("/python", "/mcp.py", cell + "/cell-config.json", "a" * 64,
                "/same-neutral-cwd", "public request",
                {"binary": "/native", "receipt": "/receipt", "source": "/source"})
            for key, name in (("sqlite_home", "cli-state"), ("log_dir", "cli-logs")):
                values = [v for v in argv if v.startswith(key + "=")]
                self.assertEqual(len(values), 1)
                self.assertEqual(json.loads(values[0].split("=", 1)[1]), cell + "/" + name)
            self.assertFalse(any("CODEX_HOME" in value or value.startswith("codex_home=")
                for value in argv))

    def test_private_state_storage_persists_and_cannot_be_replaced_or_reclaimed(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "cell-config.json"
            paths = m.prepare_cli_state(config)
            for path in paths.values():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
                (path / "existing").write_text("retained")
            with self.assertRaises(FileExistsError):
                m.prepare_cli_state(config)
            self.assertEqual([(p / "existing").read_text() for p in paths.values()],
                ["retained", "retained"])

    def test_private_state_rejects_symlinks_relative_paths_and_parent_traversal(self):
        for config in ("relative/cell.json", "/owned/../foreign/cell.json"):
            with self.assertRaises(ValueError):
                m.cli_state_paths(config)
        with tempfile.TemporaryDirectory() as directory:
            cell = Path(directory) / "cell"
            target = Path(directory) / "other"
            cell.mkdir()
            target.mkdir()
            (cell / "cli-state").symlink_to(target, target_is_directory=True)
            with self.assertRaises(FileExistsError):
                m.prepare_cli_state(cell / "cell-config.json")
            self.assertEqual(list(target.iterdir()), [])



    def test_null_reasoning_is_a_precise_hold_and_never_typeerror(self):
        request = {**body(), "model": "gpt-6.1-sol", "reasoning": None}
        result = m.audit_original_request(request, catalog(), False)
        self.assertIn("frozen_high_effort_not_present_in_original_wire", result["blockers"])
        self.assertIn("public_count_request_contract_refused", result["blockers"])
        self.assertFalse(result["inspection_qualified"])
        self.assertIsNone(result["reasoning_observed"])

    def test_observer_does_not_convert_namespace_capture_into_flat_original(self):
        functions = body()["tools"]
        for function, entry in zip(functions, catalog()):
            function["name"] = entry["name"]
            function["description"] = entry["description"]
        request = {"model": "gpt-6.1-sol", "reasoning": {"effort": "high"},
            "tools": [{"type": "namespace", "name": "mcp__hia_maintenance", "tools": functions}]}
        before = m.encoded(request)
        result = m.audit_original_request(request, catalog(), False)
        self.assertTrue(result["registered_mcp_members_complete"])
        self.assertTrue(result["registered_mcp_parameters_exact"])
        self.assertIn("original_strict_tool_profile_refused", result["blockers"])
        self.assertEqual(m.encoded(request), before)
        self.assertFalse(result["original_request_mutated"])

    def test_dropped_numeric_length_and_array_constraints_are_reported(self):
        expected = catalog()
        expected[0]["inputSchema"]["properties"]["context"]["minLength"] = 1
        expected[1]["inputSchema"]["maximum"] = 240
        expected[2]["inputSchema"]["minItems"] = 1
        expected[2]["inputSchema"]["maxItems"] = 16
        result = m.audit_original_request({**body(), "model": "gpt-6.1-sol",
            "reasoning": {"effort": "high"}}, expected, True)
        differences = [difference["pointer"] for member in result["registered_mcp_members"]
            for difference in member["schema_differences"]]
        for path in ("/properties/context/minLength", "/maximum", "/minItems", "/maxItems"):
            self.assertIn(path, differences)
        self.assertFalse(result["registered_mcp_parameters_exact"])
        self.assertFalse(result["inspection_qualified"])

    def test_additional_builtins_and_hosted_search_remain_blockers(self):
        request = {**body(), "model": "gpt-6.1-sol", "reasoning": {"effort": "high"}}
        request["tools"].extend([{"type": "function", "name": "view_image"},
            {"type": "web_search", "external_web_access": False}])
        result = m.audit_original_request(request, catalog(), False)
        self.assertTrue(result["registered_mcp_members_complete"])
        self.assertEqual([row["type"] for row in result["visible_tool_entries"]][-2:],
            ["function", "web_search"])
        self.assertFalse(result["inspection_qualified"])

    def test_duplicate_namespace_and_malformed_members_never_qualify(self):
        request = {"model": "gpt-6.1-sol", "reasoning": {"effort": "high"},
            "tools": [{"type": "namespace", "name": "mcp__hia_maintenance",
                "tools": [{"type": "function", "name": "maintenance_read"},
                    {"type": "function", "name": "maintenance_read"}, None]}]}
        result = m.audit_original_request(request, catalog(), False)
        self.assertEqual(result["duplicate_members"], ["maintenance_read"])
        self.assertTrue(result["malformed"])
        self.assertFalse(result["registered_mcp_members_complete"])
        self.assertFalse(result["inspection_qualified"])

    def test_missing_tool_array_and_wrong_effort_report_every_blocker(self):
        result = m.audit_original_request({"model": "substitute", "reasoning": "high"},
            catalog(), False)
        self.assertEqual(result["malformed"], ["tools_is_not_array"])
        for issue in ("frozen_model_not_present_in_original_wire",
                      "frozen_high_effort_not_present_in_original_wire",
                      "public_count_request_contract_refused"):
            self.assertIn(issue, result["blockers"])
        self.assertFalse(result["inspection_qualified"])

    def test_complete_frozen_flat_request_still_requires_true_count_admission(self):
        request = {**body(), "model": "gpt-6.1-sol", "reasoning": {"effort": "high"}}
        for false_value in (False, None, 1, "true"):
            self.assertFalse(m.audit_original_request(request, catalog(),
                false_value)["inspection_qualified"])
        self.assertTrue(m.audit_original_request(request, catalog(), True)["inspection_qualified"])

    def test_json_pointer_escapes_preserve_exact_schema_difference_names(self):
        actual = {"a/b": {"~name": 1}}
        result = m.schema_differences(actual, {"a/b": {"~name": 2}})
        self.assertEqual(result, [{"pointer": "/a~1b/~0name", "expected": 1, "observed": 2}])


    def test_changed_description_is_not_silent_equal_information(self):
        request = {**body(), "model": "gpt-6.1-sol", "reasoning": {"effort": "high"}}
        request["tools"][0]["description"] = "altered guidance"
        result = m.audit_original_request(request, catalog(), True)
        self.assertIn("registered_mcp_descriptions_changed_in_original_wire", result["blockers"])
        self.assertFalse(result["inspection_qualified"])

    def test_complete_original_namespace_shape_preserves_exact_frozen_catalog(self):
        request = namespace_body()
        before = m.encoded(request)
        result = m.audit_original_request(request, frozen_catalog(), True)
        self.assertTrue(result["inspection_qualified"])
        self.assertEqual(result["strict_catalog"]["count"], 8)
        self.assertEqual(result["strict_catalog"]["shape"], "namespace")
        self.assertEqual(result["strict_catalog"]["sha256"], m.digest(m.encoded(request["tools"])))
        self.assertTrue(result["registered_mcp_parameters_exact"])
        self.assertFalse(result["provider_admitted"])
        self.assertFalse(result["original_request_mutated"])
        self.assertEqual(m.encoded(request), before)

    def test_namespace_incomplete_duplicate_foreign_nested_and_hosted_members_are_refused(self):
        for mode in ("missing", "duplicate", "foreign", "nested", "hosted", "builtin"):
            with self.subTest(mode=mode):
                request = namespace_body()
                members = request["tools"][0]["tools"]
                if mode == "missing":
                    members.pop()
                elif mode == "duplicate":
                    members[-1] = copy.deepcopy(members[0])
                elif mode == "foreign":
                    members[0]["name"] = "other_maintenance_read"
                elif mode == "nested":
                    members[0] = copy.deepcopy(request["tools"][0])
                elif mode == "hosted":
                    members[0] = {"type": "web_search"}
                else:
                    members[0]["name"] = "view_image"
                before = m.encoded(request)
                with self.assertRaises(ValueError):
                    m.captured_tools(request, frozen_catalog())
                self.assertFalse(m.audit_original_request(request, frozen_catalog(), True)["inspection_qualified"])
                self.assertEqual(m.encoded(request), before)

    def test_namespace_cannot_mix_with_flat_duplicate_or_extra_tools(self):
        for extra in (body()["tools"][0], namespace_body()["tools"][0],
                      {"type": "function", "name": "view_image"}, {"type": "web_search"}):
            with self.subTest(extra=extra["type"]):
                request = namespace_body()
                request["tools"].append(copy.deepcopy(extra))
                with self.assertRaises(ValueError):
                    m.captured_tools(request, frozen_catalog())
                self.assertFalse(m.audit_original_request(request, frozen_catalog(), True)["inspection_qualified"])

    def test_namespace_requires_exact_envelope_and_description(self):
        for mode in ("name", "description", "absent_description", "extra", "members_type", "flat_names"):
            with self.subTest(mode=mode):
                request = namespace_body()
                namespace = request["tools"][0]
                if mode == "name":
                    namespace["name"] = "mcp__other"
                elif mode == "description":
                    namespace["description"] += " Prefer adoption."
                elif mode == "absent_description":
                    del namespace["description"]
                elif mode == "extra":
                    namespace["defer_loading"] = True
                elif mode == "members_type":
                    namespace["tools"] = {}
                else:
                    namespace["tools"][0]["name"] = "mcp__hia_maintenance__maintenance_describe"
                with self.assertRaises(ValueError):
                    m.captured_tools(request, frozen_catalog())

    def test_namespace_lost_original_numeric_length_and_array_constraints_are_refused(self):
        path = Path(__file__).resolve().parent.parent / "evidence" / "stage6-inspection-v2-mcp-schema-comparison.json"
        retained = json.loads(path.read_bytes())
        losses = 0
        for row in retained["tools"]:
            for difference in row["schema_differences"]:
                if not difference.get("actual_absent"):
                    continue
                request = namespace_body()
                member = next(item for item in request["tools"][0]["tools"] if item["name"] == row["name"])
                parts = [part.replace("~1", "/").replace("~0", "~") for part in difference["pointer"].split("/")[1:]]
                schema = member["parameters"]
                for part in parts[:-1]:
                    schema = schema[part]
                del schema[parts[-1]]
                with self.subTest(tool=row["name"], pointer=difference["pointer"]):
                    with self.assertRaises(ValueError):
                        m.captured_tools(request, frozen_catalog())
                    audit = m.audit_original_request(request, frozen_catalog(), True)
                    self.assertFalse(audit["registered_mcp_parameters_exact"])
                    self.assertFalse(audit["inspection_qualified"])
                losses += 1
        self.assertEqual(losses, 25)

    def test_namespace_leaf_extensions_and_nonboolean_strict_flags_are_refused(self):
        for key, value in (("defer_loading", True), ("external_context", "hidden"),
                           ("strict", 1), ("strict", "true")):
            with self.subTest(key=key, value=value):
                request = namespace_body()
                request["tools"][0]["tools"][0][key] = value
                with self.assertRaises(ValueError):
                    m.captured_tools(request, frozen_catalog())

    def test_schema_boolean_and_integer_are_not_equal_even_inside_arrays(self):
        for namespace in (False, True):
            for expected, observed in (({"type": "integer", "minimum": 1}, {"type": "integer", "minimum": True}),
                                       ({"type": "object", "additionalProperties": False}, {"type": "object", "additionalProperties": 0}),
                                       ({"type": "integer", "enum": [1]}, {"type": "integer", "enum": [True]})):
                with self.subTest(namespace=namespace, expected=expected):
                    registered = frozen_catalog() if namespace else catalog()
                    request = namespace_body() if namespace else body()
                    members = request["tools"][0]["tools"] if namespace else request["tools"]
                    registered[0]["inputSchema"]["properties"]["typed"] = expected
                    members[0]["parameters"]["properties"]["typed"] = observed
                    with self.assertRaises(ValueError):
                        m.captured_tools(request, registered)

    def test_namespace_does_not_bypass_frozen_profile_or_count_refusals(self):
        for admitted in (False, None, 1, "true"):
            result = m.audit_original_request(namespace_body(), frozen_catalog(), admitted)
            self.assertFalse(result["inspection_qualified"])
            self.assertIn("public_count_request_contract_refused", result["blockers"])
            self.assertFalse(result["provider_admitted"])
        for field, value in (("reasoning", None), ("reasoning", {"effort": "medium"}),
                             ("model", "another-model")):
            request = namespace_body()
            request[field] = value
            result = m.audit_original_request(request, frozen_catalog(), True)
            self.assertFalse(result["inspection_qualified"])
            self.assertFalse(result["provider_admitted"])


if __name__ == "__main__":
    unittest.main()
