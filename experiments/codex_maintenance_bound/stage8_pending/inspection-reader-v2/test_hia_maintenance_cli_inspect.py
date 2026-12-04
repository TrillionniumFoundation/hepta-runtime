#!/usr/bin/env python3
"""Actual namespace-reader controls; no provider, model or input-count requests."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).parent
spec = importlib.util.spec_from_file_location("stage8_inspection", ROOT / "hia_maintenance_cli_inspect.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def catalog():
    return json.loads((ROOT / "frozen-catalog.json").read_bytes())


def body():
    return {"model": "gpt-6.1-sol", "reasoning": {"effort": "high"},
        "tools": [{"type": "namespace", "name": "mcp__hia_maintenance",
            "description": "Tools in the mcp__hia_maintenance namespace.",
            "tools": [{"type": "function", "name": t["name"], "description": t["description"],
                "parameters": copy.deepcopy(t["inputSchema"]), "strict": False} for t in catalog()]}]}


class Stage8NamespaceControls(unittest.TestCase):
    def test_exact_native_namespace_is_read_without_mutation(self):
        request = body()
        before = m.encoded(request)
        result = m.audit_original_request(request, catalog(), True)
        self.assertTrue(result["inspection_qualified"])
        self.assertFalse(result["provider_admitted"])
        self.assertEqual(result["strict_catalog"]["wire_profile"], m.WIRE_PROFILE)
        self.assertEqual(result["strict_catalog"]["count"], 8)
        self.assertEqual(result["blockers"], [])
        self.assertFalse(result["original_request_mutated"])
        self.assertEqual(m.encoded(request), before)

    def test_flat_names_and_extra_hosted_or_builtin_tools_are_refused(self):
        for kind in ("flat", "hosted", "builtin"):
            request = body()
            if kind == "flat":
                request["tools"] = request["tools"][0]["tools"]
                for t in request["tools"]:
                    t["name"] = "mcp__hia_maintenance__" + t["name"]
            else:
                request["tools"].append({"type": "web_search"} if kind == "hosted"
                    else {"type": "function", "name": "exec_command", "parameters": {}})
            self.assertFalse(m.audit_original_request(request, catalog(), True)["inspection_qualified"])

    def test_missing_duplicate_foreign_or_malformed_members_are_refused(self):
        for kind in ("missing", "duplicate", "foreign", "not-object", "not-array"):
            request = body()
            members = request["tools"][0]["tools"]
            if kind == "missing":
                members.pop()
            elif kind == "duplicate":
                members[-1] = copy.deepcopy(members[0])
            elif kind == "foreign":
                members[-1]["name"] = "exec_command"
            elif kind == "not-object":
                members[-1] = None
            else:
                request["tools"][0]["tools"] = {}
            self.assertFalse(m.audit_original_request(request, catalog(), True)["inspection_qualified"])

    def test_namespace_metadata_and_unadvertised_function_fields_are_refused(self):
        for kind in ("namespace-description", "namespace-key", "deferred", "strict", "strict-integer",
                     "output-schema", "function-description"):
            request = body()
            namespace, function = request["tools"][0], request["tools"][0]["tools"][0]
            if kind == "namespace-description":
                namespace["description"] = "other instructions"
            elif kind == "namespace-key":
                namespace["extra"] = False
            elif kind == "deferred":
                function["defer_loading"] = False
            elif kind == "strict":
                function["strict"] = True
            elif kind == "strict-integer":
                function["strict"] = 0
            elif kind == "output-schema":
                function["output_schema"] = {}
            else:
                function["description"] = "changed"
            self.assertFalse(m.audit_original_request(request, catalog(), True)["inspection_qualified"])

    def test_every_frozen_bound_and_unspecified_object_is_retained(self):
        baseline = body()
        targets = []
        def walk(value, path):
            if isinstance(value, dict):
                for key, child in value.items():
                    if key in ("minLength", "maxLength", "minItems", "maxItems", "minimum", "maximum"):
                        targets.append(path + [key])
                    walk(child, path + [key])
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    walk(child, path + [index])
        walk(baseline, [])
        self.assertGreater(len(targets), 20)
        for path in targets:
            request = copy.deepcopy(baseline)
            node = request
            for key in path[:-1]:
                node = node[key]
            del node[path[-1]]
            self.assertFalse(m.audit_original_request(request, catalog(), True)["inspection_qualified"])
        request = body()
        tool = next(t for t in request["tools"][0]["tools"] if t["name"] == "maintenance_probe")
        tool["parameters"]["properties"]["input"]["properties"] = {}
        self.assertFalse(m.audit_original_request(request, catalog(), True)["inspection_qualified"])

    def test_json_numeric_types_cannot_masquerade_as_exact_schema(self):
        for replacement in (True, 1.0):
            request = body()
            request["tools"][0]["tools"][0]["parameters"]["properties"]["idempotency_key"]["minLength"] = replacement
            self.assertFalse(m.audit_original_request(request, catalog(), True)["inspection_qualified"])

    def test_catalog_cannot_choose_its_own_matching_postimage(self):
        changed = catalog()
        changed[0]["description"] = "matching but unfrozen"
        request = body()
        request["tools"][0]["tools"][0]["description"] = changed[0]["description"]
        with self.assertRaises(ValueError):
            m.captured_tools(request, changed)

    def test_count_or_high_effort_absence_remains_a_hold(self):
        for request, admitted in ((body(), False), ({**body(), "reasoning": None}, True),
                                   ({**body(), "model": "different"}, True)):
            self.assertFalse(m.audit_original_request(request, catalog(), admitted)["inspection_qualified"])

    def test_official_reasoning_override_does_not_claim_provider_support(self):
        argv = m.arguments("/python", "/mcp.py", "/cell/config.json", "a" * 64,
            "/neutral", "public", {"binary": "/native", "receipt": "/receipt", "source": "/source"})
        self.assertEqual(argv.count("model_supports_reasoning_summaries=true"), 1)
        self.assertEqual(argv.count('model_reasoning_effort="high"'), 1)
        self.assertEqual(argv[argv.index("--model") + 1], "gpt-6.1-sol")
        self.assertEqual(argv[argv.index("--sandbox") + 1], "read-only")
        self.assertEqual(argv[-1], "public")
        self.assertFalse(m.REASONING_REQUEST_OVERRIDE["provider_support_proven"])
        self.assertIn('approval_policy="never"', argv)
        for feature in m.FEATURES:
            self.assertIn("features." + feature + "=false", argv)
        for forbidden in ("--ignore-rules", "--full-auto", "--dangerously-bypass-approvals-and-sandbox"):
            self.assertNotIn(forbidden, argv)

    def test_persistent_state_and_original_timeouts_remain_cell_bound(self):
        argv = m.arguments("/python", "/mcp.py", "/cell/config.json", "a" * 64,
            "/neutral", "public", {"binary": "/native", "receipt": "/receipt", "source": "/source"})
        self.assertIn('sqlite_home="/cell/cli-state"', argv)
        self.assertIn('log_dir="/cell/cli-logs"', argv)
        self.assertIn("mcp_servers.hia_maintenance.startup_timeout_sec=30", argv)
        self.assertIn("mcp_servers.hia_maintenance.tool_timeout_sec=180", argv)
        self.assertFalse(any("CODEX_HOME" in x for x in argv))
        with tempfile.TemporaryDirectory() as d:
            paths = m.prepare_cli_state(Path(d) / "config.json")
            for path in paths.values():
                (path / "existing").write_text("retained")
            with self.assertRaises(FileExistsError):
                m.prepare_cli_state(Path(d) / "config.json")


if __name__ == "__main__":
    unittest.main(verbosity=2)
