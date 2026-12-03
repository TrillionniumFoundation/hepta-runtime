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
        "parameters": copy.deepcopy(tool["inputSchema"])} for tool in catalog()]}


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


if __name__ == "__main__":
    unittest.main()
