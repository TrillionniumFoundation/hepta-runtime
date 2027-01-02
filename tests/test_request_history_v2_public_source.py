#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Pure data/source controls. No binary, network, SSH, Worker or native call."""
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "tests/request_history_v2_public_acceptance.py"
SPEC = importlib.util.spec_from_file_location("prepared_public_scope_gate", PATH)
G = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(G)


def row(index, at=100):
    return {"request_id": f"{index:064x}", "tool_name": "host_list", "state": "completed",
            "accepted_unix_ms": at, "elapsed_ms": index}


def result(value):
    return {"content": [{"type": "text", "text": json.dumps(value, ensure_ascii=False)}], "isError": False}


class PublicScopeSourceControls(unittest.TestCase):
    def test_closed_rpc_domain_refuses_remote_and_unreviewed_protocols(self):
        for name in ["host_health", "process_start", "search_start", "request_result", "ssh", "hia_compile"]:
            with self.subTest(name=name), self.assertRaises(AssertionError):
                G.guard_rpc("tools/call", {"name": name, "arguments": {}})
        for method in ["ping", "resources/read", "notifications/cancelled"]:
            with self.subTest(method=method), self.assertRaises(AssertionError):
                G.guard_rpc(method, {})
        for name in G.ALLOWED_TOOLS:
            G.guard_rpc("tools/call", {"name": name, "arguments": {}, "_meta": {"owner": "f" * 64}})

    def test_rpc_shape_rejects_implicit_or_injected_dispatch(self):
        for value in [{"name": "host_list"}, {"name": "host_list", "arguments": []},
                      {"name": "host_list", "arguments": {}, "url": "http://elsewhere/"}]:
            with self.subTest(value=value), self.assertRaises(AssertionError):
                G.guard_rpc("tools/call", value)
        with self.assertRaises(AssertionError):
            G.guard_rpc("tools/list", [])

    def test_only_generated_loopback_url_is_admitted(self):
        G.check_loopback_url("http://127.0.0.1:12345/mcp")
        for url in ["https://127.0.0.1:12345/mcp", "http://localhost:12345/mcp", "http://10.0.0.1:12345/mcp",
                    "http://127.0.0.1/mcp", "http://user@127.0.0.1:12345/mcp", "http://127.0.0.1:12345/mcp?q=1",
                    "http://127.0.0.1:12345/mcp#x", "http://127.0.0.1:12345/other"]:
            with self.subTest(url=url), self.assertRaises(AssertionError):
                G.check_loopback_url(url)

    def test_complete_http_and_stdio_scope_fields_match_original_projection(self):
        for authenticated, kind in [(True, "authenticated_private_operator_credential"), (False, "native_mcp_session_only")]:
            value = G.expected_page([row(1)], authenticated)
            self.assertEqual(value["ownership_scope"], kind)
            self.assertEqual(value["session_scope"], kind)
            self.assertIs(value["cross_session_resume"], authenticated)
            self.assertIs(value["credential_metadata_resume"], authenticated)
            self.assertIs(value["authenticated_chatgpt_caller_isolation"], False)
            self.assertEqual(value["retention"], {"global": 512, "per_owner": 128})
            self.assertEqual(set(value), {"requests", "next_after_id", "retention", "status_semantics", "session_scope",
                                         "cross_session_resume", "history_is_live", "automatic_operation_retry", "ownership_scope",
                                         "authenticated_chatgpt_caller_isolation", "credential_metadata_resume"})
            self.assertEqual(G.check_page(result(value), value), value)

    def test_reference_sort_and_last_page_follow_full_timestamp_and_id(self):
        rows = [row(3, 101), row(2, 100), row(1, 100)]
        first = G.expected_page(rows, True, limit=1)
        second = G.expected_page(rows, True, first["next_after_id"], 1)
        last = G.expected_page(rows, True, second["next_after_id"], 1)
        self.assertEqual([page["requests"][0]["request_id"] for page in [first, second, last]], [row(n)["request_id"] for n in [1, 2, 3]])
        self.assertIsNone(last["next_after_id"])
        empty = G.expected_page(rows, True, row(3)["request_id"], 32)
        self.assertEqual(empty["requests"], [])
        self.assertIsNone(empty["next_after_id"])
        with self.assertRaises(StopIteration):
            G.expected_page(rows, True, "f" * 64)

    def test_type_preserving_full_json_comparison_refuses_extra_or_changed_fields(self):
        expected = G.expected_page([row(1)], True)
        for change in [{"credential_metadata_resume": 1}, {"authenticated_chatgpt_caller_isolation": 0},
                       {"cross_session_resume": False}, {"owner": "a" * 64}, {"automatic_operation_retry": True}]:
            altered = copy.deepcopy(expected)
            altered.update(change)
            with self.subTest(change=change), self.assertRaises(AssertionError):
                G.check_page(result(altered), expected)
        changed = copy.deepcopy(expected)
        changed["requests"][0]["elapsed_ms"] = 2
        with self.assertRaises(AssertionError):
            G.check_page(result(changed), expected)

    def test_reference_keeps_u128_and_u64_domains_without_bool_alias(self):
        value = row(1, 2**128 - 1)
        value["elapsed_ms"] = 2**64 - 1
        G.expected_page([value], True)
        for field, bad in [("accepted_unix_ms", True), ("accepted_unix_ms", 2**128),
                           ("elapsed_ms", False), ("elapsed_ms", 2**64)]:
            changed = copy.deepcopy(value)
            changed[field] = bad
            with self.subTest(field=field, bad=bad), self.assertRaises(AssertionError):
                G.expected_page([changed], True)
        for bad in [0, 33, True]:
            with self.assertRaises(AssertionError):
                G.expected_page([], True, limit=bad)

    def test_mcp_reply_requires_complete_text_and_original_wire_bound(self):
        for reply in [{"isError": True, "content": []}, {"isError": 1, "content": [{"type": "text", "text": "{}"}]},
                      {"isError": None, "content": [{"type": "text", "text": "{}"}]}, {"content": []},
                      {"content": [{"type": "image", "text": "{}"}]},
                      {"content": [{"type": "text", "text": "{}"}] * 2},
                      {"content": [{"type": "text", "text": json.dumps({"x": "z" * 65536})}]}]:
            with self.subTest(reply_kind=list(reply)), self.assertRaises(AssertionError):
                G.decode_success(reply)
        with self.assertRaises(AssertionError):
            G.decode('{"scope":false,"scope":true}')

    def test_private_fixture_has_no_executable_or_writable_host(self):
        config = G.fixture_config(Path("/private/state"), Path("/private/workspace"))
        self.assertEqual(set(config["hosts"]), {"fixture"})
        host = config["hosts"]["fixture"]
        self.assertEqual(host["ssh_target"], "never-connect.invalid")
        self.assertEqual(host["remote_state_dir"], "/never-launch")
        self.assertIs(host["allow_execute"], False)
        self.assertIs(host["allow_write"], False)
        self.assertIs(host["allow_pty"], False)
        self.assertNotIn("hia", config)

    def test_unknown_build_binding_refuses_before_any_binary_read_or_launch(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "binding.json"
            path.write_text("{}\n")
            with self.assertRaisesRegex(AssertionError, "unreviewed build binding"):
                G.verify_build_binding(Path(name) / "missing-source", Path(name) / "missing-binary", path, "0" * 64)

    def test_entry_has_only_two_fixed_binary_launch_sites_and_no_broad_main_import(self):
        tree = ast.parse(PATH.read_text())
        launches = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and isinstance(n.func.value, ast.Name) and n.func.value.id == "subprocess"]
        self.assertEqual([n.func.attr for n in launches], ["Popen"])
        self.assertEqual(ast.unparse(launches[0].args[0]), "argv")
        recorded = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
                    and n.func.id == "launch_recorded"]
        self.assertEqual(len(recorded), 2)
        self.assertEqual({ast.literal_eval(n.args[0]) for n in recorded}, {"http", "stdio"})
        for call in recorded:
            self.assertIsInstance(call.args[1], ast.List)
            self.assertEqual(ast.unparse(call.args[1].elts[0]), "str(binary)")
            self.assertEqual(ast.literal_eval(call.args[1].elts[1]), "mcp")
        self.assertFalse(any(isinstance(n, (ast.Import, ast.ImportFrom)) and "dc_functional" in ast.unparse(n) for n in ast.walk(tree)))
        self.assertFalse(any(isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in {"eval", "exec"} for n in ast.walk(tree)))
        self.assertIn("Client = load_client(source, transcript)", PATH.read_text())

    def test_original_owner_and_new_budget_are_explicit_and_unchanged(self):
        owner = (ROOT / "tests/fixtures/request_history_v2_public_owner.py").read_bytes()
        self.assertEqual(len(owner), 8296)
        self.assertEqual(hashlib.sha256(owner).hexdigest(), "a52e44f79911b7e3f0f855e5224c689857e6e24fe4ebdda2163db1b94471a5ce")
        text = (ROOT / "scripts/run_request_history_v2_public_gate.py").read_text()
        self.assertIn("PUBLIC_WALL_SECONDS = 180", text)
        self.assertIn('"new_budget_is_not_original_v9_qualification": True', text)
        self.assertIn("owner.CLEANUP_SECONDS != 3", text)
        tree = ast.parse(text)
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                 and isinstance(n.func.value, ast.Name) and n.func.value.id == "owner" and n.func.attr == "run"]
        self.assertEqual(len(calls), 1)

    def test_launch_exception_retains_requested_attempt_before_popen_and_success_adds_pid(self):
        report = {"launch_attempts": [], "native_execution_requested": False}
        children, snapshots = [], []
        def persist():
            snapshots.append(copy.deepcopy(report))
        def refused(*args, **kwargs):
            self.assertEqual(len(snapshots), 1)
            attempt = snapshots[0]["launch_attempts"][0]
            self.assertEqual(attempt["state"], "requested")
            self.assertIsNone(attempt["pid"])
            self.assertIs(snapshots[0]["native_execution_requested"], True)
            raise OSError("synthetic exec admission failure")
        with mock.patch.object(G.subprocess, "Popen", side_effect=refused), self.assertRaises(OSError):
            G.launch_recorded("http", ["never-executed", "mcp"], report, children, persist)
        self.assertEqual(children, [])
        self.assertEqual(report["launch_attempts"][0]["state"], "launch_exception")
        self.assertEqual(report["launch_attempts"][0]["error"]["type"], "OSError")
        self.assertIsNone(report["launch_attempts"][0]["pid"])
        self.assertEqual(len(snapshots), 2)
        fake = mock.Mock(pid=12345)
        with mock.patch.object(G.subprocess, "Popen", return_value=fake):
            self.assertIs(G.launch_recorded("stdio", ["never-executed", "mcp"], report, children, persist), fake)
        self.assertEqual(children, [fake])
        self.assertEqual(report["launch_attempts"][1]["state"], "started")
        self.assertEqual(report["launch_attempts"][1]["pid"], 12345)
        self.assertEqual(snapshots[-2]["launch_attempts"][1]["state"], "requested")

    def test_non_utf8_original_bytes_are_retained_and_export_contains_only_sanitized_views(self):
        wrapper_path = ROOT / "scripts/run_request_history_v2_public_gate.py"
        spec = importlib.util.spec_from_file_location("prepared_public_export", wrapper_path)
        wrapper = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(wrapper)
        with tempfile.TemporaryDirectory() as name:
            out = Path(name)
            fixture = out / "public-fixture"
            original_dir = fixture / "private-originals"
            original_dir.mkdir(mode=0o700, parents=True)
            sanitized = fixture / "sanitized-logs"
            sanitized.mkdir(mode=0o700)
            secret = "generated-fixture-secret"
            raw = b"\xff\x00before:" + secret.encode() + b":after\x80\xfe\n"
            original = original_dir / "native-0.log"
            original.write_bytes(raw)
            original.chmod(0o600)
            record = G.retained_log_view(original, sanitized, [secret])
            self.assertEqual(original.read_bytes(), raw)
            self.assertEqual(record["original_pin"], G.pin(raw))
            self.assertIs(record["original_complete_bytes_retained"], True)
            expected = raw.replace(secret.encode(), b"[private-fixture-value]")
            self.assertEqual((sanitized / original.name).read_bytes(), expected)
            self.assertEqual(record["retained_pin"], G.pin(expected))
            unchanged = original_dir / "stdio-1.log"
            unchanged.write_bytes(b"\xff\x00unchanged\x80\n")
            unchanged.chmod(0o600)
            same = G.retained_log_view(unchanged, sanitized, [secret])
            self.assertIs(same["redacted"], False)
            self.assertEqual((sanitized / unchanged.name).read_bytes(), unchanged.read_bytes())
            result_value = {"logs": [record, same], "passed": False}
            (fixture / "RESULT.json").write_text(json.dumps(result_value))
            terminal = {"owner": {"stdout": G.pin(secret.encode()), "stderr": G.pin(raw)}}
            (out / "TERMINAL.json").write_text(json.dumps(terminal))
            (out / "original-public-local-scope.stdout").write_bytes(secret.encode())
            (out / "original-public-local-scope.stderr").write_bytes(raw)
            archive = wrapper.make_public_export(out, terminal, result_value)
            with zipfile.ZipFile(archive) as saved:
                self.assertFalse(any("private-originals" in value or value.endswith((".stdout", ".stderr")) for value in saved.namelist()))
                self.assertEqual(saved.read("public-fixture/sanitized-logs/native-0.log"), expected)
                self.assertEqual(saved.read("public-fixture/sanitized-logs/stdio-1.log"), unchanged.read_bytes())
                self.assertTrue(all(secret.encode() not in saved.read(member) for member in saved.namelist()))
                pins = json.loads(saved.read("RESTRICTED_ORIGINAL_PINS.json"))
                self.assertEqual(pins["owner_streams"]["stderr"], G.pin(raw))
            self.assertEqual(original.read_bytes(), raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
