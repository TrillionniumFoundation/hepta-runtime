#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""CLI controls and opt-in integration with the actual paired Hepta domain."""
import argparse
from hashlib import sha256
from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_agent_plan as plan
from benchmark_hia_agent_plan import image_from_calls


class PlanControls(unittest.TestCase):
    def test_ambiguous_inputs_fail_before_worker_access(self):
        args = ["--hepta-root", ".", "--output", "unused", "--campaign-id", "invalid"]
        for extra in (["--example"], ["--local-domain", "--source", "p"],
                      ["--local-domain", "--source", "p", "--workload", "w", "--evaluate"],
                      ["--local-domain", "--example", "--plan", "p"],
                      ["--runtime", "x", "--example"],
                      ["--local-domain", "--example", "--metric", "latency_ns"],
                      ["--local-domain", "--runtime-config", "x", "--example"]):
            with self.subTest(extra=extra), patch.object(plan, "check_pair") as check:
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                    plan.main(args + extra)
                check.assert_not_called()

    def test_plan_input_requires_unambiguous_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "plan.json"
            for text in ('{"schema":"x","schema":"y"}', '{"size":NaN}', '[]'):
                path.write_text(text)
                with self.subTest(text=text), self.assertRaises(ValueError):
                    plan.read_json(path)

    def test_benchmark_reads_only_one_complete_matching_image(self):
        ref = {"sha256": sha256(b"abc").hexdigest()}
        reply = {"artifact": ref, "content": "YWJj", "encoding": "base64", "next_cursor": None}
        call = {"phase": "response", "tool": "hia_read", "arguments": {"artifact": ref},
                "response": {"result": reply}}
        self.assertEqual(image_from_calls([call], ref), b"abc")
        for calls in ([], [call, call]):
            with self.assertRaises(ValueError):
                image_from_calls(calls, ref)
        for mutation in ({"next_cursor": "p"}, {"content": "YWJk"}, {"encoding": "utf8"}, {"artifact": {}}):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                image_from_calls([{**call, "response": {"result": {**reply, **mutation}}}], ref)

    def test_wrong_core_or_version_cannot_request_proof_or_build(self):
        for value in (plan.example_plan("b" * 64), {**plan.example_plan("a" * 64), "schema": "v4"}):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "inspected Core"):
                plan.compare(None, {"sha256": "a" * 64}, value, evaluate=False, cases=1,
                             metric="artifact_bytes", manifest=None)


def domain_controls(root):
    class DomainControls(unittest.TestCase):
        def setUp(self):
            tmp = tempfile.TemporaryDirectory(prefix="agent-plan-test-")
            self.addCleanup(tmp.cleanup)
            self.root = Path(tmp.name)

        def invoke(self, name, *options, refuse=None):
            path = self.root / name
            process = subprocess.run([sys.executable, "-I", "-B", plan.__file__,
                "--hepta-root", str(root), "--local-domain", "--campaign-id", name,
                "--output", str(path), *options], capture_output=True, text=True, timeout=120)
            journal = [json.loads(row) for row in (path / "calls.jsonl").read_bytes().splitlines()]
            self.assertEqual([row["phase"] for row in journal], ["intent", "response"] * (len(journal) // 2))
            calls = [row["tool"] for row in journal[::2]]
            self.assertFalse({"hia_adopt", "hia_rollback", "hia_slot_status"}.intersection(calls))
            if refuse:
                self.assertNotEqual(process.returncode, 0)
                self.assertIn(refuse, process.stderr)
                self.assertFalse((path / "report.json").exists())
                self.assertNotIn("hia_emit", calls)
                return
            self.assertEqual(process.returncode, 0, process.stderr)
            result = json.loads((path / "report.json").read_bytes())
            self.assertEqual(result["mode"], "temporary_local_domain")
            self.assertIs(result["source_check"]["native_or_mcp_qualified"], False)
            self.assertIs(result["adopted"], False)
            self.assertIs(result["global_safety_proved"], False)
            self.assertIs(result["net_optimization_benefit_proved"], False)
            return result, calls

        def test_user_source_inspect_plan_and_stale_rejection(self):
            source = self.root / "task.hepta"
            source.write_text("hia-asm.v2 hepta.hia.program.v8 custom\n"
                              "fn transform(x:u8) -> (u8) effects() entry(entry)\n"
                              "block entry(*)\n  increment:u8 = const 9\n"
                              "  answer:u8 = int.add.wrap(x,increment)\n  ret(answer)\nend\n")
            workload = self.root / "cases.json"
            workload.write_text(json.dumps({"schema": "hepta.hia.agent.workload.v1",
                "cases": [{"function": "transform", "arguments": [250],
                           "expected": {"status": "returned", "values": [3]}}],
                "warmup_iterations": 0, "repetitions": 1}))
            options = ["--source", source, "--workload", workload]
            inspect, calls = self.invoke("inspect", *options)
            self.assertNotIn("hia_emit", calls)
            self.assertNotIn("comparison", inspect)
            path = self.root / "plan.json"
            requested = plan.example_plan(inspect["core"]["program_sha256"])
            path.write_text(json.dumps(requested))
            result, calls = self.invoke("objects", *options, "--plan", path)
            comparison = result["comparison"]
            self.assertEqual(comparison["plan"], requested)
            self.assertEqual(calls.count("hia_emit"), 2)
            self.assertEqual(calls.count("hia_verify"), 4)
            self.assertNotIn("hia_evaluate", calls)
            self.assertIsNone(comparison["evaluation"])
            self.assertLess(comparison["planned"]["object_bytes"], comparison["canonical"]["object_bytes"])
            source.write_text(source.read_text().replace("const 9", "const 8"))
            self.invoke("stale", *options, "--plan", path, refuse="inspected Core")

        def test_explicit_example_executes_256_cases_and_preserves_actual_metric(self):
            result, calls = self.invoke("evaluate", "--example", "--evaluate")
            self.assertEqual(calls.count("hia_evaluate"), 1)
            self.assertEqual(result["cases"], 256)
            comparison = result["comparison"]
            self.assertLess(comparison["planned"]["frame_bytes"]["transform"],
                            comparison["canonical"]["frame_bytes"]["transform"])
            before = comparison["canonical"]["artifact_bytes"]
            after = comparison["planned"]["artifact_bytes"]
            expected = "improved" if after < before else "unchanged" if after == before else "regressed"
            self.assertEqual(comparison["evaluation"]["outcome"], expected)

        def test_latency_scope_and_unmeasured_costs_survive_local_store_cleanup(self):
            result, _ = self.invoke("latency", "--example", "--evaluate", "--metric", "latency_ns")
            self.assertEqual(result["objective"]["metric"], "latency_ns")
            measurement = result["comparison"]["measurement"]
            self.assertEqual(measurement["metric"], "latency_ns")
            self.assertGreater(int(measurement["baseline_value"]), 0)
            self.assertGreater(int(measurement["candidate_value"]), 0)
            costs = result["comparison"]["cost_summary"]
            self.assertIs(costs["external_costs_complete"], False)
            self.assertIsNone(costs["external_costs"]["model_tokens"])
            self.assertIs(costs["net_optimization_benefit_proved"], False)

    return DomainControls



def discovery_controls(root, runtime):
    """No SSH or job dispatch. Exercise the compiled router and real JSON-RPC."""
    class DiscoveryControls(unittest.TestCase):
        def test_stdio_lists_exact_family_only_for_configured_profile(self):
            pair = plan.check_pair(root, observe_default_worker=True)
            sys.path.insert(0, str(root / "tools"))
            self.addCleanup(sys.path.pop, 0)
            from hia_agent_native_transport import MCPStdio
            for enabled in (False, True):
                with self.subTest(enabled=enabled), tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp)
                    host = {"ssh_target": "unused.invalid", "platform": "linux",
                            "remote_state_dir": str(base / "jobs"),
                            "allow_execute": True, "allow_write": True,
                            "allowed_read_path_prefixes": [str(base), str(root),
                                                           str(Path(sys.executable).parent)],
                            "allowed_write_path_prefixes": [str(base)]}
                    config = {"state_dir": str(base / "controller"), "hosts": {"worker": host}}
                    if enabled:
                        config["hia_worker"] = {"host": "worker", "python_executable": sys.executable,
                            "working_directory": str(root), "state_root": str(base / "worker"),
                            "artifact_roots": [], "timeout_seconds": 120, "memory_max_bytes": 1 << 30,
                            **pair["default_worker_installation"]}
                    path = base / "runtime.json"
                    path.write_text(json.dumps(config))
                    path.chmod(0o600)
                    with MCPStdio([str(runtime), "mcp", "--runtime-config", str(path)]) as transport:
                        listing = transport.list_tools()
                        if enabled:
                            self.assertEqual(len(plan.verify_native(listing)), pair["tool_count"])
                        else:
                            self.assertFalse(any(tool["name"].startswith("hia_") for tool in listing))
                        response = transport.rpc("tools/call", {"name": "effective_config", "arguments": {}})
                        self.assertFalse(response.get("isError"))
                        observed = response.get("structuredContent") or json.loads(response["content"][0]["text"])
                        if enabled:
                            self.assertEqual(observed["hia_worker"]["registered_contract"], "default")
                            self.assertIs(observed["hia_worker"]["worker_probe_performed"], False)
                            self.assertIs(observed["hia_worker"]["installed_identity_verified"], False)
                        else:
                            self.assertNotIn("hia_worker", observed)

    return DiscoveryControls


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--hepta-root", type=Path)
    parser.add_argument("--runtime", type=Path)
    args, extra = parser.parse_known_args()
    if args.runtime and not args.hepta_root:
        parser.error("--runtime needs --hepta-root")
    if args.hepta_root:
        DomainControls = domain_controls(args.hepta_root.resolve(strict=True))
    if args.runtime:
        DiscoveryControls = discovery_controls(args.hepta_root.resolve(strict=True), args.runtime.resolve(strict=True))
    unittest.main(argv=[sys.argv[0], *extra])
