#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""CLI controls and opt-in integration with the actual paired Hepta domain."""
import argparse
from copy import deepcopy
from hashlib import sha256
from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_agent_plan as plan
from benchmark_hia_agent_plan import image_from_calls


class PlanControls(unittest.TestCase):
    def test_ambiguous_inputs_fail_before_worker_access(self):
        args = ["--hepta-root", ".", "--output", "unused", "--campaign-id", "invalid"]
        custom = ["--local-domain", "--source", "p", "--workload", "w"]
        bridge = ["--plan-text", "text", "--plan-preview", "checked"]
        for extra in (["--example"], ["--local-domain", "--source", "p"],
                      custom + ["--capacity-v97"],
                      custom + ["--capacity-v97-m3", "--plan-preview", "checked"],
                      custom + ["--capacity-v97-m3", "--plan-text", "text"],
                      custom + bridge,
                      custom + bridge + ["--capacity-v97-m3", "--evaluate"],
                      custom + bridge + ["--capacity-v97-m3", "--plan", "json"],
                      bridge + ["--capacity-v97-m3", "--local-domain", "--example"],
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

    def test_preview_requires_exact_worker_object_and_plan(self):
        choice = plan.example_plan("a" * 64)
        preview = plan.Preview(choice, b"obj", "d" * 64, {"machine_plan_sha256": "b" * 64})
        receipt = {"foreign_buffer_exports": [], "native_build": {"machine_plan_sha256": "b" * 64}}
        plan.match_preview(preview, receipt, b"obj")
        for wrong, raw in ((receipt, b"obj!"), (dict(receipt, foreign_buffer_exports=[["x", 1]]), b"obj"),
                           (dict(receipt, native_build={"machine_plan_sha256": "c" * 64}), b"obj")):
            with self.assertRaisesRegex(ValueError, "differs from preview"):
                plan.match_preview(preview, wrong, raw)
        for evaluate, request in ((True, choice), (False, dict(choice, function_alignment=16))):
            with self.assertRaisesRegex(ValueError, "exact object plan"):
                plan.compare(None, {"sha256": "a" * 64}, request, evaluate=evaluate, cases=1,
                             metric="artifact_bytes", manifest=None, preview=preview)

    def test_development_source_is_explicit_without_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkout = Path(tmp) / "checkout"
            checkout.mkdir()
            out = Path(tmp) / "out"
            args = ["--hepta-root", str(checkout), "--local-domain", "--example",
                    "--campaign-id", "pinned", "--output", str(out)]
            for enabled in (False, True):
                with self.subTest(enabled=enabled), patch.object(
                        plan, "check_pair", side_effect=ValueError("refused")) as check:
                    with self.assertRaisesRegex(ValueError, "refused"):
                        plan.main(args + (["--capacity-v97-m3"] if enabled else []))
                    check.assert_called_once_with(checkout.resolve(), observe_default_worker=True,
                                                  capacity_v97_m3=enabled)
                    self.assertFalse(out.exists())

    def test_wrong_worker_fails_before_plan_or_context(self):
        pair = plan.selected_pair(plan.ROOT, False, capacity_v97_m3=True)
        for previous in (plan.selected_pair(plan.ROOT, False), plan.selected_pair(plan.ROOT, True)):
            client = Mock()
            current = SimpleNamespace(client=client, catalog_sha256=pair["catalog_sha256"],
                manifest={"installation": previous["default_worker_installation"]})
            with self.assertRaisesRegex(ValueError, "default direct worker"):
                plan.run(current, pair, "", {}, None, example=True, evaluate=False,
                         metric="artifact_bytes", m3_root=plan.ROOT)
            client.result.assert_not_called()

    def test_development_manifest_checks_live_capabilities_and_distinct_document_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            path = root / "docs/HIA_LANGUAGE_REGISTRY.json"
            raw = b'{\n  "registry_sha256": "r"\n}\n'
            path.write_bytes(raw)
            pair = plan.selected_pair(plan.ROOT, False, capacity_v97_m3=True)
            pair["language_registry_sha256"] = sha256(raw).hexdigest()
            observed = dict(pair, default_worker_observed=True)
            resources = {"language_registry": {"sha256": sha256(b'{"registry_sha256":"r"}').hexdigest()},
                         "self_hosting_core_support": {"sha256": pair["selfhost_support_sha256"]},
                         "tool_catalog": {"sha256": pair["catalog_sha256"]}}
            backend = {"id": "direct", "sha256": "a"*64}
            target = "x86_64-unknown-linux-gnu"
            manifest = {"resources": resources, "catalog_sha256": pair["catalog_sha256"],
                        "installation": pair["default_worker_installation"],
                        "profiles": {"backend": backend, "plan": {"id": "plan", "sha256": "e"*64}},
                        "profile_manifests": {"plan": {"id": "profile", "sha256": "e"*64}},
                        "selected_capabilities": {
                            "compiler": {"backend": "hia-direct", "producer": None},
                            "registry_sha256": "r", "frontend": {"source_formats": ["hia-asm.v2"]},
                            "backend": {"profile": backend, "target": target, "machine_plan_target": target,
                                        "machine_plan_schemas": [plan.V5], "output_kinds": ["object"]}}}
            session = SimpleNamespace(client=Mock(), manifest=manifest, backend=backend,
                                      catalog_sha256=pair["catalog_sha256"], discovery={"manifest": {}})
            with patch.object(plan, "selected_pair", return_value=pair):
                result = plan.m3_source_context(session, observed, root, evaluate=False)
                self.assertFalse(result["module_producer_selected"])
                self.assertNotEqual(result["language_registry_file_sha256"],
                                    result["resources"]["language_registry"])
                with self.assertRaisesRegex(ValueError, "direct Worker"):
                    plan.m3_source_context(session, observed, root, evaluate=True)
                for field, wrong in (
                        ("resources.self_hosting_core_support.sha256", "0"*64),
                        ("resources.language_registry.sha256", pair["language_registry_sha256"]),
                        ("resources.tool_catalog.sha256", "0"*64),
                        ("selected_capabilities.registry_sha256", "old"),
                        ("selected_capabilities.frontend.source_formats", ["hia-asm.v1"]),
                        ("selected_capabilities.compiler.backend", "hia-selfhost"),
                        ("selected_capabilities.compiler.producer", {"profile": "module"}),
                        ("selected_capabilities.backend.machine_plan_target", "other"),
                        ("selected_capabilities.backend.machine_plan_schemas", []),
                        ("selected_capabilities.backend.machine_plan_schemas", plan.V5),
                        ("selected_capabilities.backend.output_kinds", "object"),
                        ("selected_capabilities.backend.profile", {})):
                    session.manifest = deepcopy(manifest)
                    cursor = session.manifest
                    parts = field.split(".")
                    for key in parts[:-1]:
                        cursor = cursor[key]
                    cursor[parts[-1]] = wrong
                    with self.subTest(field=field), self.assertRaisesRegex(ValueError, "capacity-v97-m3"):
                        plan.run(session, observed, "", {}, None, example=True, evaluate=False,
                                 metric="artifact_bytes", m3_root=root)
                    session.client.result.assert_not_called()
                session.manifest = manifest
                session.prefix = "hia-qualification/scope/requests"
                session.client.result.return_value = {"resources": [{"id": "crossed", "sha256": "e"*64}]}
                with self.assertRaisesRegex(ValueError, "plan reference"):
                    plan.run(session, observed, "", {}, None, example=True, evaluate=False,
                             metric="artifact_bytes", m3_root=root)
                session.client.result.assert_called_once_with("hia_describe", {
                    "section": "plans", "observation_key": session.prefix + "/plans"})
                path.write_bytes(raw + b" ")
                with self.assertRaisesRegex(ValueError, "source registry changed"):
                    plan.m3_source_context(session, observed, root, evaluate=False)


def domain_controls(root, capacity_v97_m3=False):
    class DomainControls(unittest.TestCase):
        def setUp(self):
            tmp = tempfile.TemporaryDirectory(prefix="agent-plan-test-")
            self.addCleanup(tmp.cleanup)
            self.root = Path(tmp.name)

        def invoke(self, name, *options, refuse=None, before_session=False):
            path = self.root / name
            process = subprocess.run([sys.executable, "-I", "-B", plan.__file__,
                "--hepta-root", str(root), "--local-domain", "--campaign-id", name,
                "--output", str(path), *(["--capacity-v97-m3"] if capacity_v97_m3 else []),
                *options], capture_output=True, text=True, timeout=120)
            if before_session:
                self.assertNotEqual(process.returncode, 0)
                self.assertIn(refuse, process.stderr)
                self.assertFalse(path.exists())
                return
            self.assertTrue((path / "calls.jsonl").is_file(), process.stderr)
            journal = [json.loads(row) for row in (path / "calls.jsonl").read_bytes().splitlines()]
            self.assertEqual([row["phase"] for row in journal], ["intent", "response"] * (len(journal) // 2))
            calls = [row["tool"] for row in journal[::2]]
            self.assertFalse({"hia_adopt", "hia_rollback", "hia_slot_status"}.intersection(calls))
            # Changing source selection must not generate fresh identities for
            # calls that could already have original owners.
            descriptions = [row["arguments"] for row in journal[::2] if row["tool"] == "hia_describe"]
            prefix = "hia-qualification/" + name + "/requests"
            self.assertEqual(descriptions, [{"section": "manifest"},
                {"section": "plans", "observation_key": prefix + "/plans"}])
            keys = [row["arguments"]["request_key"] for row in journal[::2]
                    if "request_key" in row["arguments"]]
            self.assertEqual(keys, [f"{prefix}/{i}/call" for i in range(1, len(keys)+1)])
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
            expected = plan.selected_pair(plan.ROOT, False, capacity_v97_m3=capacity_v97_m3)
            self.assertEqual(result["source_check"]["hepta_source_sha"], expected["hepta_source_sha"])
            if capacity_v97_m3:
                context = result["source_context"]
                self.assertEqual(context["source_pair"], "capacity-v97-m3")
                self.assertEqual(context["compiler_backend"], "hia-direct")
                self.assertEqual(context["resources"]["self_hosting_core_support"],
                                 expected["selfhost_support_sha256"])
                self.assertEqual(context["language_registry_file_sha256"], expected["language_registry_sha256"])
                self.assertIs(context["module_producer_selected"], False)
            else:
                self.assertNotIn("source_context", result)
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

        @unittest.skipUnless(capacity_v97_m3, "requires the explicit v97 M3 source pair")
        def test_checked_preview_to_direct_objects(self):
            # Real read-only preview stdio followed by a separate local-domain
            # comparison. The preflight never trusts this client or its files.
            here = plan.ROOT / "experiments/hia_plan_mcp"
            source, sidecar = here / "branches.hepta", here / "branches.hiamachine"
            arguments = {"source": source.read_text(), "sidecar": sidecar.read_text(),
                         "core_path": "/functions/1/blocks/2/ops/1"}
            requests = [
                {"id": 0, "method": "initialize", "params": {"protocolVersion": "2025-11-25",
                 "clientInfo": {"name": "plan-comparison", "version": "1"}, "capabilities": {}}},
                {"method": "notifications/initialized", "params": {}},
                {"id": 1, "method": "tools/call",
                 "params": {"name": "hia_v5_check", "arguments": arguments}}]
            raw = "".join(json.dumps(dict(req, jsonrpc="2.0")) + "\n" for req in requests)
            process = subprocess.run([sys.executable, "-I", "-S", "-B", here / "preview.py",
                "--checkout", root], input=raw, capture_output=True, text=True, timeout=150)
            self.assertEqual(process.returncode, 0, process.stderr)
            init, checked = [json.loads(row) for row in process.stdout.splitlines()]
            self.assertEqual(init["result"]["serverInfo"]["name"], "hia-v5-plan-review")
            self.assertEqual(checked["id"], 1)
            self.assertIs(checked["result"]["isError"], False, checked)
            reply = checked["result"]["structuredContent"]
            self.assertEqual(reply, json.loads(checked["result"]["content"][0]["text"]))
            self.assertEqual(reply["result"]["machine_text_bytes"], 528)
            preview, workload = self.root / "preview.json", self.root / "cases.json"
            preview.write_text(json.dumps(reply))
            workload.write_text(json.dumps({"schema": "hepta.hia.agent.workload.v1",
                "cases": [{"function": "choose", "arguments": [5, flag],
                           "expected": {"status": "returned", "values": [answer]}}
                          for flag, answer in ((True, 6), (False, 12))],
                "warmup_iterations": 0, "repetitions": 1}))
            options = ["--source", source, "--workload", workload, "--plan-text", sidecar,
                       "--plan-preview", preview]
            report, calls = self.invoke("bridge", *options)
            self.assertEqual(calls.count("hia_verify"), 4)
            self.assertEqual(calls.count("hia_emit"), 2)
            self.assertNotIn("hia_evaluate", calls)
            self.assertEqual(report["plan_text"]["result"], reply["result"])
            self.assertEqual(report["plan_text"]["preview_sha256"], sha256(preview.read_bytes()).hexdigest())
            self.assertIs(report["plan_text"]["worker_object_bytes_equal"], True)
            self.assertEqual(report["comparison"]["planned"]["object_sha256"], reply["result"]["object_sha256"])
            self.assertEqual(report["comparison"]["plan"]["function_order"], ["choose", "helper"])
            for i, (changed, diagnostic) in enumerate((
                    (dict(reply, hepta="0" * 40), "non-executing"),
                    (dict(reply, deployment_authority=0), "non-executing"),
                    (dict(reply, result=dict(reply["result"], sidecar_sha256="0" * 64)), "stale or non-scalar"),
                    (dict(reply, result=dict(reply["result"], borrowed_exports=[["x", 1]])), "stale or non-scalar"),
                    (dict(reply, result=dict(reply["result"], object_sha256="0" * 64)), "differs from replay"),
                    (dict(reply, result=dict(reply["result"], backend_refinement_proved=0)), "differs from replay"),
                    (dict(reply, result=dict(reply["result"], node=dict(reply["result"]["node"],
                                                                       locations=[]))), "differs from replay"))):
                with self.subTest(i=i):
                    preview.write_text(json.dumps(changed))
                    self.invoke("refuse" + str(i), *options, before_session=True, refuse=diagnostic)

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



def discovery_controls(root, runtime, capacity_v97_m3=False):
    """No SSH or job dispatch. Exercise the compiled router and real JSON-RPC."""
    class DiscoveryControls(unittest.TestCase):
        def test_stdio_lists_exact_family_only_for_configured_profile(self):
            pair = plan.check_pair(root, observe_default_worker=True, capacity_v97_m3=capacity_v97_m3)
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
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--hepta-root", type=Path)
    parser.add_argument("--runtime", type=Path)
    parser.add_argument("--capacity-v97-m3", action="store_true")
    args, extra = parser.parse_known_args()
    if args.capacity_v97_m3 and not args.hepta_root:
        parser.error("--capacity-v97-m3 needs --hepta-root")
    if args.runtime and not args.hepta_root:
        parser.error("--runtime needs --hepta-root")
    if args.hepta_root:
        DomainControls = domain_controls(args.hepta_root.resolve(strict=True), args.capacity_v97_m3)
    if args.runtime:
        DiscoveryControls = discovery_controls(args.hepta_root.resolve(strict=True),
                                               args.runtime.resolve(strict=True), args.capacity_v97_m3)
    unittest.main(argv=[sys.argv[0], *extra])
