#!/usr/bin/env python3
"""Original-byte protocol refusal controls; no real Agent or native qualification."""
import copy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import selectors
import signal
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("fresh_agent", ROOT / "tests/hia_current_native_agent.py")
agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(agent)


def envelope(result=None):
    return {"contract_version": "fixture.v1", "status": "completed",
            "result": {} if result is None else result}


def result(value):
    return {"content": [{"type": "text", "text": json.dumps(value)}], "structured_content": value}


def state():
    return {"pending": {}, "seen_ids": set(), "initializing": False, "tool_calls": 0, "requests": {}}


def descriptor():
    return {"catalog_sha256": "a" * 64, "request_prefix": "private/", "target_slot": "private-slot"}


def rpc(identifier, method, params):
    return {"jsonrpc": "2.0", "id": identifier, "method": method, "params": params}


class FreshAgentWireControls(unittest.TestCase):
    def test_exact_replay_is_retained_but_changed_same_key_and_foreign_slot_refuse(self):
        d, s = descriptor(), state()
        agent.request_guard(rpc(1, "initialize", {}), d, s)
        arguments = {"catalog_sha256": d["catalog_sha256"], "request_key": "private/1", "target_slot": d["target_slot"]}
        agent.request_guard(rpc(2, "tools/call", {"name": "hia_adopt", "arguments": arguments}), d, s)
        agent.request_guard(rpc("2", "tools/call", {"name": "hia_adopt", "arguments": arguments}), d, s)
        changed = {**arguments, "target_slot": "some-other-slot"}
        with self.assertRaises(ValueError):
            agent.request_guard(rpc(3, "tools/call", {"name": "hia_adopt", "arguments": changed}), d, s)
        with self.assertRaises(ValueError):
            agent.request_guard(rpc(4, "tools/call", {"name": "hia_rollback", "arguments": arguments}), d, s)
        changed = {**arguments, "request_key": "private/2", "target_slot": "other"}
        with self.assertRaises(ValueError):
            agent.request_guard(rpc(5, "tools/call", {"name": "hia_adopt", "arguments": changed}), d, s)

    def test_foreign_tool_catalog_prefix_and_boolean_rpc_ids_refuse(self):
        d = descriptor()
        cases = [
            rpc(True, "initialize", {}),
            rpc(1, "tools/call", {"name": "process_start", "arguments": {}}),
            rpc(1, "tools/call", {"name": "hia_read", "arguments": {"catalog_sha256": "b" * 64}}),
            rpc(1, "tools/call", {"name": "hia_artifact", "arguments": {
                "catalog_sha256": d["catalog_sha256"], "request_key": "foreign/1"}}),
            rpc(1, "resources/read", {"uri": "/hidden"}),
        ]
        for value in cases:
            s = state()
            s["initializing"] = True
            with self.subTest(value=value), self.assertRaises(ValueError):
                agent.request_guard(value, d, s)

    def test_raw_wire_correlates_exact_id_types_and_requires_every_original_response(self):
        d = descriptor()
        requests = [rpc(1, "initialize", {}), rpc(2, "tools/call", {
            "name": "hia_describe", "arguments": {"section": "manifest"}})]
        responses = [{"jsonrpc": "2.0", "id": 1, "result": {}},
                     {"jsonrpc": "2.0", "id": 2, "result": result(envelope({"answer": 7}))}]
        wire = lambda values: b"".join(agent.encoded(value) + b"\n" for value in values)
        calls = agent.wire_calls(wire(requests), wire(responses), d)
        self.assertEqual(calls, [{"tool": "hia_describe", "arguments": {"section": "manifest"},
                                 "response": envelope({"answer": 7})}])
        for altered in (responses[:1], [{**responses[0], "id": "1"}, responses[1]],
                        [responses[0], {**responses[1], "id": True}], responses + [responses[1]]):
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                agent.wire_calls(wire(requests), wire(altered), d)
        with self.assertRaises(ValueError):
            agent.wire_calls(wire(requests)[:-1], wire(responses), d)

    def test_duplicate_json_and_conflicting_typed_envelopes_refuse(self):
        for raw in (b'{"a":1,"a":2}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                agent.strict_json(raw)
        good = envelope({"identity": 1})
        value = result(good)
        self.assertEqual(agent.domain_result(value), good)
        value["structured_content"] = envelope({"identity": 2})
        with self.assertRaises(ValueError):
            agent.domain_result(value)

    def test_private_read_rejects_symlink_hardlink_and_mode_drift(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            path = root / "original"
            path.write_bytes(b"actual bounded bytes")
            path.chmod(0o600)
            self.assertEqual(agent.ordinary(path, 100, 0o600), b"actual bounded bytes")
            link = root / "symlink"
            link.symlink_to(path)
            with self.assertRaises(ValueError):
                agent.ordinary(link, 100)
            hard = root / "hardlink"
            os.link(path, hard)
            with self.assertRaises(ValueError):
                agent.ordinary(path, 100)
            hard.unlink()
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                agent.ordinary(path, 100, 0o600)


class FreshAgentEventControls(unittest.TestCase):
    def event(self, observer, value):
        observer.line(agent.encoded(value))

    def original(self, *, skip=None):
        observer = agent.AgentEvents()
        self.event(observer, {"type": "thread.started", "thread_id": "synthetic-control-not-model-evidence"})
        self.event(observer, {"type": "turn.started"})
        for number, tool in enumerate(sorted(agent.TOOLS)):
            if tool == skip:
                continue
            item = {"id": str(number), "type": "mcp_tool_call", "server": agent.SERVER,
                    "tool": tool, "arguments": {}, "result": None, "error": None, "status": "in_progress"}
            self.event(observer, {"type": "item.started", "item": item})
            item = {**item, "status": "completed", "result": result(envelope())}
            self.event(observer, {"type": "item.completed", "item": item})
        self.event(observer, {"type": "item.completed", "item": {
            "id": "final", "type": "agent_message", "text": "Synthetic parser fixture only."}})
        return observer

    def usage(self):
        return {"input_tokens": 100, "cached_input_tokens": 80,
                "output_tokens": 10, "reasoning_output_tokens": 4}

    def test_complete_original_cli_mcp_items_and_observed_usage_are_preserved(self):
        observer = self.original()
        self.event(observer, {"type": "turn.completed", "usage": self.usage()})
        actual = observer.complete()
        self.assertEqual(len(actual["calls"]), 11)
        self.assertEqual(actual["usage"], self.usage())
        self.assertEqual(actual["conservative_charged_tokens"], 114)
        self.assertTrue(actual["token_bound_observed_after_execution"])

    def test_missing_tool_changed_usage_shape_bool_and_over_budget_cannot_pass(self):
        observer = self.original(skip="hia_rollback")
        self.event(observer, {"type": "turn.completed", "usage": self.usage()})
        with self.assertRaises(ValueError):
            observer.complete()
        for mutation in (
            lambda u: u.pop("reasoning_output_tokens"),
            lambda u: u.update(input_tokens=True),
            lambda u: u.update(cached_input_tokens=101),
            lambda u: u.update(cache_write_input_tokens=0),
        ):
            observer = self.original()
            usage = self.usage()
            mutation(usage)
            with self.subTest(usage=usage), self.assertRaises(ValueError):
                self.event(observer, {"type": "turn.completed", "usage": usage})
        observer = self.original()
        self.event(observer, {"type": "turn.completed", "usage": {**self.usage(), "input_tokens": agent.MODEL_TOKEN_LIMIT}})
        with self.assertRaises(ValueError):
            observer.complete()

    def test_foreign_tools_resumed_threads_and_changed_requests_fail_at_the_original_event(self):
        for kind in ("command_execution", "file_change", "web_search", "collab_tool_call"):
            observer = agent.AgentEvents()
            self.event(observer, {"type": "thread.started", "thread_id": "fixture"})
            self.event(observer, {"type": "turn.started"})
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                self.event(observer, {"type": "item.started", "item": {"id": "1", "type": kind}})
        observer = self.original()
        with self.assertRaises(ValueError):
            self.event(observer, {"type": "thread.started", "thread_id": "resumed"})
        observer = agent.AgentEvents()
        self.event(observer, {"type": "thread.started", "thread_id": "fixture"})
        self.event(observer, {"type": "turn.started"})
        original = {"id": "mcp", "type": "mcp_tool_call", "server": agent.SERVER,
            "tool": "hia_describe", "arguments": {"section": "manifest"},
            "result": None, "error": None, "status": "in_progress"}
        self.event(observer, {"type": "item.started", "item": original})
        with self.assertRaises(ValueError):
            self.event(observer, {"type": "item.completed", "item": {**original,
                "arguments": {"section": "examples"}, "status": "completed", "result": result(envelope())}})


class FreshAgentTaskControls(unittest.TestCase):
    def original(self):
        calls = []
        def row(tool, arguments, answer):
            value = {"tool": tool, "arguments": arguments, "response": envelope(answer)}
            calls.append(value)
            return value
        def upload(value):
            raw = agent.encoded(value)
            reference = {"id": "fixture-" + str(len(calls)), "sha256": sha256(raw).hexdigest()}
            row("hia_artifact", {"source": {"kind": "utf8", "text": raw.decode()}},
                {"artifact": reference})
            return reference
        task = {"baseline_core": {"instructions": ["x+17", "x+0"]},
                "workload": {"cases": list(range(256))},
                "objective": {"metric": "artifact_bytes"},
                "budget": {"max_candidates": 8, "max_native_wall_ms": 10000},
                "cost_policy": {"external_costs_complete": False, "model_tokens": None}}
        refs = {name: upload(task[name]) for name in
                ("baseline_core", "workload", "objective", "cost_policy")}
        optimized = upload({"instructions": ["x+17"]})
        baseline = {"id": "baseline", "sha256": "1" * 64}
        candidate = {"id": "candidate", "sha256": "2" * 64}
        context = {"id": "context", "sha256": "3" * 64}
        base_artifact = {"id": "base-code", "sha256": "4" * 64}
        code = {"id": "candidate-code", "sha256": "5" * 64}
        build = {"id": "build", "sha256": "6" * 64}
        behavior = {"id": "behavior", "sha256": "7" * 64}
        encoding = {"id": "encoding", "sha256": "8" * 64}
        evaluated = {"id": "evaluation", "sha256": "9" * 64}
        row("hia_candidate", {"change": {"kind": "import", "format": "core-json",
            "source": refs["baseline_core"]}}, {"candidate": baseline})
        row("hia_context", {"baseline_program": baseline, "workload": refs["workload"],
            "objective": refs["objective"], "budget": {**task["budget"],
            "cost_policy": refs["cost_policy"]}}, {"context": context})
        row("hia_candidate", {"context": context, "change": {
            "kind": "import", "format": "core-json", "source": optimized}}, {"candidate": candidate})
        row("hia_emit", {"context": context, "candidate": baseline},
            {"native_artifact": base_artifact, "build_receipt": {"id": "base-build"}})
        row("hia_emit", {"context": context, "candidate": candidate},
            {"native_artifact": code, "build_receipt": build})
        row("hia_verify", {"context": context, "candidate": candidate,
            "claims": ["core_admission", "behavior_equivalence"], "base_program": baseline},
            {"checks": [{"status": "proved"}], "verification_receipt": behavior})
        row("hia_verify", {"context": context, "candidate": candidate,
            "claims": ["encoding_check"], "subject": {"native_artifact": code, "build_receipt": build}},
            {"checks": [{"status": "proved"}], "verification_receipt": encoding})
        row("hia_evaluate", {"context": context, "baseline_artifact": base_artifact,
            "candidate_artifact": code}, {"planned_workload_complete": True,
            "outcome": "improved", "evaluation_receipt": evaluated})
        row("hia_adopt", {"context": context, "target_slot": "private-slot",
            "expected_current": {"generation": "0", "epoch": "0"}, "candidate_artifact": code,
            "evaluation_receipt": evaluated, "verification_receipts": [behavior, encoding]},
            {"previous": {"generation": "0", "epoch": "0"},
             "current": {"generation": "1", "epoch": "1"}})
        row("hia_rollback", {"context": context, "target_slot": "private-slot",
            "expected_current": {"generation": "1", "epoch": "1"}, "retained_generation": "0"},
            {"current": {"generation": "0", "epoch": "2"}})
        for tool in ("hia_describe", "hia_read", "hia_inspect"):
            row(tool, {}, {})
        return calls, task, descriptor()

    def test_scenario_and_registered_task_are_bound_to_original_uploads_and_receipts(self):
        calls, task, desc = self.original()
        scenario = agent.verify_scenario(calls, desc)
        bound = agent.verify_task_binding(calls, task, scenario)
        self.assertTrue(bound["complete_registered_task_unchanged"])
        self.assertEqual(bound["baseline"]["id"], "baseline")
        self.assertEqual(bound["context"]["id"], "context")

    def test_replacing_registered_task_budget_context_or_baseline_artifact_refuses(self):
        for field in ("baseline_core", "workload", "objective", "budget", "cost_policy"):
            calls, task, desc = self.original()
            scenario = agent.verify_scenario(calls, desc)
            task[field]["changed"] = True
            with self.subTest(field=field), self.assertRaises(ValueError):
                agent.verify_task_binding(calls, task, scenario)
        for mutation in ("upload_digest", "context", "baseline_artifact", "behavior_baseline"):
            calls, task, desc = self.original()
            scenario = agent.verify_scenario(calls, desc)
            if mutation == "upload_digest":
                calls[0]["arguments"]["source"]["text"] += " "
            elif mutation == "context":
                next(row for row in calls if row["tool"] == "hia_rollback")["arguments"]["context"] = {"id": "other"}
            elif mutation == "baseline_artifact":
                next(row for row in calls if row["tool"] == "hia_evaluate")["arguments"]["baseline_artifact"] = {"id": "other"}
            else:
                next(row for row in calls if row["tool"] == "hia_verify")["arguments"]["base_program"] = {"id": "other"}
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                agent.verify_task_binding(calls, task, scenario)

    def test_failed_proof_incomplete_workload_foreign_code_and_wrong_rollback_refuse(self):
        for mutation in ("proof", "workload", "artifact", "rollback", "missing_receipt"):
            calls, task, desc = self.original()
            if mutation == "proof":
                next(row for row in calls if row["tool"] == "hia_verify")["response"]["result"]["checks"][0]["status"] = "unknown"
            elif mutation == "workload":
                next(row for row in calls if row["tool"] == "hia_evaluate")["response"]["result"]["planned_workload_complete"] = False
            elif mutation == "artifact":
                next(row for row in calls if row["tool"] == "hia_verify" and
                     "encoding_check" in row["arguments"]["claims"])["arguments"]["subject"]["native_artifact"] = {"id": "other"}
            elif mutation == "rollback":
                next(row for row in calls if row["tool"] == "hia_rollback")["arguments"]["retained_generation"] = "9"
            else:
                next(row for row in calls if row["tool"] == "hia_adopt")["arguments"]["verification_receipts"] = []
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                agent.verify_scenario(calls, desc)


class FreshAgentProxyControls(unittest.TestCase):
    def fixture(self, root, *, large=False, stall=False):
        native = Path(sys.executable).resolve()
        script = root / "synthetic_mcp.py"
        script.write_text(
            "import sys,json,time\n"
            "for raw in sys.stdin.buffer:\n"
            " value=json.loads(raw)\n"
            " if 'id' in value:\n"
            "  if " + str(stall) + " and value['method']!='initialize':time.sleep(60)\n"
            "  answer={'answer':7,'payload':'r'*" + str((2 << 20) if large else 0) + "}\n"
            "  result={} if value['method']=='initialize' else {'content':[{'type':'text','text':"
            "json.dumps({'contract_version':'fixture.v1','status':'completed','result':answer})}]}\n"
            "  sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':value['id'],'result':result})+'\\n');sys.stdout.flush()\n")
        d = {**descriptor(), "schema": "hepta.runtime.fresh-agent-proxy.v1",
             "output": str(root / "proxy"), "command": [str(native), "-I", "-B", str(script)],
             "cwd": str(root), "service": agent.pin(native.read_bytes()),
             "bound_inputs": {str(script): agent.pin(script.read_bytes())},
             "environment": {"PATH": os.defpath, "LANG": "C", "LC_ALL": "C"}}
        path = root / "descriptor.json"
        path.write_bytes(agent.encoded(d) + b"\n")
        path.chmod(0o600)
        command = [sys.executable, "-I", "-B", str(ROOT / "tests/hia_current_native_agent.py"),
                   "--stdio-proxy", str(path), agent.pin(path.read_bytes())["sha256"]]
        return d, command

    def interactive(self, command, wire, response_count):
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=True)
        close_input = threading.Event()
        errors = []
        def writer():
            try:
                process.stdin.write(wire)
                process.stdin.flush()
                if not close_input.wait(20):
                    raise TimeoutError("synthetic reader never received all responses")
                process.stdin.close()
            except BaseException as exc:
                errors.append(exc)
        thread = threading.Thread(target=writer, daemon=True)
        thread.start()
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        raw = bytearray()
        deadline = time.monotonic() + 20
        try:
            while raw.count(b"\n") < response_count:
                self.assertLess(time.monotonic(), deadline, "bidirectional pipes failed to make progress")
                for key, _ in selector.select(0.05):
                    chunk = os.read(key.fd, 65536)
                    self.assertTrue(chunk, "proxy closed before all original responses")
                    raw.extend(chunk)
                    self.assertLessEqual(len(raw), agent.WIRE_LIMIT)
            close_input.set()
            thread.join(2)
            self.assertFalse(thread.is_alive(), "original writer remains blocked")
            self.assertEqual(errors, [])
            process.wait(timeout=5)
            raw.extend(process.stdout.read())
            stderr = process.stderr.read()
            self.assertEqual(process.returncode, 0, stderr)
            self.assertEqual(stderr, b"")
            return bytes(raw)
        finally:
            close_input.set()
            selector.close()
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=3)
            thread.join(2)
            for stream in (process.stdin, process.stdout, process.stderr):
                if not stream.closed:
                    stream.close()

    def test_actual_pipe_forwarding_and_clean_eof_without_native_or_agent_claim(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            d, command = self.fixture(root)
            requests = [rpc(1, "initialize", {}),
                        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                        rpc(2, "tools/call", {"name": "hia_describe", "arguments": {"section": "manifest"}})]
            wire = b"".join(agent.encoded(row) + b"\n" for row in requests)
            actual = self.interactive(command, wire, 2)
            report = agent.strict_json((root / "proxy/proxy.json").read_bytes())
            self.assertEqual(report["status"], "PASS")
            self.assertEqual((root / "proxy/client.raw").read_bytes(), wire)
            self.assertEqual((root / "proxy/native.raw").read_bytes(), actual)
            self.assertEqual(len(agent.wire_calls(wire, actual, d)), 1)
            self.assertEqual(report["service_returncode"], 0)
            self.assertFalse(report["response_synthesis"])
            self.assertEqual(report["forwarded_bytes"], report["read_bytes"])
            self.assertEqual(report["queued_bytes"], {"client": 0, "native": 0})
            self.assertNotIn("real_fresh_agent", report)

    def test_real_bidirectional_large_pipes_drain_before_client_closes(self):
        # The synthetic 1 MiB upload tests the proxy line/pipe bounds, not an HIA tool schema.
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            d, command = self.fixture(root, large=True)
            requests = [rpc(1, "initialize", {}),
                rpc(2, "tools/call", {"name": "hia_read", "arguments": {"catalog_sha256": d["catalog_sha256"]}}),
                rpc(3, "tools/call", {"name": "hia_artifact", "arguments": {
                    "catalog_sha256": d["catalog_sha256"], "request_key": "private/large",
                    "source": {"kind": "utf8", "text": "x" * (1 << 20)}}})]
            wire = b"".join(agent.encoded(row) + b"\n" for row in requests)
            actual = self.interactive(command, wire, 3)
            self.assertGreater(len(actual), 4 << 20)
            self.assertEqual((root / "proxy/client.raw").read_bytes(), wire)
            self.assertEqual((root / "proxy/native.raw").read_bytes(), actual)
            self.assertEqual(len(agent.wire_calls(wire, actual, d)), 2)
            report = agent.strict_json((root / "proxy/proxy.json").read_bytes())
            self.assertEqual(report["status"], "PASS")
            self.assertEqual(report["pending_request_count"], 0)
            self.assertEqual(report["forwarded_bytes"], {"client": len(wire), "native": len(actual)})

    def test_eof_with_original_request_outstanding_is_bounded_hold(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            d, command = self.fixture(root, stall=True)
            wire = b"".join(agent.encoded(row) + b"\n" for row in [
                rpc(1, "initialize", {}), rpc(2, "tools/call", {
                    "name": "hia_read", "arguments": {"catalog_sha256": d["catalog_sha256"]}})])
            completed = subprocess.run(command, input=wire, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, timeout=8)
            self.assertEqual(completed.returncode, 1)
            report = agent.strict_json((root / "proxy/proxy.json").read_bytes())
            self.assertEqual(report["status"], "HOLD")
            self.assertIn("unknown in-flight", report["error"]["message"])
            self.assertGreater(report["pending_request_count"], 0)
            self.assertIsNotNone(report["service_returncode"])
            self.assertNotIn("cleanup_error", report)

    def test_fresh_namespaces_differ_while_original_descriptor_replay_is_stable(self):
        with tempfile.TemporaryDirectory() as name:
            one = Path(name) / "one"
            two = Path(name) / "two"
            one.mkdir()
            two.mkdir()
            first = agent.fresh_namespace(one, "a" * 40, "b" * 40)
            second = agent.fresh_namespace(two, "a" * 40, "b" * 40)
            repeated = agent.fresh_namespace(one, "a" * 40, "b" * 40)
            self.assertNotEqual(first["request_prefix"], second["request_prefix"])
            self.assertNotEqual(first["target_slot"], repeated["target_slot"])
            retained = agent.strict_json(agent.encoded(first))
            self.assertEqual(retained, first)
            self.assertEqual(retained["request_prefix"], first["target_slot"] + "/")
            self.assertEqual(first["output"], str(one.resolve()))


if __name__ == "__main__":
    unittest.main()
