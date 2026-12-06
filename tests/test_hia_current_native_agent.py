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

    def test_rejected_client_bytes_and_incomplete_lines_are_retained_without_forwarding(self):
        cases = (
            b'{"jsonrpc":"2.0","id":1,"method":"initialize","method":"ping"}\n',
            b'{"jsonrpc":"2.0","id":true,"method":"initialize"}\n',
            b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":"\xff"}\n',
            b'{"jsonrpc":"2.0","id":1',
        )
        for wire in cases:
            with self.subTest(wire=wire), tempfile.TemporaryDirectory() as name:
                root = Path(name).resolve()
                _, command = self.fixture(root)
                completed = subprocess.run(command, input=wire, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, timeout=8)
                self.assertEqual(completed.returncode, 1)
                self.assertEqual(completed.stdout, b"")
                self.assertEqual(completed.stderr, b"")
                report = agent.strict_json((root / "proxy/proxy.json").read_bytes())
                self.assertEqual(report["status"], "HOLD")
                self.assertEqual((root / "proxy/client.raw").read_bytes(), wire)
                self.assertEqual(report["files"]["client.raw"], agent.pin(wire))
                self.assertEqual(report["read_bytes"]["client"], len(wire))
                self.assertEqual(report["forwarded_bytes"]["client"], 0)
                self.assertTrue(report["capture_before_validation"])
                self.assertTrue(report["read_capture_complete"])
                self.assertFalse(report["response_synthesis"])
                self.assertIsNotNone(report["service_returncode"])
                self.assertNotIn("cleanup_error", report)

    def test_rejected_native_bytes_are_retained_before_response_validation(self):
        invalid = b'{"jsonrpc":"2.0","id":999,"result":{}}\n'
        with tempfile.TemporaryDirectory() as name:
            root = Path(name).resolve()
            d, command = self.fixture(root)
            script = Path(d["command"][-1])
            script.write_text("import sys\nsys.stdin.buffer.readline()\n"
                              "sys.stdout.buffer.write(" + repr(invalid) + ")\n"
                              "sys.stdout.buffer.flush()\nsys.stdin.buffer.read()\n")
            d["bound_inputs"][str(script)] = agent.pin(script.read_bytes())
            path = root / "descriptor.json"
            path.write_bytes(agent.encoded(d) + b"\n")
            command[-1] = agent.pin(path.read_bytes())["sha256"]
            wire = agent.encoded(rpc(1, "initialize", {})) + b"\n"
            process = subprocess.Popen(command, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            try:
                process.stdin.write(wire)
                process.stdin.flush()
                process.wait(timeout=8)
                self.assertEqual(process.returncode, 1)
                self.assertEqual(process.stdout.read(), b"")
                self.assertEqual(process.stderr.read(), b"")
                report = agent.strict_json((root / "proxy/proxy.json").read_bytes())
                self.assertEqual(report["status"], "HOLD")
                self.assertIn("exact pending request", report["error"]["message"])
                self.assertEqual((root / "proxy/client.raw").read_bytes(), wire)
                self.assertEqual((root / "proxy/native.raw").read_bytes(), invalid)
                self.assertEqual(report["files"]["native.raw"], agent.pin(invalid))
                self.assertEqual(report["forwarded_bytes"]["native"], 0)
                self.assertTrue(report["capture_before_validation"])
                self.assertTrue(report["read_capture_complete"])
                self.assertEqual(report["pending_request_count"], 1)
                self.assertIsNotNone(report["service_returncode"])
                self.assertNotIn("cleanup_error", report)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=3)
                for stream in (process.stdin, process.stdout, process.stderr):
                    stream.close()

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


class ColdObserverExecutionControls(unittest.TestCase):
    """Synthetic refusal fixtures only; actual MCP execution is a separate gate."""

    def fixture(self):
        def reference(name, digit):
            return {"id": name, "sha256": digit * 64, "uri": "hia://artifacts/" + name}
        context = {"id": "context", "sha256": "c" * 64}
        baseline, candidate = reference("baseline-machine", "1"), reference("candidate-machine", "2")
        build, verification = reference("build", "3"), reference("proof", "4")
        task = {"workload": {"cases": [
                    {"function": "transform", "arguments": [x],
                     "expected": {"status": "returned", "values": [x + 17]}}
                    for x in range(2)], "warmup_iterations": 0, "repetitions": 1},
                "objective": {"metric": "artifact_bytes"},
                "cost_policy": {"external_costs": {"model_tokens": None,
                    "model_wall_ns": None, "discovery_wall_ns": None}}}
        context_arguments = {"workload": reference("workload", "5"), "objective": reference("objective", "6")}
        arguments = {"catalog_sha256": "a" * 64, "context": context, "request_key": "private/cold",
                     "baseline_artifact": baseline, "candidate_artifact": candidate,
                     "build_receipt": build, "verification_receipts": [verification]}
        documents, results = {}, {}
        def content_reference(name, value):
            return {"id": name, "sha256": sha256(agent.encoded(value)).hexdigest(),
                    "uri": "hia://artifacts/" + name}
        for phase, elapsed in (("original", 10), ("recovered", 20)):
            observations = []
            for index, case in enumerate(task["workload"]["cases"]):
                value = {"status": "returned", "values": case["expected"]["values"]}
                native = {**value, "mismatch": False, "elapsed_ns": str(elapsed + index)}
                observations.append({"index": index, "function": case["function"],
                    "arguments": case["arguments"], "baseline_vm": copy.deepcopy(value),
                    "candidate_vm": copy.deepcopy(value), "baseline_native": copy.deepcopy(native),
                    "candidate_native": copy.deepcopy(native)})
            runs = {}
            for arm in ("baseline", "candidate"):
                native = {"schema": "hepta.hia.agent.native-observation.v1",
                    "artifact_sha256": arguments[arm + "_artifact"]["sha256"], "complete": True,
                    "planned_cases": 2, "completed_cases": 2, "warmup": 0, "repetitions": 1,
                    "measured_calls": 2, "observations": [row[arm + "_native"] for row in observations]}
                runs[arm] = {"normal": {"status": "returned", "termination_confirmed": True,
                    "started": True, "returncode": 0, "report": native}, "traps": []}
            measurements = {"schema": "hepta.hia.agent.measurements.v1", "context": context,
                **context_arguments, "baseline_artifact": baseline, "candidate_artifact": candidate,
                "metric": "artifact_bytes", "baseline_value": "200", "candidate_value": "100",
                "planned_cases": 2, "planned_workload_complete": True, "outcome": "improved",
                "observations": observations, "native_runs": runs}
            costs = {"schema": "hepta.hia.agent.cost-ledger.v1", "context": context,
                "failed_attempts_retained": True, "external_costs_complete": False,
                "external_costs": task["cost_policy"]["external_costs"],
                "native_child_wall_ns": str(elapsed * 100)}
            result_value = {"baseline_artifact": baseline, "candidate_artifact": candidate,
                "report_complete": True, "planned_workload_complete": True,
                "termination_confirmed": True, "outcome": "improved", "adopted": False,
                "measurements": content_reference("measure-" + phase, measurements),
                "full_cost_ledger": content_reference("cost-" + phase, costs)}
            receipt = {"schema": "hepta.hia.agent.evaluation.v1", "context": context,
                "installation": {"catalog_sha256": "a" * 64},
                "baseline_core_sha256": "b" * 64, "candidate_core_sha256": "d" * 64,
                "build_receipt": build, "verification_receipts": [verification], **result_value}
            result_value["evaluation_receipt"] = content_reference("evaluation-" + phase, receipt)
            documents[phase] = {"evaluation_receipt": receipt, "measurements": measurements,
                                "full_cost_ledger": costs}
            results[phase] = result_value
        return task, context_arguments, arguments, results["original"], results["recovered"], documents

    def test_complete_original_and_recovered_native_results_allow_real_timing_differences(self):
        fixture = self.fixture()
        actual = agent.verify_cold_results(*fixture)
        self.assertEqual(actual["planned_cases"], 2)
        self.assertTrue(actual["same_registered_results"])
        self.assertTrue(actual["complete_baseline_and_candidate_native_execution"])
        self.assertEqual(actual["actor"], "observer")
        self.assertFalse(actual["second_model_turn"])
        self.assertFalse(actual["live_loaded_memory_bytes_proved"])
        self.assertTrue(actual["live_byte_proof_requires_same_release_loaded_byte_gate"])

    def test_changed_task_machine_result_workload_or_terminal_cannot_qualify(self):
        mutations = (
            lambda f: f[4].update(candidate_artifact={"id": "foreign"}),
            lambda f: f[4].update(evaluation_receipt=f[3]["evaluation_receipt"]),
            lambda f: f[5]["recovered"]["measurements"].update(workload={"id": "foreign"}),
            lambda f: f[5]["recovered"]["measurements"].update(planned_workload_complete=False),
            lambda f: f[5]["recovered"]["measurements"]["observations"].pop(),
            lambda f: f[5]["recovered"]["measurements"]["observations"][1].update(index=0),
            lambda f: f[5]["recovered"]["measurements"]["observations"][0]["candidate_native"].update(values=[99]),
            lambda f: f[5]["recovered"]["measurements"]["observations"][0]["candidate_native"].update(mismatch=True),
            lambda f: f[5]["recovered"]["measurements"]["native_runs"]["candidate"]["normal"].update(started=False),
            lambda f: f[5]["recovered"]["measurements"]["native_runs"]["candidate"]["normal"].update(termination_confirmed=False),
            lambda f: f[5]["recovered"]["measurements"]["native_runs"]["candidate"]["normal"]["report"].update(artifact_sha256="f" * 64),
            lambda f: f[5]["recovered"]["measurements"]["native_runs"]["candidate"]["normal"]["report"].update(completed_cases=1),
            lambda f: f[5]["recovered"]["measurements"]["native_runs"]["candidate"]["normal"]["report"].update(measured_calls=1),
            lambda f: f[5]["recovered"]["evaluation_receipt"].update(context={"id": "foreign"}),
            lambda f: f[5]["recovered"]["evaluation_receipt"].update(installation={}),
            lambda f: f[5]["recovered"]["full_cost_ledger"].update(external_costs_complete=True),
            lambda f: f[5]["recovered"]["full_cost_ledger"].update(native_child_wall_ns="0"),
        )
        for index, mutate in enumerate(mutations):
            fixture = self.fixture()
            mutate(fixture)
            with self.subTest(mutation=index), self.assertRaises(ValueError):
                agent.verify_cold_results(*fixture)

    def test_only_a_new_private_key_changes_the_original_evaluation_request(self):
        _, _, arguments, original, _, _ = self.fixture()
        arguments["request_key"] = "private/model-original"
        call = {"tool": "hia_evaluate", "arguments": arguments, "response": envelope(original)}
        scenario = {"evaluation": original, "build": {"native_artifact": arguments["candidate_artifact"],
                                                     "build_receipt": arguments["build_receipt"]}}
        bound = {"context": arguments["context"]}
        selected, actual = agent.cold_evaluation_request([call], scenario, bound, descriptor(), "private/cold")
        self.assertEqual(selected, call)
        self.assertEqual({key: value for key, value in actual.items() if key != "request_key"},
                         {key: value for key, value in arguments.items() if key != "request_key"})
        self.assertEqual(arguments["request_key"], "private/model-original")
        for key in ("foreign/cold", "private/model-original"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                agent.cold_evaluation_request([call], scenario, bound, descriptor(), key)
        for field in ("context", "baseline_artifact", "candidate_artifact", "build_receipt", "catalog_sha256"):
            bad = copy.deepcopy(call)
            bad["arguments"][field] = "other"
            with self.subTest(field=field), self.assertRaises(ValueError):
                agent.cold_evaluation_request([bad], scenario, bound, descriptor(), "private/cold")

    def schema(self):
        catalog = json.loads((ROOT / "src/mcp/hia_tool_catalog.json").read_bytes())
        return next(row for row in catalog["tools"] if row["name"] == "hia_evaluate")

    def responses(self):
        _, _, arguments, _, recovered, _ = self.fixture()
        operation = {"host": "fixture", "job_id": "cold-job", "request_sha256": "e" * 64,
                     "report_artifact": None}
        accepted = {"contract_version": "hepta.hia.agent-native.v1", "request_id": "accepted-request",
                    "status": "accepted", "operation": operation}
        completed = {"contract_version": "hepta.hia.agent-native.v1", "request_id": "completed-request",
                     "status": "completed", "result": recovered}
        return arguments, accepted, completed

    class Transport:
        def __init__(self, responses):
            self.responses = responses
            self.timeout = 180
            self.calls = []
        def rpc(self, method, params):
            self.calls.append((method, copy.deepcopy(params), self.timeout))
            return result(self.responses.pop(0))

    def test_accepted_repeats_exact_request_under_one_deadline_and_original_schema(self):
        arguments, accepted, completed = self.responses()
        transport = self.Transport([accepted, completed])
        record, journal = [], []
        actual = agent.observer_call(transport, "hia_evaluate", arguments, self.schema(), record,
                                     time.monotonic() + 3, lambda: journal.append(copy.deepcopy(record)))
        self.assertEqual(actual, completed)
        self.assertEqual(len(transport.calls), 2)
        self.assertEqual(transport.calls[0][:2], transport.calls[1][:2])
        self.assertLessEqual(transport.calls[1][2], transport.calls[0][2])
        self.assertEqual(transport.timeout, 180)
        self.assertEqual(record[0]["operation"]["job_id"], "cold-job")
        self.assertEqual(journal[0][0]["responses"], [])

    def test_changed_accepted_job_unknown_schema_failure_and_expired_deadline_do_not_relaunch(self):
        from jsonschema import ValidationError
        arguments, accepted, completed = self.responses()
        changed = copy.deepcopy(accepted)
        changed["operation"]["job_id"] = "foreign-job"
        malformed = copy.deepcopy(completed)
        malformed["result"]["planned_workload_complete"] = 1
        unknown = {**copy.deepcopy(accepted), "status": "unknown",
            "error": {"code": "UNKNOWN", "phase": "execution", "message": "original outcome unknown",
                      "retry_action": "observe_original", "details_artifact": None}}
        for responses in ([accepted, changed], [unknown], [malformed]):
            transport, record = self.Transport(copy.deepcopy(responses)), []
            with self.subTest(responses=responses), self.assertRaises((ValueError, ValidationError)):
                agent.observer_call(transport, "hia_evaluate", arguments, self.schema(), record,
                                    time.monotonic() + 3, lambda: None)
            self.assertEqual(len(transport.calls), len(responses))
            self.assertEqual(transport.timeout, 180)
            self.assertTrue(all(row[1]["arguments"] == arguments for row in transport.calls))
        transport = self.Transport([completed])
        with self.assertRaises(ValueError):
            agent.observer_call(transport, "hia_evaluate", arguments, self.schema(), [],
                                time.monotonic() - 1, lambda: None)
        self.assertEqual(transport.calls, [])

    def test_new_native_job_must_bind_key_success_witness_and_preserve_original_jobs(self):
        _, _, arguments, _, _, _ = self.fixture()
        before = {"old.json": {"sha256": "a" * 64, "bytes": 10}}
        key = "hia-agent-" + sha256(agent.encoded({"tool": "hia_evaluate",
                                                  "key": arguments["request_key"]})).hexdigest()
        row = {"pin": {"sha256": "b" * 64, "bytes": 20},
            "record": {"id": "cold-job", "host": "fixture", "idempotency_key": key},
            "query": {"job_id": "cold-job", "request_digest": "c" * 64},
            "observed": {"job_id": "cold-job", "terminal_publication_confirmed": True,
                         "automatic_retry": False, "exit_code": 0},
            "terminal": {"sha256": "d" * 64, "bytes": 100},
            "witness": {"exit_sha256": "d" * 64}}
        after = {"old.json": {"pin": before["old.json"]}, "cold-job.json": row}
        self.assertEqual(agent.verify_cold_job(before, after, arguments)["job_id"], "cold-job")
        mutations = (
            lambda a: a.pop("cold-job.json"),
            lambda a: a.update(other=copy.deepcopy(a["cold-job.json"])),
            lambda a: a["old.json"].update(pin={"sha256": "f" * 64}),
            lambda a: a["cold-job.json"]["record"].update(idempotency_key="hia-agent-" + "f" * 64),
            lambda a: a["cold-job.json"]["observed"].update(exit_code=1),
            lambda a: a["cold-job.json"]["observed"].update(exit_code=False),
            lambda a: a["cold-job.json"]["observed"].update(terminal_publication_confirmed=False),
            lambda a: a["cold-job.json"]["witness"].update(exit_sha256="f" * 64),
        )
        for index, mutate in enumerate(mutations):
            changed = copy.deepcopy(after)
            mutate(changed)
            with self.subTest(mutation=index), self.assertRaises(ValueError):
                agent.verify_cold_job(before, changed, arguments)
        with self.assertRaises(ValueError):
            agent.verify_cold_job(before, after, arguments, {"host": "fixture", "job_id": "other"})

    def test_artifact_pages_preserve_original_bytes_and_reject_foreign_digest_or_cursor(self):
        import base64
        raw = b'{"actual":"original bytes"}'
        reference = {"id": "artifact", "sha256": sha256(raw).hexdigest(), "uri": "hia://artifacts/artifact"}
        pages = [{"artifact": reference, "encoding": "utf8", "content": raw[:10].decode(),
                  "next_cursor": "original-cursor"},
                 {"artifact": reference, "encoding": "base64", "content": base64.b64encode(raw[10:]).decode(),
                  "next_cursor": None}]
        calls = []
        def call(tool, arguments):
            calls.append((tool, copy.deepcopy(arguments)))
            return {"result": pages.pop(0)}
        self.assertEqual(agent.observer_read_artifact(call, reference, "a" * 64), raw)
        self.assertEqual(calls[1][1]["cursor"], "original-cursor")
        for mutation in ("digest", "identity", "cursor"):
            bad = {"artifact": reference, "encoding": "utf8", "content": raw.decode(), "next_cursor": None}
            if mutation == "digest":
                bad["content"] += " "
            elif mutation == "identity":
                bad["artifact"] = {**reference, "id": "foreign"}
            else:
                bad["next_cursor"] = "repeated"
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                agent.observer_read_artifact(lambda *_: {"result": bad}, reference, "a" * 64)



class SelectedPackageControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-selected-package-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.path = self.root / "package.bin"
        self.raw = b"original complete native release package\n" * 4
        self.path.write_bytes(self.raw)
        self.path.chmod(0o400)
        os.link(self.path, self.root / "publisher-alias")
        path = Path(__file__).with_name("hia_current_native_lifecycle.py")
        spec = importlib.util.spec_from_file_location("package_lifecycle", path)
        self.lifecycle = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), self.lifecycle.__dict__)
        self.digest = agent.pin(self.raw)["sha256"]

    def read(self, digest=None):
        return agent.selected_release_package(self.path, digest or self.digest, self.lifecycle)

    def test_actual_two_link_package_preserves_original_ordinary_refusal(self):
        self.assertEqual(self.path.stat().st_nlink, 2)
        self.assertEqual(self.read(), self.raw)
        with self.assertRaises((OSError, RuntimeError, ValueError)):
            agent.ordinary(self.path, 1 << 20)

    def test_wrong_pin_writable_and_changed_package_bytes_are_rejected(self):
        with self.assertRaises((OSError, RuntimeError, ValueError)):
            self.read("0" * 64)
        self.path.chmod(0o600)
        with self.assertRaises((OSError, RuntimeError, ValueError)):
            self.read()
        self.path.write_bytes(b"X" + self.raw[1:])
        self.path.chmod(0o400)
        with self.assertRaises((OSError, RuntimeError, ValueError)):
            self.read()


if __name__ == "__main__":
    unittest.main()
