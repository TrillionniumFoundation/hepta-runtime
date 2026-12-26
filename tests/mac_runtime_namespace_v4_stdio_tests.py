#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private IPC and journal-owner controls; the child is an inert Python fixture.

These tests exercise real pipes, child PIDs, flock, EOF and captured bytes.
They are not native Rust dispatch, SSH acceptance or installation qualification.
"""
import base64
import copy
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load("namespace_v4_stdio_base_controls", ROOT / "tests/mac_runtime_namespace_v4_tests.py")
G = load("namespace_v4_stdio_gateway", ROOT / "deploy/mac_runtime_namespace_v4_gateway.py")
S, N = G.S, G.N

FIXTURE = r'''
import fcntl, json, os, pathlib, sys, time
args = sys.argv[1:]
configuration = pathlib.Path(args[args.index("--runtime-config") + 1])
role = args[args.index("--operator-namespace-role-v4") + 1]
config = json.loads(configuration.read_bytes())
root = pathlib.Path(config["state_dir"])
lock = os.open(root / "fixture-owner.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
mode = config["fixture_mode"]
allowed = ["process_observe_original_v4", "process_status", "process_read", "process_wait"]
if role == "production": allowed.append("process_start")
with open(root / "fixture-calls.jsonl", "ab", buffering=0) as calls:
    for line in sys.stdin.buffer:
        calls.write(line); os.fsync(calls.fileno())
        request = json.loads(line)
        if "id" not in request: continue
        method = request["method"]
        if method == "initialize":
            result = {"protocolVersion":request["params"]["protocolVersion"],
                      "capabilities":{"tools":{}},"serverInfo":{"name":"inert-fixture","version":"1"}}
        elif method == "tools/list":
            if mode == "late-list": time.sleep(4)
            result = {"tools":[{"name":name,"description":"inert fixture","inputSchema":{"type":"object"}} for name in allowed]}
        else:
            assert method == "tools/call"
            name = request["params"]["name"]
            if mode == "capture-streams":
                os.write(2, b"fixture stderr: \\x00\\xff\\n")
            if name not in allowed:
                print(json.dumps({"jsonrpc":"2.0","id":request["id"],"error":{"code":-32602,"message":"closed fixture"}}),flush=True)
                continue
            if mode == "accept-then-eof":
                with open(root / "fixture-accepted.jsonl", "ab", buffering=0) as accepted:
                    accepted.write(line); os.fsync(accepted.fileno())
                break
            if mode == "accept-until-eof":
                with open(root / "fixture-accepted.jsonl", "ab", buffering=0) as accepted:
                    accepted.write(line); os.fsync(accepted.fileno())
                sys.stdin.buffer.read()
                break
            value = {"job_id":request["params"]["arguments"].get("job_id","fixture-job"),"state":"succeeded"}
            if mode in ("read-ascii", "read-control"):
                data = (b"A" if mode == "read-ascii" else b"\0") * 16384
                part = {"offset":0, "next_offset":len(data), "size":len(data), "eof":True,
                        "bytes_hex":data.hex(), "text":data.decode("utf-8", errors="replace")}
                value = {"job_id":value["job_id"], "stdout":part, "stderr":part, "audit_recorded":True}
            if mode in ("management-at-limit", "management-over-limit"):
                value = {"job_id":value["job_id"], "padding":""}
                target = 1024 * 1024 + (1 if mode == "management-over-limit" else 0)
                value["padding"] = "x" * (target - len(json.dumps(value).encode()))
            result = {"content":[{"type":"text","text":json.dumps(value)}],"isError":False}
        identifier = request["id"] + (1 if mode == "wrong-id" and method == "tools/call" else 0)
        if mode == "bool-id": identifier = True
        if mode == "false-id": identifier = False
        if mode == "float-id": identifier = float(identifier)
        reply = {"jsonrpc":"2.0","id":identifier,"result":result}
        if mode == "dual-result-error": reply["error"] = {"code":-32000,"message":"also error"}
        if mode in ("frame-at-limit", "frame-over-limit") and method == "tools/call":
            reply["padding"] = ""
            target = 6 * 1024 * 1024 + 2 * 65536 + 8192 + (1 if mode == "frame-over-limit" else 0)
            reply["padding"] = "x" * (target - len((json.dumps(reply) + "\n").encode()))
        print(json.dumps(reply),flush=True)
'''


class IPCControls(unittest.TestCase):
    setUp = T.Controls.setUp
    tearDown = T.Controls.tearDown
    opened = T.Controls.opened
    args = T.Controls.args
    snapshot = T.Controls.snapshot

    def native_fixture(self, mode="normal"):
        endpoint = copy.deepcopy(self.endpoints[1])
        binary = self.root / ("inert-native-" + mode)
        binary.write_text("#!" + sys.executable + "\n" + FIXTURE)
        binary.chmod(0o700)
        config = self.root / ("native-" + mode + ".json")
        config.write_bytes(N.encode({"state_dir":endpoint["controller_state"]["path"],
            "hosts":{endpoint["host"]:{"ssh_target":endpoint["ssh_target"],
                "remote_state_dir":endpoint["remote_job_root"].removesuffix("/jobs")}},"fixture_mode":mode}))
        config.chmod(0o600)
        endpoint["binary_sha256"] = N.U.sha(binary.read_bytes())
        endpoint["config_sha256"] = N.U.sha(config.read_bytes())
        return endpoint, binary, config

    def child(self, endpoint, binary, configuration, name, role="recovery"):
        child = S.NativeChild(endpoint, binary=binary, configuration=configuration,
                              evidence=self.root / name, role=role, deadline=time.monotonic()+60)
        self.addCleanup(child.close)
        return child

    def test_short_capture_writes_preserve_all_actual_pipe_bytes(self):
        class ShortWrites:
            def __init__(self, stream):
                self.stream = stream
            def __getattr__(self, name):
                return getattr(self.stream, name)
            def write(self, raw):
                return self.stream.write(raw[:7])
        endpoint, binary, config = self.native_fixture("capture-streams")
        child = self.child(endpoint, binary, config, "short-write-owner")
        child.streams = {name: ShortWrites(stream) for name, stream in child.streams.items()}
        child.call_tool(endpoint, "process_status", {"host":"fixture-host", "job_id":"original"})
        child.close()
        evidence = self.root / "short-write-owner"
        requests = Path(endpoint["controller_state"]["path"]) / "fixture-calls.jsonl"
        self.assertEqual(requests.read_bytes(), (evidence / "stdin.bin").read_bytes())
        replies = [json.loads(line) for line in (evidence / "stdout.bin").read_bytes().splitlines()]
        self.assertEqual([1, 2], [reply["id"] for reply in replies])
        self.assertEqual(b"fixture stderr: \\x00\\xff\\n", (evidence / "stderr.bin").read_bytes())
        self.assertTrue(child.receipt["clean_natural_eof"])
        for name in ("stdin", "stdout", "stderr"):
            self.assertEqual(child.receipt["stream_bytes"][name], child.receipt["stored_bytes"][name])
            self.assertEqual(0, child.receipt["discarded_bytes"][name])

    def test_failed_or_invalid_capture_write_cannot_claim_complete_natural_eof(self):
        class FaultyWrites:
            def __init__(self, stream, mode):
                self.stream, self.mode = stream, mode
            def __getattr__(self, name):
                return getattr(self.stream, name)
            def write(self, raw):
                if self.mode == "partial-exception":
                    self.stream.write(raw[:3])
                    raise OSError("fixture capture write failed after three stored bytes")
                return {"zero":0, "none":None, "negative":-1, "bool":True,
                        "float":1.0, "too-large":len(raw)+1}[self.mode]
        for mode in ("zero", "none", "negative", "bool", "float", "too-large", "partial-exception"):
            with self.subTest(mode=mode):
                endpoint, binary, config = self.native_fixture()
                child = self.child(endpoint, binary, config, "capture-failed-" + mode)
                child.streams["stdout"] = FaultyWrites(child.streams["stdout"], mode)
                try:
                    with self.assertRaises((ValueError, OSError)):
                        child.call_tool(endpoint, "process_status", {"host":"fixture-host", "job_id":"original"})
                finally:
                    child.close()
                receipt = child.receipt
                self.assertTrue(receipt["wait_confirmed"])
                self.assertFalse(receipt["clean_natural_eof"])
                self.assertTrue(receipt["capture_incomplete"])
                actual = (self.root / ("capture-failed-" + mode) / "stdout.bin").stat().st_size
                self.assertEqual(actual, receipt["stored_bytes"]["stdout"])
                self.assertEqual(receipt["stream_bytes"]["stdout"],
                                 receipt["stored_bytes"]["stdout"] + receipt["discarded_bytes"]["stdout"])

    def gateway_deadline_fixture(self, scenario):
        evidence = self.root / (scenario + "-evidence")
        evidence.mkdir(mode=0o700)
        deployments = {e["generation"]:{"binary":"/not-used", "configuration":"/not-used",
                        "evidence_root":str(evidence)} for e in self.endpoints}
        config = self.root / (scenario + "-deployments.json")
        config.write_bytes(N.encode(deployments)); config.chmod(0o600)
        audit = self.root / (scenario + "-audit.json")
        reading = self.root / (scenario + "-reading")
        wrapper = self.root / (scenario + "-wrapper.py")
        code = r'''
import importlib.util, json, pathlib, sys, time, types
spec = importlib.util.spec_from_file_location('deadline_gateway', GATEWAY)
G = importlib.util.module_from_spec(spec); spec.loader.exec_module(G)
clock = time.monotonic
facts = {'scenario':SCENARIO, 'started':clock(), 'native_children':0}
def forbid_native(*args, **kwargs):
    facts['native_children'] += 1
    raise AssertionError('deadline fixture must not create native effects')
G.S.NativeChild = forbid_native
if SCENARIO == 'slow-pool':
    original = G.NativeOwnerPool.__init__
    def slow(self, *args, **kwargs):
        facts['admission_started'] = clock()
        original(self, *args, **kwargs)
        time.sleep(0.75)
    G.NativeOwnerPool.__init__ = slow
elif SCENARIO == 'slow-journal':
    original = G.N.RouteJournal._check
    first = [True]
    def slow(self):
        if first[0]:
            first[0] = False
            facts['admission_started'] = clock()
            time.sleep(1.5)
        return original(self)
    G.N.RouteJournal._check = slow
elif SCENARIO == 'late-eof':
    original_input = sys.stdin.buffer
    class LateEOF:
        def readline(self, limit):
            pathlib.Path(READING).write_text('actual pipe read ready')
            raw = original_input.readline(limit)
            facts['actual_eof'] = raw == b''
            G.time.monotonic = lambda: clock() + 2
            return raw
    sys.stdin = types.SimpleNamespace(buffer=LateEOF())
try:
    G.main()
finally:
    facts['ended'] = clock()
    try:
        journal = G.N.RouteJournal(JOURNAL, PIN)
        journal.close()
        facts['journal_reopened_after_main'] = True
    except BaseException as error:
        facts['journal_reopened_after_main'] = False
        facts['reopen_error'] = type(error).__name__ + ': ' + str(error)
    facts['remaining_itimer'] = G.signal.getitimer(G.signal.ITIMER_REAL)[0]
    pathlib.Path(AUDIT).write_text(json.dumps(facts, sort_keys=True))
'''
        bindings = {"GATEWAY":str(ROOT / "deploy/mac_runtime_namespace_v4_gateway.py"),
                    "SCENARIO":scenario, "READING":str(reading), "JOURNAL":self.receipt["path"],
                    "PIN":self.receipt["manifest_sha256"], "AUDIT":str(audit)}
        wrapper.write_text("\n".join(name + " = " + repr(value) for name, value in bindings.items()) + "\n" + code)
        argv = [sys.executable, "-I", "-B", str(wrapper), "--journal", self.receipt["path"],
                "--manifest-sha256", self.receipt["manifest_sha256"], "--deployments", str(config),
                "--deployments-sha256", N.U.sha(config.read_bytes()), "--active-generation", "new",
                "--role", "recovery", "--session-seconds", "1"]
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.children.append(child)
        if scenario == "late-eof":
            end = time.monotonic() + 5
            while not reading.exists() and child.poll() is None and time.monotonic() < end:
                time.sleep(0.005)
            self.assertTrue(reading.exists(), "actual EOF fixture never reached stdin")
            child.stdin.close(); child.stdin = None
        child.wait(timeout=5)
        stdout, stderr = child.communicate(timeout=2)
        facts = json.loads(audit.read_bytes())
        print(json.dumps({**facts, "returncode":child.returncode, "stdout_hex":stdout.hex(),
                          "stderr":stderr.decode(errors="replace")}, sort_keys=True))
        self.assertEqual(b"", stdout)
        self.assertNotEqual(0, child.returncode)
        self.assertIn(b"OwnerInterrupted", stderr)
        self.assertEqual(0, facts["native_children"])
        self.assertTrue(facts["journal_reopened_after_main"])
        self.assertEqual(0, facts["remaining_itimer"])
        self.assertEqual([], list(evidence.iterdir()))
        return facts

    def test_one_gateway_deadline_includes_slow_pool_admission_and_silent_stdin(self):
        facts = self.gateway_deadline_fixture("slow-pool")
        self.assertLess(facts["ended"] - facts["admission_started"], 1.35)

    def test_one_gateway_deadline_interrupts_journal_admission_and_releases_owner(self):
        facts = self.gateway_deadline_fixture("slow-journal")
        self.assertLess(facts["ended"] - facts["admission_started"], 1.35)

    def test_actual_pipe_eof_resumed_after_session_deadline_is_not_success(self):
        facts = self.gateway_deadline_fixture("late-eof")
        self.assertTrue(facts["actual_eof"])

    def test_real_private_stdio_preserves_full_frames_and_natural_eof_wait(self):
        endpoint, binary, config = self.native_fixture()
        child = self.child(endpoint, binary, config, "first-owner")
        raw = child.call_tool(endpoint, "process_read", {"host":"fixture-host","job_id":"original","stdout_offset":7})
        self.assertEqual({"job_id":"original","state":"succeeded"}, json.loads(raw))
        child.close()
        receipt = json.loads((self.root / "first-owner/OWNER_RECEIPT.json").read_bytes())
        self.assertTrue(receipt["clean_natural_eof"])
        self.assertEqual(child.process.pid, receipt["process_group"])
        self.assertEqual(["stderr","stdout"], receipt["eof"])
        self.assertEqual(0, child.process.returncode)
        for name in ("stdin","stdout","stderr"):
            self.assertEqual(receipt["stream_bytes"][name], (self.root / "first-owner" / (name+".bin")).stat().st_size)
        requests = [json.loads(line) for line in (self.root / "first-owner/stdin.bin").read_bytes().splitlines()]
        self.assertEqual(["initialize","notifications/initialized","tools/call"], [r["method"] for r in requests])
        self.assertEqual(7, requests[-1]["params"]["arguments"]["stdout_offset"])

    def test_competing_actual_owner_is_refused_and_handoff_requires_original_eof(self):
        endpoint, binary, config = self.native_fixture()
        first = self.child(endpoint, binary, config, "first-owner")
        with self.assertRaises(ValueError):
            self.child(endpoint, binary, config, "competing-owner")
        self.assertIsNone(first.process.poll())
        receipt = json.loads((self.root / "competing-owner/OWNER_RECEIPT.json").read_bytes())
        self.assertTrue(receipt["wait_confirmed"])
        self.assertNotEqual(0, receipt["returncode"])
        self.assertFalse(receipt["clean_natural_eof"])
        first.close()
        second = self.child(endpoint, binary, config, "recovery-owner")
        self.assertEqual("recovery", second.role)
        second.close()
        self.assertTrue(second.receipt["clean_natural_eof"])

    def test_wrong_native_response_id_closes_original_child_without_retry(self):
        endpoint, binary, config = self.native_fixture("wrong-id")
        child = self.child(endpoint, binary, config, "original-owner")
        with self.assertRaisesRegex(ValueError, "cross-request"):
            child.call_tool(endpoint, "process_status", {"host":"fixture-host","job_id":"original"})
        self.assertTrue(child.closed)
        self.assertTrue(child.receipt["wait_confirmed"])
        calls = [json.loads(line) for line in Path(endpoint["controller_state"]["path"]).joinpath("fixture-calls.jsonl").read_bytes().splitlines()]
        self.assertEqual(1, sum(call["method"] == "tools/call" for call in calls))

    def test_lost_reply_after_fixture_acceptance_never_sends_another_start(self):
        endpoint, binary, config = self.native_fixture("accept-then-eof")
        child = self.child(endpoint, binary, config, "original-owner", role="production")
        with self.assertRaisesRegex(ValueError, "closed before"):
            child.call_tool(endpoint, "process_start", self.args())
        with self.assertRaisesRegex(ValueError, "closed"):
            child.call_tool(endpoint, "process_start", self.args())
        accepted = Path(endpoint["controller_state"]["path"]) / "fixture-accepted.jsonl"
        self.assertEqual(1, len(accepted.read_bytes().splitlines()))
        self.assertTrue(child.receipt["wait_confirmed"])

    def test_response_decoded_after_original_rpc_deadline_refuses_and_reaps(self):
        endpoint, binary, config = self.native_fixture()
        child = self.child(endpoint, binary, config, "late-decoded-owner")
        original_decode = S.N.U.P.decode
        clock = [time.monotonic()]
        expected = child.sequence + 1
        def decode_after_deadline(raw):
            value = original_decode(raw)
            if type(value) is dict and value.get("id") == expected:
                clock[0] += 31
            return value
        with patch.object(S.time, "monotonic", side_effect=lambda: clock[0]), \
             patch.object(S.N.U.P, "decode", side_effect=decode_after_deadline):
            with self.assertRaisesRegex(TimeoutError, "response deadline"):
                child.call_tool(endpoint, "process_status", {"host":"fixture-host", "job_id":"original"})
        self.assertTrue(child.closed)
        self.assertTrue(child.receipt["wait_confirmed"])
        self.assertTrue(child.receipt["clean_natural_eof"])
        calls = [json.loads(line) for line in Path(endpoint["controller_state"]["path"]).joinpath("fixture-calls.jsonl").read_bytes().splitlines()]
        self.assertEqual(1, sum(call["method"] == "tools/call" for call in calls))

    def test_full_two_stream_ascii_and_control_reads_cross_actual_pipes(self):
        for mode in ("read-ascii", "read-control"):
            with self.subTest(mode=mode):
                endpoint, binary, config = self.native_fixture(mode)
                child = self.child(endpoint, binary, config, "owner-" + mode)
                arguments = {"host":"fixture-host", "job_id":"original", "limit":16384}
                raw = child.call_tool(endpoint, "process_read", arguments)
                value = json.loads(raw)
                data = (b"A" if mode == "read-ascii" else b"\0") * 16384
                self.assertGreater(len(raw), 65536)
                for name in ("stdout", "stderr"):
                    self.assertEqual(data, bytes.fromhex(value[name]["bytes_hex"]))
                    self.assertEqual(data.decode(), value[name]["text"])
                    self.assertEqual(16384, value[name]["next_offset"])
                child.close()
                self.assertTrue(child.receipt["wait_confirmed"])
                self.assertTrue(child.receipt["clean_natural_eof"])
                frames = (self.root / ("owner-"+mode) / "stdout.bin").read_bytes().splitlines(True)
                print(json.dumps({"scope":"inert full read over actual pipes", "case":mode,
                                  "inner_encoded_bytes":len(raw), "outer_frame_bytes":len(frames[-1])}))

    def test_one_call_deadline_includes_both_actual_image_pin_checks(self):
        for late_at in (1, 2):
            with self.subTest(late_pin=late_at):
                endpoint, binary, config = self.native_fixture()
                child = self.child(endpoint, binary, config, "late-pin-owner-" + str(late_at))
                original_pins = child._pins
                clock, calls = [time.monotonic()], [0]
                def slow_original_pin_check():
                    original_pins()
                    calls[0] += 1
                    if calls[0] == late_at:
                        clock[0] += 31
                with patch.object(S.time, "monotonic", side_effect=lambda: clock[0]), \
                     patch.object(child, "_pins", side_effect=slow_original_pin_check):
                    with self.assertRaisesRegex(TimeoutError, "deadline"):
                        child.call_tool(endpoint, "process_status", {"host":"fixture-host", "job_id":"original"})
                self.assertTrue(child.closed)
                self.assertTrue(child.receipt["wait_confirmed"])
                self.assertTrue(child.receipt["clean_natural_eof"])
                requests = [json.loads(line) for line in (self.root / ("late-pin-owner-"+str(late_at)) / "stdin.bin").read_bytes().splitlines()]
                self.assertEqual(late_at - 1, sum(row["method"] == "tools/call" for row in requests))
            # A deliberately failing before-fix subcase must release its fixture
            # owner before the independent post-pin subcase is constructed.
            self.tearDown()
            self.setUp()

    def test_management_inner_limit_is_consistent_at_transport_boundary(self):
        for mode in ("management-at-limit", "management-over-limit"):
            endpoint, binary, config = self.native_fixture(mode)
            child = self.child(endpoint, binary, config, "owner-" + mode)
            if mode == "management-at-limit":
                raw = child.call_tool(endpoint, "process_read", {"host":"fixture-host", "job_id":"original", "limit":16384})
                self.assertEqual(N.MAX_MANAGEMENT_RESPONSE, len(raw))
                self.assertEqual("original", json.loads(raw)["job_id"])
                child.close()
            else:
                with self.assertRaisesRegex(ValueError, "management response"):
                    child.call_tool(endpoint, "process_read", {"host":"fixture-host", "job_id":"original", "limit":16384})
            self.assertTrue(child.closed)
            self.assertTrue(child.receipt["wait_confirmed"])

    def test_complete_response_frame_exact_limit_and_one_more_are_distinct(self):
        for mode in ("frame-at-limit", "frame-over-limit"):
            endpoint, binary, config = self.native_fixture(mode)
            child = self.child(endpoint, binary, config, "owner-" + mode)
            if mode == "frame-at-limit":
                raw = child.call_tool(endpoint, "process_status", {"host":"fixture-host", "job_id":"original"})
                self.assertEqual("original", json.loads(raw)["job_id"])
                child.close()
                frames = (self.root / ("owner-"+mode) / "stdout.bin").read_bytes().splitlines(True)
                self.assertEqual(N.MAX_MCP_RESPONSE_FRAME, len(frames[-1]))
            else:
                with self.assertRaisesRegex(ValueError, "frame exceeded"):
                    child.call_tool(endpoint, "process_status", {"host":"fixture-host", "job_id":"original"})
            self.assertTrue(child.closed)
            self.assertTrue(child.receipt["wait_confirmed"])

    def test_boolean_float_and_dual_result_error_frames_refuse_and_reap(self):
        for mode in ("bool-id","false-id","float-id","dual-result-error"):
            with self.subTest(mode=mode):
                endpoint,binary,config = self.native_fixture(mode)
                with self.assertRaisesRegex(ValueError,"non-integer|exactly one"):
                    self.child(endpoint,binary,config,"refused-"+mode)
                receipt = json.loads((self.root / ("refused-"+mode) / "OWNER_RECEIPT.json").read_bytes())
                self.assertTrue(receipt["wait_confirmed"])
                raw = (self.root / ("refused-"+mode) / "stdout.bin").read_bytes()
                self.assertEqual(1,len(raw.splitlines()))

    def test_configuration_digest_refuses_before_any_child_or_evidence(self):
        endpoint, binary, config = self.native_fixture()
        config.write_bytes(config.read_bytes()+b" ")
        with patch.object(S.subprocess, "Popen") as start:
            with self.assertRaisesRegex(ValueError, "changed"):
                self.child(endpoint, binary, config, "refused-owner")
            start.assert_not_called()
        self.assertFalse((self.root / "refused-owner").exists())

    def test_same_bytes_replaced_binary_refuses_before_next_native_call(self):
        endpoint, binary, config = self.native_fixture()
        child = self.child(endpoint, binary, config, "original-owner")
        replacement = self.root / "replacement"
        replacement.write_bytes(binary.read_bytes()); replacement.chmod(0o700)
        os.replace(replacement, binary)
        with self.assertRaisesRegex(ValueError, "identity changed"):
            child.call_tool(endpoint, "process_status", {"host":"fixture-host","job_id":"original"})
        calls = [json.loads(line) for line in Path(endpoint["controller_state"]["path"]).joinpath("fixture-calls.jsonl").read_bytes().splitlines()]
        self.assertFalse(any(call["method"] == "tools/call" for call in calls))
        self.assertTrue(child.receipt["wait_confirmed"])

    def pool(self, journal, role="production", active="new"):
        evidence = self.root / "native-evidence"
        evidence.mkdir(mode=0o700,exist_ok=True)
        deployments = {e["generation"]:{"binary":"/not-used", "configuration":"/not-used", "evidence_root":str(evidence)}
                       for e in self.endpoints}
        pool = G.NativeOwnerPool(self.endpoints, deployments, active, role, time.monotonic()+60)
        return G.Gateway(journal, pool, role, active)

    def test_actual_gateway_missing_key_refuses_without_native_child(self):
        journal = self.opened()
        gateway = self.pool(journal)
        before = self.snapshot()
        with patch.object(G.S, "NativeChild") as start:
            with self.assertRaisesRegex(ValueError, "legacy key ownership"):
                gateway.call_tool("process_start", self.args())
            start.assert_not_called()
        self.assertEqual(before, self.snapshot())

    def test_retained_same_key_keeps_original_generation_after_active_generation_change(self):
        journal = self.opened()
        original_gate = N.DispatchGate(journal, self.backend, authority=self.authority)
        original = original_gate.submit("process_start", "key", self.args(), "old")
        gateway = self.pool(journal, active="new")
        with patch.object(G.S, "NativeChild") as start:
            result = gateway.call_tool("process_start", self.args())
            start.assert_not_called()
        self.assertEqual(json.loads(base64.b64decode(original["response_base64"])), result)
        self.assertEqual("old", journal.original("key")["endpoint"]["generation"])

    def test_management_original_arguments_are_preserved_and_cross_route_refused(self):
        journal = self.opened()
        original_gate = N.DispatchGate(journal, self.backend, authority=self.authority)
        original_gate.submit("process_start", "key", self.args(), "old")
        gateway = self.pool(journal, role="recovery", active="new")
        arguments = {"host":"fixture-host","job_id":"fixture-key","stdout_offset":17,"stderr_offset":29,"limit":123}
        with patch.object(gateway.gate.backend, "observe_original", return_value={"job_id":"fixture-key"}) as observe:
            self.assertEqual({"job_id":"fixture-key"}, gateway.call_tool("process_read", arguments))
            self.assertEqual(arguments, observe.call_args.args[2])
            self.assertEqual("old", observe.call_args.args[1]["endpoint"]["generation"])
            with self.assertRaisesRegex(ValueError, "missing or ambiguous"):
                gateway.call_tool("process_read", {**arguments,"host":"other"})
            self.assertEqual(1, observe.call_count)

    def test_recovery_gateway_rejects_every_unlisted_entry_before_native_transport(self):
        journal = self.opened()
        gateway = self.pool(journal, role="recovery")
        with patch.object(G.S, "NativeChild") as start:
            for method in ("process_start","shell_start","shell","pty_start","pty_write","view","binary_write",
                           "str_replace","hia_candidate","hia_emit","hia_adopt","process_cancel","process_retire_unobserved",
                           "process_list","unknown"):
                with self.subTest(method=method), self.assertRaises(ValueError):
                    gateway.call_tool(method,self.args())
            for method in ("resources/list","resources/read","subscriptions/listen"):
                with self.subTest(method=method), self.assertRaises(ValueError):
                    gateway.dispatch({"jsonrpc":"2.0","id":1,"method":method,"params":{}})
            start.assert_not_called()

    def test_gateway_cli_eof_closes_journal_and_does_not_install_new_key_authority(self):
        evidence = self.root / "gateway-evidence"; evidence.mkdir(mode=0o700)
        deployments = {e["generation"]:{"binary":"/not-used","configuration":"/not-used","evidence_root":str(evidence)} for e in self.endpoints}
        config = self.root / "deployments.json"; config.write_bytes(N.encode(deployments)); config.chmod(0o600)
        argv = [sys.executable,"-I","-B",str(ROOT / "deploy/mac_runtime_namespace_v4_gateway.py"),
                "--journal",self.receipt["path"],"--manifest-sha256",self.receipt["manifest_sha256"],
                "--deployments",str(config),"--deployments-sha256",N.U.sha(config.read_bytes()),
                "--active-generation","new","--role","production","--session-seconds","10"]
        frames = [
            {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}},
            {"jsonrpc":"2.0","method":"notifications/initialized"},
            {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"process_start","arguments":self.args()}}]
        result = subprocess.run(argv,input=b"".join(N.encode(f) for f in frames),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15)
        self.assertEqual(0,result.returncode,result.stderr.decode())
        replies = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(2,len(replies))
        self.assertIn("legacy key ownership",replies[-1]["error"]["message"])
        self.assertEqual([],list(evidence.iterdir()))
        reopened = self.opened()
        self.assertEqual({},reopened.entries)

    def test_accepted_original_observation_is_fresh_and_cannot_change_job_identity(self):
        journal = self.opened()
        original_gate = N.DispatchGate(journal,self.backend,authority=self.authority)
        expected = original_gate.submit("process_start","key",self.args(),"old")
        gateway = self.pool(journal,role="recovery",active="new")
        with patch.object(gateway.gate.backend,"reconcile_original",return_value=expected) as observe:
            result = gateway.call_tool("process_observe_original_v4",self.args())
            self.assertEqual("fixture-key",result["job"]["id"])
            self.assertEqual("old",observe.call_args.args[0]["endpoint"]["generation"])
        with patch.object(gateway.gate.backend,"reconcile_original",return_value={**expected,"job_id":"other"}):
            with self.assertRaisesRegex(ValueError,"observed original job changed"):
                gateway.call_tool("process_observe_original_v4",self.args())

    def test_gateway_invalid_initial_role_binding_releases_journal_owner(self):
        evidence = self.root / "gateway-evidence"; evidence.mkdir(mode=0o700)
        deployments = {e["generation"]:{"binary":"/not-used","configuration":"/not-used","evidence_root":str(evidence)} for e in self.endpoints}
        config = self.root / "deployments.json"; config.write_bytes(N.encode(deployments)); config.chmod(0o600)
        argv = ["gateway","--journal",self.receipt["path"],"--manifest-sha256",self.receipt["manifest_sha256"],
                "--deployments",str(config),"--deployments-sha256",N.U.sha(config.read_bytes()),
                "--active-generation","missing","--role","recovery","--session-seconds","10"]
        with patch.object(sys,"argv",argv), self.assertRaisesRegex(ValueError,"manifest-bound"):
            G.main()
        reopened = self.opened()
        self.assertEqual({},reopened.entries)

    def test_session_alarm_cannot_become_rpc_error_and_resume_after_expiration(self):
        endpoint,binary,config = self.native_fixture("late-list")
        receipt = N.RouteJournal.create(self.root / "native-routes",[endpoint])
        evidence = self.root / "timed-evidence"; evidence.mkdir(mode=0o700)
        deployments = {endpoint["generation"]:{"binary":str(binary),"configuration":str(config),"evidence_root":str(evidence)}}
        deploy = self.root / "timed-deployments.json"; deploy.write_bytes(N.encode(deployments)); deploy.chmod(0o600)
        argv = [sys.executable,"-I","-B",str(ROOT / "deploy/mac_runtime_namespace_v4_gateway.py"),
                "--journal",receipt["path"],"--manifest-sha256",receipt["manifest_sha256"],
                "--deployments",str(deploy),"--deployments-sha256",N.U.sha(deploy.read_bytes()),
                "--active-generation","new","--role","recovery","--session-seconds","1"]
        frames = [{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}},
                  {"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}]
        before = time.monotonic()
        result = subprocess.run(argv,input=b"".join(N.encode(f) for f in frames),stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=12)
        self.assertNotEqual(0,result.returncode)
        self.assertIn(b"OwnerInterrupted",result.stderr)
        self.assertLess(time.monotonic()-before,12)
        replies = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([1],[value["id"] for value in replies])
        cleanup = json.loads((evidence / "owner-00000001/OWNER_RECEIPT.json").read_bytes())
        self.assertTrue(cleanup["wait_confirmed"])
        self.assertTrue(cleanup["clean_natural_eof"])
        self.opened(receipt)

    def test_actual_sigterm_during_dispatch_exits_even_when_unknown_recording_fails(self):
        for fail_unknown in (False, True):
            with self.subTest(fail_unknown=fail_unknown):
                endpoint,binary,config = self.native_fixture("accept-until-eof")
                suffix = "record-failed" if fail_unknown else "recorded"
                receipt = N.RouteJournal.create(self.root / ("signal-routes-"+suffix),[endpoint])
                evidence = self.root / ("signal-evidence-"+suffix); evidence.mkdir(mode=0o700)
                deployments = {endpoint["generation"]:{"binary":str(binary),"configuration":str(config),"evidence_root":str(evidence)}}
                deploy = self.root / ("signal-deployments-"+suffix+".json")
                deploy.write_bytes(N.encode(deployments)); deploy.chmod(0o600)
                wrapper = self.root / ("signal-fixture-"+suffix+".py")
                # The injection exists only in this inert subprocess fixture.
                # The product CLI continues to deny unqualified legacy keys.
                wrapper.write_text("import base64, importlib.util\n"
                    "spec=importlib.util.spec_from_file_location('signal_gateway',"+repr(str(ROOT / "deploy/mac_runtime_namespace_v4_gateway.py"))+")\n"
                    "G=importlib.util.module_from_spec(spec);spec.loader.exec_module(G)\n"
                    "class FixtureAuthority:\n def admit_new_key(self, **binding): pass\n"
                    "original_init=G.Gateway.__init__\n"
                    "def initialize(self,*args,**kwargs):\n"
                    " original_init(self,*args,**kwargs)\n"
                    " self.gate.authority=FixtureAuthority()\n"
                    " def dispatch(original):\n"
                    "  values=G.N.U.P.decode(base64.b64decode(original['request_base64'],validate=True))\n"
                    "  return self.pool.call_tool(original['endpoint'],'process_start',values)\n"
                    " self.gate.backend.dispatch_original=dispatch\n"
                    + (" def failed_unknown(key): raise OSError('fixture unknown event publication failed')\n self.journal.unknown=failed_unknown\n" if fail_unknown else "")
                    + "G.Gateway.__init__=initialize\nG.main()\n")
                argv = [sys.executable,"-I","-B",str(wrapper),"--journal",receipt["path"],
                        "--manifest-sha256",receipt["manifest_sha256"],"--deployments",str(deploy),
                        "--deployments-sha256",N.U.sha(deploy.read_bytes()),"--active-generation","new",
                        "--role","production","--session-seconds","60"]
                accepted = Path(endpoint["controller_state"]["path"]) / "fixture-accepted.jsonl"
                if accepted.exists(): accepted.unlink()
                child = subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
                self.children.append(child)
                frames = [{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}},
                          {"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"process_start","arguments":self.args()}},
                          {"jsonrpc":"2.0","id":3,"method":"ping","params":{}}]
                child.stdin.write(b"".join(N.encode(frame) for frame in frames));child.stdin.flush()
                ready_deadline=time.monotonic()+10
                while not accepted.exists() and child.poll() is None and time.monotonic()<ready_deadline:
                    time.sleep(0.01)
                self.assertTrue(accepted.exists(),"inert native dispatch never reached its durable fixture marker")
                child.send_signal(signal.SIGTERM)
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.fail("gateway swallowed SIGTERM during original dispatch and continued receiving")
                stdout,stderr=child.communicate(timeout=2)
                self.assertNotEqual(0,child.returncode)
                self.assertIn(b"OwnerInterrupted",stderr)
                self.assertEqual([1],[json.loads(line)["id"] for line in stdout.splitlines()])
                self.assertEqual(1,len(accepted.read_bytes().splitlines()))
                cleanup=json.loads((evidence/"owner-00000001/OWNER_RECEIPT.json").read_bytes())
                self.assertTrue(cleanup["wait_confirmed"])
                self.assertTrue(cleanup["clean_natural_eof"])
                reopened=self.opened(receipt)
                self.assertEqual("uncertain",reopened.original("key")["state"])
                self.assertEqual(["intent"] if fail_unknown else ["intent","unknown"],
                                 [row["kind"] for row in reopened.rows])

    def test_native_call_cleanup_failure_preserves_original_termination(self):
        endpoint,binary,config = self.native_fixture()
        child = self.child(endpoint,binary,config,"interrupted-call")
        interrupted = G.OwnerInterrupted("fixture original termination")
        cleanup_error = OSError("fixture receipt publication failed after wait")
        original_close = child.close
        def fail_after_close():
            original_close()
            raise cleanup_error
        with patch.object(child,"rpc",side_effect=interrupted), \
             patch.object(child,"close",side_effect=fail_after_close):
            with self.assertRaises(G.OwnerInterrupted) as raised:
                child.call_tool(endpoint,"process_status",{"host":"fixture-host","job_id":"original"})
        self.assertIs(interrupted,raised.exception)
        self.assertIs(cleanup_error,raised.exception.__cause__)
        self.assertTrue(child.receipt["wait_confirmed"])
        self.assertTrue(child.receipt["clean_natural_eof"])

    def test_native_initialization_cleanup_failure_preserves_original_termination(self):
        endpoint,binary,config = self.native_fixture()
        interrupted = G.OwnerInterrupted("fixture initialization termination")
        cleanup_error = OSError("fixture receipt publication failed after wait")
        original_close = S.NativeChild.close
        def fail_after_close(child):
            original_close(child)
            raise cleanup_error
        with patch.object(S.NativeChild,"rpc",side_effect=interrupted), \
             patch.object(S.NativeChild,"close",new=fail_after_close):
            with self.assertRaises(G.OwnerInterrupted) as raised:
                self.child(endpoint,binary,config,"interrupted-initialization")
        self.assertIs(interrupted,raised.exception)
        self.assertIs(cleanup_error,raised.exception.__cause__)
        receipt=json.loads((self.root/"interrupted-initialization/OWNER_RECEIPT.json").read_bytes())
        self.assertTrue(receipt["wait_confirmed"])
        self.assertTrue(receipt["clean_natural_eof"])


if __name__ == "__main__":
    unittest.main()
