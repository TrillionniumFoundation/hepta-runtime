#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exercise the real Hepta MCP client against a deterministic local pipe peer."""

from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest


API = runpy.run_path(str(Path(__file__).with_name("hia_cross_host_stdout.py")))
TRANSPORT = "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4"
PEER = r'''
import json, sys
mode = sys.argv[1]
count = 0
for line in sys.stdin:
    req = json.loads(line)
    if "id" not in req:
        continue
    if req["method"] == "initialize":
        print(json.dumps(dict(jsonrpc="2.0", id=req["id"], result={})), flush=True)
        continue
    count += 1
    assert req["method"] == "tools/call" and req["params"]["name"] == "hia_verify"
    if count == 1:
        original = req["params"]
    else:
        assert count == 2 and req["params"] == original
        # A matching late frame can only be written after the caller times
        # out, stops observations and closes its stdin. No timing guess.
        assert sys.stdin.read() == ""
    digest = "a" * 64
    env = {"contract_version":"hepta.hia.agent-native.v1",
           "request_id":"hia_" + digest, "status":"unknown",
           "operation":{"host":"fixture","job_id":"original","request_sha256":digest,
                        "report_artifact":None},
           "error":{"code":"HIA_OPERATION_UNKNOWN","phase":"runtime_observation",
                    "retry_action":"observe_original","message":"x" * (100000 if mode=="full" else 32)}}
    if count == 2:
        if mode == "owner":
            env["operation"]["job_id"] = "different"
        if mode == "success":
            env = {"status":"completed", "result":{}}
    result = {"isError":True,"structuredContent":env,"content":[{"type":"text","text":json.dumps(env)}]}
    reply = json.dumps({"jsonrpc":"2.0","id":req["id"],"result":result})
    if count == 2:
        if mode == "id":
            reply = json.dumps({"jsonrpc":"2.0","id":req["id"]-1,"result":result})
        if mode == "duplicate-key":
            reply = '{"id":0,' + reply[1:]
        if mode == "extra":
            print(reply, flush=True)
        if mode == "partial":
            sys.stdout.write(reply)
            break
    print(reply, flush=True)
'''


class Controls(unittest.TestCase):
    def peer(self, mode):
        transport = API["tracked"](CLIENT)([sys.executable, "-IB", "-c", PEER, mode], timeout=5)
        self.addCleanup(transport.close)
        transport.timeout = 0.3
        args = {"request_key": "test/original"}
        observed = transport.call("hia_verify", args)
        self.assertEqual(observed["status"], "unknown")
        self.assertEqual(observed["error"]["retry_action"], "observe_original")
        self.assertTrue(transport.timed_out)
        self.assertEqual(transport.counter, 3)
        self.assertEqual(len(transport.protocol_records), 2)
        return transport

    def test_existing_observer_compiles_and_normal_exit_stays_clean(self):
        API["driver"]()
        entry = Path(__file__).with_name("hia_cross_host_stdout.py")
        for mode, flag in (("default", "m3-json-core"), ("arm64", "--group")):
            cli = subprocess.run([sys.executable, "-IB", entry, "--mode", mode, "--help"],
                                 check=True, text=True, capture_output=True, timeout=5)
            self.assertIn(flag, cli.stdout)
        client = API["tracked"](CLIENT)([sys.executable, "-IB", "-c", PEER, "clean"], timeout=5)
        self.addCleanup(client.close)
        record = {}
        API["finish"](client, record, incomplete=False)
        self.assertEqual(record, {"stdout_eof": True, "normal_exit": True,
                                  "exit_code": 0, "unconsumed_bytes": 0})

    def test_original_wait_first_does_leave_an_unconsumed_reply(self):
        client = self.peer("late")
        client.process.stdin.close()
        self.assertEqual(client.process.wait(timeout=2), 0)
        tail = client.pending_bytes + client.process.stdout.read()
        self.assertEqual(json.loads(tail)["result"]["structuredContent"]["status"], "unknown")
        self.assertTrue(tail.strip())

    def test_only_held_reply_is_observed_and_no_completion_is_granted(self):
        for mode in ("late", "full"):
            with self.subTest(mode=mode):
                client = self.peer(mode)
                record = {}
                API["finish"](client, record, incomplete=True, seconds=2)
                self.assertTrue(record["normal_exit"] and record["stdout_eof"])
                self.assertEqual(record["unconsumed_bytes"], 0)
                late = record["late_unknown"]
                self.assertFalse(late["grants_completion"])
                self.assertEqual(late["response"]["result"], client.protocol_records[-1]["response"]["result"])
                self.assertEqual(len(client.protocol_records), 2)
                self.assertEqual(late["request"]["id"], 3)
                if mode == "full":
                    self.assertGreater(late["bytes"], 131072)

    def test_changed_or_unexpected_reply_still_fails(self):
        for mode in ("late", "owner", "success", "id", "duplicate-key", "extra",
                     "partial", "new-request", "within-budget", "over-limit"):
            with self.subTest(mode=mode):
                client = self.peer(mode)
                if mode == "new-request":
                    client.written = client.written.replace(b"original", b"other")
                if mode == "within-budget":
                    client.timed_out = False
                if mode == "over-limit":
                    client.pending_bytes = b"x" * (API["LIMIT"] + 1)
                record = {}
                with self.assertRaises(ValueError):
                    API["finish"](client, record, incomplete=mode != "late", seconds=2)
                self.assertFalse(record["normal_exit"])
                self.assertGreater(record["unconsumed_bytes"], 0)
                self.assertNotIn("late_unknown", record)


if __name__ == "__main__":
    if not sys.flags.isolated or not sys.dont_write_bytecode or sys.flags.optimize or len(sys.argv) != 2:
        raise ValueError("use python3 -IB tests/check_hia_cross_host_stdout.py HEPTA")
    source = Path(sys.argv.pop()) / "tools/hia_agent_native_transport.py"
    if sha256(source.read_bytes()).hexdigest() != TRANSPORT:
        raise ValueError("exact Hepta transport required")
    CLIENT = runpy.run_path(str(source))["MCPStdio"]
    unittest.main(verbosity=2)
