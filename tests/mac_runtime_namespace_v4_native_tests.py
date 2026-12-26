#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Native-format adapter controls with inert transport; no Rust execution claim."""
import base64
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


T = load("namespace_v4_base_controls", ROOT / "tests/mac_runtime_namespace_v4_tests.py")
A = load("namespace_v4_native_adapter", ROOT / "deploy/mac_runtime_namespace_v4_native.py")
N = T.N


class InertNativeTransport:
    def __init__(self, control):
        self.control = control
        self.calls = []
        self.role = "production"
        self.retained = None
        self.lose_start_reply = False
        self.mutate = lambda value: value
        self.management_job = None
        self.management_raw = None

    def call_tool(self, endpoint, method, arguments):
        self.calls.append((copy.deepcopy(endpoint), method, copy.deepcopy(arguments)))
        entry = self.control.journal.original(arguments.get("idempotency_key", "key"))
        if method == "process_observe_original_v4":
            observation = None
            if self.retained is not None:
                observation = N.U.P.decode(self.retained)
                observation.update(observation_only=True, retried_launch=False, launch=None)
            value = {"schema":"hepta.operator.original-observation.v4", "role":self.role,
                "host":endpoint["host"], "ssh_target":endpoint["ssh_target"],
                "request_key":entry["key"], "request_digest":N.native_request_digest(arguments),
                "controller_state":endpoint["controller_state"], "remote_namespace":endpoint["remote_namespace"],
                "observation_only":True,"absence_authorizes_replay":False,"observation":observation}
            return N.encode(self.mutate(copy.deepcopy(value)))
        if method == "process_start":
            assert self.role == "production"
            reply = self.control.backend.response(entry)
            self.retained = base64.b64decode(reply["response_base64"])
            if self.lose_start_reply:
                raise TimeoutError("native-format fixture lost its accepted response")
            return self.retained
        if self.management_raw is not None:
            return self.management_raw
        return N.encode({"job_id":self.management_job or arguments["job_id"], "state":"succeeded"})


class NativeControls(unittest.TestCase):
    setUp = T.Controls.setUp
    tearDown = T.Controls.tearDown
    opened = T.Controls.opened
    args = T.Controls.args

    def configured(self):
        self.journal = self.opened()
        self.transport = InertNativeTransport(self)
        self.adapter = A.NativeReceiptAdapter(self.transport)
        self.gateway = N.DispatchGate(self.journal, self.adapter, authority=self.authority)
        return self.gateway

    def test_exact_native_receipt_roundtrip_binds_inner_job_and_no_replay(self):
        gate = self.configured()
        result = gate.submit("process_start", "key", self.args(), "new")
        self.assertEqual("fixture-key", result["job_id"])
        self.assertEqual(result, gate.submit("process_start", "key", self.args(), "new"))
        self.assertEqual(["process_observe_original_v4", "process_start", "process_observe_original_v4"],
                         [call[1] for call in self.transport.calls])

    def test_lost_native_reply_reconciles_in_recovery_without_another_start(self):
        gate = self.configured()
        self.transport.lose_start_reply = True
        with self.assertRaises(N.UnknownOriginal):
            gate.submit("process_start", "key", self.args(), "new")
        self.transport.role = "recovery"
        result = gate.recover_original("key")
        self.assertEqual("fixture-key", result["job_id"])
        self.assertEqual(1, sum(call[1] == "process_start" for call in self.transport.calls))

    def test_native_absence_is_unknown_and_has_no_dispatch_side_effect(self):
        gate = self.configured()
        self.journal.reserve(N._request("process_start", "key", self.args()),
                             self.endpoints[1], authority=self.authority)
        self.transport.role = "recovery"
        with self.assertRaises(N.UnknownOriginal):
            gate.recover_original("key")
        self.assertEqual(["process_observe_original_v4"], [x[1] for x in self.transport.calls])

    def test_changed_physical_proof_or_digest_refuses_before_native_start(self):
        for field in ("host", "ssh_target", "request_key", "request_digest", "controller_state", "remote_namespace"):
            gate = self.configured()
            def change(value):
                value[field] = "different"
                return value
            self.transport.mutate = change
            with self.assertRaises(N.UnknownOriginal):
                gate.submit("process_start", "key", self.args(), "new")
            self.assertEqual(0, sum(x[1] == "process_start" for x in self.transport.calls))
            gate.close()
            # Retain each failed journal, then construct a genuinely new fixture.
            self.tearDown()
            self.setUp()

    def test_recovery_child_never_receives_start_when_native_record_is_absent(self):
        gate = self.configured()
        self.transport.role = "recovery"
        with self.assertRaises(N.UnknownOriginal):
            gate.submit("process_start", "key", self.args(), "new")
        self.assertEqual(["process_observe_original_v4"], [x[1] for x in self.transport.calls])

    def test_management_response_different_job_is_rejected(self):
        gate = self.configured()
        gate.submit("process_start", "key", self.args(), "new")
        self.transport.role = "recovery"
        self.transport.management_job = "another-job"
        with self.assertRaisesRegex(ValueError, "another original"):
            gate.manage("process_status", "key", "fixture-host", "fixture-key")

    def test_full_sized_two_stream_reads_preserve_original_limit_and_bytes(self):
        gate = self.configured()
        gate.submit("process_start", "key", self.args(), "new")
        self.transport.role = "recovery"
        for label, data in (("ascii", b"A" * 16384), ("control", b"\0" * 16384)):
            with self.subTest(label=label):
                part = {"offset":0, "next_offset":len(data), "size":len(data), "eof":True,
                        "bytes_hex":data.hex(), "text":data.decode("utf-8", errors="replace")}
                value = {"job_id":"fixture-key", "stdout":part, "stderr":part, "audit_recorded":True}
                self.transport.management_raw = N.encode(value)
                self.assertGreater(len(self.transport.management_raw), 65536)
                arguments = {"host":"fixture-host", "job_id":"fixture-key", "limit":16384,
                             "stdout_offset":0, "stderr_offset":0}
                actual = gate.manage("process_read", "key", "fixture-host", "fixture-key", arguments)
                self.assertEqual(value, actual)
                self.assertEqual(arguments, self.transport.calls[-1][2])
                print(json.dumps({"scope":"inert native-format full read", "case":label,
                                  "each_stream_bytes":len(data), "inner_encoded_bytes":len(self.transport.management_raw)}))
        self.assertEqual(1, sum(call[1] == "process_start" for call in self.transport.calls))

    def test_management_inner_byte_boundary_accepts_exact_and_refuses_one_more(self):
        gate = self.configured()
        gate.submit("process_start", "key", self.args(), "new")
        self.transport.role = "recovery"
        value = {"job_id":"fixture-key", "padding":""}
        value["padding"] = "x" * (N.MAX_MANAGEMENT_RESPONSE - len(N.encode(value)))
        exact = N.encode(value)
        self.assertEqual(N.MAX_MANAGEMENT_RESPONSE, len(exact))
        self.transport.management_raw = exact
        self.assertEqual(value, gate.manage("process_read", "key", "fixture-host", "fixture-key"))
        value["padding"] += "x"
        self.transport.management_raw = N.encode(value)
        self.assertEqual(N.MAX_MANAGEMENT_RESPONSE + 1, len(self.transport.management_raw))
        with self.assertRaisesRegex(ValueError, "management response"):
            gate.manage("process_read", "key", "fixture-host", "fixture-key")
        self.assertEqual(1, sum(call[1] == "process_start" for call in self.transport.calls))


if __name__ == "__main__":
    unittest.main()
