#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""The readiness probe must finish before a persistent SSE connection closes."""
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import urllib.request

spec = importlib.util.spec_from_file_location(
    "runtime_http_probe", Path(__file__).resolve().parents[1] / "deploy/runtime_http_probe.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class Response(io.BytesIO):
    def __init__(self, data, content_type="text/event-stream", status=200):
        super().__init__(data)
        self.headers = {"Content-Type": content_type}
        self.status = status


class ProbeTests(unittest.TestCase):
    def test_persistent_stream_returns_original_reply_without_waiting_for_eof(self):
        release = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b': keepalive\n\ndata: {"method":"ping"}\n\n'
                                 b'data: {"jsonrpc":"2.0","id":7,"result":{}}\n\n')
                self.wfile.flush()
                release.wait(5)
                self.close_connection = True

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen("http://127.0.0.1:%s/" % server.server_port,
                                        timeout=1) as response:
                self.assertEqual(probe.read_rpc(response, 7)["id"], 7)
            self.assertFalse(release.is_set())
        finally:
            release.set()
            server.shutdown()
            server.server_close()
            thread.join()

    def test_multiline_sse_ignores_unrelated_response(self):
        response = Response(b'data:\n\ndata: {"id":8}\n\ndata: {"id":7,\ndata: "result":{}}\n\n')
        self.assertEqual(probe.read_rpc(response, 7), {"id": 7, "result": {}})

    def test_json_response_and_mismatched_identity(self):
        self.assertEqual(probe.read_rpc(Response(b'{"id":7}', "application/json"), 7),
                         {"id": 7})
        with self.assertRaises(RuntimeError):
            probe.read_rpc(Response(b'{"id":8}', "application/json"), 7)

    def test_acknowledgment_is_not_a_request_result(self):
        self.assertIsNone(probe.read_rpc(Response(b"", status=202), None))
        with self.assertRaises(RuntimeError):
            probe.read_rpc(Response(b"", status=202), 7)

    def test_missing_original_response_fails(self):
        with self.assertRaises(RuntimeError):
            probe.read_rpc(Response(b'data: {"method":"ping"}\n\n'), 7)


class IdentityProbeTests(unittest.TestCase):
    def response(self, value, content_type):
        raw = json.dumps(value, separators=(",", ":")).encode()
        if content_type == "text/event-stream":
            raw = b"data: \nid: 0\nretry: 3000\n\ndata: " + raw + b"\n\n"
        return Response(raw, content_type)

    def test_boolean_response_cannot_impersonate_integer_request(self):
        for content_type in ("application/json", "text/event-stream"):
            for actual, expected in ((True, 1), (False, 0)):
                with self.subTest(content_type=content_type, actual=actual):
                    response = self.response({"id": actual, "result": {}}, content_type)
                    with self.assertRaisesRegex(RuntimeError, "response identity"):
                        probe.read_rpc(response, expected)

    def test_fractional_json_number_cannot_impersonate_integer_request(self):
        for content_type in ("application/json", "text/event-stream"):
            with self.subTest(content_type=content_type):
                response = self.response({"id": 7.0, "result": {}}, content_type)
                with self.assertRaisesRegex(RuntimeError, "response identity"):
                    probe.read_rpc(response, 7)

    def test_non_object_json_cannot_supply_response_identity(self):
        for content_type in ("application/json", "text/event-stream"):
            for value in (None, True, 7, "7", [], [{"id": 7}]):
                with self.subTest(content_type=content_type, value=value):
                    with self.assertRaisesRegex(RuntimeError, "JSON object"):
                        probe.read_rpc(self.response(value, content_type), 7)

    def test_null_or_container_response_id_is_rejected(self):
        for content_type in ("application/json", "text/event-stream"):
            for value in (None, [], {}):
                with self.subTest(content_type=content_type, value=value):
                    response = self.response({"id": value, "result": {}}, content_type)
                    with self.assertRaisesRegex(RuntimeError, "response identity"):
                        probe.read_rpc(response, 7)

    def test_invalid_request_identity_is_refused_before_reading(self):
        for request_id in (True, False, 1.0, [], {}):
            with self.subTest(request_id=request_id):
                response = self.response({"id": 1, "result": {}}, "application/json")
                with self.assertRaisesRegex(RuntimeError, "request identity"):
                    probe.read_rpc(response, request_id)
                self.assertEqual(response.tell(), 0)

    def test_string_and_integer_ids_remain_distinct(self):
        for actual, expected in (("7", 7), (7, "7")):
            with self.subTest(actual=actual, expected=expected):
                response = self.response({"id": actual, "result": {}}, "application/json")
                with self.assertRaisesRegex(RuntimeError, "original request"):
                    probe.read_rpc(response, expected)

    def test_sse_skips_other_valid_identity_types(self):
        response = Response(b'data: {"id":"7","result":{"wrong":true}}\n\n'
                            b'data: {"id":7,"result":{"original":true}}\n\n')
        self.assertEqual(probe.read_rpc(response, 7),
                         {"id": 7, "result": {"original": True}})

    def test_valid_text_and_integer_ids_keep_the_original_reply(self):
        for content_type in ("application/json", "text/event-stream"):
            for request_id in (0, -7, 7, "7", "probe/ready"):
                with self.subTest(content_type=content_type, request_id=request_id):
                    value = {"jsonrpc": "2.0", "id": request_id, "result": {"ready": True}}
                    self.assertEqual(probe.read_rpc(self.response(value, content_type), request_id),
                                     value)

    def test_original_error_response_keeps_its_identity_and_payload(self):
        for content_type in ("application/json", "text/event-stream"):
            with self.subTest(content_type=content_type):
                value = {"jsonrpc": "2.0", "id": 7,
                         "error": {"code": -32603, "message": "unavailable"}}
                self.assertEqual(probe.read_rpc(self.response(value, content_type), 7), value)


class EnvelopeProbeTests(unittest.TestCase):
    def run_probe(self, changes=None, content_type="application/json"):
        changes = changes or {}
        self.calls = []
        configuration = {"schema": "hepta-effective-config-v1", "hosts": [],
                         "limits": {"concurrent_execution": "unbounded_by_runtime"}}
        replies = {
            "initialize": {"jsonrpc": "2.0", "id": 1,
                           "result": {"protocolVersion": "2025-03-26"}},
            "tools/call": {"jsonrpc": "2.0", "id": 2, "result": {
                "content": [{"type": "text", "text": json.dumps(configuration)}]}},
        }
        for method, transform in changes.items():
            replies[method] = transform(replies[method])

        def open_response(request, timeout):
            self.assertEqual(timeout, 10)
            self.assertEqual(request.full_url, "http://127.0.0.1:8790/mcp")
            if request.get_method() == "DELETE":
                self.calls.append("DELETE")
                return Response(b"", status=202)
            payload = json.loads(request.data)
            method = payload["method"]
            self.calls.append(method)
            if method == "notifications/initialized":
                return Response(b"", status=202)
            raw = json.dumps(replies[method], separators=(",", ":")).encode()
            if content_type == "text/event-stream":
                raw = b"data: \nid: 0\nretry: 3000\n\ndata: " + raw + b"\n\n"
            response = Response(raw, content_type)
            response.headers["Mcp-Session-Id"] = "probe-owned-session"
            return response

        with tempfile.TemporaryDirectory() as directory:
            token = Path(directory) / "token"
            token.write_text("private-probe-test-token")
            token.chmod(0o600)
            with mock.patch.object(probe.urllib.request, "urlopen", side_effect=open_response):
                return probe.probe("http://127.0.0.1:8790/mcp", token)

    def test_actual_probe_accepts_complete_json_and_sse_replies(self):
        for content_type in ("application/json", "text/event-stream"):
            with self.subTest(content_type=content_type):
                self.assertEqual(self.run_probe(content_type=content_type), {
                    "concurrent_execution": "unbounded_by_runtime", "host_count": 0,
                    "schema": "hepta-effective-config-v1"})
                self.assertEqual(self.calls,
                                 ["initialize", "notifications/initialized", "tools/call", "DELETE"])

    def test_actual_probe_rejects_missing_or_wrong_protocol_version(self):
        for method in ("initialize", "tools/call"):
            for version in (None, "1.0", 2.0):
                with self.subTest(method=method, version=version):
                    def change(value):
                        if version is None:
                            value.pop("jsonrpc")
                        else:
                            value["jsonrpc"] = version
                        return value
                    with self.assertRaisesRegex(RuntimeError, "invalid JSON-RPC"):
                        self.run_probe({method: change})
                    self.assertEqual(self.calls[-1], "DELETE")
                    if method == "initialize":
                        self.assertEqual(self.calls, ["initialize", "DELETE"])

    def test_actual_probe_rejects_ambiguous_or_missing_result(self):
        for content_type in ("application/json", "text/event-stream"):
            for method in ("initialize", "tools/call"):
                for ambiguous in (True, False):
                    with self.subTest(content_type=content_type, method=method, ambiguous=ambiguous):
                        def change(value):
                            if ambiguous:
                                value["error"] = {"code": -32603, "message": "private-peer-detail"}
                            else:
                                value.pop("result")
                            return value
                        with self.assertRaisesRegex(RuntimeError, "invalid JSON-RPC") as error:
                            self.run_probe({method: change}, content_type)
                        self.assertNotIn("private-peer-detail", str(error.exception))
                        self.assertEqual(self.calls[-1], "DELETE")

    def test_actual_probe_reports_rpc_error_without_peer_payload(self):
        for method in ("initialize", "tools/call"):
            with self.subTest(method=method):
                def change(value):
                    value.pop("result")
                    value["error"] = {"code": -32603, "message": "private-peer-detail"}
                    return value
                with self.assertRaisesRegex(RuntimeError, "request returned an error") as error:
                    self.run_probe({method: change})
                self.assertNotIn("private-peer-detail", str(error.exception))
                self.assertEqual(self.calls[-1], "DELETE")


if __name__ == "__main__":
    unittest.main()
