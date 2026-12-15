# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Mock-only controls for the fixed original-lease transport.

No Worker, SSH connection, native policy or mutable journal is executed here.
The real transport source supplies parsing, operation matching and result rules.
"""
import json
from pathlib import Path
import subprocess
import unittest
from unittest import mock

SOURCE = Path(__file__).with_name("hia_release_ledger_transport.py")


class OriginalLeaseTransportTests(unittest.TestCase):
    def setUp(self):
        self.scope = {"__name__": "original_lease_transport_controls"}
        exec(compile(SOURCE.read_bytes(), str(SOURCE), "exec"), self.scope)
        self.request = {
            "schema": "hepta.hia.installed-release-ledger-helper-request.v1",
            "operation": "observe",
            "subject_sha256": "1" * 64,
            "lease_sha256": "2" * 64,
            "body_sha256": "3" * 64,
            "job_sha256": "4" * 64,
        }

    def invocation(self, transport="observe_original", operation="observe"):
        request = dict(self.request, operation=operation)
        return {
            "operation": transport,
            "config_path": "/fixed/config.json",
            "config_sha256": "5" * 64,
            "config_json": self.scope["_canonical"]({
                "helper": {"path": "/fixed/helper.py", "sha256": "6" * 64},
            }).decode(),
            "helper_path": "/fixed/helper.py",
            "helper_sha256": "6" * 64,
            "request_json": self.scope["_canonical"](request).decode(),
            "timeout_seconds": 15,
        }

    def test_only_the_two_fixed_operation_pairs_preserve_the_complete_request(self):
        for transport, operation in [
            ("invoke_bound", "bind_first_owner"),
            ("observe_original", "observe"),
        ]:
            value = self.invocation(transport, operation)
            actual = self.scope["_original_request"](value)
            self.assertEqual(actual, dict(self.request, operation=operation))
            self.assertEqual(self.scope["_canonical"](actual).decode(), value["request_json"])

    def test_crossed_and_other_operations_are_refused(self):
        for transport, operation in [
            ("observe_original", "bind_first_owner"),
            ("invoke_bound", "observe"),
            ("observe_original", "fence_original"),
            ("observe_original", "recover"),
            ("observe_original", "release"),
            ("capture_config", "observe"),
            ("unknown", "observe"),
        ]:
            with self.subTest(transport=transport, operation=operation):
                with self.assertRaises(ValueError):
                    self.scope["_original_request"](self.invocation(transport, operation))

    def test_missing_unknown_duplicate_and_nonobject_requests_are_refused(self):
        base = self.invocation()
        original = base["request_json"]
        values = [None, [], 1, {"operation": "observe"},
                  dict(self.request, unknown=False),
                  dict(self.request, schema="different")]
        for value in values:
            changed = dict(base, request_json=self.scope["_canonical"](value).decode())
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.scope["_original_request"](changed)
        duplicate = original.replace('"operation":"observe"', '"operation":"observe","operation":"observe"')
        with self.assertRaises(ValueError):
            self.scope["_original_request"](dict(base, request_json=duplicate))

    def test_canonical_whole_request_bytes_are_required(self):
        value = self.invocation()
        for raw in [value["request_json"].rstrip(), value["request_json"] + "\n",
                    json.dumps(self.request, indent=2) + "\n"]:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    self.scope["_original_request"](dict(value, request_json=raw))

    def test_unknown_transport_does_not_capture_or_spawn(self):
        with mock.patch.dict(self.scope, {"_capture": mock.Mock(side_effect=AssertionError("capture"))}):
            with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("spawn")):
                with self.assertRaises(ValueError):
                    self.scope["run"]({"operation": "recover"})

    def transport_case(self, *, exit_code=0, output=None):
        value = self.invocation()
        source = b"# fixed helper fixture, never executed\n"
        if output is None:
            output = self.scope["_canonical"]({"operation": "observe", "changed": False})
        captures = []

        def capture(path, pin, limit, deadline):
            captures.append((path, pin, limit))
            if path == value["config_path"]:
                return value["config_json"].encode()
            self.assertEqual((path, pin), (value["helper_path"], value["helper_sha256"]))
            return source

        child = mock.Mock()
        child.returncode = exit_code
        child.poll.return_value = exit_code
        child.communicate.return_value = (output, b"pending original intent" if exit_code else b"")
        with mock.patch.dict(self.scope, {"_capture": capture}):
            with mock.patch.object(subprocess, "Popen", return_value=child) as popen:
                if exit_code:
                    with self.assertRaises(RuntimeError):
                        self.scope["run"](value)
                    result = None
                else:
                    result = self.scope["run"](value)
        self.assertEqual(captures, [
            (value["config_path"], value["config_sha256"], 65536),
            (value["helper_path"], value["helper_sha256"], 1048576),
        ])
        self.assertEqual(popen.call_count, 1)
        argv = popen.call_args.args[0]
        self.assertEqual(argv[:5], ["/usr/bin/python3", "-I", "-S", "-B", "-c"])
        self.assertEqual(argv[5], self.scope["_CHILD"])
        self.assertTrue(popen.call_args.kwargs["start_new_session"])
        payload = self.scope["_loads"](child.communicate.call_args.args[0])
        self.assertEqual(payload["request"], value["request_json"])
        self.assertEqual(payload["source"].encode(), source)
        self.assertEqual(payload["config_sha256"], value["config_sha256"])
        self.assertLess(child.communicate.call_args.kwargs["timeout"], 15)
        child.wait.assert_not_called()
        return result

    def test_observation_uses_the_fixed_child_and_preserves_all_original_request_bytes(self):
        result = self.transport_case()
        self.assertEqual(self.scope["_loads"](result["result_json"]), {"operation": "observe", "changed": False})
        self.assertFalse(result["worker_process_started"])
        self.assertFalse(result["process_launch_authorized"])
        self.assertTrue(result["child_reaped"])

    def test_pending_or_failed_helper_never_becomes_an_absent_result(self):
        self.assertIsNone(self.transport_case(exit_code=1, output=b""))


if __name__ == "__main__":
    unittest.main(verbosity=2)
