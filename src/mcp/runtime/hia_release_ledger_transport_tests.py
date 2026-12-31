# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source and isolated-interpreter controls for the original-lease transport.

No Worker, SSH connection, native policy or mutable journal is executed here.
The real transport source supplies parsing, operation matching, bounded pipe
capture and result rules. Local Python helpers exercise the actual pipe loop.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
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
        exchange = mock.Mock(return_value=(output, b"pending original intent" if exit_code else b""))
        with mock.patch.dict(self.scope, {"_capture": capture, "_bounded_exchange": exchange}):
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
        self.assertEqual(popen.call_args.kwargs["bufsize"], 0)
        self.assertIs(exchange.call_args.args[0], child)
        payload = self.scope["_loads"](exchange.call_args.args[1])
        self.assertEqual(payload["request"], value["request_json"])
        self.assertEqual(payload["source"].encode(), source)
        self.assertEqual(payload["config_sha256"], value["config_sha256"])
        self.assertLess(exchange.call_args.args[2] - time.monotonic(), 15)
        child.communicate.assert_not_called()
        child.poll.assert_not_called()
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

    @contextmanager
    def local_child(self, source, timeout=4):
        deadline = time.monotonic() + timeout
        child = subprocess.Popen([sys.executable, "-I", "-S", "-B", "-c", source],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, bufsize=0, start_new_session=True)
        try:
            yield child, deadline
        finally:
            self.scope["_retire_original_helper"](child, deadline)
            for stream in (child.stdin, child.stdout, child.stderr):
                stream.close()
            self.assertIsNotNone(child.returncode, "the owned test helper was not reaped")

    def test_real_pipes_preserve_large_input_and_simultaneous_bounded_output(self):
        source = '''import hashlib,sys
sys.stderr.buffer.write(b'e' * 65536)
sys.stderr.buffer.flush()
raw=sys.stdin.buffer.read()
sys.stdout.buffer.write(hashlib.sha256(raw).hexdigest().encode() + b'\\n')
sys.stdout.buffer.flush()
'''
        payload = bytes(range(256)) * 1024
        with self.local_child(source) as (child, deadline):
            out, err = self.scope["_bounded_exchange"](child, payload, deadline)
            self.assertEqual(out, hashlib.sha256(payload).hexdigest().encode() + b"\n")
            self.assertEqual(err, b"e" * 65536)
            self.assertEqual(child.returncode, 0)

    def test_real_pipes_accept_both_exact_output_limits(self):
        source = '''import sys
sys.stdin.buffer.read()
sys.stdout.buffer.write(b'o' * 65536)
sys.stdout.buffer.flush()
sys.stderr.buffer.write(b'e' * 65536)
sys.stderr.buffer.flush()
'''
        with self.local_child(source) as (child, deadline):
            out, err = self.scope["_bounded_exchange"](child, b"input", deadline)
            self.assertEqual(out, b"o" * 65536)
            self.assertEqual(err, b"e" * 65536)

    def test_real_pipe_overflow_reads_only_one_detection_byte_and_refuses(self):
        for name in ("stdout", "stderr"):
            with self.subTest(stream=name):
                source = ("import sys,time\nsys.stdin.buffer.read()\n"
                          f"sys.{name}.buffer.write(b'x' * 65537)\n"
                          f"sys.{name}.buffer.flush()\ntime.sleep(30)\n")
                with self.local_child(source) as (child, deadline):
                    descriptor = getattr(child, name).fileno()
                    original_read = os.read
                    seen = []

                    def observe_read(fd, count):
                        raw = original_read(fd, count)
                        if fd == descriptor:
                            seen.append((count, len(raw)))
                        return raw

                    with mock.patch.object(os, "read", side_effect=observe_read):
                        with self.assertRaisesRegex(ValueError, "bounded private helper " + name + " response exceeded"):
                            self.scope["_bounded_exchange"](child, b"input", deadline)
                    self.assertEqual(sum(size for _, size in seen), 65537)
                    self.assertTrue(all(0 < requested <= 65536 for requested, _ in seen))
                    self.assertIsNone(child.returncode, "failed capture must retain original leader custody")
                self.assertLess(child.returncode, 0)

    def test_real_stalled_input_uses_the_original_deadline_and_reaps(self):
        started = time.monotonic()
        with self.local_child("import time\ntime.sleep(30)\n", timeout=1.5) as (child, deadline):
            with self.assertRaisesRegex(TimeoutError, "original private helper pipe deadline expired"):
                self.scope["_bounded_exchange"](child, b"x" * (256 << 10), deadline)
        self.assertLess(time.monotonic() - started, 3)
        self.assertLess(child.returncode, 0)

    def test_eof_without_helper_exit_does_not_complete_the_transport(self):
        source = "import os,sys,time\nsys.stdin.buffer.read()\nos.close(1)\nos.close(2)\ntime.sleep(30)\n"
        with self.local_child(source, timeout=1.5) as (child, deadline):
            with self.assertRaises(subprocess.TimeoutExpired):
                self.scope["_bounded_exchange"](child, b"input", deadline)
        self.assertLess(child.returncode, 0)

    def test_cleanup_does_not_reap_the_original_leader_before_group_retirement(self):
        child = mock.Mock(returncode=None, pid=4321)
        sequence = []
        child.poll.side_effect = AssertionError("early poll loses original group custody")
        child.wait.side_effect = lambda **_: sequence.append("wait")
        with mock.patch.object(os, "killpg", side_effect=lambda *_: sequence.append("killpg")):
            self.scope["_retire_original_helper"](child, time.monotonic() + 1)
        self.assertEqual(sequence, ["killpg", "wait"])
        child.poll.assert_not_called()

    def test_real_pinned_helper_completes_the_original_request_transport(self):
        with tempfile.TemporaryDirectory(prefix="hepta-lease-transport-") as directory:
            # macOS can place temporary directories below the /var alias.
            # Give the unchanged no-follow transport an actual physical path.
            root = Path(directory).resolve(strict=True)
            helper = root / "helper.py"
            helper.write_text('''import json,sys
request=json.load(sys.stdin)
result={"argv":sys.argv,"operation":request["operation"],"request":request}
sys.stdout.buffer.write((json.dumps(result,sort_keys=True,separators=(",",":"),ensure_ascii=False)+"\\n").encode())
''')
            helper.chmod(0o600)
            helper_pin = hashlib.sha256(helper.read_bytes()).hexdigest()
            config = root / "config.json"
            config_raw = self.scope["_canonical"]({"helper": {"path": str(helper), "sha256": helper_pin}})
            config.write_bytes(config_raw)
            config.chmod(0o600)
            value = dict(self.invocation(), config_path=str(config),
                         config_sha256=hashlib.sha256(config_raw).hexdigest(),
                         config_json=config_raw.decode(), helper_path=str(helper),
                         helper_sha256=helper_pin)
            observed = self.scope["run"](value)
            result = self.scope["_loads"](observed["result_json"])
            self.assertEqual(result["request"], self.request)
            self.assertEqual(result["argv"], [str(helper), "--config", str(config),
                                              "--config-sha256", value["config_sha256"]])
            self.assertEqual(observed["child_exit_code"], 0)
            self.assertTrue(observed["child_reaped"])
            self.assertFalse(observed["worker_process_started"])
            self.assertFalse(observed["process_launch_authorized"])

    def test_aliased_capture_parent_is_still_refused_before_helper_launch(self):
        with tempfile.TemporaryDirectory(prefix="hepta-lease-transport-alias-") as directory:
            root = Path(directory).resolve(strict=True)
            pinned = root / "pinned"
            pinned.mkdir()
            helper = pinned / "helper.py"
            helper.write_bytes(b"raise AssertionError('refused fixture must not execute')\n")
            helper.chmod(0o600)
            helper_pin = hashlib.sha256(helper.read_bytes()).hexdigest()
            config = pinned / "config.json"
            config_raw = self.scope["_canonical"]({"helper": {"path": str(helper), "sha256": helper_pin}})
            config.write_bytes(config_raw)
            config.chmod(0o600)
            alias = root / "alias"
            alias.symlink_to(pinned, target_is_directory=True)
            value = dict(self.invocation(), config_path=str(alias / "config.json"),
                         config_sha256=hashlib.sha256(config_raw).hexdigest(),
                         config_json=config_raw.decode(), helper_path=str(helper),
                         helper_sha256=helper_pin)
            with mock.patch.object(subprocess, "Popen") as popen:
                with self.assertRaises(OSError):
                    self.scope["run"](value)
            popen.assert_not_called()
            self.assertEqual(self.scope["_capture"](str(config), value["config_sha256"],
                             65536, time.monotonic() + 15), config_raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)

