#!/usr/bin/env python3
"""Real-pipe cold-observer shutdown refusals; no model or installation claim."""
import copy
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest


ROOT = Path(__file__).resolve().parents[1]


def source_module(name):
    path = ROOT / "tests" / name
    module = types.ModuleType("shutdown_control_" + path.stem)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


agent = source_module("hia_current_native_agent.py")
shutdown = source_module("hia_current_native_agent_loaded.py")
TAIL = b'{"jsonrpc":"2.0","id":"unsolicited","result":{}}\n'
SERVICE = r'''import os, sys
tail = b'{"jsonrpc":"2.0","id":"unsolicited","result":{}}\n'
if sys.argv[1] == "pending":
    os.write(1, tail)
sys.stdin.buffer.read()
if sys.argv[1] == "tail":
    os.write(1, tail)
'''


class FreshAgentShutdownControls(unittest.TestCase):
    def observe(self, mode):
        stderr = tempfile.TemporaryFile(mode="w+b")
        process = subprocess.Popen([sys.executable, "-I", "-B", "-u", "-c", SERVICE, mode],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
            bufsize=0, start_new_session=True)
        pending = os.read(process.stdout.fileno(), len(TAIL)) if mode == "pending" else b""
        if mode == "pending":
            self.assertEqual(pending, TAIL)
        current = types.SimpleNamespace(process=process, stderr_file=stderr,
            initialized={}, protocol_records=[], pending_bytes=pending)
        records, saved = [], []
        error = None
        try:
            agent.close_recovery_transport(current, shutdown, records,
                                           lambda: saved.append(copy.deepcopy(records)))
        except ValueError as exc:
            error = str(exc)
        finally:
            if process.returncode is None:
                process.kill()
                process.wait(timeout=2)
            for stream in (process.stdin, process.stdout, stderr):
                if not stream.closed:
                    stream.close()
        self.assertEqual(len(records), 1)
        self.assertEqual(saved, [records])
        self.assertTrue(records[0]["exact_child_echild"])
        return records[0], error

    def test_clean_eof_preserves_one_completed_owned_session(self):
        row, error = self.observe("clean")
        self.assertIsNone(error)
        self.assertEqual(row["status"], "PASS")
        self.assertEqual(row["returncode"], 0)
        self.assertTrue(row["output_eof"])

    def test_actual_pending_native_frame_is_retained_and_refuses(self):
        row, error = self.observe("pending")
        self.assertIsNotNone(error)
        self.assertEqual(row["status"], "HOLD")
        self.assertEqual(row["pending_protocol_bytes"], len(TAIL))
        self.assertIn("pending_stdout_base64", row)

    def test_actual_unread_native_shutdown_frame_is_retained_and_refuses(self):
        row, error = self.observe("tail")
        self.assertIsNotNone(error)
        self.assertEqual(row["status"], "HOLD")
        self.assertEqual(row["stdout_tail"], {"bytes":len(TAIL),"sha256":sha256(TAIL).hexdigest()})
        self.assertIn("stdout_tail_base64", row)


if __name__ == "__main__":
    unittest.main(verbosity=2)
