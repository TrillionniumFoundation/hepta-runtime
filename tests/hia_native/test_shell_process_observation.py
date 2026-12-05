#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Regression controls for process disappearance during native observation."""

import errno
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch


SOURCE = Path(__file__).resolve().parents[2] / "scripts" / "hia_native_shell_process_qualification.py"
SPEC = importlib.util.spec_from_file_location("hia_shell_process_observer", SOURCE)
observer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observer)


@unittest.skipUnless(sys.platform == "linux", "requires Linux procfs process identity")
class ProcessIdentityTests(unittest.TestCase):
    def child(self):
        return subprocess.Popen(
            [sys.executable, "-I", "-c", "import sys; sys.stdin.buffer.read(1)"],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def read_after_reap(self, child):
        def read(path, *args, **kwargs):
            self.assertEqual(path, Path(f"/proc/{child.pid}/stat"))
            # Open a real procfs descriptor while the child is alive. Reaping
            # before read deterministically exercises Linux's ESRCH path.
            with path.open("r") as stream:
                child.stdin.close()
                child.wait(timeout=3)
                return stream.read()
        return read

    def test_live_process_keeps_complete_identity(self):
        identity = observer.process_identity(os.getpid())
        self.assertEqual(identity["pid"], os.getpid())
        self.assertEqual(identity["ppid"], os.getppid())
        self.assertEqual(identity["pgid"], os.getpgid(0))
        self.assertEqual(identity["sid"], os.getsid(0))
        self.assertGreater(identity["starttime_ticks"], 0)
        self.assertTrue(identity["raw_stat"].startswith(str(os.getpid()) + " ("))

    def test_child_reaped_before_open_is_absent(self):
        with self.child() as child:
            child.stdin.close()
            child.wait(timeout=3)
            self.assertIsNone(observer.process_identity(child.pid))

    def test_child_reaped_after_open_is_absent(self):
        with self.child() as child:
            with patch.object(Path, "read_text", self.read_after_reap(child)):
                self.assertIsNone(observer.process_identity(child.pid))
            self.assertEqual(child.returncode, 0)

    def test_fork_observer_accepts_already_reaped_child(self):
        with self.child() as child:
            trace = {"records": [{"self_pid": os.getpid(), "action": 5,
                                  "phase": 1, "errno": 0, "result": child.pid}]}
            children = {}
            with patch.object(Path, "read_text", self.read_after_reap(child)):
                observer.remember_children(trace, os.getpid(), children)
            self.assertEqual(children, {})
            self.assertEqual(child.returncode, 0)

    def test_permission_failure_is_not_process_disappearance(self):
        failure = PermissionError(errno.EACCES, "procfs access denied")
        with patch.object(Path, "read_text", side_effect=failure):
            with self.assertRaises(PermissionError) as raised:
                observer.process_identity(os.getpid())
        self.assertIs(raised.exception, failure)

    def test_unrelated_io_failure_is_not_process_disappearance(self):
        failure = OSError(errno.EIO, "procfs read failure")
        with patch.object(Path, "read_text", side_effect=failure):
            with self.assertRaises(OSError) as raised:
                observer.process_identity(os.getpid())
        self.assertIs(raised.exception, failure)

    def test_malformed_process_stat_is_not_process_disappearance(self):
        with patch.object(Path, "read_text", return_value="malformed"):
            with self.assertRaisesRegex(ValueError, "malformed proc stat"):
                observer.process_identity(os.getpid())


if __name__ == "__main__":
    unittest.main()
