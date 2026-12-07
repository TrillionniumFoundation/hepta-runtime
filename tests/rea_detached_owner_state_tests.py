#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Detached status must not mistake an exited, unreaped owner for a live owner."""
import ast
import json
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
from types import SimpleNamespace
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "src/mcp/runtime/jobs.rs").read_text()
STATUS = re.search(r'const STATUS_CODE: &str = r#"(.*?)"#;', SOURCE, re.S).group(1)
IDENTITY = next(node for node in ast.parse(STATUS).body
                if isinstance(node, ast.FunctionDef) and node.name == "process_identity")


def identity_function(pathlib_module, platform="linux", subprocess_module=subprocess):
    namespace = {"pathlib": pathlib_module, "sys": SimpleNamespace(platform=platform),
                 "subprocess": subprocess_module}
    exec(compile(ast.Module(body=[IDENTITY], type_ignores=[]), "actual-STATUS-identity", "exec"), namespace)
    return namespace["process_identity"]


def proc_fixture(state="S", ticks="34567", boot="owned-boot"):
    fields = [state] + ["0"] * 18 + [ticks]
    contents = {"/proc/123/stat": "123 (owned ) task) " + " ".join(fields),
                "/proc/sys/kernel/random/boot_id": boot + "\n"}
    reads = []

    class FixturePath:
        def __init__(self, path):
            self.path = path

        def read_text(self):
            reads.append(self.path)
            value = contents[self.path]
            if isinstance(value, Exception):
                raise value
            return value

    return identity_function(SimpleNamespace(Path=FixturePath)), contents, reads


class DetachedIdentityTests(unittest.TestCase):
    def test_live_identity_uses_state_and_ticks_from_one_stat_snapshot(self):
        for state in ("R", "S", "D", "T", "t", "I"):
            with self.subTest(state=state):
                identity, _, reads = proc_fixture(state=state)
                self.assertEqual(identity(123, require_live=True),
                                 {"kind": "proc_start_ticks", "value": "owned-boot:34567"})
                self.assertEqual(reads, ["/proc/123/stat", "/proc/sys/kernel/random/boot_id"])

    def test_dead_states_preserve_identity_only_callers_but_are_not_live(self):
        for state in ("Z", "X", "x"):
            with self.subTest(state=state):
                identity, _, reads = proc_fixture(state=state)
                self.assertEqual(identity(123),
                                 {"kind": "proc_start_ticks", "value": "owned-boot:34567"})
                reads.clear()
                self.assertIsNone(identity(123, require_live=True))
                self.assertEqual(reads, ["/proc/123/stat"])

    def test_unreadable_or_invalid_identity_remains_unknown(self):
        for raw in (FileNotFoundError("owned fixture exited"), "123 (truncated) Z", "bad stat"):
            with self.subTest(raw=repr(raw)):
                identity, contents, _ = proc_fixture()
                contents["/proc/123/stat"] = raw
                self.assertIsNone(identity(123, require_live=True))
        identity, _, _ = proc_fixture(ticks="invalid")
        self.assertIsNone(identity(123, require_live=True))
        identity, _, _ = proc_fixture(boot="")
        self.assertIsNone(identity(123, require_live=True))

    def test_non_linux_identity_keeps_original_ps_contract(self):
        calls = []

        def check_output(argv, **kwargs):
            calls.append((argv, kwargs))
            return "  original start time\n"

        identity = identity_function(None, "darwin", SimpleNamespace(check_output=check_output))
        for kwargs in ({}, {"require_live": True}):
            self.assertEqual(identity(123, **kwargs),
                             {"kind": "ps_lstart", "value": "original start time"})
        self.assertEqual(calls, [(["ps", "-p", "123", "-o", "lstart="],
                                  {"text": True, "timeout": 3})] * 2)

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open")
                         and hasattr(signal, "pidfd_send_signal"), "Linux atomic child custody required")
    def test_actual_exited_unreaped_child_keeps_identity_but_is_not_live(self):
        identity = identity_function(__import__("pathlib"))
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(30)"],
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
        fd = None
        try:
            fd = os.pidfd_open(child.pid, 0)
            before = identity(child.pid, require_live=True)
            self.assertIsNotNone(before)
            signal.pidfd_send_signal(fd, signal.SIGKILL)
            self.assertTrue(select.select([fd], [], [], 3)[0])
            fields = Path(f"/proc/{child.pid}/stat").read_text().rsplit(") ", 1)[1].split()
            self.assertEqual(fields[0], "Z")
            self.assertEqual(identity(child.pid), before)
            self.assertIsNone(identity(child.pid, require_live=True))
        finally:
            if fd is not None:
                try:
                    signal.pidfd_send_signal(fd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.close(fd)
            child.wait(timeout=5)

    @unittest.skipUnless(sys.platform == "linux" and hasattr(os, "pidfd_open")
                         and hasattr(signal, "pidfd_send_signal"), "Linux atomic child custody required")
    def test_original_owner_loss_assertions_hold_under_actual_subreaper(self):
        # A separate process deliberately retains the dead adopted supervisor
        # until the unchanged original owner-loss assertions have executed.
        code = r'''
import ctypes, importlib.util, json, os, pathlib, sys, time, unittest
library = ctypes.CDLL(None, use_errno=True)
if library.prctl(36, 1, 0, 0, 0) != 0:
    raise OSError(ctypes.get_errno(), "PR_SET_CHILD_SUBREAPER")
path = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("original_engine_owner", path)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
test = module.EngineOwnerTests("test_owner_loss_stays_unknown_and_never_deletes_scratch_on_status")
result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite([test]))
reaped, echild, deadline = [], False, time.monotonic() + 3
while time.monotonic() < deadline:
    try:
        pid, status = os.waitpid(-1, os.WNOHANG)
    except ChildProcessError:
        echild = True
        break
    if pid:
        reaped.append({"pid": pid, "status": status})
    else:
        time.sleep(.01)
report = {"tests_run": result.testsRun, "success": result.wasSuccessful(),
          "reaped": reaped, "observed_echild": echild}
print(json.dumps(report, sort_keys=True))
sys.exit(0 if result.wasSuccessful() and result.testsRun == 1 and reaped and echild else 1)
'''
        result = subprocess.run([sys.executable, "-I", "-B", "-c", code,
                                 str(ROOT / "tests/rea_engine_owner_tests.py")],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        report = json.loads(result.stdout)
        self.assertEqual(report["tests_run"], 1)
        self.assertTrue(report["success"])
        self.assertTrue(report["observed_echild"])
        self.assertTrue(report["reaped"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
