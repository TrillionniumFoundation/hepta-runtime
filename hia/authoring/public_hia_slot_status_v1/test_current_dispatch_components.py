#!/usr/bin/env python3
"""Actual outer-process lifecycle controls; no synthetic compilation result."""
from __future__ import annotations
import argparse
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest

parser = argparse.ArgumentParser()
parser.add_argument("--compiler-root", type=Path, required=True)
args = parser.parse_args()
if not sys.flags.isolated or not sys.dont_write_bytecode:
    raise ValueError("isolated Python without bytecode writes required")
sys.path.insert(0, str(args.compiler_root.resolve(strict=True)))
from tools.hia_selfhost_process_owner import run_owned

path = Path(__file__).resolve().with_name("build_current_dispatch_components.py")
builder = types.ModuleType("current_dispatch_builder_lifecycle")
builder.__file__ = str(path)
exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), builder.__dict__)

PROGRAM = """import os,sys,time
from pathlib import Path
reader,writer=os.pipe()
child=os.fork()
if child==0:
    os.close(reader)
    os.setsid()
    Path('detached.pid').write_text(str(os.getpid()))
    os.write(writer,b'R')
    os.close(writer)
    time.sleep(60)
else:
    os.close(writer)
    assert os.read(reader,1)==b'R'
    os.close(reader)
    if sys.argv[1]=='timeout':time.sleep(60)
"""


class CurrentDispatchLifecycle(unittest.TestCase):
    def observe(self, mode, budget):
        with tempfile.TemporaryDirectory(prefix="hia-ordinary-outer-owner-") as tmp:
            folder = Path(tmp)
            owner = run_owned([sys.executable, "-I", "-S", "-B", "-c", PROGRAM, mode],
                cwd=folder, env={"PATH": os.defpath},
                stdout_path=folder / "child.stdout.raw", stderr_path=folder / "child.stderr.raw",
                receipt_path=folder / "owner.json", qualification_seconds=budget, cleanup_seconds=3)
            child = int((folder / "detached.pid").read_text())
            self.assertTrue(owner["cleanup"]["complete"])
            self.assertTrue(owner["cleanup"]["observed_echild"])
            self.assertEqual(owner["cleanup"]["remaining_direct_children"], [])
            self.assertTrue(any(event.get("pid") == child and event["kind"] == "owned_child_reaped"
                                for event in owner["events"]))
            with self.assertRaises(ProcessLookupError):
                os.kill(child, 0)
            return owner

    def test_success_requires_actual_detached_descendant_cleanup(self):
        owner = self.observe("success", 180)
        self.assertEqual(owner["returncode"], 0)
        self.assertTrue(builder.outer_driver_completed(owner))

    def test_timed_out_parent_and_detached_descendant_are_not_admitted(self):
        # A short fault-injection budget exercises the actual timeout path.
        # The production caller remains fixed at 180 seconds.
        owner = self.observe("timeout", 0.5)
        self.assertEqual(owner["status"], "QUALIFICATION_TIMEOUT")
        self.assertTrue(owner["timed_out"])
        self.assertFalse(builder.outer_driver_completed(owner))


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(CurrentDispatchLifecycle))
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit("all lifecycle controls must execute")
    raise SystemExit(0 if result.wasSuccessful() else 1)
