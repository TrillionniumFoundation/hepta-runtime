#!/usr/bin/env python3
"""Real-child remaining-budget and failed-cost controls for cold observation."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest


ROOT = Path(__file__).resolve().parents[1]


def source_module(name):
    path = ROOT / "tests" / name
    module = types.ModuleType("native_control_" + path.stem)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


agent = source_module("hia_current_native_agent.py")
shutdown = source_module("hia_current_native_agent_loaded.py")
consumer = source_module("hia_current_native_acceptance.py")


class FreshAgentNativeControlBudget(unittest.TestCase):
    def invoke(self, root, script, *, deadline=None):
        rows, saved = [], []
        value, error = None, None
        try:
            value = agent.capture_native_control([sys.executable, "-I", "-B", "-u", "-c", script],
                root, "control", cwd=root, env={}, packet=b"original-query",
                consumer=consumer, shutdown=shutdown, records=rows,
                persist=lambda: saved.append(copy.deepcopy(rows)), deadline=deadline)
        except (ValueError, AssertionError) as exc:
            error = str(exc)
        return value, error, rows, saved

    def test_expired_shared_deadline_does_not_spawn_or_mint_an_attempt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = root / "started"
            script = "from pathlib import Path; Path(" + repr(str(marker)) + ").write_text('started')"
            value, error, rows, saved = self.invoke(root, script, deadline=time.monotonic() - 1)
            self.assertIsNone(value)
            self.assertIsNotNone(error)
            self.assertFalse(marker.exists())
            self.assertEqual(rows, [])
            self.assertEqual(saved, [])
            self.assertEqual(list(root.iterdir()), [])

    def test_slow_actual_child_shares_original_deadline_and_failed_cost_is_retained(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            started = time.monotonic()
            deadline = started + 0.2
            value, error, rows, saved = self.invoke(root,
                "import sys,time; sys.stdin.buffer.read(); print('{\"job_id\":\"original\"}',flush=True); time.sleep(30)",
                deadline=deadline)
            self.assertLess(time.monotonic() - started, 1)
            self.assertIsNone(value)
            self.assertIsNotNone(error)
            self.assertEqual(len(rows), 1)
            self.assertEqual(saved, [rows])
            self.assertEqual(rows[0]["shared_cleanup_deadline"], deadline)
            self.assertTrue(rows[0]["exact_child_echild"])
            self.assertTrue(rows[0]["cleanup_confirmed"])
            self.assertGreater(rows[0]["work_elapsed_seconds"], 0)
            self.assertFalse(rows[0]["automatic_retry"])
            self.assertEqual(json.loads((root / "control/stdout.raw").read_bytes()), {"job_id":"original"})

    def test_original_unbounded_phase_failure_retains_its_exact_command_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            value, error, rows, saved = self.invoke(root,
                "import sys; sys.stdin.buffer.read(); print('{\"job_id\":\"original\"}'); sys.exit(7)")
            self.assertIsNone(value)
            self.assertIsNotNone(error)
            self.assertEqual(len(rows), 1)
            self.assertEqual(saved, [rows])
            self.assertEqual(rows[0]["exit_code"], 7)
            self.assertEqual(rows[0]["timeout_seconds"], 15)
            self.assertGreater(rows[0]["elapsed_ns"], 0)
            self.assertEqual(rows[0], json.loads((root / "control.command.json").read_bytes()))

    def test_completed_actual_control_keeps_its_original_json_and_same_deadline(self):
        with tempfile.TemporaryDirectory() as temporary:
            deadline = time.monotonic() + 2
            value, error, rows, saved = self.invoke(Path(temporary),
                "import sys; assert sys.stdin.buffer.read() == b'original-query'; print('{\"job_id\":\"original\"}')",
                deadline=deadline)
            self.assertIsNone(error)
            self.assertEqual(value, {"job_id":"original"})
            self.assertEqual(rows[0]["shared_cleanup_deadline"], deadline)
            self.assertEqual(saved, [rows])
            self.assertTrue(rows[0]["exact_child_echild"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
