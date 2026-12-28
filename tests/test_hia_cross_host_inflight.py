#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""The in-flight fixture holds and releases a real private SQLite writer."""
import importlib.util
import json
from pathlib import Path
import select
import sqlite3
import subprocess
import sys
import tempfile
import unittest

path = Path(__file__).with_name("hia_cross_host_inflight.py")
spec = importlib.util.spec_from_file_location("cross_host_inflight_controls", path)
gate = importlib.util.module_from_spec(spec)
exec(compile(path.read_bytes(), str(path), "exec"), gate.__dict__)


class InflightControl(unittest.TestCase):
    def test_actual_private_writer_hold_releases_without_changing_data(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "state.sqlite3"
            db = sqlite3.connect(path, isolation_level=None, timeout=0)
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE evidence(value TEXT)")
            db.execute("INSERT INTO evidence VALUES ('original')")
            child = subprocess.Popen([sys.executable, "-I", "-B", "-c", gate.lock_source(), str(path)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                locked = json.loads(child.stdout.readline())
                self.assertEqual(locked["phase"], "locked")
                self.assertEqual(locked["hold_limit_seconds"], 8)
                with self.assertRaises(sqlite3.OperationalError):
                    db.execute("BEGIN IMMEDIATE")
                stdout, stderr = child.communicate(b"release\n", timeout=5)
                self.assertEqual(child.returncode, 0, stderr)
                self.assertEqual(stderr, b"")
                self.assertTrue(json.loads(stdout)["explicit"])
                db.execute("BEGIN IMMEDIATE")
                db.execute("ROLLBACK")
                self.assertEqual(db.execute("SELECT value FROM evidence").fetchall(), [("original",)])
            finally:
                if child.poll() is None:
                    child.communicate(b"release\n", timeout=10)
                db.close()


if __name__ == "__main__":
    unittest.main()
