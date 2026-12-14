#!/usr/bin/env python3
"""Offline tests only: all databases live under this isolated private directory."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent
os.umask(0o077)
WORK = ROOT / "test_work"
WORK.mkdir(mode=0o700, exist_ok=True)

def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    value = importlib.util.module_from_spec(spec)
    sys.modules[name] = value
    spec.loader.exec_module(value)
    return value

original = module("original_dispatcher_test", "release_dispatcher_original.py")
proposed = module("proposed_dispatcher_test", "release_dispatcher.py")
RUNNER = "a" * 64
PROFILE = "b" * 64
SECRET = "do-not-publish-account-or-sql-detail"

class LedgerDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="ledger_", dir=WORK)
        self.state = Path(self.temporary.name)
        self.path = self.state / "jobs.sqlite3"

    def tearDown(self):
        self.temporary.cleanup()

    def fixture(self, *, unique=True, rows=1, omit=None):
        fields = [
            "job_id TEXT" + (" UNIQUE" if unique else ""),
            "idempotency_key TEXT" + (" UNIQUE" if unique else ""),
            "runner_sha256 TEXT", "profile_hash TEXT",
            "submit_attempts INTEGER", "state TEXT", "endpoint TEXT",
            "dispatched_at REAL", "worker_pid INTEGER", "worker_start_ticks INTEGER",
            "receipt_json TEXT", "manifest_json TEXT"]
        fields = [value for value in fields if not omit or not value.startswith(omit + " ")]
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE jobs(" + ",".join(fields) + ")")
            db.execute("CREATE TABLE events(job_id TEXT,event TEXT)")
            if omit is None:
                db.executemany("INSERT INTO jobs VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    [(f"job-{i}", f"key-{i}", RUNNER, PROFILE, 0, "queued",
                      "synthetic-endpoint", None, None, None, None, None)
                     for i in range(rows)])
        self.path.chmod(0o600)

    def call(self, mod=proposed, key="key-0"):
        return mod._ledger_runner(self.state, "idempotency_key", key)

    def failure(self, mod=proposed, key="missing"):
        with self.assertRaises(mod.DispatchError) as ctx:
            self.call(mod, key)
        return ctx.exception

    def test_existing_and_absent_keys_preserve_bytes(self):
        self.fixture()
        before = self.path.read_bytes()
        for mod in (original, proposed):
            self.assertEqual(self.call(mod), RUNNER)
            self.assertIsNone(self.call(mod, "missing"))
        self.assertEqual(before, self.path.read_bytes())

    def test_unrelated_malformed_history_still_blocks_absence(self):
        self.fixture(rows=2)
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE jobs SET idempotency_key=? WHERE job_id='job-1'", (b"blob-key",))
        before = self.path.read_bytes()
        for mod in (original, proposed):
            self.assertEqual(str(self.failure(mod)), "DISPATCH_LEDGER_INVALID")
        self.assertEqual(self.failure().diagnostics["stage"], "row_invariants")
        self.assertEqual(before, self.path.read_bytes())

    def test_missing_uniqueness_still_blocks(self):
        self.fixture(unique=False)
        for mod in (original, proposed):
            self.assertEqual(str(self.failure(mod)), "DISPATCH_LEDGER_AMBIGUOUS")
        self.assertEqual(self.failure().diagnostics["stage"], "unique_indices")

    def test_missing_required_column_remains_invalid(self):
        self.fixture(omit="manifest_json")
        for mod in (original, proposed):
            self.assertEqual(str(self.failure(mod)), "DISPATCH_LEDGER_INVALID")
        error = self.failure()
        self.assertEqual(error.diagnostics["stage"], "schema")
        self.assertEqual(error.diagnostics["sqlite_errorcode"], sqlite3.SQLITE_ERROR)

    def test_non_database_remains_invalid(self):
        self.path.write_bytes(b"synthetic invalid sqlite fixture\n" * 128)
        self.path.chmod(0o600)
        for mod in (original, proposed):
            self.assertEqual(str(self.failure(mod)), "DISPATCH_LEDGER_INVALID")
        self.assertEqual(self.failure().diagnostics["sqlite_errorcode"], sqlite3.SQLITE_NOTADB)

    def test_real_exclusive_lock_is_busy_not_corruption(self):
        self.fixture()
        before = self.path.read_bytes()
        writer = sqlite3.connect(self.path, isolation_level=None)
        try:
            writer.execute("BEGIN EXCLUSIVE")
            self.assertEqual(str(self.failure(original)), "DISPATCH_LEDGER_INVALID")
            error = self.failure()
            self.assertEqual(str(error), "DISPATCH_LEDGER_BUSY")
            self.assertEqual(error.diagnostics["sqlite_errorcode"] & 0xff, sqlite3.SQLITE_BUSY)
        finally:
            writer.rollback()
            writer.close()
        self.assertEqual(before, self.path.read_bytes())

    def test_original_progress_guard_still_interrupts(self):
        self.fixture(rows=1000)
        before = self.path.read_bytes()
        for mod, code in ((original, "DISPATCH_LEDGER_INVALID"),
                          (proposed, "DISPATCH_LEDGER_READ_INTERRUPTED")):
            values = iter([0.0] + [4.0] * 100000)
            with mock.patch.object(mod.time, "monotonic", side_effect=lambda: next(values)):
                error = self.failure(mod)
            self.assertEqual(str(error), code)
            if mod is proposed:
                self.assertEqual(error.diagnostics["sqlite_errorcode"], sqlite3.SQLITE_INTERRUPT)
        self.assertEqual(before, self.path.read_bytes())

    def test_io_failure_remains_blocked_and_redacted(self):
        self.fixture()
        error = sqlite3.OperationalError(SECRET)
        error.sqlite_errorcode = sqlite3.SQLITE_IOERR_READ
        error.sqlite_errorname = "SQLITE_IOERR_READ"
        with mock.patch.object(proposed.sqlite3, "connect", side_effect=error):
            failure = self.failure()
        self.assertEqual(str(failure), "DISPATCH_LEDGER_UNREADABLE")
        self.assertEqual(failure.diagnostics["sqlite_errorcode"], sqlite3.SQLITE_IOERR_READ)
        self.assertEqual(failure.diagnostics["stage"], "connect")
        self.assertNotIn(SECRET, str(failure) + json.dumps(failure.diagnostics))

    def test_extended_and_unknown_sqlite_codes(self):
        examples = [
            (sqlite3.SQLITE_LOCKED, "SQLITE_LOCKED", "DISPATCH_LEDGER_BUSY"),
            (sqlite3.SQLITE_BUSY_SNAPSHOT, "SQLITE_BUSY_SNAPSHOT", "DISPATCH_LEDGER_BUSY"),
            (sqlite3.SQLITE_CANTOPEN, "SQLITE_CANTOPEN", "DISPATCH_LEDGER_UNREADABLE"),
            (sqlite3.SQLITE_CORRUPT, "SQLITE_CORRUPT", "DISPATCH_LEDGER_INVALID"),
            (sqlite3.SQLITE_ERROR, "SQLITE_ERROR", "DISPATCH_LEDGER_UNREADABLE")]
        for number, name, code in examples:
            with self.subTest(name=name):
                error = sqlite3.OperationalError(SECRET)
                error.sqlite_errorcode = number
                error.sqlite_errorname = name
                failure = proposed._ledger_sqlite_failure(error, "connect")
                self.assertEqual(str(failure), code)
                self.assertEqual(failure.diagnostics["sqlite_errorcode"], number)
                self.assertEqual(failure.diagnostics["sqlite_errorname"], name)
                self.assertNotIn(SECRET, json.dumps(failure.diagnostics))
        unknown = proposed._ledger_sqlite_failure(sqlite3.DataError(SECRET), "connect")
        self.assertEqual(str(unknown), "DISPATCH_LEDGER_UNREADABLE")
        self.assertEqual(unknown.diagnostics, {"stage": "connect"})

    def test_untrusted_error_name_is_not_published(self):
        error = sqlite3.OperationalError(SECRET)
        error.sqlite_errorcode = sqlite3.SQLITE_IOERR
        error.sqlite_errorname = SECRET
        failure = proposed._ledger_sqlite_failure(error, "connect")
        self.assertNotIn("sqlite_errorname", failure.diagnostics)
        self.assertNotIn(SECRET, json.dumps(failure.diagnostics))

    def test_missing_and_symlink_paths_still_block(self):
        for mod in (original, proposed):
            self.assertEqual(str(self.failure(mod)), "DISPATCH_LEDGER_MISSING")
        target = self.state / "target.sqlite3"
        target.write_bytes(b"unread")
        self.path.symlink_to(target)
        for mod in (original, proposed):
            with self.assertRaises((OSError, mod.DispatchError)):
                self.call(mod, "missing")

    def test_cli_reports_fixed_metadata_without_exec(self):
        failure = proposed.LedgerReadError("DISPATCH_LEDGER_BUSY", "schema",
                                          sqlite3.SQLITE_BUSY, "SQLITE_BUSY")
        output = io.StringIO()
        with mock.patch.object(proposed, "make_plan", side_effect=failure), \
             mock.patch.object(proposed.os, "execve") as execute, \
             contextlib.redirect_stdout(output):
            self.assertEqual(proposed.main([]), 2)
        execute.assert_not_called()
        value = json.loads(output.getvalue())
        self.assertEqual(value, {"status": "blocked", "error_code": "DISPATCH_LEDGER_BUSY",
            "diagnostics": {"stage": "schema", "sqlite_errorcode": sqlite3.SQLITE_BUSY,
                            "sqlite_errorname": "SQLITE_BUSY"}})
        self.assertNotIn(SECRET, output.getvalue())

if __name__ == "__main__":
    unittest.main(verbosity=2)
