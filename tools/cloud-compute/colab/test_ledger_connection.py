"""Real SQLite connection lifetime checks; no provider or network access."""
from pathlib import Path
import sqlite3
import unittest
from unittest import mock

import hepta_colab as colab


class TrackedConnection(sqlite3.Connection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.close_calls = 0
        self.fail_operation = None
        self.failure = None

    def __setattr__(self, name, value):
        if name == "row_factory" and getattr(self, "fail_operation", None) == name:
            raise self.failure
        super().__setattr__(name, value)

    def execute(self, sql, *args, **kwargs):
        if sql == self.fail_operation:
            raise self.failure
        return super().execute(sql, *args, **kwargs)

    def close(self):
        self.close_calls += 1
        super().close()


class LedgerConnectionTests(unittest.TestCase):
    def new_connection(self):
        return sqlite3.connect(":memory:", isolation_level=None,
                               factory=TrackedConnection)

    def ledger(self):
        ledger = object.__new__(colab.Ledger)
        ledger.path = Path("unused-ledger-lifetime-fixture.sqlite3")
        return ledger

    def assert_closed_once(self, db):
        self.assertEqual(db.close_calls, 1)
        with self.assertRaises(sqlite3.ProgrammingError):
            db.execute("SELECT 1")

    def test_initialization_failure_closes_connection_and_preserves_error(self):
        operations = (
            "row_factory",
            "PRAGMA journal_mode=WAL",
            "PRAGMA synchronous=FULL",
            "PRAGMA busy_timeout=30000",
        )
        for operation in operations:
            with self.subTest(operation=operation):
                db = self.new_connection()
                failure = sqlite3.OperationalError("injected setup failure: " + operation)
                db.fail_operation = operation
                db.failure = failure
                ledger = self.ledger()
                try:
                    with mock.patch.object(colab.sqlite3, "connect", return_value=db) as connect:
                        with self.assertRaises(sqlite3.OperationalError) as caught:
                            with ledger.connection():
                                self.fail("body entered after failed initialization")
                        connect.assert_called_once_with(ledger.path, timeout=30,
                                                        isolation_level=None)
                    self.assertIs(caught.exception, failure)
                    self.assert_closed_once(db)
                finally:
                    if db.close_calls == 0:
                        db.close()

    def test_successful_and_exceptional_bodies_close_connection_once(self):
        for raise_in_body in (False, True):
            with self.subTest(raise_in_body=raise_in_body):
                db = self.new_connection()
                ledger = self.ledger()
                failure = RuntimeError("injected body failure")

                def body():
                    with ledger.connection() as active:
                        self.assertIs(active, db)
                        self.assertIs(active.row_factory, sqlite3.Row)
                        self.assertEqual(active.execute("SELECT 1").fetchone()[0], 1)
                        if raise_in_body:
                            raise failure

                try:
                    with mock.patch.object(colab.sqlite3, "connect", return_value=db) as connect:
                        if raise_in_body:
                            with self.assertRaises(RuntimeError) as caught:
                                body()
                            self.assertIs(caught.exception, failure)
                        else:
                            body()
                        connect.assert_called_once_with(ledger.path, timeout=30,
                                                        isolation_level=None)
                    self.assert_closed_once(db)
                finally:
                    if db.close_calls == 0:
                        db.close()


if __name__ == "__main__":
    unittest.main()
