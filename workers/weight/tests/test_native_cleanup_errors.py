"""Error priority and exhaustive handle cleanup; no model or HIA execution."""
import sys
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from weight_runtime.native_factory import NativeTransportSession
from weight_runtime.transport import Dispatcher, close_session


class NativeCleanupErrors(unittest.TestCase):
    def session(self, close_error=None, detach_error=None):
        session = SimpleNamespace(is_native=True, close=Mock(), detach=Mock())
        if close_error is not None:
            session.close.side_effect = close_error
        if detach_error is not None:
            session.detach.side_effect = detach_error
        return session

    def test_primary_exception_survives_both_cleanup_failures(self):
        primary = RuntimeError("original protocol failure")
        session = self.session(OSError("provider close"), ValueError("local detach"))
        with self.assertRaises(RuntimeError) as raised:
            try:
                raise primary
            finally:
                close_session(SimpleNamespace(session=session))
        self.assertIs(raised.exception, primary)
        session.close.assert_called_once_with({})
        session.detach.assert_called_once_with()
        self.assertEqual(len(primary.__notes__), 2)

    def test_close_failure_has_priority_over_detach_failure(self):
        failure = OSError("provider close")
        session = self.session(failure, ValueError("local detach"))
        with self.assertRaises(OSError) as raised:
            close_session(SimpleNamespace(session=session))
        self.assertIs(raised.exception, failure)
        session.detach.assert_called_once_with()
        self.assertIn("ValueError", failure.__notes__[0])

    def test_detach_failure_propagates_when_no_earlier_failure(self):
        failure = ValueError("local detach")
        session = self.session(detach_error=failure)
        with self.assertRaises(ValueError) as raised:
            close_session(SimpleNamespace(session=session))
        self.assertIs(raised.exception, failure)
        session.close.assert_called_once_with({})

    def test_false_cleanup_ack_is_not_promoted_by_detach(self):
        receipt = {"closed": False, "cleanup_confirmed": False}
        session = self.session()
        session.close.return_value = receipt
        self.assertIsNone(close_session(SimpleNamespace(session=session)))
        session.detach.assert_called_once_with()
        self.assertEqual(receipt, {"closed": False, "cleanup_confirmed": False})

    def native(self, native_error=None, service_errors=()):
        session = NativeTransportSession.__new__(NativeTransportSession)
        session.native = SimpleNamespace(detach=Mock(side_effect=native_error))
        session.services = {str(i): SimpleNamespace(close=Mock(side_effect=error))
                            for i, error in enumerate(service_errors)}
        return session

    def test_all_handles_attempted_despite_lock_and_two_service_errors(self):
        first = OSError("native lock close")
        session = self.native(first, (RuntimeError("db0"), None, ValueError("db2")))
        services = dict(session.services)
        with self.assertRaises(OSError) as raised:
            session.detach()
        self.assertIs(raised.exception, first)
        session.native.detach.assert_called_once_with()
        for service in services.values():
            service.close.assert_called_once_with()
        self.assertEqual(set(session.services), {"0", "2"})
        self.assertEqual(len(first.__notes__), 2)

    def test_first_service_failure_survives_later_service_failure(self):
        first = RuntimeError("db0")
        session = self.native(None, (first, None, OSError("db2")))
        services = dict(session.services)
        with self.assertRaises(RuntimeError) as raised:
            session.detach()
        self.assertIs(raised.exception, first)
        for service in services.values():
            service.close.assert_called_once_with()
        self.assertEqual(set(session.services), {"0", "2"})

    def test_successful_detach_clears_only_local_service_handles(self):
        session = self.native(None, (None, None))
        native = session.native
        services = dict(session.services)
        session.detach()
        self.assertEqual(session.services, {})
        self.assertIs(session.native, native)
        for service in services.values():
            service.close.assert_called_once_with()

    def test_failed_open_keeps_primary_when_stderr_is_broken(self):
        primary = RuntimeError("original admission failure")
        dispatcher = Dispatcher.__new__(Dispatcher)
        dispatcher.session = SimpleNamespace(is_native=True, closed=False,
            abort_open=Mock(side_effect=ValueError("provider cleanup")))
        with patch("weight_runtime.transport.os.write", side_effect=OSError("stderr closed")):
            with self.assertRaises(RuntimeError) as raised:
                try:
                    raise primary
                finally:
                    dispatcher._abort_open()
        self.assertIs(raised.exception, primary)
        self.assertTrue(dispatcher.session.closed)
        dispatcher.session.abort_open.assert_called_once_with()


if __name__ == "__main__":
    unittest.main(verbosity=2)
