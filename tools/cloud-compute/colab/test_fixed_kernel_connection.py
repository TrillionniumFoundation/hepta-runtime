"""Negative effect tests for fixed-kernel connection; all network is fake."""
from types import SimpleNamespace
import unittest

from fixed_kernel_connection import connect_existing_kernel, FixedKernelConnectionError

KID = "11111111-1111-1111-1111-111111111111"
SID = "22222222-2222-2222-2222-222222222222"
OTHER = "33333333-3333-3333-3333-333333333333"


class Fixture:
    def __init__(self, model_id=KID, session_id=SID, channel_error=None, constructor_error=None):
        self.calls = []; self.events = []
        self.runtime = SimpleNamespace(kernel_id=KID, session_id=SID, url="https://example.invalid",
                                       token="test-only", _kernel_client=None,
                                       _apply_ws_hook=lambda: self.calls.append("hook"))
        outer = self

        class Channels:
            session = SimpleNamespace(session=session_id)
            kernel_socket = None
            def start_channels(self):
                outer.calls.append("channels.start")
                if channel_error: raise channel_error
            def stop_channels(self): outer.calls.append("channels.stop")

        self.channels = Channels()
        self.manager = SimpleNamespace(kernel=None if model_id is None else {"id": model_id},
                                       has_kernel=model_id is not None, client=self.channels)
        self.client = SimpleNamespace(id=model_id, _manager=self.manager, _own_kernel=True,
                                      start=lambda: self.calls.append("FORBIDDEN_AUTO_START"))

        def factory(**kwargs):
            self.calls.append("factory.GET")
            self.factory_arguments = kwargs
            if constructor_error: raise constructor_error
            return self.client
        self.factory = factory

    def run(self, **changes):
        args = dict(expected_kernel_id=KID, expected_session_id=SID,
                    client_factory=self.factory, token_keyword="token", subprotocol="test",
                    emit=self.events.append)
        args.update(changes)
        return connect_existing_kernel(self.runtime, **args)


class FixedKernelEffects(unittest.TestCase):
    def test_missing_model_never_auto_starts_or_connects(self):
        f = Fixture(model_id=None)
        with self.assertRaisesRegex(FixedKernelConnectionError, "MODEL_MISSING"):
            f.run()
        self.assertEqual(f.calls, ["factory.GET"])
        self.assertFalse(f.client._own_kernel)
        self.assertIsNone(f.runtime._kernel_client)

    def test_changed_model_never_connects(self):
        f = Fixture(model_id=OTHER)
        with self.assertRaises(FixedKernelConnectionError): f.run()
        self.assertEqual(f.calls, ["factory.GET"])

    def test_absent_binding_rejected_before_factory(self):
        f = Fixture()
        with self.assertRaises(FixedKernelConnectionError): f.run(expected_kernel_id="")
        self.assertEqual(f.calls, [])

    def test_runtime_id_mismatch_rejected_before_factory(self):
        f = Fixture(); f.runtime.kernel_id = OTHER
        with self.assertRaises(FixedKernelConnectionError): f.run()
        self.assertEqual(f.calls, [])

    def test_session_mismatch_rejected_before_channel_start(self):
        f = Fixture(session_id=OTHER)
        with self.assertRaisesRegex(FixedKernelConnectionError, "SESSION_MISMATCH"): f.run()
        self.assertNotIn("channels.start", f.calls)
        self.assertNotIn("FORBIDDEN_AUTO_START", f.calls)

    def test_existing_connection_only_starts_channels(self):
        f = Fixture()
        self.assertIs(f.run(), f.client)
        self.assertEqual(f.calls, ["factory.GET", "channels.start", "hook"])
        self.assertFalse(f.client._own_kernel)
        self.assertIs(f.runtime._kernel_client, f.client)
        self.assertFalse(f.events[-1]["connector_sent_execute_request"])

    def test_cached_connection_does_not_start_again(self):
        f = Fixture(); f.runtime._kernel_client = f.client
        self.assertIs(f.run(), f.client)
        self.assertEqual(f.calls, [])

    def test_channel_error_never_authorizes_retry(self):
        error = RuntimeError("sensitive details must not be retained")
        f = Fixture(channel_error=error)
        with self.assertRaises(RuntimeError) as caught: f.run()
        self.assertIs(caught.exception, error)
        self.assertIsNone(f.runtime._kernel_client)
        self.assertIn("channels.stop", f.calls)
        self.assertFalse(f.events[-1]["retry_authorized"])
        self.assertNotIn("sensitive details", repr(f.events))

    def test_constructor_error_is_not_retried(self):
        error = RuntimeError("constructor detail")
        f = Fixture(constructor_error=error)
        with self.assertRaises(RuntimeError) as caught: f.run()
        self.assertIs(caught.exception, error)
        self.assertEqual(f.calls, ["factory.GET"])

    def test_observation_failure_cannot_change_connection_outcome(self):
        f = Fixture()
        def broken(_): raise RuntimeError("receipt sink unavailable")
        self.assertIs(f.run(emit=broken), f.client)
        self.assertNotIn("FORBIDDEN_AUTO_START", f.calls)


if __name__ == "__main__":
    unittest.main()
