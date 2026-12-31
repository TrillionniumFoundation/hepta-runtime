"""Test the normal provider entry without credentials, network, or science."""
import json
import sys
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import patch

import hepta_colab as colab
from fixed_kernel_connection import FixedKernelConnectionError
from test_fixed_kernel_connection import Fixture, KID, SID, OTHER


class ProviderConnectionTests(unittest.TestCase):
    def run_provider(self, fixture, *, execute_error=None):
        calls = fixture.calls
        messages = []

        def execute(code, **kwargs):
            calls.append("execute_code")
            self.assertIs(fixture.runtime._kernel_client, fixture.client)
            self.assertEqual(code, "fixture-wrapper")
            self.assertIs(kwargs["output_hook"], messages.append_hook)
            self.assertIs(kwargs["allow_stdin"], False)
            self.assertEqual(kwargs["timeout"], 690)
            if execute_error is not None:
                raise execute_error
            return ["fixture-result"]

        # Keep one bound callable so the identity assertion has no descriptor noise.
        class Messages(list):
            pass
        messages = Messages()
        messages.append_hook = messages.append
        fixture.runtime.execute_code = execute
        fixture.runtime.stop = lambda shutdown_kernel: calls.append(
            "shutdown" if shutdown_kernel else "disconnect_only")

        def runtime(url, token, **kwargs):
            self.assertEqual(kwargs["kernel_id"], KID)
            self.assertEqual(kwargs["session_id"], SID)
            calls.append("construct_runtime")
            return fixture.runtime

        package = ModuleType("colab_cli")
        package.__path__ = []
        runtime_module = ModuleType("colab_cli.runtime")
        runtime_module.ColabRuntime = runtime
        sdk = ModuleType("jupyter_kernel_client")
        sdk.KernelClient = fixture.factory
        sdk.JupyterSubprotocol = SimpleNamespace(DEFAULT="fixture")
        provider = colab.OfficialSDKProvider.__new__(colab.OfficialSDKProvider)
        provider.profile = SimpleNamespace(session_name="fixture", kernel_id=KID, session_id=SID)
        provider.session = SimpleNamespace(url="https://example.invalid", token="fixture-only")
        provider.runtime = None
        self.provider, self.messages = provider, messages
        # This unit fixture isolates the provider/guard handoff. The separate
        # actual-SDK qualifier preserves manager.client and WSSession themselves.
        def initialize_fixture(channels, fixed_session):
            self.assertIs(channels, fixture.channels)
            self.assertEqual(fixed_session, SID)
            self.assertNotIn("channels.start", calls)
            calls.append("initialize_fresh_wire_session")
            channels.session.session = fixed_session
            return {"fixture_only": True}

        with patch("fixed_kernel_connection.initialize_pinned_sdk_wire_session",
                   initialize_fixture), patch.dict(sys.modules, {"colab_cli": package,
                                    "colab_cli.runtime": runtime_module,
                                    "jupyter_kernel_client": sdk}):
            return provider.execute({"wall_seconds": 600}, "fixture-wrapper", messages.append_hook)

    def test_normal_entry_connects_fixed_channels_then_executes_once(self):
        fixture = Fixture()
        self.assertEqual(self.run_provider(fixture), ["fixture-result"])
        self.assertEqual(fixture.calls, ["construct_runtime", "factory.GET",
                         "initialize_fresh_wire_session", "channels.start", "hook", "execute_code"])
        self.assertFalse(fixture.client._own_kernel)
        self.assertTrue(all(not row["connector_sent_execute_request"] for row in self.messages))

    def test_fresh_wire_identity_is_bound_before_channel_start(self):
        fixture = Fixture(session_id=OTHER)
        self.assertEqual(self.run_provider(fixture), ["fixture-result"])
        self.assertEqual(fixture.channels.session.session, SID)
        self.assertEqual(fixture.calls.count("initialize_fresh_wire_session"), 1)
        self.assertLess(fixture.calls.index("initialize_fresh_wire_session"),
                        fixture.calls.index("channels.start"))

    def test_fixed_model_missing_blocks_normal_science_entry(self):
        fixture = Fixture(model_id=None)
        with self.assertRaises(FixedKernelConnectionError):
            self.run_provider(fixture)
        self.assertEqual(fixture.calls, ["construct_runtime", "factory.GET"])
        self.assertIsNone(fixture.runtime._kernel_client)
        self.provider.close()
        self.assertEqual(fixture.calls[-1], "disconnect_only")
        self.assertNotIn("execute_code", fixture.calls)

    def test_changed_model_blocks_normal_science_entry(self):
        fixture = Fixture(model_id=OTHER)
        with self.assertRaises(FixedKernelConnectionError):
            self.run_provider(fixture)
        self.assertNotIn("channels.start", fixture.calls)
        self.assertNotIn("execute_code", fixture.calls)

    def test_changed_cached_session_blocks_normal_science_entry(self):
        fixture = Fixture(session_id=OTHER)
        fixture.runtime._kernel_client = fixture.client
        with self.assertRaises(FixedKernelConnectionError):
            self.run_provider(fixture)
        self.assertNotIn("channels.start", fixture.calls)
        self.assertNotIn("execute_code", fixture.calls)

    def test_http_error_retains_stage_and_status_without_secret_text(self):
        class FixtureHttpError(Exception):
            pass
        error = FixtureHttpError("https://private.invalid/?token=DO_NOT_RETAIN")
        error.response = SimpleNamespace(status_code=403)
        fixture = Fixture(constructor_error=error)
        with self.assertRaises(FixtureHttpError) as caught:
            self.run_provider(fixture)
        self.assertIs(caught.exception, error)
        self.assertEqual(fixture.calls, ["construct_runtime", "factory.GET"])
        event = self.messages[-1]
        self.assertEqual(event["stage"], "construct_client_and_get_fixed_model")
        self.assertEqual(event["error"]["http_status"], 403)
        self.assertFalse(event["retry_authorized"])
        self.assertNotIn("DO_NOT_RETAIN", json.dumps(self.messages))

    def test_channel_error_does_not_call_normal_science(self):
        error = RuntimeError("fixture-channel-failure")
        fixture = Fixture(channel_error=error)
        with self.assertRaises(RuntimeError) as caught:
            self.run_provider(fixture)
        self.assertIs(caught.exception, error)
        self.assertIsNone(fixture.runtime._kernel_client)
        self.assertIn("channels.stop", fixture.calls)
        self.assertNotIn("execute_code", fixture.calls)

    def test_science_error_is_preserved_without_second_dispatch(self):
        error = RuntimeError("fixture-science-unknown")
        fixture = Fixture()
        with self.assertRaises(RuntimeError) as caught:
            self.run_provider(fixture, execute_error=error)
        self.assertIs(caught.exception, error)
        self.assertEqual(fixture.calls.count("execute_code"), 1)
        self.assertNotIn("FORBIDDEN_AUTO_START", fixture.calls)


if __name__ == "__main__":
    unittest.main()
