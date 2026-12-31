"""Exercise the installed SDK against denied network and in-memory HTTP fixtures.

This is a functional compatibility test, not a provider probe. No credentials,
runtime allocation, kernel execution, model, or private input is used.
"""
from __future__ import annotations

import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import socket
from types import SimpleNamespace
from unittest.mock import patch
import sys

import requests
import jupyter_kernel_client as sdk
import jupyter_kernel_client.manager as manager_module
from colab_cli.runtime import ColabRuntime

KID = "11111111-1111-1111-1111-111111111111"
SID = "22222222-2222-2222-2222-222222222222"
OTHER = "33333333-3333-3333-3333-333333333333"


def load_guard(path):
    spec = importlib.util.spec_from_file_location("isolated_fixed_kernel_connection", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def exercise(guard, name, mode, use_guard, expected_kernel=KID, expected_session=SID, provider_module=None):
    effects, observations = [], []
    counts = {"network": 0, "execute": 0, "normal_execute_fixture": 0, "channel_start": 0, "channel_stop": 0}

    def forbidden_network(*args, **kwargs):
        counts["network"] += 1
        raise AssertionError("NETWORK_FORBIDDEN_IN_FIXTURE")

    def forbidden_execute(*args, **kwargs):
        counts["execute"] += 1
        raise AssertionError("SCIENCE_FORBIDDEN_IN_FIXTURE")

    def normal_execute_fixture(self, code, **kwargs):
        counts["normal_execute_fixture"] += 1
        assert self._kernel_client.id == KID
        assert self._kernel_client._manager.client.session.session == SID
        assert code == "fixture-wrapper" and kwargs["allow_stdin"] is False
        assert kwargs["timeout"] == 690
        return ["fixture-result"]

    def fetch(url, token=None, method="GET", **kwargs):
        effects.append(method)
        response = requests.Response()
        response.status_code = 200
        if method == "GET" and mode in ("missing", "forbidden"):
            response.status_code = 404 if mode == "missing" else 403
            response.raise_for_status()
        model_id = OTHER if method == "POST" or mode == "changed" else KID
        response._content = json.dumps({"id": model_id, "execution_state": "idle"}).encode()
        return response

    class Channels:
        session = SimpleNamespace(session=OTHER if mode == "session_changed" else SID)
        kernel_socket = None
        def start_channels(self):
            counts["channel_start"] += 1
            if mode == "channel_error":
                raise RuntimeError("fixture channel connection failure")
        def stop_channels(self): counts["channel_stop"] += 1

    channels = Channels()
    runtime = ColabRuntime("https://example.invalid", "fixture-token", kernel_id=KID,
                           session_id=SID, session_name="fixture")
    exception = None
    connected_id = None
    with patch.object(requests.sessions.Session, "request", forbidden_network), \
            patch.object(socket, "create_connection", forbidden_network), \
            patch.object(socket.socket, "connect", forbidden_network), \
            patch.object(manager_module, "fetch", fetch), \
            patch.object(manager_module.KernelHttpManager, "client", property(lambda self: channels)), \
            patch.object(ColabRuntime, "_apply_ws_hook", lambda self: None), \
            patch.object(ColabRuntime, "execute_code", normal_execute_fixture if provider_module is not None else forbidden_execute), \
            patch.dict(sys.modules, {"fixed_kernel_connection": guard}):
        try:
            if provider_module is not None:
                provider = provider_module.OfficialSDKProvider.__new__(provider_module.OfficialSDKProvider)
                provider.session = SimpleNamespace(url="https://example.invalid", token="fixture-token")
                provider.profile = SimpleNamespace(session_name="fixture", kernel_id=KID, session_id=SID)
                provider.runtime = None
                try:
                    assert provider.execute({"wall_seconds": 600}, "fixture-wrapper", observations.append) == ["fixture-result"]
                    client = provider.runtime._kernel_client
                finally:
                    if provider.runtime is not None:
                        provider.close()
            elif use_guard:
                client = guard.connect_existing_kernel(
                    runtime, expected_kernel_id=expected_kernel,
                    expected_session_id=expected_session, client_factory=sdk.KernelClient,
                    token_keyword="token", subprotocol=sdk.JupyterSubprotocol.DEFAULT,
                    emit=observations.append,
                )
            else:
                client = runtime.kernel_client
            connected_id = client.id
        except BaseException as exc:
            exception = type(exc).__module__ + "." + type(exc).__name__
        finally:
            runtime.stop(shutdown_kernel=False)

    if name == "original_sdk_missing_fixed_kernel":
        assert effects == ["GET", "POST"] and connected_id == OTHER and exception is None
    elif name in ("guard_existing_fixed_kernel", "normal_provider_existing_fixed_kernel"):
        assert effects == ["GET"] and connected_id == KID and exception is None
        assert counts["channel_start"] == 1
    else:
        assert exception is not None and "POST" not in effects and connected_id is None
        if mode not in ("channel_error",):
            assert counts["channel_start"] == 0
    assert counts["network"] == counts["execute"] == 0
    assert counts["normal_execute_fixture"] == (1 if name == "normal_provider_existing_fixed_kernel" else 0)
    if mode == "forbidden":
        assert observations[-1]["stage"] == "construct_client_and_get_fixed_model"
        assert observations[-1]["error"]["http_status"] == 403
    return {"case": name, "passed": True, "mock_http_methods": effects,
            "connected_to_expected_id": connected_id == KID,
            "exception_type": exception, "counts": counts,
            "typed_connection_observations": observations}


def run(path):
    guard = load_guard(path)
    expected_sources = {
        "runtime.py": "33e3daf0e2ccef3cfa94a1283e631f7da45b4310e91dc55de82e4b3cc9f005d0",
        "client.py": "3212adba1eb0c347c36773785d16ad34f7bb65d190314bef64410d4c12883bdc",
        "manager.py": "7dc2088193afacbe2ae25e9769bec92a2682c52df4590762c16422af837c6239",
    }
    assert hasattr(sdk, "KernelClient") and not hasattr(sdk, "ColabKernelClient")
    for subject in [ColabRuntime, sdk.KernelClient, manager_module.KernelHttpManager]:
        source = Path(inspect.getsourcefile(subject))
        assert hashlib.sha256(source.read_bytes()).hexdigest() == expected_sources[source.name], "SDK_SOURCE_IDENTITY_CHANGED"
    provider_path = Path(path).with_name("hepta_colab.py")
    spec = importlib.util.spec_from_file_location("qualified_colab_provider", provider_path)
    provider_module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = provider_module
    spec.loader.exec_module(provider_module)
    cases = [
        exercise(guard, "original_sdk_missing_fixed_kernel", "missing", False),
        exercise(guard, "guard_get404", "missing", True),
        exercise(guard, "guard_existing_fixed_kernel", "present", True),
        exercise(guard, "guard_http403", "forbidden", True),
        exercise(guard, "guard_changed_fixed_id", "changed", True),
        exercise(guard, "guard_missing_fixed_id", "present", True, expected_kernel=""),
        exercise(guard, "guard_session_mismatch", "session_changed", True),
        exercise(guard, "guard_channel_failure", "channel_error", True),
        exercise(guard, "normal_provider_get404", "missing", True, provider_module=provider_module),
        exercise(guard, "normal_provider_existing_fixed_kernel", "present", True, provider_module=provider_module),
        exercise(guard, "normal_provider_http403", "forbidden", True, provider_module=provider_module),
        exercise(guard, "normal_provider_channel_failure", "channel_error", True, provider_module=provider_module),
    ]
    files = []
    for subject in [ColabRuntime, sdk.KernelClient, manager_module.KernelHttpManager]:
        source = Path(inspect.getsourcefile(subject))
        raw = source.read_bytes()
        files.append({"name": source.name, "bytes": len(raw),
                      "sha256": hashlib.sha256(raw).hexdigest()})
    return {"schema": "hepta-fixed-kernel-pinned-sdk-test-v2", "passed": True,
            "cases": cases, "reviewed_sdk_sources": files,
            "helper_sha256": hashlib.sha256(Path(path).read_bytes()).hexdigest(),
            "provider_sha256": hashlib.sha256(provider_path.read_bytes()).hexdigest(),
            "normal_execute_code_fixture_calls": sum(c["counts"]["normal_execute_fixture"] for c in cases),
            "real_network_requests": 0, "science_dispatch_calls": 0,
            "model_loads": 0, "model_forwards": 0,
            "live_provider_compatibility_verified": False,
            "production_release_modified": False}


if __name__ == "__main__":
    result = run(sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).with_name("fixed_kernel_connection.py")))
    body = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if len(sys.argv) == 3:
        Path(sys.argv[2]).write_text(body)
    print(body, end="", flush=True)
