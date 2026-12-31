"""Connect a reviewed official SDK client to one already bound kernel.

No allocation, recovery, release, or scientific dispatch API is provided.
KernelClient.start() is deliberately never called: it can create a kernel
after the SDK has converted GET 404 into an empty kernel model. Integration
belongs inside the normal versioned adapter, retaining its account, endpoint,
profile, source, and request checks. This is not an alternative router.
"""

from __future__ import annotations

from collections.abc import Callable
import re
from typing import Any

_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")


class FixedKernelConnectionError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def _need(condition: bool, code: str) -> None:
    if not condition:
        raise FixedKernelConnectionError(code)


def _emit(sink: Callable[[dict[str, Any]], None] | None, event: dict[str, Any]) -> None:
    if sink is not None:
        try:
            sink(event)
        except BaseException:
            pass  # Observation cannot grant replay or change the outcome.


def _failure(exc: BaseException, stage: str) -> dict[str, Any]:
    cls = type(exc)
    clean = lambda value: value if isinstance(value, str) and re.fullmatch(
        r"[A-Za-z_][A-Za-z0-9_.]{0,127}", value
    ) else "REDACTED"
    error = {"module": clean(cls.__module__), "class": clean(cls.__name__)}
    if type(exc) is FixedKernelConnectionError:
        error["code"] = exc.code
    # No exception text, URL, header, token, or response body is retained.
    try:
        metadata = object.__getattribute__(exc, "__dict__")
        response = metadata.get("response") if type(metadata) is dict else None
        fields = object.__getattribute__(response, "__dict__") if response is not None else {}
        status = fields.get("status_code") if type(fields) is dict else None
    except BaseException:
        status = None
    if type(status) is int and 100 <= status <= 599:
        error["http_status"] = status
    return {"schema": "hepta-fixed-kernel-connection-observation-v1",
            "transition": "RAISE", "stage": stage, "error": error,
            "connector_sent_execute_request": False, "retry_authorized": False}


def _model(client: Any, kernel_id: str) -> Any:
    manager = getattr(client, "_manager", None)
    _need(manager is not None, "UNSUPPORTED_SDK_MANAGER")
    model = manager.kernel
    _need(isinstance(model, dict) and model.get("id") == kernel_id,
          "FIXED_KERNEL_MODEL_MISSING_OR_CHANGED")
    _need(manager.has_kernel is True and client.id == kernel_id,
          "FIXED_KERNEL_IDENTITY_MISMATCH")
    return manager


def _session(channels: Any, session_id: str) -> None:
    session = getattr(channels, "session", None)
    _need(session is not None and getattr(session, "session", None) == session_id,
          "FIXED_CLIENT_SESSION_MISMATCH")


def _disconnect_only(channels: Any) -> None:
    # Use only channels already obtained; never manager stop/shutdown methods.
    try:
        channels.stop_channels()
    except BaseException:
        pass
    try:
        socket = getattr(channels, "kernel_socket", None)
        if socket is not None:
            socket.close()
    except BaseException:
        pass


def connect_existing_kernel(
    runtime: Any,
    *,
    expected_kernel_id: str,
    expected_session_id: str,
    client_factory: Callable[..., Any],
    token_keyword: str,
    subprotocol: Any,
    emit: Callable[[dict[str, Any]], None] | None = None,
) -> Any:
    """Prime the normal ColabRuntime cache using only existing channels.

    The factory must be the reviewed original SDK class, whose constructor
    reads the fixed kernel model. A missing/changed model fails before channel
    creation. Science remains the normal caller's later execute_code call.
    An error establishes no historical outcome and grants no replay authority.
    """
    stage = "validate_binding"
    channels = None
    primed_here = False
    try:
        _need(type(expected_kernel_id) is str and _UUID.fullmatch(expected_kernel_id)
              is not None and type(expected_session_id) is str
              and _UUID.fullmatch(expected_session_id) is not None,
              "FIXED_IDENTIFIERS_REQUIRED")
        _need(runtime.kernel_id == expected_kernel_id
              and runtime.session_id == expected_session_id,
              "RUNTIME_BINDING_MISMATCH")
        _need(token_keyword in ("token", "proxy_token"), "UNSUPPORTED_TOKEN_KEYWORD")
        _emit(emit, {"schema": "hepta-fixed-kernel-connection-observation-v1",
                     "transition": "ENTER", "stage": stage,
                     "connector_sent_execute_request": False})
        existing = getattr(runtime, "_kernel_client", None)
        if existing is not None:
            stage = "verify_cached_connection"
            manager = _model(existing, expected_kernel_id)
            _session(manager.client, expected_session_id)
            return existing

        stage = "construct_client_and_get_fixed_model"
        candidate = client_factory(
            server_url=runtime.url, **{token_keyword: runtime.token},
            kernel_id=expected_kernel_id,
            client_kwargs={"subprotocol": subprotocol,
                           "extra_params": {"colab-runtime-proxy-token": runtime.token},
                           "session": expected_session_id},
            headers={"X-Colab-Client-Agent": "colab-cli",
                     "X-Colab-Runtime-Proxy-Token": runtime.token},
        )
        candidate._own_kernel = False
        stage = "verify_fixed_model_before_channels"
        manager = _model(candidate, expected_kernel_id)
        stage = "create_existing_channels"
        channels = manager.client
        _session(channels, expected_session_id)
        # Deliberately avoid candidate.start() and its auto-create branch.
        runtime._kernel_client = candidate
        primed_here = True
        stage = "start_existing_channels"
        channels.start_channels()
        stage = "verify_connected_binding"
        _model(candidate, expected_kernel_id)
        _session(channels, expected_session_id)
        stage = "install_normal_output_hook"
        runtime._apply_ws_hook()
        _emit(emit, {"schema": "hepta-fixed-kernel-connection-observation-v1",
                     "transition": "RETURN", "stage": "existing_channels_connected",
                     "connector_sent_execute_request": False,
                     "kernel_creation_attempts": 0})
        return candidate
    except BaseException as exc:
        if primed_here:
            runtime._kernel_client = None
        if channels is not None:
            _disconnect_only(channels)
        _emit(emit, _failure(exc, stage))
        raise
