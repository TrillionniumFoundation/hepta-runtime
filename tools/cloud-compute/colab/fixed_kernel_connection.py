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


def initialize_pinned_sdk_wire_session(channels: Any, session_id: str) -> dict[str, Any]:
    """Initialize a fresh local wire Session before any websocket or channel exists.

    Profile.session_id is the manager's frozen client_session_id.  The manager
    keeps the REST server_session_id separately; neither that REST identity nor
    any existing connection is changed here.  This exact SDK constructor ignores
    its session keyword and creates a new WSSession, so initialize that fresh
    object explicitly and retain every equality check in the connection guard.
    """
    import hashlib
    import inspect
    from pathlib import Path
    from jupyter_kernel_client.wsclient import KernelWebSocketClient, WSSession

    expected_source = "97744a71e4c1290449ee85a922a5a538f86a2b108934966a76c3b028fa5a4a6d"
    _need(type(session_id) is str and _UUID.fullmatch(session_id) is not None,
          "FIXED_IDENTIFIERS_REQUIRED")
    _need(type(channels) is KernelWebSocketClient, "UNSUPPORTED_FRESH_CHANNELS_TYPE")
    source = inspect.getsourcefile(KernelWebSocketClient)
    _need(source is not None and inspect.getsourcefile(WSSession) == source,
          "UNSUPPORTED_WIRE_SESSION_SOURCE")
    _need(hashlib.sha256(Path(source).read_bytes()).hexdigest() == expected_source,
          "PINNED_WIRE_SESSION_SOURCE_CHANGED")
    session = channels.session
    _need(type(session) is WSSession, "UNSUPPORTED_FRESH_SESSION_TYPE")
    _need(channels.kernel_socket is None and channels.connection_thread is None
          and channels.interrupt_thread is None
          and channels.shutting_down is False
          and channels.allow_stdin is False
          and channels.connection_ready.is_set() is False
          and channels._message_received.is_set() is False
          and all(getattr(channels, name) is None for name in (
              "_shell_channel", "_iopub_channel", "_stdin_channel",
              "_hb_channel", "_control_channel")),
          "WIRE_SESSION_INITIALIZATION_REQUIRES_FRESH_CHANNELS")
    prior = session.session
    # The pinned Jupyter library uses its own format for a fresh unbound ID.
    _need(type(prior) is str and 0 < len(prior) <= 128
          and re.fullmatch(r"[A-Za-z0-9_.-]+", prior) is not None,
          "FRESH_WIRE_SESSION_ID_INVALID")
    session.session = session_id
    _session(channels, session_id)
    _need(session.bsession == session_id.encode("ascii"),
          "WIRE_SESSION_SERIALIZATION_ID_MISMATCH")
    return {"policy": "pinned-sdk-fresh-wire-session-v1",
            "wire_source_sha256": expected_source,
            "prior_generated_wire_session_id": prior,
            "bound_client_session_id": session_id,
            "rest_server_session_modified": False}


def connect_existing_kernel(
    runtime: Any,
    *,
    expected_kernel_id: str,
    expected_session_id: str,
    client_factory: Callable[..., Any],
    token_keyword: str,
    subprotocol: Any,
    emit: Callable[[dict[str, Any]], None] | None = None,
    initialize_new_session: Callable[[Any, str], dict[str, Any]] | None = None,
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
        if initialize_new_session is not None:
            stage = "initialize_fresh_wire_session"
            binding = initialize_new_session(channels, expected_session_id)
            _emit(emit, {"schema": "hepta-fixed-kernel-connection-observation-v1",
                         "transition": "RETURN", "stage": stage,
                         "connector_sent_execute_request": False,
                         "binding": binding})
        stage = "verify_new_client_session"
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
