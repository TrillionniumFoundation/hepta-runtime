#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Proposed local-only public MCP acceptance for the scoped HIA v2 consumer.

Run only through the separately reviewed bounded owner, after a real v2 build
and an independently reviewed build binding. This file does not build a binary,
contact a configured host, install a service, or qualify any remote operation.
The existing broad V9 acceptance and the HTTP helper's main() are never called.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import select
import socket
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

CLIENT_SHA256 = "8b7ee206ccfc7978ac4abdf3eac3ddb8f7e7c36d053f601b5cfcb66f52fb8dba"
IMAGE_PATH = "src/mcp/runtime/request_history_page_v2_x86_64.bin"
HIA_PATH = "hia/native/request_history_page_v2.hepta"
FIXTURE_PATH = "src/mcp/runtime/fixtures/hia_request_history_page_v2/request_history_page_v2.hepta"
IMAGE_PIN = {"bytes": 147468, "sha256": "eb649dca227e305855ea2073c00ad70c07e0ddca2b533e8df468f252600bbc3e"}
HIA_PIN = {"bytes": 200137, "sha256": "867c2696061df94eb154294d521106a1eb740f188e71ed2dc8b131c115d1cf61"}
REQUIRED_BUILD_INPUTS = {
    "Cargo.toml", "Cargo.lock", "build.rs", "src/main.rs",
    "src/mcp/server.rs", "src/mcp/runtime/caller_scope.rs",
    "src/mcp/runtime/request_audit.rs", "src/mcp/runtime/request_history_native_v2.rs",
    "src/mcp/runtime/request_history_native_v2_pins.rs", IMAGE_PATH, HIA_PATH,
    FIXTURE_PATH, "tests/runtime_http_acceptance.py",
}
GATE_INPUTS = {
    "tests/request_history_v2_public_acceptance.py",
    "tests/test_request_history_v2_public_source.py",
    "tests/fixtures/request_history_v2_public_owner.py",
    "scripts/run_request_history_v2_public_gate.py",
}
ALLOWED_TOOLS = frozenset({"host_list", "request_history"})
ALLOWED_PROTOCOL = frozenset({"initialize", "notifications/initialized", "tools/list", "tools/call"})
ROW_KEYS = {"request_id", "tool_name", "state", "accepted_unix_ms", "elapsed_ms"}
PUBLIC_STATUS = "native_request_dispatch_observation_not_side_effect_delivery_or_business_success"
WIRE_LIMIT = 65536


def require(value, message):
    if not value:
        raise AssertionError(message)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def regular_bytes(path):
    path = Path(path)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, "regular single-link input required")
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, k) == getattr(after, k) for k in fields), "input changed during complete read")
    require(len(raw) == before.st_size, "short input read")
    return raw, {**pin(raw), "mode": format(stat.S_IMODE(before.st_mode), "04o"),
                 "native9": {k: getattr(before, k) for k in fields}}


def checked_relative(value):
    require(type(value) is str and value and not value.startswith("/") and ".." not in Path(value).parts,
            "relative binding path required")
    return value


def source_fingerprint(root):
    # Exact original V9 source-fingerprint algorithm, with an explicit source root.
    files = [root / "Cargo.toml", root / "Cargo.lock"]
    files += sorted(path for path in (root / "src").rglob("*")
                    if path.is_file() and path.suffix in (".rs", ".py"))
    pins = {str(path.relative_to(root)): pin(regular_bytes(path)[0]) for path in files}
    return hashlib.sha256(json.dumps(pins, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def verify_build_binding(root, binary, binding_path, expected_binding_sha):
    """Check an explicit reviewed build record; never manufacture build evidence."""
    raw, binding_physical = regular_bytes(binding_path)
    require(hashlib.sha256(raw).hexdigest() == expected_binding_sha, "unreviewed build binding")
    binding = decode(raw)
    require(binding["schema"] == "runtime.request-history-v2.public-build-binding.v1", "build binding schema")
    require(binding["selector"] == "native-history-v2", "v2 build selector required")
    require(binding["target"] == "x86_64-unknown-linux-gnu", "qualified Linux LP64 target required")
    require(re.fullmatch(r"[0-9a-f]{40}", binding["source_commit"]) and re.fullmatch(r"[0-9a-f]{40}", binding["source_tree"]), "actual source identities required")
    require(binding["build_passed"] is True and binding["native_qualification_transferred"] is False,
            "actual build result and separate qualification required")
    require(set(binding["gate_inputs"]) == GATE_INPUTS, "complete four-file gate execution domain required")
    gate_physical = {}
    for name, expected in binding["gate_inputs"].items():
        _, record = regular_bytes(Path(__file__).resolve().parents[1] / name)
        require(canonical({k: record[k] for k in ("bytes", "sha256", "mode")}) == canonical(expected), "reviewed gate input differs: " + name)
        gate_physical[name] = record
    require(REQUIRED_BUILD_INPUTS <= set(binding["source_inputs"]), "complete minimum consumer closure missing")
    physical = {}
    for name, expected in binding["source_inputs"].items():
        body, record = regular_bytes(root / checked_relative(name))
        require(canonical({k: record[k] for k in ("bytes", "sha256", "mode")}) == canonical(expected), "build input differs: " + name)
        physical[name] = record
    require(source_fingerprint(root) == binding["source_fingerprint"], "complete original V9 Rust/source fingerprint differs")
    require(pin((root / IMAGE_PATH).read_bytes()) == IMAGE_PIN, "reviewed v2 image differs")
    require(pin((root / HIA_PATH).read_bytes()) == HIA_PIN and (root / FIXTURE_PATH).read_bytes() == (root / HIA_PATH).read_bytes(), "v2 canonical/fixture bytes differ")
    require(hashlib.sha256((root / "tests/runtime_http_acceptance.py").read_bytes()).hexdigest() == CLIENT_SHA256, "original Client helper differs")
    binary_raw, binary_physical = regular_bytes(binary)
    require(canonical(pin(binary_raw)) == canonical(binding["binary"]) and os.access(binary, os.X_OK), "actual built executable differs")
    require((root / IMAGE_PATH).read_bytes() in binary_raw, "complete v2 image is absent from executable bytes")
    # The full build-script stdout and build-owner receipt are retained inputs.
    # This byte-presence test alone is not an independent proof of call selection.
    receipts = {}
    for name, expected in binding["build_evidence"].items():
        body, record = regular_bytes(binding_path.parent / checked_relative(name))
        require(canonical(pin(body)) == canonical(expected), "complete original build evidence differs")
        receipts[name] = record
    require(binding["build_script_output"] in receipts and binding["build_owner_receipt"] in receipts,
            "actual build stdout and owner receipt required")
    output = (binding_path.parent / binding["build_script_output"]).read_text().splitlines()
    require("cargo:rustc-cfg=hia_request_history_native" in output and
            "cargo:rustc-cfg=hia_request_history_native_v2" in output, "actual v2 cfg output missing")
    return binding, {"binding": binding_physical, "binary": binary_physical,
                     "source_inputs": physical, "gate_inputs": gate_physical, "build_evidence": receipts}


def guard_rpc(method, params):
    require(method in ALLOWED_PROTOCOL, "protocol operation outside this gate")
    require(type(params) is dict, "MCP params must be an object")
    if method == "tools/call":
        require(params.get("name") in ALLOWED_TOOLS, "tool outside this local-only gate")
        require(type(params.get("arguments")) is dict, "arguments must be an object")
        require(set(params) <= {"name", "arguments", "_meta"}, "unreviewed outer call field")


def check_loopback_url(url):
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == "http" and parsed.hostname == "127.0.0.1" and
            parsed.port is not None and parsed.path == "/mcp" and not parsed.query and
            not parsed.fragment and parsed.username is None and parsed.password is None,
            "only the generated private loopback endpoint is admitted")


def expected_page(records, authenticated, after=None, limit=32):
    require(type(authenticated) is bool and type(limit) is int and 1 <= limit <= 32, "reference page domain")
    require(len(records) <= 128, "fixture owner retention bound")
    for row in records:
        require(set(row) == ROW_KEYS and row["tool_name"] == "host_list" and row["state"] == "completed", "fixture row domain")
        require(re.fullmatch(r"[0-9a-f]{64}", row["request_id"]) is not None, "server request identity")
        require(type(row["accepted_unix_ms"]) is int and 0 <= row["accepted_unix_ms"] < 2**128,
                "original u128 timestamp domain")
        require(type(row["elapsed_ms"]) is int and 0 <= row["elapsed_ms"] < 2**64, "completed elapsed domain")
    ordered = sorted(records, key=lambda row: (row["accepted_unix_ms"], row["request_id"]))
    require(len({row["request_id"] for row in ordered}) == len(ordered), "duplicate fixture row")
    start = 0 if after is None else next(i for i, row in enumerate(ordered) if row["request_id"] == after) + 1
    rows = ordered[start:start + limit]
    kind = "authenticated_private_operator_credential" if authenticated else "native_mcp_session_only"
    return {"requests": rows, "next_after_id": rows[-1]["request_id"] if start + len(rows) < len(ordered) else None,
            "retention": {"global": 512, "per_owner": 128}, "status_semantics": PUBLIC_STATUS,
            "session_scope": kind, "cross_session_resume": authenticated, "history_is_live": True,
            "automatic_operation_retry": False, "ownership_scope": kind,
            "authenticated_chatgpt_caller_isolation": False, "credential_metadata_resume": authenticated}


def decode_success(result):
    require(type(result) is dict and result.get("isError", False) is False, "tool success required")
    require(len(canonical(result).encode()) <= WIRE_LIMIT, "complete MCP result exceeds original 64 KiB")
    content = result.get("content")
    require(type(content) is list and len(content) == 1 and content[0].get("type") == "text", "one complete text result required")
    return decode(content[0]["text"])


def check_page(result, expected):
    value = decode_success(result)
    # JSON text comparison preserves bool versus integer and every original key.
    require(canonical(value) == canonical(expected), "complete scoped history JSON differs from original projection")
    return value


def bounded_until(predicate, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(.03)
    raise AssertionError("bounded fixture observation deadline exceeded")


def fixture_config(state, workspace):
    return {"state_dir": str(state), "controller_workspace_roots": [str(workspace)],
            "hosts": {"fixture": {"ssh_target": "never-connect.invalid", "platform": "linux",
                                  "remote_state_dir": "/never-launch", "allow_execute": False,
                                  "allow_write": False, "allow_pty": False}}}


def state_snapshot(state):
    result = {}
    for directory in ("request-audit", "request-archive-v11"):
        parent = state / directory
        if parent.exists():
            for path in sorted(parent.rglob("*")):
                require(not path.is_symlink(), "unexpected fixture state link")
                if path.is_file():
                    result[path.relative_to(state).as_posix()] = regular_bytes(path)[0]
    return result


def fixture_records(state):
    result = []
    for path in sorted((state / "request-audit").glob("*.json")):
        require(re.fullmatch(r"[0-9a-f]{64}\.json", path.name), "unexpected hot fixture member")
        row = decode(regular_bytes(path)[0])
        require(set(row) == ROW_KEYS | {"owner"}, "complete original hot record shape")
        require(re.fullmatch(r"[0-9a-f]{64}", row["owner"]) is not None, "private fixture owner shape")
        result.append(row)
    require(len(result) <= 8, "this fixture may not grow beyond its fixed admissions")
    return result


def public_records(rows, owner):
    return [{key: row[key] for key in ROW_KEYS} for row in rows if row["owner"] == owner]


def load_client(root, transcript):
    path = root / "tests/runtime_http_acceptance.py"
    require(hashlib.sha256(regular_bytes(path)[0]).hexdigest() == CLIENT_SHA256, "fixed HTTP Client source")
    spec = importlib.util.spec_from_file_location("reviewed_http_protocol_client", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # Its guarded main() is never invoked.

    class LocalClient(module.Client):
        def rpc(self, method, params, notify=False):
            check_loopback_url(self.url)
            guard_rpc(method, params)
            try:
                result = super().rpc(method, params, notify)
            except RuntimeError as error:
                transcript.append({"method": method, "tool": params.get("name"), "rpc_error": str(error)})
                raise
            transcript.append({"method": method, "tool": params.get("name"), "result": result})
            return result
    return LocalClient


def raw_status(url, token, sid, method="POST", body=None, origin=None):
    check_loopback_url(url)
    require(method in {"POST", "GET", "DELETE"}, "raw HTTP method outside original controls")
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": "2025-06-18"}
    if token is not None:
        headers["X-Hepta-Runtime-Token"] = token
    if sid:
        headers["Mcp-Session-Id"] = sid
    if origin is not None:
        headers["Origin"] = origin
    request = urllib.request.Request(url, data=body if body is not None else b"{}", headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def launch_recorded(kind, argv, report, children, persist, **kwargs):
    require(kind in {"http", "stdio"}, "fixed local launch kind required")
    attempt = {"index": len(report["launch_attempts"]) + 1, "kind": kind,
               "argv": list(argv), "requested_unix_ns": time.time_ns(),
               "state": "requested", "pid": None}
    report["native_execution_requested"] = True
    report["launch_attempts"].append(attempt)
    persist()  # Durable requested attempt precedes Popen, including exec errors.
    try:
        child = subprocess.Popen(argv, **kwargs)
    except BaseException as error:
        attempt.update(state="launch_exception", error={"type": type(error).__name__, "detail": str(error)})
        persist()
        raise
    # Register the actual child before a post-launch evidence write can fail.
    children.append(child)
    attempt.update(state="started", pid=child.pid, returned_unix_ns=time.time_ns())
    persist()
    return child


def retained_log_view(original, export_dir, private_values):
    """Keep exact restricted bytes and create a separate byte-preserving view."""
    require(stat.S_IMODE(original.parent.stat().st_mode) == 0o700,
            "restricted original log directory required")
    require(stat.S_IMODE(original.lstat().st_mode) == 0o600,
            "restricted original log mode required")
    raw, physical = regular_bytes(original)
    sanitized = raw
    for value in private_values:
        if value:
            sanitized = sanitized.replace(value.encode("utf-8"), b"[private-fixture-value]")
    target = export_dir / original.name
    with target.open("xb") as stream:
        os.chmod(target, 0o600)
        stream.write(sanitized)
        stream.flush()
        os.fsync(stream.fileno())
    require(regular_bytes(original)[1] == physical, "original log changed while producing export view")
    return {"name": original.name, "restricted_original": "private-originals/" + original.name,
            "original_pin": pin(raw), "original_native9": physical["native9"],
            "export_view": "sanitized-logs/" + original.name,
            "retained_pin": pin(sanitized), "redacted": sanitized != raw,
            "original_complete_bytes_retained": True}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--build-binding", type=Path, required=True)
    parser.add_argument("--expected-build-binding-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    require(re.fullmatch(r"[0-9a-f]{64}", args.expected_build_binding_sha256), "explicit reviewed build binding SHA required")
    source, binary = args.source_root.resolve(strict=True), args.binary.resolve(strict=True)
    out = args.out.resolve()
    require(not out.exists(), "never overwrite a previous attempt")
    out.mkdir(mode=0o700, parents=True)
    os.chmod(out, 0o700)
    original_log_dir = out / "private-originals"
    original_log_dir.mkdir(mode=0o700)
    export_log_dir = out / "sanitized-logs"
    export_log_dir.mkdir(mode=0o700)
    report = {"schema": "runtime.request-history-v2.public-local-gate.v1", "passed": False,
              "native_execution_requested": False, "launch_attempts": [], "checks": [], "automatic_retry": False,
              "worker_execution": False, "ssh_execution": False, "h_execution": False,
              "installed_service_changed": False, "whole_runtime_qualified": False,
              "chatgpt_caller_isolation_qualified": False, "remote_operation_qualified": False,
              "original_broad_v9_executed": False, "public_v2_qualified": False}
    children, transcript, private_values = [], [], []
    before = None

    def save():
        text = json.dumps(report, sort_keys=True, indent=2)
        for value in private_values:
            if value:
                text = text.replace(value, "[private-fixture-value]")
        (out / "RESULT.json").write_text(text + "\n")

    def passed(name):
        report["checks"].append(name)
        save()
        print("PASS", name, flush=True)

    def stop(child, kill=False):
        if child.poll() is None:
            child.kill() if kill else child.terminate()
            child.wait(timeout=10)  # Unchanged original disposable-controller bound.

    def history(client, rows, authenticated=True, after=None, limit=32, meta=None):
        arguments = {"limit": limit, **({"after_id": after} if after is not None else {})}
        params = {"name": "request_history", "arguments": arguments}
        if meta is not None:
            params["_meta"] = meta
        return check_page(client.rpc("tools/call", params), expected_page(rows, authenticated, after, limit))

    def denied(client, arguments, expected_text=None):
        try:
            result = client.rpc("tools/call", {"name": "request_history", "arguments": arguments})
        except RuntimeError as error:
            text = str(error)
        else:
            require(result.get("isError") is True, "invalid history request accepted")
            require(len(canonical(result).encode()) <= WIRE_LIMIT, "refusal wire bound")
            text = "\n".join(item.get("text", "") for item in result.get("content", []))
        if expected_text is not None:
            require(expected_text in text, "original public refusal text changed")

    try:
        binding, before = verify_build_binding(source, binary, args.build_binding.resolve(strict=True), args.expected_build_binding_sha256)
        report["binding"] = binding
        report["before"] = before
        report["selection_evidence"] = "explicit reviewed actual build receipt + both cfg lines + complete executable image bytes; no rebuild by gate"
        Client = load_client(source, transcript)
        with tempfile.TemporaryDirectory(prefix="hia-history-v2-public-") as name:
            root = Path(name).resolve()
            workspace, state = root / "workspace", root / "state"
            workspace.mkdir(mode=0o700)
            state.mkdir(mode=0o700)
            config = root / "runtime.json"
            config.write_text(json.dumps(fixture_config(state, workspace)))
            config.chmod(0o600)
            token_a, token_b = secrets.token_hex(32), secrets.token_hex(32)
            private_values.extend([token_a, token_b])
            tokenfile = root / "token"
            tokenfile.write_text(token_a)
            tokenfile.chmod(0o600)
            fixture_env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "RUST_BACKTRACE": "1"}

            def start_http():
                with socket.socket() as sock:
                    sock.bind(("127.0.0.1", 0))
                    port = sock.getsockname()[1]
                log = original_log_dir / ("native-" + str(len(children)) + ".log")
                with log.open("xb") as stream:
                    log.chmod(0o600)
                    child = launch_recorded("http", [str(binary), "mcp", "--path", str(workspace),
                        "--bind", f"127.0.0.1:{port}", "--runtime-config", str(config),
                        "--auth-token-file", str(tokenfile)], report, children, save, env=fixture_env,
                        stdin=subprocess.DEVNULL, stdout=stream, stderr=stream)
                def ready():
                    require(child.poll() is None, "new private controller exited before readiness")
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{port}/readyz", timeout=5) as response:
                            return response.status == 200
                    except (OSError, urllib.error.HTTPError):
                        return False
                bounded_until(ready)
                return child, Client(f"http://127.0.0.1:{port}/mcp", tokenfile.read_text())

            child, client = start_http()
            tools = client.rpc("tools/list", {})["tools"]
            require(ALLOWED_TOOLS <= {tool["name"] for tool in tools}, "actual required public routes missing")
            history(client, [])
            for _ in range(3):
                decode_success(client.rpc("tools/call", {"name": "host_list", "arguments": {}}))
            records = fixture_records(state)
            require(len(records) == 3 and len({row["owner"] for row in records}) == 1, "exact three real local admissions")
            owner_a = records[0]["owner"]
            private_values.append(owner_a)
            rows_a = public_records(records, owner_a)
            expected_full = expected_page(rows_a, True)
            snapshot = state_snapshot(state)
            for _ in range(3):
                history(client, rows_a)
            collected, cursor = [], None
            for _ in range(8):  # The original owned-history page-count bound.
                page = history(client, rows_a, after=cursor, limit=1)
                collected.extend(page["requests"])
                cursor = page["next_after_id"]
                if cursor is None:
                    break
            else:
                raise AssertionError("bounded original history paging did not terminate")
            require(collected == expected_full["requests"], "all rows / order / cursor relation")
            cursor = expected_full["requests"][0]["request_id"]
            for arguments in [{"limit": 0}, {"limit": 33}, {"after_id": "bad"}, {"after_id": "bad", "limit": 0}]:
                denied(client, arguments, "request history unavailable to this session or private metadata refused")
            for arguments in [{"owner": owner_a}, {"scope": 2}, {"authenticated": True},
                              {"limit": True}, {"limit": -1}, {"limit": 65536}, {"after_id": 1}]:
                denied(client, arguments)
            denied(client, {"after_id": "0" * 64}, "request history cursor expired or unavailable to this session")
            require(state_snapshot(state) == snapshot, "successful / refused metadata query wrote admissions")
            passed("HTTP complete scoped JSON, original bounded pagination and refusal domain; observers do not self-admit")

            for method in ("POST", "GET", "DELETE"):
                require(raw_status(client.url, token_b, client.session, method) == 401, "stolen session with wrong bearer")
            require(raw_status(client.url, None, client.session) == 401, "missing bearer")
            require(raw_status(client.url, token_b, client.session, origin="https://example.invalid") == 403, "Origin still precedes bearer validation")
            fresh = Client(client.url, token_a)
            require(fresh.session != client.session, "reconnect must create a new transport session")
            history(fresh, rows_a)
            history(fresh, rows_a, after=cursor)
            history(fresh, rows_a, meta={"owner": "f" * 64, "caller": "f" * 64, "session": "forged"})
            require(state_snapshot(state) == snapshot, "reconnect / spoof query changed stored admissions")
            passed("verified token binding survives reconnect; headers and caller metadata cannot choose owner")

            old_session = client.session
            stop(child, kill=True)  # Only this new fixture controller is killed.
            child2, resumed = start_http()
            history(resumed, rows_a)
            history(resumed, rows_a, after=cursor)
            require(state_snapshot(state) == snapshot, "same-credential restart replayed or changed completed fixture admissions")
            passed("same credential after private controller crash retains exact metadata without replay")
            stop(child2)

            tokenfile.write_text(token_b)
            tokenfile.chmod(0o600)
            child3, rotated = start_http()
            require(raw_status(rotated.url, token_a, old_session) == 401, "old bearer survives rotation")
            body = json.dumps({"jsonrpc": "2.0", "id": 55, "method": "tools/call",
                               "params": {"name": "request_history", "arguments": {}}}).encode()
            require(raw_status(rotated.url, token_b, old_session, body=body) == 404, "old transport session survives restart")
            history(rotated, [])
            denied(rotated, {"after_id": cursor}, "request history cursor expired or unavailable to this session")
            decode_success(rotated.rpc("tools/call", {"name": "host_list", "arguments": {},
                "_meta": {"owner": owner_a, "caller": owner_a, "session": old_session}}))
            all_rows = fixture_records(state)
            owners_b = {row["owner"] for row in all_rows} - {owner_a}
            require(len(all_rows) == 4 and len(owners_b) == 1, "rotation created the wrong admission scope")
            owner_b = owners_b.pop()
            private_values.append(owner_b)
            rows_b = public_records(all_rows, owner_b)
            history(rotated, rows_b)
            require(not {r["request_id"] for r in rows_a} & {r["request_id"] for r in rows_b}, "rotated owner leaked retained IDs")
            passed("rotation rejects old bearer/session/cursor and ignores spoofed owner metadata")
            stop(child3)

            stdio_state = root / "stdio-state"
            stdio_config = root / "stdio-runtime.json"
            stdio_config.write_text(json.dumps(fixture_config(stdio_state, workspace)))
            stdio_config.chmod(0o600)
            def stdio_history():
                log = original_log_dir / ("stdio-" + str(len(children)) + ".log")
                with log.open("xb") as stream:
                    log.chmod(0o600)
                    proc = launch_recorded("stdio", [str(binary), "mcp", "--path", str(workspace), "--runtime-config",
                        str(stdio_config)], report, children, save, env=fixture_env,
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stream, text=True)
                def rpc(method, params, ident):
                    guard_rpc(method, params)
                    request = {"jsonrpc": "2.0", "method": method, "params": params}
                    if ident is not None:
                        request["id"] = ident
                    proc.stdin.write(json.dumps(request) + "\n")
                    proc.stdin.flush()
                    if ident is None:
                        return None
                    require(select.select([proc.stdout], [], [], 15)[0], "original stdio response deadline")
                    response = decode(proc.stdout.readline())
                    require(response.get("id") == ident and "error" not in response, "stdio response correlation or RPC error")
                    transcript.append({"transport": "stdio", "method": method, "tool": params.get("name"), "result": response["result"]})
                    return response["result"]
                rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                    "clientInfo": {"name": "history-v2-scope-stdio", "version": "1"}}, 1)
                rpc("notifications/initialized", {}, None)
                check_page(rpc("tools/call", {"name": "request_history", "arguments": {}}, 2), expected_page([], False))
                before_ids = {row["request_id"] for row in fixture_records(stdio_state)}
                decode_success(rpc("tools/call", {"name": "host_list", "arguments": {},
                    "_meta": {"owner": owner_a, "caller": owner_a, "session": old_session}}, 3))
                rows = fixture_records(stdio_state)
                new_rows = [row for row in rows if row["request_id"] not in before_ids]
                require(len(new_rows) == 1, "one new native-session admission required")
                private_values.append(new_rows[0]["owner"])
                visible = public_records(rows, new_rows[0]["owner"])
                snap = state_snapshot(stdio_state)
                for ident in (4, 5):
                    check_page(rpc("tools/call", {"name": "request_history", "arguments": {},
                        "_meta": {"owner": owner_a, "authenticated": True}}, ident), expected_page(visible, False))
                require(state_snapshot(stdio_state) == snap, "stdio metadata self-admission")
                proc.stdin.close()
                proc.wait(timeout=10)
                require(proc.returncode == 0, "stdio close failed")
                return {row["request_id"] for row in visible}
            stdio_a, stdio_b = stdio_history(), stdio_history()
            require(len(stdio_a) == len(stdio_b) == 1 and not stdio_a & stdio_b, "separate native stdio owners")
            passed("two real stdio processes retain random-session isolation and false resume claims")
            require(len(children) == 5 and all(child.poll() is not None for child in children), "all five fixture children stopped")
            calls = {name: sum(item.get("method") == "tools/call" and item.get("tool") == name
                               for item in transcript) for name in ALLOWED_TOOLS}
            require(calls == {"host_list": 6, "request_history": 33}, "fixed public call workload changed")
            report["actual_public_tool_call_counts"] = calls
            encoded = canonical(transcript)
            require(all(value not in encoded for value in private_values), "private credential / internal owner leaked into public response")
            report["public_transcript"] = transcript
            report["fixture_children"] = [{"pid": child.pid, "returncode": child.returncode} for child in children]
            report["no_public_secret_or_owner_leak"] = True
        _, after = verify_build_binding(source, binary, args.build_binding.resolve(strict=True), args.expected_build_binding_sha256)
        require(after == before, "complete bound input bytes/native9 changed")
        report["after"] = after
        report["public_v2_qualified"] = True
        report["passed"] = True
    except BaseException as error:
        report["failure"] = {"type": type(error).__name__, "detail": str(error)[:4096]}
        raise
    finally:
        cleanup_errors = []
        for child in children:
            try:
                stop(child)
            except BaseException as error:
                cleanup_errors.append(type(error).__name__)
        report["local_cleanup_errors"] = cleanup_errors
        if cleanup_errors:
            report["passed"] = report["public_v2_qualified"] = False
        if before is not None and "after" not in report:
            try:
                _, after = verify_build_binding(source, binary, args.build_binding.resolve(strict=True), args.expected_build_binding_sha256)
                report["after"] = after
                require(after == before, "complete bound input bytes/native9 changed on failure")
            except BaseException as error:
                report["input_closure_error"] = {"type": type(error).__name__, "detail": str(error)[:4096]}
                report["passed"] = report["public_v2_qualified"] = False
        report["logs"] = []
        report["log_export_errors"] = []
        for log in sorted(original_log_dir.glob("*.log")):
            try:
                report["logs"].append(retained_log_view(log, export_log_dir, private_values))
            except BaseException as error:
                report["log_export_errors"].append({"name": log.name, "type": type(error).__name__, "detail": str(error)})
                report["passed"] = report["public_v2_qualified"] = False
        report.setdefault("public_transcript", transcript)
        save()


if __name__ == "__main__":
    main()
