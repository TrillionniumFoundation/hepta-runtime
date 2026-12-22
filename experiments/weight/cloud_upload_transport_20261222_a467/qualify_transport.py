# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original and candidate uploader tests; optional real localhost HTTP fixture.

No credentials, provider runtime, job ledger, or scientific program are opened.
The HTTP fixture uses the actual installed SDK ContentsClient and requests path,
with a test-only finite send buffer and a deliberately slow loopback receiver.
"""
import argparse
import ast
import base64
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib
import json
import os
from pathlib import Path
import resource
import socket
import sys
import tempfile
import threading
import time
from types import SimpleNamespace

ORIGINAL_SHA = "ec12ada34cd268bc501ff94ebe28d8f49cc50bd624cdb7c723b14ce77447507d"
OLD_LINE = b"        chunk_bytes = 1 << 20\n"
NEW_LINE = b"        chunk_bytes = 1 << 18\n"


class IntegrityError(ValueError):
    pass


def digest(body):
    return sha256(body).hexdigest()


def save(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2)
        stream.write("\n")


def provider_class(raw, private, phases, diagnostics):
    tree = ast.parse(raw)
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef)
               and n.name == "OfficialSDKProvider")
    namespace = {"private": private, "phase_receipts": phases,
                 "upload_diagnostics": diagnostics, "IntegrityError": IntegrityError,
                 "base64": base64, "json": json, "sha256": digest,
                 "tempfile": tempfile, "Path": Path}
    exec(compile(ast.Module(body=[cls], type_ignores=[]), "pinned_provider_class", "exec"), namespace)
    return namespace["OfficialSDKProvider"]


def payload_for(raw, private):
    # This transport fixture exercises archive byte bounds. It does not claim
    # ZIP semantic validation or a scientific-child execution.
    private_inputs = {"schema": private.SCHEMA,
        "router_binding": {"task_id": "transport-fixture", "intent_sha256": "a"*64,
                           "account_identity_sha256": "b"*64},
        "manifest_sha256": "c"*64, "files": [], "total_bytes": len(raw),
        "archive": {"bytes": len(raw), "sha256": digest(raw)},
        "process_profile": private.PROCESS_PROFILE.copy(),
        "protocol_sha256": digest(Path(private.__file__).read_bytes())}
    return {"job_id": "00000000-0000-0000-0000-000000000001",
            "payload_sha256": "d"*64, "code_sha256": digest(b"pass\n"),
            "endpoint": "fixture-endpoint", "kernel_id": "fixture-kernel",
            "session_id": "fixture-session", "remote_dir": "/content/transport-fixture",
            "wall_seconds": 60, "artifacts": [private.ATTESTATION, private.RESOURCE_ATTESTATION],
            "private_inputs": private_inputs}


class MemoryContents:
    def __init__(self, claim_path, claim, *, fail_put=None, corrupt_readback=False):
        self.objects = {claim_path: claim}
        self.puts = []
        self.fail_put = fail_put
        self.corrupt_readback = corrupt_readback
        self.control_uploads = 0

    def read(self, path):
        if path not in self.objects:
            raise FileNotFoundError("fixture absent")
        raw = bytes(self.objects[path])
        return raw + b"corruption" if self.corrupt_readback and path.endswith("inputs.zip") else raw

    def _request(self, method, path, params=None, json_data=None):
        assert method == "PUT"
        raw = base64.b64decode(json_data["content"], validate=True)
        marker = json_data.get("chunk")
        self.puts.append({"bytes": len(raw), "marker": marker})
        if self.fail_put == len(self.puts):
            raise TimeoutError("injected original PUT outcome remains unknown")
        if marker in (None, 1):
            assert path not in self.objects
            self.objects[path] = bytearray(raw)
        else:
            assert path in self.objects
            self.objects[path].extend(raw)
        return {}

    def upload(self, path, remote):
        self.control_uploads += 1
        self.objects[remote] = Path(path).read_bytes()


def memory_case(cls, raw, private, *, fail_put=None, corrupt_readback=False,
                wrong_claim=False, existing=False, wrong_hash=False):
    payload = payload_for(raw, private)
    _declared, stage, claim = private.contract(payload)
    memory = MemoryContents(str(stage / "claim.json"), private.canonical(claim),
                            fail_put=fail_put, corrupt_readback=corrupt_readback)
    if wrong_claim:
        memory.objects[str(stage / "claim.json")] = b"{}"
    if existing:
        memory.objects[str(stage / "inputs.zip")] = b"already present"
    if wrong_hash:
        payload["private_inputs"]["archive"]["sha256"] = "0"*64
    provider = object.__new__(cls)
    provider.contents, provider.read_bytes = memory, memory.read
    error = None
    try:
        provider.upload_private_archive(payload, raw)
    except Exception as exc:
        error = {"class": type(exc).__name__, "code": str(exc)}
    return {"error": error, "puts": memory.puts,
            "exact_readback": memory.objects.get(str(stage / "inputs.zip")) == raw}, provider, payload


def phase_budget(candidate_path, raw, private, phases, cls, folder):
    payload = payload_for(raw, private)
    capture = phases.policy(candidate_path)
    job = {**payload, "profile_hash": "e"*64, "runner_sha256": "f"*64, "code": "pass\n",
           "private_input": {"contract": payload["private_inputs"], "phase_capture": capture}}
    job["payload_sha256"] = phases.digest(phases.canonical({"profile_hash": job["profile_hash"],
        "code": job["code"], "artifacts": job["artifacts"], "wall_seconds": job["wall_seconds"],
        "runner_sha256": job["runner_sha256"], "adapter_schema": 2,
        "private_inputs": payload["private_inputs"], "phase_capture": capture}))
    payload["payload_sha256"] = job["payload_sha256"]
    payload["phase_capture"] = capture
    _declared, stage, claim = private.contract(payload)
    memory = MemoryContents(str(stage / "claim.json"), private.canonical(claim))
    provider = object.__new__(cls)
    provider.contents, provider.read_bytes = memory, memory.read
    recorder = phases.for_job(job, folder, candidate_path)
    for phase in ("provider_open", "claim_absence_check", "prepare_execute", "prepare_disconnect",
                  "claim_verify", "local_archive_verify"):
        recorder.call(phase, lambda: None)
    recorder.observe("local_dispatch_claimed", {"submit_attempts": 1})
    with phases.bind(recorder):
        recorder.call("archive_upload", lambda: provider.upload_private_archive(payload, raw))
    for phase in ("science_wrapper_execute", "provider_disconnect"):
        recorder.call(phase, lambda: None)  # synthetic event budget only
    recorder.observe("child_process_created_observed", {"status_bytes": 1,
        "status_sha256": "a"*64, "cloud_pid": 1, "cloud_process_group": 1})
    recorder.observe("terminal_receipt_verified", {"status_bytes": 1, "status_sha256": "a"*64,
        "state": "succeeded", "manifest_bytes": 1, "manifest_sha256": "b"*64})
    body = recorder.journal.path.read_bytes()
    rows = phases.decode_prefix(body, recorder.journal.binding)
    assert recorder.disabled is False and len(rows) < phases.MAX_RECORDS and len(body) < phases.MAX_BYTES
    assert memory.objects[str(stage / "inputs.zip")] == raw
    return {"rows": len(rows), "row_limit": phases.MAX_RECORDS,
            "bytes": len(body), "byte_limit": phases.MAX_BYTES, "capture_disabled": recorder.disabled,
            "puts": len(memory.puts), "synthetic_events_only": True}


class SlowServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False


def http_case(cls, raw, private):
    payload = payload_for(raw, private)
    _declaration, stage, claim = private.contract(payload)
    memory = MemoryContents(str(stage / "claim.json"), private.canonical(claim))
    received = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, status, value):
            body = json.dumps(value).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def path_value(self):
            from urllib.parse import unquote, urlsplit
            path = unquote(urlsplit(self.path).path)
            assert path.startswith("/api/contents/")
            return "/" + path[len("/api/contents/"):]

        def do_GET(self):
            path = self.path_value()
            try:
                body = memory.read(path)
            except FileNotFoundError:
                return self.respond(404, {"message": "fixture missing"})
            self.respond(200, {"name": Path(path).name, "path": path, "type": "file",
                "format": "base64", "content": base64.b64encode(body).decode()})

        def do_PUT(self):
            size = int(self.headers["Content-Length"])
            chunks, count = [], 0
            while count < size:
                part = self.rfile.read(min(4096, size-count))
                if not part:
                    received.append({"declared_bytes": size, "received_bytes": count, "complete": False})
                    return
                chunks.append(part)
                count += len(part)
                time.sleep(0.04)
            model = json.loads(b"".join(chunks))
            received.append({"declared_bytes": size, "received_bytes": count, "complete": True})
            memory._request("PUT", self.path_value(), json_data=model)
            self.respond(201, {"type": "file"})

    server = SlowServer(("127.0.0.1", 0), Handler, bind_and_activate=False)
    server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
    server.server_bind()
    server.server_activate()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    provider = object.__new__(cls)
    provider.profile = SimpleNamespace(max_artifact_bytes=16 << 20)
    session = SimpleNamespace(url="http://127.0.0.1:%d" % server.server_port,
                              token="local-fixture-only", endpoint="local-fixture-only")
    provider.contents = provider._bounded_contents(session)
    started = time.monotonic()
    error = None
    try:
        provider.upload_private_archive(payload, raw)
    except Exception as exc:
        import stage_upload_diagnostics
        error = stage_upload_diagnostics.exception_graph(exc)
    finally:
        server.shutdown()
        server.server_close()
    return {"error": error, "wall_seconds": time.monotonic()-started,
            "completed_puts": len(memory.puts), "received_requests": received,
            "exact_readback": memory.objects.get(str(stage / "inputs.zip")) == raw,
            "loopback_only": True, "real_provider_account_used": False}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--original-root", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--http", action="store_true")
    args = parser.parse_args()
    args.original_root = args.original_root.resolve()
    args.candidate = args.candidate.resolve()
    args.output = args.output.resolve()
    args.output.mkdir(mode=0o700, parents=True, exist_ok=False)
    original = (args.original_root / "hepta_colab.py").read_bytes()
    candidate = args.candidate.read_bytes()
    assert digest(original) == ORIGINAL_SHA and original.count(OLD_LINE) == 1
    assert candidate == original.replace(OLD_LINE, NEW_LINE)
    sys.path.insert(0, str(args.original_root.resolve()))
    private = importlib.import_module("colab_private_protocol")
    phases = importlib.import_module("stage_phase_receipts")
    diagnostics = importlib.import_module("stage_upload_diagnostics")
    classes = [provider_class(source, private, phases, diagnostics) for source in (original, candidate)]
    save(args.output / "PROTOCOL.json", {"original_sha256": digest(original),
        "candidate_sha256": digest(candidate), "only_changed_line": "chunk_bytes: 1MiB -> 256KiB",
        "http_fixture": args.http, "fixture_socket_send_buffer": 16384,
        "fixture_socket_receive_buffer": 32768, "fixture_read_bytes_per_step": 4096,
        "fixture_read_delay_seconds": 0.04, "original_network_timeout_seconds": [10, 30],
        "provider_accounts_used": 0, "scientific_dispatches": 0, "automatic_retries": 0,
        "maximum_archive_bytes": private.MAX_BUNDLE, "phase_max_records": phases.MAX_RECORDS})
    started, cpu = time.monotonic(), time.process_time()
    checks = {}
    for n in (1, 1 << 18, (1 << 18)+1, (1 << 20)+32768, private.MAX_BUNDLE):
        row, _provider, _payload = memory_case(classes[1], b"a"*n, private)
        assert row["error"] is None and row["exact_readback"]
        expected = (n + (1 << 18)-1) // (1 << 18)
        assert len(row["puts"]) == expected and all(p["bytes"] <= 1 << 18 for p in row["puts"])
        if expected > 1:
            assert [p["marker"] for p in row["puts"]] == list(range(1, expected)) + [-1]
        else:
            assert row["puts"][0]["marker"] is None
        checks["size_"+str(n)] = {"puts": len(row["puts"]), "exact_readback": True}
    for name, kwargs, expected_puts in (
        ("first_put_unknown", {"fail_put": 1}, 1),
        ("second_put_unknown", {"fail_put": 2}, 2),
        ("changed_claim", {"wrong_claim": True}, 0),
        ("destination_exists", {"existing": True}, 0),
        ("changed_source_hash", {"wrong_hash": True}, 0),
        ("corrupt_readback", {"corrupt_readback": True}, 5)):
        row, _provider, _payload = memory_case(classes[1], b"b"*((1 << 20)+32768), private, **kwargs)
        assert row["error"] is not None and len(row["puts"]) == expected_puts
        checks[name] = {"error": row["error"], "put_attempts": len(row["puts"]), "retry_attempts": 0}
    try:
        memory_case(classes[1], b"x"*(private.MAX_BUNDLE+1), private)
        raise AssertionError("over-limit accepted")
    except private.PrivateInputError:
        checks["over_limit_rejected"] = True
    row, provider, _payload = memory_case(classes[1], b"x", private)
    try:
        provider.write_bytes("/content/control", b"x"*65537)
        raise AssertionError("control gate changed")
    except IntegrityError:
        assert provider.contents.control_uploads == 0
        checks["original_64KiB_control_gate"] = True
    phase_dir = args.output / "synthetic-phase-budget"
    phase_dir.mkdir(mode=0o700)
    budget = phase_budget(args.candidate, b"a"*private.MAX_BUNDLE, private, phases, classes[1], phase_dir)
    network = None
    if args.http:
        from importlib.metadata import version
        from urllib3.connection import HTTPConnection
        os.environ["NO_PROXY"] = "127.0.0.1,localhost"
        original_new_conn = HTTPConnection._new_conn
        socket_observations = []
        def fixture_connection(connection):
            assert connection.host == "127.0.0.1"
            sock = original_new_conn(connection)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
            socket_observations.append({"host_is_loopback": True,
                "actual_send_buffer": sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)})
            return sock
        HTTPConnection._new_conn = fixture_connection
        try:
            raw = b"z"*((1 << 20)+32768)
            network = {label: http_case(cls, raw, private)
                       for label, cls in zip(("original", "candidate"), classes)}
        finally:
            HTTPConnection._new_conn = original_new_conn
        network["versions"] = {name: version(name) for name in ("requests", "urllib3")}
        network["socket_observations"] = socket_observations
    passed = network is None or (network["original"]["error"] is not None
        and not network["original"]["exact_readback"] and network["candidate"]["error"] is None
        and network["candidate"]["exact_readback"])
    result = {"schema": "hepta.cloud.private-upload-transport-qualification.v1", "checks": checks,
        "phase_budget": budget, "network": network, "passed": passed,
        "cpu_seconds": time.process_time()-cpu, "wall_seconds": time.monotonic()-started,
        "max_rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "real_cloud_upload_qualified": False, "real_cloud_root_cause_proven": False,
        "production_release_changed": False, "scientific_dispatches": 0}
    save(args.output / "RESULT.json", result)
    print(json.dumps(result, sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
