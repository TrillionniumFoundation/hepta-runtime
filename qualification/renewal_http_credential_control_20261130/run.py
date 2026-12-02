# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed release HTTP credential continuity on generated retained-session bytes."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import secrets
import signal
import struct
import sys
import time
import urllib.error
import urllib.request


def pin(path):
    raw = Path(path).read_bytes()
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main(binary, helper, output):
    process_start, wall_start = time.process_time(), time.monotonic()
    child_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    root = Path(output).resolve()
    root.mkdir(mode=0o700)
    protocol_path = Path(__file__).with_name("PROTOCOL.json")
    protocol = json.loads(protocol_path.read_bytes())
    assert pin(__file__) == protocol["driver"]
    assert pin(binary) == protocol["release_elf"]
    assert pin(helper) == protocol["original_http_helper"]
    spec = importlib.util.spec_from_file_location("fixed_original_http", helper)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    workspace, state, config = root / "workspace", root / "state", root / "policy.json"
    workspace.mkdir(mode=0o700)
    policy = {"state_dir": str(state), "controller_workspace_roots": [str(workspace)],
        "hosts": {"denied": {"ssh_target": "never-connect-public-http-control",
            "remote_state_dir": str(root / "no-remote"), "allow_execute": False,
            "allow_pty": False, "allow_write": False, "allow_job_network": False}}}
    config.write_text(json.dumps(policy, sort_keys=True))
    policy_pin = pin(config)
    source = workspace / "public.safetensors"
    source.write_bytes(module.fixture())
    source_pin = pin(source)
    record = dict(schema="hepta.public-http-credential-continuity.v1", complete=False,
        release_elf=protocol["release_elf"], driver=protocol["driver"],
        original_http_helper=protocol["original_http_helper"], protocol=pin(protocol_path),
        source=source_pin, gates={}, servers=[], start_attempts=0,
        original_checkpoints=0, model_forwards=0, neural_derivatives=0, optimizer_calls=0,
        Q147_trial_executed=False, Q147_cold_recovery_qualified=False,
        original_stdio_attempt_reused_or_migrated=False, production_credentials_used=False,
        remote_host_contacted=False, cleanup_certain=True)
    server = None
    tokens = [secrets.token_hex(32), secrets.token_hex(32)]

    def deadline_signal(_number, _frame):
        raise TimeoutError("public HTTP body wall limit")

    def start(token):
        record["start_attempts"] += 1
        instance = module.Server(str(binary), root, config, token)
        record["servers"].append(dict(pid=instance.process.pid, exit_code=None, reaped=False))
        return instance

    def stop(instance):
        try:
            instance.stop()
            row = record["servers"][-1]
            row.update(exit_code=instance.process.returncode,
                reaped=instance.process.returncode is not None)
            assert row["reaped"]
        except BaseException:
            record["cleanup_certain"] = False
            raise

    def unauthenticated(port, token=None):
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        if token is not None:
            headers["X-Hepta-Runtime-Token"] = token
        data = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2026-07-28", "capabilities": {},
                "clientInfo": {"name": "public-negative-control", "version": "1"}}}).encode()
        request = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", data=data, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status
        except urllib.error.HTTPError as error:
            error.read(1024)
            return error.code

    previous = signal.signal(signal.SIGALRM, deadline_signal)
    signal.alarm(45)
    try:
        server = start(tokens[0])
        assert unauthenticated(server.port) == 401
        assert unauthenticated(server.port, tokens[1]) == 401
        record["gates"]["real_middleware_denies_missing_and_wrong_credentials"] = True
        opened = server.client.call("rea_model_session_open", {"path": str(source), "expected_sha256": source_pin["sha256"]})
        session_id = opened["session_id"]
        read = {"session_id": session_id, "tensor_name": "t0063", "offset": 0, "length": 8}
        first = server.client.call("rea_model_session_read", read)
        assert first["bytes_hex"] == struct.pack("<2f", 63, 63.0625).hex()
        directory = state / "rea-model-sessions-v1" / session_id
        manifest_path = directory / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        verified_credential_owner = hashlib.sha256(b"hepta-runtime/private-operator-credential/v1\0" + tokens[0].encode()).hexdigest()
        expected_owner = hashlib.sha256(b"hepta.rea.model-session.v1\0owner\0" + verified_credential_owner.encode()).hexdigest()
        assert manifest["owner_sha256"] == expected_owner
        snapshot_pin, manifest_pin = pin(directory / "snapshot.bin"), pin(manifest_path)
        assert snapshot_pin == source_pin
        record["gates"]["retained_owner_is_actual_verified_credential_hash"] = True
        stop(server)
        server = None
        source.unlink()
        server = start(tokens[0])
        listed = server.client.call("rea_model_session_list", {})
        assert [item["session_id"] for item in listed["sessions"]] == [session_id]
        second = server.client.call("rea_model_session_read", read)
        assert second == first and not source.exists()
        assert pin(config) == policy_pin and pin(manifest_path) == manifest_pin
        assert pin(directory / "snapshot.bin") == snapshot_pin
        record["gates"]["same_credential_after_actual_process_restart_reads_exact_retained_bytes"] = True
        record["gates"]["source_absent_and_original_policy_manifest_snapshot_unchanged"] = True
        stop(server)
        server = None
        server = start(tokens[1])
        assert server.client.call("rea_model_session_list", {})["sessions"] == []
        server.client.call("rea_model_session_read", read, denied=True)
        assert unauthenticated(server.port, tokens[0]) == 401
        assert pin(config) == policy_pin and pin(manifest_path) == manifest_pin
        assert pin(directory / "snapshot.bin") == snapshot_pin
        record["gates"]["different_authenticated_owner_cannot_list_or_read_original_session"] = True
        record["gates"]["former_credential_is_not_accepted_by_reconfigured_http_middleware"] = True
        record["session_id"] = session_id
        record["manifest"] = manifest_pin
        record["snapshot"] = snapshot_pin
        record["complete"] = True
    except BaseException as error:
        record["error"] = dict(type=type(error).__name__, message_sha256=hashlib.sha256(str(error).encode()).hexdigest())
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
        if server is not None:
            try:
                stop(server)
            except BaseException as error:
                record["close_error"] = dict(type=type(error).__name__)
        record["cleanup_certain"] = record["cleanup_certain"] and record["start_attempts"] == len(record["servers"]) and all(row["reaped"] for row in record["servers"])
        record["gates"]["three_actual_controllers_sequentially_reaped"] = record["cleanup_certain"] and len(record["servers"]) == 3
        record["complete"] = record["complete"] and all(record["gates"].values())
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        record["complete_waited_child_cpu_seconds"] = after.ru_utime + after.ru_stime - child_start.ru_utime - child_start.ru_stime if record["cleanup_certain"] else None
        record["body_process_cpu_seconds"] = time.process_time() - process_start
        record["body_wall_seconds"] = time.monotonic() - wall_start
        record["cost_scope"] = "body includes source/ELF/helper verification, all requests and actual cleanup; final receipt write and initial stdlib imports excluded"
        record["budget_scope"] = "SIGALRM45s body; cleanup uses original reviewed Server.stop's actual kill/wait up to15s; no Q147 or weight-edit qualification"
        record["complete"] = record["complete"] and record["body_wall_seconds"] <= 60
        record["whole_body_cpu_seconds"] = None if record["complete_waited_child_cpu_seconds"] is None else record["body_process_cpu_seconds"] + record["complete_waited_child_cpu_seconds"]
        record["complete"] = record["complete"] and record["whole_body_cpu_seconds"] is not None and record["whole_body_cpu_seconds"] <= 20
        token_path = root / "http-token"
        if token_path.exists(): token_path.unlink()
        (root / "RESULT.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
        print(json.dumps(record, sort_keys=True))
    return 0 if record["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:]))
