"""Fixed P641 Rust MCP/socket bridge; original uncertain effects are not replayed."""
import ast
import hashlib
import json
import os
from pathlib import Path
import queue
import sqlite3
import subprocess
import sys
import threading
import time
import traceback
from weight_runtime.errors import canonical, digest
from weight_runtime.native_factory import PROVIDER
from weight_runtime.native_p641 import AUTHORITY_SCHEMA, ANALYSIS_KIND
from weight_runtime.transport import package_identity

ROOT = Path(__file__).resolve().parent

# Explicit global dependencies of the pinned official_snapshot definition.
OWNERS = "hia_owned_lease_owners_v1"
LEASES = "hia_owned_leases_v1"
CALLS = "hia_owned_lease_calls_v1"


def pin(path):
    raw = Path(path).read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def extract(relative, sha256, names):
    path = ROOT / "source_refs" / relative
    raw = path.read_bytes()
    check(hashlib.sha256(raw).hexdigest() == sha256, "pinned reference source differs")
    nodes = [node for node in ast.parse(raw).body if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in names]
    check({node.name for node in nodes} == set(names), "reference definition missing")
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(path), "exec"), globals())


# Named definitions only: no old top-level qualification or native work runs.
extract("qualify_native_route_mcp.py", "ac52f43ff78ad4750f5343ac59954ea54b0b6871b731453764bd3a71ceb1a5c6",
        ("Mcp", "configuration"))
extract("original_quality_driver.py", "e40cc42ea8c99625dd9e6cd57b4f20560c4a7d1388ad229b9e9404e889b78535",
        ("official_snapshot", "trusted_terminal", "observe_original_client", "cgroup", "public_cgroup", "cpu_quota"))


def save(path, value):
    raw = value if type(value) is bytes else canonical(value) + b"\n"
    with Path(path).open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def envelope(path):
    value = json.loads(Path(path).read_bytes())
    check(set(value) == {"payload", "sha256"} and digest(value["payload"]) == value["sha256"], "invalid journal envelope")
    return value["payload"]


def run(output, protocol, profile, contract, descriptor, before, old, stage, candidate):
    binary = Path(protocol["runtime_binary"]["path"])
    source = Path(protocol["hepta_source"])
    entry = Path(protocol["worker_entry"]["path"])
    store = Path(profile["services"]["patch"]["state_root"])
    sessions = Path(protocol["sessions_root"])
    result = {"passed": False, "phase": "administrator_configuration", "client_terminals": [],
        "runtime_binary": protocol["runtime_binary"], "runtime_commit": protocol["rust_runtime_commit"],
        "worker_package_identity": package_identity(entry), "new_owner_budget": 1, "max_owned_native_calls": 2,
        "new_Actor_calls": 0, "new_quality_evaluations": 0, "new_fit_calls": 0,
        "operator_process_is_not_a_path_or_network_sandbox": True}
    server = session = pending = None
    config_path = config_pin = None
    def original_terminal(request_id, job=None):
        nonlocal pending
        observed = observe_original_client(server, session, request_id, job)
        result["client_terminals"].append({"request_id": request_id, "observation": observed})
        save(output / (request_id + ".CLIENT_TERMINAL.private.json"), observed)
        pending = None
        return observed
    try:
        check(pin(binary) == {k: protocol["runtime_binary"][k] for k in ("bytes", "sha256")}, "qualified Rust binary changed")
        check(package_identity(entry) == protocol["worker_package_identity"], "new worker package differs")
        check(profile["worker_package_sha256"] == protocol["worker_package_identity"]["package_sha256"], "owner/package differs")
        state = official_snapshot(store)
        check(state["active_leases"] == 0 and state["owners"] == [] and state["owned_calls"] == [], "new service is not fresh")
        check(not sessions.exists() and len(os.fsencode(sessions)) + 40 <= 103, "private socket root unavailable")
        sessions.mkdir(mode=0o700)
        (output / "worker_tmp").mkdir(mode=0o700)
        manifest = {"schema": AUTHORITY_SCHEMA, "provider": PROVIDER, "profile": profile, "p641_contract": descriptor}
        manifest_desc = save(output / "admin_inputs/NATIVE_AUTHORITY.private.json", manifest)
        authority = {"native_manifest": manifest_desc["path"], "native_manifest_sha256": manifest_desc["sha256"],
                     "hepta_source_sha256": protocol["source_pin"], "native_service_roots": [str(store)]}
        save(output / "NATIVE_AUTHORITY_BINDING.json", authority)
        config = configuration(output, sessions, binary, source, entry, authority)
        config["hosts"]["qualified_loopback"]["allowed_read_path_prefixes"] = [
            str(output), str(sessions), str(entry.parent), str(source), str(binary), protocol["dependencies"], str(store)]
        config["hosts"]["qualified_loopback"]["allowed_write_path_prefixes"] = [str(output), str(sessions), str(store)]
        worker = config["weight_workers"]["native_fixture"]
        worker.update(python_executable=protocol["python_isolated"]["path"],
            input_roots=[str(output / "admin_inputs"), str(entry.parent)], max_memory_bytes=1073741824,
            max_lifetime_seconds=180, max_request_ms=60000, max_requests_per_session=8, max_cpu_threads=1)
        config_path = output / "runtime.private.json"
        config_pin = save(config_path, config)
        result["configuration"] = config_pin
        server = Mcp(binary, config_path, output, "controller1")
        names = {row["name"] for row in server.request("tools/list", {})["tools"]}
        check({"weight_open", "weight_call", "weight_read", "weight_status", "weight_close"} <= names, "Rust tools absent")
        result["phase"] = "typed_open_with_zero_leases"
        opened_args = {"profile": "native_fixture", "idempotency_key": protocol["rust_open_key"],
            "params": {"provider": PROVIDER, "expected_profile_sha256": digest(profile),
                       "timeout_ms": 30000, "idle_timeout_s": 120, "cpu_threads": 1}}
        open_intent = save(output / "OPEN_REQUEST.private.json", opened_args)
        pending = {"operation": "weight_open", "idempotency_key": opened_args["idempotency_key"],
                   "original_open_request": open_intent, "sessions_root": str(sessions),
                   "session_id": None, "worker_job_id": None}
        admission = server.call("weight_open", opened_args)
        session = admission["session_id"]
        pending.update(session_id=session, worker_job_id=admission["job_id"])
        result.update(session_id=session, worker_job_id=admission["job_id"])
        opened = server.worker_reply(session)
        save(output / "OPEN.json", opened)
        check(opened["ok"] and opened["result"]["fresh_official_leases"] == 0
              and opened["result"]["owner_created_by_open"] is False
              and opened["result"]["torch_initialized"] is False, "fixed P641 open failed")
        pending = None
        native_root = sessions / session / "artifacts/p641"
        result["native_root"] = str(native_root)
        boot = envelope(native_root / "BOOT.json")
        resources = public_cgroup(cgroup(boot["pid"]))
        check(resources["memory_max"] == str(1073741824) and resources["nice"] == 10, "worker memory/nice differs")
        cpu_quota(resources, 100)
        check(resources["cmdline"][:4] == ["/usr/bin/python3", "-I", "-S", str(entry)], "worker interpreter differs")
        result["worker_resource_readback"] = resources
        state = official_snapshot(store)
        check(state["active_leases"] == 0 and state["owners"] == [], "open created an owner or lease")
        result["phase"] = "one_actual_two_call_p641_transaction"
        request = {"session_id": session, "request_id": "p641-original", "op": "analyze",
            "params": {"analysis_kind": ANALYSIS_KIND, "expected_contract_sha256": descriptor["sha256"],
                       "candidate_ref": {"key": contract["candidate_key"]}, "timeout_ms": 60000}}
        save(output / "DISPATCH_INTENT.json", {"profile": profile, "request": request, "contract": contract})
        pending = {"request_id": request["request_id"], "job_id": None}
        job = server.call("weight_call", request)
        pending["job_id"] = job["job_id"]
        reply = server.worker_reply(session, request["request_id"])
        original_terminal(request["request_id"], job["job_id"])
        save(output / "TRANSPORT_REPLY.json", reply)
        check(reply["ok"], "worker analyze refused or failed")
        answer = reply["result"]
        save(output / "TRANSACTION.json", answer)
        check(answer["status"] == "ROLLED_BACK" and answer["decision"] == "REJECT", "checkpoint did not reject and restore")
        check(answer["complete_checkpoint_restored"] is True and answer["actual_stage_used_as_inverse_input"] is True,
              "incomplete restoration evidence")
        check(answer["new_Actor_calls"] == answer["new_quality_evaluations"] == 0, "unexpected scientific work")
        check((native_root / "ACTUAL_STAGE.f64le").read_bytes() == stage, "actual stage differs")
        check((native_root / "ACTUAL_STAGE.private.json.gz").read_bytes() == candidate, "complete candidate differs")
        check((native_root / "ACTUAL_INVERSE.f64le").read_bytes() == old, "complete inverse network differs")
        check((native_root / "RESTORED.private.json.gz").read_bytes() == before, "original whole gzip differs")
        state = official_snapshot(store)
        check(len(state["owned_calls"]) == 2 and all(row["state"] == "complete" for row in state["owned_calls"]), "owned calls incomplete")
        check(state["active_leases"] == 0 and len(state["owners"]) == 1 and state["owners"][0]["state"] == "closed",
              "transaction did not close its original owner")
        result.update(answer=answer, original_worker_reply=reply, owned_complete_calls=2, complete_checkpoint_restored=True)
        ledger_before = state["logical_sha256"]
        server.stop(); server = None
        server = Mcp(binary, config_path, output, "controller2")
        duplicate = server.call("weight_call", request)
        check(duplicate["job_id"] == job["job_id"] and server.worker_reply(session, request["request_id"]) == reply,
              "cold-controller replay replaced original client")
        check(trusted_terminal(server.call("weight_status", {"session_id": session,
              "request_id": request["request_id"], "wait_seconds": 30})), "original client is not terminal")
        conflict = {**request, "params": {**request["params"], "candidate_ref": {"key": "0" * 64}}}
        check(server.raw("weight_call", conflict).get("isError"), "same-key different content admitted")
        check(official_snapshot(store)["logical_sha256"] == ledger_before, "replay/conflict changed native ledger")
        result.update(cold_controller_reused_original_client=True, changed_content_refused=True, replay_additional_native_calls=0)
        result["phase"] = "read_only_original_close_confirmation"
        pending = {"request_id": "close", "job_id": None}
        closing = server.call("weight_close", {"session_id": session})
        original_terminal("close")
        terminal = server.call("weight_status", {"session_id": session, "wait_seconds": 30})
        check(trusted_terminal(terminal) and terminal["state"] == "succeeded" and terminal.get("exit_code") == 0,
              "worker lacks successful durable terminal")
        # This re-reads the same completed Rust close identity, never a new owner close.
        if not closing.get("closed"):
            closing = server.call("weight_close", {"session_id": session})
        check(closing.get("closed") and closing.get("cleanup_confirmed") and closing.get("worker_termination_confirmed"),
              "original close lacks confirmed worker termination")
        close_reply = server.worker_reply(session, "close")
        save(output / "CLOSE.json", close_reply)
        check(close_reply["ok"] and close_reply["result"]["closed"]
              and close_reply["result"]["current_owner_state_verified"], "close did not verify original owner")
        final = official_snapshot(store)
        save(output / "OFFICIAL_LEDGER_FINAL.private.json", final)
        check(final["logical_sha256"] == ledger_before, "MCP close altered already closed HIA owner ledger")
        check(len(final["owned_leases"]) == 1 and final["owned_leases"][0]["state"] == "released", "original lease not released")
        check(pin(config_path) == {k: config_pin[k] for k in ("bytes", "sha256")}, "runtime configuration changed")
        check(pin(binary) == {k: protocol["runtime_binary"][k] for k in ("bytes", "sha256")}, "runtime binary changed")
        result.update(passed=True, phase="complete", close=closing, worker_terminal=terminal,
            released_leases=1, active_leases=0, pending_calls=0, closed_owners=1,
            original_complete_gzip_materialized=True, Rust_MCP_socket_route_qualified=True)
    except BaseException as error:
        result["failure"] = {"type": type(error).__name__, "message": str(error), "traceback": traceback.format_exc()}
        raise
    finally:
        if pending is not None:
            result["unfinished_original_operation"] = pending
            result["unknown_policy"] = "retain original key/session/owner/journal; no replacement invocation/inverse/close"
        if server is not None:
            try:
                server.stop()  # MCP coordinator only; does not resubmit or close an unknown worker.
            except BaseException as error:
                result["controller_stop_error"] = str(error)
        try:
            final = official_snapshot(store)
            result["final_observed_ledger"] = {"active_leases": final["active_leases"], "owned_calls": len(final["owned_calls"]),
                "states": {state: sum(row["state"] == state for row in final["owned_calls"]) for state in ("pending", "complete")}}
        except BaseException as error:
            result["final_ledger_observation_error"] = str(error)
        save(output / "RUST_ROUTE_RESULT.json", result)
    return result
