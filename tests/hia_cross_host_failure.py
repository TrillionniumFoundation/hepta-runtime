#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe original failed, timed-out or cancelled dedicated HIA Workers.

Every invocation owns a fresh namespace on two machines. Only the selected
private Worker may be cancelled. Existing services and SSH inputs are untouched.
"""
from __future__ import annotations
import argparse
import copy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import shlex
import subprocess
import sys
import traceback


def load_sibling(name):
    path = Path(__file__).with_name(name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


gate = load_sibling("hia_cross_host_lifecycle")
inflight = load_sibling("hia_cross_host_inflight")
require, wire, write_new = gate.require, gate.wire, gate.write_new
SCHEMA = "hepta.runtime.cross-host-failure.v1"
MODES = ("failed", "timed_out", "cancelled")


def failure_terminal(value, job_id, mode):
    require(mode in MODES and value.get("job_id") == job_id and value.get("state") == mode
            and value.get("terminal_publication_protocol") == 1
            and value.get("terminal_publication_confirmed") is True
            and value.get("output_complete") is True and value.get("output_durable") is True
            and value.get("timed_out") is (mode == "timed_out")
            and value.get("cancelled") is (mode == "cancelled")
            and type(value.get("exit_code")) is int
            and re.fullmatch(r"[0-9a-f]{32}", value.get("launch_nonce", "")),
            "original failure lacks its exact confirmed durable terminal")
    if mode == "failed":
        require(value["exit_code"] == 2, "wrong-pin Worker did not exit with its admission failure")
    for stream in ("stdout", "stderr"):
        size = value.get("log_bytes", {}).get(stream, {}).get("stored")
        require(type(size) is int and size >= 0
                and value.get("log_bytes", {}).get(stream, {}).get("seen") == size
                and value.get("log_synced", {}).get(stream) is True
                and value.get("log_truncated", {}).get(stream) is False
                and value.get("log_errors", {}).get(stream) is None,
                "original failure log is incomplete or nondurable")
    return value


def bind_original(owner, tool, arguments, worker, response):
    profile = sha256(wire(worker)).hexdigest()
    body = {"schema": "hia-agent-worker-request-v1", "tool": tool, "arguments": arguments,
            "profile_sha256": profile, "catalog_sha256": worker["catalog_sha256"]}
    digest = sha256(wire(body)).hexdigest()
    key_name = "observation_key" if tool == "hia_describe" else "request_key"
    original_key = arguments.get(key_name)
    identity = {"tool": tool, **({"key": original_key} if original_key is not None else
                               {"readonly_request_sha256": digest})}
    key = "hia-agent-" + sha256(wire(identity)).hexdigest()
    argv = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker", "--state-root", worker["state_root"]]
    for name in gate.PIN_FIELDS:
        argv.extend(["--expected-" + name.replace("_", "-"), worker[name]])
    for root in worker["artifact_roots"]:
        argv.extend(["--artifact-root", root])
    argv.append("--request-json-stdin")
    binding = {"args": argv, "cpu_quota_percent": 100, "cwd": worker["working_directory"],
        "env": {"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256": sha256(wire(arguments)).hexdigest()},
        "executable": worker["python_executable"], "host": worker["host"],
        "memory_max_bytes": worker["memory_max_bytes"], "nice": 0,
        "stdin": (wire({**body, "request_sha256": digest}) + b"\n").decode(),
        "timeout_seconds": worker["timeout_seconds"]}
    require(owner.get("args") == argv and owner.get("idempotency_key") == key
            and owner.get("request_digest") == sha256(wire(binding)).hexdigest(),
            "original failure owner does not bind the exact request and resource limits")
    operation = {"host": worker["host"], "job_id": owner["id"], "request_sha256": digest, "report_artifact": None}
    require(response.get("contract_version") == "hepta.hia.agent-native.v1"
            and response.get("request_id") == "hia_" + digest and response.get("status") == "unknown"
            and response.get("operation") == operation
            and response.get("error", {}).get("code") == "HIA_WORKER_TERMINATED"
            and response["error"].get("phase") == "runtime_observation"
            and response["error"].get("retry_action") == "observe_original",
            "non-successful Worker was not retained as its original UNKNOWN operation")
    return {"worker_request": {**body, "request_sha256": digest}, "native_request": binding}


def run(args):
    require(sys.flags.isolated and sys.dont_write_bytecode, "run with Python -I -B")
    output, hepta = args.output.resolve(), args.hepta.resolve()
    require(not output.exists() and not Path(str(output) + ".controller-state").exists(),
            "preserve the original failure namespace; do not rerun an uncertain operation")
    input_raw = args.config.read_bytes()
    config = json.loads(input_raw)
    name, host, worker = gate.validate_config(config, output, args.remote_root)
    require(set(worker) == set(gate.PIN_FIELDS) | {"host", "python_executable", "working_directory",
                "state_root", "artifact_roots", "timeout_seconds", "memory_max_bytes"},
            "failure gate requires the explicit default Worker profile")
    require(worker["timeout_seconds"] == 120, "input configuration must retain the ordinary 120-second budget")
    actual_worker = copy.deepcopy(worker)
    if args.mode == "failed":
        worker["worker_sha256"] = "0" * 64 if worker["worker_sha256"] != "0" * 64 else "1" * 64
    elif args.mode == "timed_out":
        worker["timeout_seconds"] = 4
    runtime_config = wire(config) + b"\n"
    sources = gate.client_sources(hepta, args.hepta_revision)
    require(sha256(args.runtime.read_bytes()).hexdigest() == args.runtime_sha256, "Runtime executable differs")
    output.mkdir(mode=0o700)
    write_new(output / "input-config.json", input_raw)
    write_new(output / "runtime-config.json", runtime_config)
    report = {"schema": SCHEMA, "status": "STARTED", "mode": args.mode, "checks": {}, "sessions": [],
        "source": {"hepta_revision": args.hepta_revision, "client_files": sources},
        "runtime": {"path": str(args.runtime), "sha256": args.runtime_sha256},
        "gate_sources": {p.name: sha256(p.read_bytes()).hexdigest() for p in
            (Path(__file__), Path(gate.__file__), Path(inflight.__file__))},
        "scope": {"production_activated": False, "default_worker_profile": True,
            "worker_timeout_seconds": worker["timeout_seconds"], "journal_wait_budget_changed": False,
            "failure_injection": {"failed": "deliberate_private_worker_pin_mismatch",
                "timed_out": "private_journal_hold_and_four_second_worker_limit",
                "cancelled": "cancel_only_this_accepted_worker_during_private_journal_hold"}[args.mode]}}
    journal = (output / "journal.jsonl").open("xb")
    transport, locker = None, None
    command_number = 0

    def event(row):
        journal.write(wire(row) + b"\n")
        journal.flush()
        os.fsync(journal.fileno())

    def remote(command):
        nonlocal command_number
        command_number += 1
        event({"phase": "remote_intent", "argv": command})
        result = gate.retained_command(output, "remote-%04d" % command_number,
            [*gate.ssh_argv(host), shlex.join(command)], event, timeout=45)
        event({"phase": "remote_result", "returncode": result.returncode,
               "stdout": result.stdout.decode(), "stderr": result.stderr.decode()})
        require(result.returncode == 0 and not result.stderr, "remote prerequisite failed; original output retained")
        return json.loads(result.stdout)

    def probe(mode):
        return remote([worker["python_executable"], "-I", "-B", "-c", gate.remote_probe_source(),
                       worker["working_directory"], args.hepta_revision, str(args.remote_root), mode])

    def opened():
        require(args.config.read_bytes() == input_raw
                and (output / "runtime-config.json").read_bytes() == runtime_config
                and sha256(args.runtime.read_bytes()).hexdigest() == args.runtime_sha256,
                "original config or executable changed")
        return MCPStdio([str(args.runtime), "mcp", "--path", str(output), "--runtime-config",
                        str(output / "runtime-config.json")], cwd=output, timeout=180)

    def generic(tool, fields):
        event({"phase": "owner_intent", "tool": tool, "arguments": fields})
        response = gate.generic_result(transport.rpc("tools/call", {"name": tool, "arguments": fields}))
        event({"phase": "owner_response", "tool": tool, "arguments": fields, "response": response})
        return response

    def owners():
        result = generic("process_list", {"host": name})
        require(result.get("inventory_complete") is True and len(result.get("jobs", [])) < 16,
                "complete private job inventory required")
        return {row["id"]: row for row in result["jobs"]}

    def close():
        nonlocal transport
        if transport is None:
            return
        current, transport = transport, None
        row = {"pid": current.process.pid, "protocol": current.protocol_records}
        try:
            current.process.stdin.close()
            row["exit_code"] = current.process.wait(timeout=10)
            tail = current.pending_bytes + current.process.stdout.read()
            row["unconsumed_bytes"] = len(tail.strip())
            row["stderr"] = current.stderr()
            require(row["exit_code"] == 0 and not tail.strip(), "controller did not exit normally")
        finally:
            report["sessions"].append(row)
            current.close()

    def release_lock():
        nonlocal locker
        if locker is None:
            return
        current, locker = locker, None
        if current.poll() is None:
            try:
                current.stdin.write(b"release\n")
                current.stdin.flush()
            except BrokenPipeError:
                pass
        current.stdin.close()
        current.stdin = None
        out, err = current.communicate(timeout=10)
        report["lock_release"] = {"returncode": current.returncode, "stdout": out.decode(), "stderr": err.decode()}
        require(current.returncode == 0 and not err, "private writer lock did not exit normally")
        observed = json.loads(out)
        require(observed.get("phase") == "released", "private writer release was not observed")
        report["lock_release"]["observation"] = observed

    def capture(job_id, tool, fields, response, phase):
        owner, raw_owner = gate.owned_record(config, {"id": job_id, "host": name}, worker, host)
        bound = bind_original(owner, tool, fields, worker, response)
        status = failure_terminal(generic("process_status", {"host": name, "job_id": job_id}), job_id, args.mode)
        streams = {"stdout": bytearray(), "stderr": bytearray()}
        for _ in range(512):
            page = generic("process_read", {"host": name, "job_id": job_id, "limit": 16384,
                "stdout_offset": len(streams["stdout"]), "stderr_offset": len(streams["stderr"])})
            require(page.get("job_id") == job_id, "failure log owner changed")
            for stream in streams:
                streams[stream].extend(gate.page_bytes(page[stream], len(streams[stream]), status["log_bytes"][stream]["stored"]))
            if all(page[stream]["eof"] for stream in streams):
                break
        else:
            raise ValueError("original failure output exceeded bounded retention")
        require(status == generic("process_status", {"host": name, "job_id": job_id}), "failure terminal changed")
        if args.mode == "failed":
            require(not streams["stdout"] and b"administrator source pin differs before execution" in streams["stderr"],
                    "failure was not the deliberately wrong private installation pin")
        for stream, raw in streams.items():
            write_new(output / (phase + "." + stream), raw)
        write_new(output / (phase + ".owner.json"), raw_owner)
        return {"owner": owner, "owner_sha256": sha256(raw_owner).hexdigest(), "terminal": status,
                "request_binding": bound, "streams": {key: {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}
                                                     for key, raw in streams.items()}}

    try:
        report["controller_identity"] = gate.host_identity()
        report["remote_before"] = probe("prepare")
        policy = gate.retained_command(output, "ssh-policy",
            [*gate.ssh_argv(host)[:1], "-G", *gate.ssh_argv(host)[1:]], event, timeout=15)
        policy.check_returncode()
        require(not policy.stderr, "SSH policy observation wrote diagnostics")
        gate.distinct_hosts(report["controller_identity"], report["remote_before"]["identity"], policy.stdout.decode())
        report["ssh_policy_sha256"] = sha256(policy.stdout).hexdigest()
        installation_code = ("import subprocess,sys; p=subprocess.run([sys.executable,'-B','-E','-s','-m',"
            "'hepta.hia_agent_worker','--installation-manifest'],cwd=sys.argv[1]);raise SystemExit(p.returncode)")
        installation = remote([worker["python_executable"], "-I", "-B", "-c", installation_code,
                               worker["working_directory"]])
        require(all(installation.get(key) == actual_worker[key] for key in gate.PIN_FIELDS),
                "actual Worker installation does not match the original supplied pins")
        report["actual_installation"] = installation
        sys.path.insert(0, str(hepta))
        from tools.hia_agent_native_transport import MCPStdio
        transport = opened()
        require(not owners(), "failure namespace already has Workers")
        if args.mode == "failed":
            tool, fields = "hia_describe", {"section": "manifest", "observation_key": args.campaign + ":wrong-pin"}
            before = {}
        else:
            prepare = ("import json,sys;sys.path.insert(0,sys.argv[1]);"
                "from hepta.hia_agent_service import HIAAgentService;"
                "service=HIAAgentService(sys.argv[2],artifact_roots=[sys.argv[3]]);"
                "service.close();print(json.dumps({'private_journal_initialized':True}))")
            report["journal_preparation"] = remote([worker["python_executable"], "-I", "-B", "-c", prepare,
                worker["working_directory"], worker["state_root"], worker["artifact_roots"][0]])
            before = owners()
            require(not before, "private preparation launched a Worker")
            tool, fields = "hia_describe", {"section": "manifest", "observation_key": args.campaign + ":held"}
            command = [worker["python_executable"], "-I", "-B", "-c", inflight.lock_source(),
                       str(Path(worker["state_root"]) / "state.sqlite3")]
            locker = subprocess.Popen([*gate.ssh_argv(host), shlex.join(command)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
            require(select.select([locker.stdout], [], [], 5)[0], "private writer lock was not observed")
            locked = json.loads(locker.stdout.readline(4097))
            require(locked.get("phase") == "locked", "private journal is not held")
            report["lock_acquired"] = locked
        event({"phase": "original_request_intent", "tool": tool, "arguments": fields})
        first = transport._domain_result(transport.rpc("tools/call", {"name": tool, "arguments": fields}))
        identity = transport._pending_operation_identity(first)
        require(identity is not None and identity[1] == name, "original operation was not accepted with its identity")
        job_id = identity[2]
        report["original_request"] = {"tool": tool, "arguments": fields, "first_response": first}
        event({"phase": "original_response", "response": first})
        owner, raw_owner = gate.owned_record(config, {"id": job_id, "host": name}, worker, host)
        if args.mode != "failed":
            live = generic("process_status", {"host": name, "job_id": job_id})
            require(first.get("status") == "accepted" and live.get("job_id") == job_id
                    and live.get("state") == "running" and locker.poll() is None,
                    "original Worker was not running during the private hold")
            report["live_before_failure"] = live
        if args.mode == "cancelled":
            report["cancellation"] = generic("process_cancel", {"host": name, "job_id": job_id, "grace_seconds": 1})
        response = transport.call(tool, fields)
        event({"phase": "terminal_domain_response", "response": response})
        report["response"] = response
        capture_before = capture(job_id, tool, fields, response, "before-restart")
        release_lock()
        expected = {**before, job_id: {key: owner[key] for key in
                    ("created_unix_ms", "execution_mode", "host", "id", "launch_state")}}
        require(owners() == expected, "failed request observation launched another Worker")
        repeated = transport.call(tool, fields)
        require(repeated == response and owners() == expected, "same-key failure replay changed its original operation")
        close()
        transport = opened()
        recovered = transport.call(tool, fields)
        event({"phase": "restart_recovered", "response": recovered})
        require(recovered == response and owners() == expected, "failure restart created a new Worker or changed UNKNOWN")
        capture_after = capture(job_id, tool, fields, recovered, "after-restart")
        require(capture_after == capture_before and capture_after["owner_sha256"] == sha256(raw_owner).hexdigest(),
                "failure restart changed the original owner, terminal or complete logs")
        report["capture"], report["inventory"] = capture_after, expected
        report["repeat_response"], report["recovered_response"] = repeated, recovered
        close()
        report["remote_after"] = probe("observe")
        require(report["remote_before"] == report["remote_after"]
                and gate.client_sources(hepta, args.hepta_revision) == sources, "source or machine identity changed")
        report["checks"] = {"distinct_machines_and_actual_installation": True, "actual_failure_terminal": True,
            "exact_request_and_limits_bound_to_owner": True, "UNKNOWN_retains_original_operation": True,
            "same_key_and_restart_zero_replacement_workers": True, "complete_original_terminal_logs_unchanged": True}
        report["status"] = "PASSED"
    except BaseException as error:
        report["status"] = "INCOMPLETE"
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        traceback.print_exc()
    finally:
        for operation in (release_lock, close):
            try:
                operation()
            except BaseException as error:
                report["status"] = "INCOMPLETE"
                report.setdefault("cleanup_errors", []).append(str(error))
        journal.close()
        write_new(output / "report.json", wire(report) + b"\n")
    print(json.dumps({"schema": SCHEMA, "mode": args.mode, "status": report["status"], "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASSED" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "config", "output", "remote-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-sha256", "hepta-revision", "campaign"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--mode", choices=MODES, required=True)
    return run(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
