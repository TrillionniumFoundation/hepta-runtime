#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Recover one accepted dedicated HIA request after its own controller is killed.

The existing private SQLite writer-contention control holds the original
Worker before publication. Its ten-second journal budget remains unchanged.
Only the controller spawned here is signalled; the original Worker is observed.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import select
import shlex
import signal
import subprocess
import sys
import time
import traceback

SUPPORT = Path(__file__).with_name("hia_cross_host_lifecycle.py")
spec = importlib.util.spec_from_file_location("hia_cross_host_lifecycle", SUPPORT)
gate = importlib.util.module_from_spec(spec)
exec(compile(SUPPORT.read_bytes(), str(SUPPORT), "exec"), gate.__dict__)
require, wire, write_new = gate.require, gate.wire, gate.write_new
SCHEMA = "hepta.runtime.cross-host-inflight.v1"


def lock_source():
    return """import json,os,pathlib,select,sqlite3,sys,time
p=pathlib.Path(sys.argv[1]); assert p.resolve(strict=True)==p and p.is_file()
db=sqlite3.connect(p.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=2)
try:
 db.execute('BEGIN IMMEDIATE')
 print(json.dumps({'phase':'locked','pid':os.getpid(),'database':str(p),'hold_limit_seconds':8}),flush=True)
 ready,_,_=select.select([sys.stdin],[],[],8)
 received=sys.stdin.buffer.readline(32) if ready else b''
 before=time.time_ns(); db.execute('ROLLBACK')
 print(json.dumps({'phase':'released','explicit':received==b'release\\n','before_rollback_unix_ns':before}),flush=True)
finally:
 db.close()
"""


def run(args):
    require(sys.flags.isolated and sys.dont_write_bytecode, "run the gate with Python -I -B")
    output, hepta = args.output.resolve(), args.hepta.resolve()
    require(not output.exists() and not Path(str(output) + ".controller-state").exists(),
            "preserve the original in-flight operation instead of selecting another namespace")
    config_raw = args.config.read_bytes()
    config = json.loads(config_raw)
    name, host, worker = gate.validate_config(config, output, args.remote_root)
    require(not any(key.startswith("selfhost_") for key in worker), "in-flight fixture uses the default artifact route")
    sources = gate.client_sources(hepta, args.hepta_revision)
    require(sha256(args.runtime.read_bytes()).hexdigest() == args.runtime_sha256, "Runtime executable differs")
    output.mkdir(mode=0o700)
    write_new(output / "runtime-config.json", config_raw)
    report = {"schema": SCHEMA, "status": "STARTED", "checks": {}, "sessions": [],
        "gate_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
        "support_sha256": sha256(SUPPORT.read_bytes()).hexdigest(),
        "source": {"hepta_revision": args.hepta_revision, "client_files": sources},
        "runtime": {"path": str(args.runtime), "sha256": args.runtime_sha256},
        "scope": {"dedicated_rust_mcp": True, "interruption": "controller_SIGKILL",
            "worker_phase": "private_journal_writer_contention", "production_activated": False,
            "worker_signalled": False, "worker_budget_changed": False}}
    journal = (output / "journal.jsonl").open("xb")
    transport, locker = None, None

    def event(value):
        import os
        journal.write(wire(value) + b"\n")
        journal.flush()
        os.fsync(journal.fileno())

    def remote_probe(mode):
        command = [worker["python_executable"], "-I", "-B", "-c", gate.remote_probe_source(),
                   worker["working_directory"], args.hepta_revision, str(args.remote_root), mode]
        result = gate.retained_command(output, "remote-" + mode,
            [*gate.ssh_argv(host), shlex.join(command)], event, timeout=45)
        event({"phase": "remote_probe", "mode": mode, "returncode": result.returncode,
            "stdout": result.stdout.decode(), "stderr": result.stderr.decode()})
        require(result.returncode == 0 and not result.stderr, "original remote source observation failed")
        return json.loads(result.stdout)

    def opened(timeout=180):
        require(sha256(args.runtime.read_bytes()).hexdigest() == args.runtime_sha256
                and args.config.read_bytes() == config_raw, "selected executable or configuration changed")
        return MCPStdio([str(args.runtime), "mcp", "--path", str(output), "--runtime-config",
            str(output / "runtime-config.json")], cwd=output, timeout=timeout)

    def generic(tool, arguments):
        event({"phase": "owner_intent", "tool": tool, "arguments": arguments})
        result = gate.generic_result(transport.rpc("tools/call", {"name": tool, "arguments": arguments}))
        event({"phase": "owner_response", "tool": tool, "arguments": arguments, "response": result})
        return result

    def owners():
        value = generic("process_list", {"host": name})
        require(value.get("inventory_complete") is True and len(value.get("jobs", [])) < 16,
                "complete bounded original Worker inventory required")
        return {row["id"]: row for row in value["jobs"]}

    def release_lock():
        nonlocal locker
        if locker is None:
            return
        current, locker = locker, None
        if current.poll() is None:
            current.stdin.write(b"release\n")
            current.stdin.flush()
        current.stdin.close()
        current.stdin = None
        stdout, stderr = current.communicate(timeout=10)
        report["lock_release"] = {"returncode": current.returncode, "stdout": stdout.decode(), "stderr": stderr.decode()}
        require(current.returncode == 0 and not stderr, "original private journal lock owner did not exit normally")
        released = json.loads(stdout)
        require(released.get("phase") == "released" and released.get("explicit") is True,
                "private writer hold expired before the selected controller interruption")
        report["lock_release"]["observation"] = released

    def close_normal():
        nonlocal transport
        if transport is None:
            return
        current, transport = transport, None
        row = {"pid": current.process.pid, "kind": "normal", "protocol": current.protocol_records}
        try:
            current.process.stdin.close()
            row["exit_code"] = current.process.wait(timeout=10)
            trailing = current.pending_bytes + current.process.stdout.read()
            row["unconsumed_bytes"] = len(trailing.strip())
            row["stderr"] = current.stderr()
            require(row["exit_code"] == 0 and not trailing.strip(), "recovery controller did not exit normally")
        finally:
            report["sessions"].append(row)
            current.close()

    def capture(job_id, original):
        summary = {"id": job_id, "host": name}
        owner, raw_owner = gate.owned_record(config, summary, worker, host)
        status = gate.terminal(generic("process_status", {"host": name, "job_id": job_id}), job_id)
        streams = {"stdout": bytearray(), "stderr": bytearray()}
        for _ in range(512):
            page = generic("process_read", {"host": name, "job_id": job_id, "limit": 16384,
                "stdout_offset": len(streams["stdout"]), "stderr_offset": len(streams["stderr"])})
            require(page.get("job_id") == job_id, "original Worker log changed owner")
            for stream in streams:
                streams[stream].extend(gate.page_bytes(page[stream], len(streams[stream]), status["log_bytes"][stream]["stored"]))
            if all(page[stream]["eof"] for stream in streams):
                break
        else:
            raise ValueError("original Worker output exceeded its page bound")
        require(not streams["stderr"] and status == generic("process_status", {"host": name, "job_id": job_id}),
                "original Worker logs or terminal changed")
        gate.bind_worker_report(streams["stdout"], owner, [original], worker)
        return {"owner": owner, "owner_sha256": sha256(raw_owner).hexdigest(), "terminal": status,
            "stdout_sha256": sha256(streams["stdout"]).hexdigest()}, raw_owner, bytes(streams["stdout"])

    try:
        report["controller_identity"] = gate.host_identity()
        report["remote_before"] = remote_probe("prepare")
        policy = gate.retained_command(output, "ssh-policy",
            [*gate.ssh_argv(host)[:1], "-G", *gate.ssh_argv(host)[1:]], event, timeout=15)
        policy.check_returncode()
        require(not policy.stderr, "SSH policy discovery wrote diagnostics")
        gate.distinct_hosts(report["controller_identity"], report["remote_before"]["identity"], policy.stdout.decode())
        sys.path.insert(0, str(hepta))
        from tools.hia_agent_native_transport import MCPStdio
        from tools.hia_agent_native_qualification import ToolClient, Session
        transport = opened()
        require(not owners(), "in-flight campaign already has Worker owners")
        session = Session(ToolClient(transport.call, catalog_path=hepta / gate.CLIENT_FILES[-1], journal=event), prefix=args.campaign)
        require(all(session.manifest["installation"].get(key) == worker[key] for key in gate.PIN_FIELDS),
                "actual discovery installation differs")
        before = owners()
        payload = "original cross-host publication " + args.campaign
        fields = session.arguments(context=False, artifact_profile=session.profiles["artifact"],
                                   source={"kind": "utf8", "text": payload})
        request = {"name": "hia_artifact", "arguments": fields}
        event({"phase": "original_request_intent", "request": request})
        lock_args = [worker["python_executable"], "-I", "-B", "-c", lock_source(),
                     str(Path(worker["state_root"]) / "state.sqlite3")]
        locker = subprocess.Popen([*gate.ssh_argv(host), shlex.join(lock_args)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
        require(select.select([locker.stdout], [], [], 5)[0], "private journal writer hold was not observed")
        locked = json.loads(locker.stdout.readline(4097))
        require(locked.get("phase") == "locked", "private journal writer was not held")
        report["lock_acquired"] = locked
        held_since = time.monotonic()
        deadline = held_since + worker["timeout_seconds"]
        pending = transport._domain_result(transport.rpc("tools/call", request, deadline=held_since + 6))
        identity = transport._pending_operation_identity(pending)
        require(pending.get("status") == "accepted" and identity is not None and identity[1] == name,
                "original dedicated request was not accepted with a durable Worker identity")
        job_id = identity[2]
        report["accepted"] = pending
        owner, owner_raw = gate.owned_record(config, {"id": job_id, "host": name}, worker, host)
        live = generic("process_status", {"host": name, "job_id": job_id})
        require(live.get("state") == "running" and live.get("job_id") == job_id
                and locker.poll() is None and time.monotonic() - held_since < 7,
                "original Worker was not observed live inside the unchanged journal budget")
        report["live_before_controller_kill"] = live
        event({"phase": "controller_kill_intent", "pid": transport.process.pid, "job_id": job_id,
               "owner_sha256": sha256(owner_raw).hexdigest(), "live": live})
        current, transport = transport, None
        current.process.kill()
        code = current.process.wait(timeout=3)
        report["sessions"].append({"pid": current.process.pid, "kind": "owned_SIGKILL", "exit_code": code,
            "protocol": current.protocol_records, "stderr": current.stderr()})
        current.close()
        require(code == -signal.SIGKILL, "selected controller termination was not confirmed")
        release_lock()
        remaining = deadline - time.monotonic()
        require(remaining > 0, "original Worker observation budget expired before recovery")
        transport = opened(timeout=remaining)
        require(gate.owned_record(config, {"id": job_id, "host": name}, worker, host)[1] == owner_raw,
                "controller restart changed the original durable Worker owner")
        transport.timeout = deadline - time.monotonic()
        require(transport.timeout > 0, "original Worker observation budget expired")
        response = transport.call("hia_artifact", fields)
        event({"phase": "original_request_recovered", "request": request, "response": response})
        require(response.get("status") == "completed", "original accepted publication did not complete")
        expected = {**before, job_id: {key: owner[key] for key in
            ("created_unix_ms", "execution_mode", "host", "id", "launch_state")}}
        require(owners() == expected, "accepted request recovery launched a replacement Worker")
        original = {"tool": "hia_artifact", "arguments": fields, "response": response}
        capture_before, raw_owner, raw_stdout = capture(job_id, original)
        repeated = transport.call("hia_artifact", fields)
        require(repeated == response and owners() == expected, "same-key publication replay changed its effect or Worker")
        capture_after, _, _ = capture(job_id, original)
        require(capture_before == capture_after and raw_owner == owner_raw, "replay changed original Worker bytes or terminal")
        artifact = response["result"]["artifact"]
        require(artifact["sha256"] == sha256(payload.encode()).hexdigest(), "recovered artifact differs from original payload")
        write_new(output / "original-owner.json", raw_owner)
        write_new(output / "original-worker.json", raw_stdout)
        report["original"] = {"request": request, "response": response, "capture": capture_after}
        report["checks"] = {"distinct_machines": True, "accepted_original_worker_observed_running": True,
            "own_controller_SIGKILL_confirmed": True, "same_key_recovery_without_replacement": True,
            "complete_original_logs_and_terminal_preserved": True, "same_artifact_response_on_replay": True}
        close_normal()
        report["remote_after"] = remote_probe("observe")
        require(report["remote_after"] == report["remote_before"] and gate.client_sources(hepta, args.hepta_revision) == sources,
                "source or remote machine identity changed")
        report["status"] = "PASSED"
    except BaseException as error:
        report["status"] = "INCOMPLETE"
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        traceback.print_exc()
    finally:
        for operation in (release_lock, close_normal):
            try:
                operation()
            except BaseException as error:
                report["status"] = "INCOMPLETE"
                report.setdefault("cleanup_errors", []).append(str(error))
        journal.close()
        write_new(output / "report.json", wire(report) + b"\n")
    print(json.dumps({"schema": SCHEMA, "status": report["status"], "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASSED" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "config", "output", "remote-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-sha256", "hepta-revision", "campaign"):
        parser.add_argument("--" + name, required=True)
    return run(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
