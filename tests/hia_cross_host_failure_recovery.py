#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe the one original initialization timeout retained by the failure gate.

This bounded recovery accepts only a complete first discovery intent/response,
an unchanged original configuration and a confirmed timed-out native job. It
does not initialize a journal, create another request, or change a Worker limit.
"""
from __future__ import annotations
import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import shlex
import sys
import traceback

SOURCE = Path(__file__).with_name("hia_cross_host_failure.py")
spec = importlib.util.spec_from_file_location("hia_cross_host_failure", SOURCE)
failure = importlib.util.module_from_spec(spec)
exec(compile(SOURCE.read_bytes(), str(SOURCE), "exec"), failure.__dict__)
gate = failure.gate
require, wire, write_new = gate.require, gate.wire, gate.write_new


def original_call(prior, rows):
    require(prior.get("schema") == failure.SCHEMA and prior.get("status") == "INCOMPLETE"
            and prior.get("mode") == "timed_out" and "lock_acquired" not in prior
            and prior.get("scope", {}).get("worker_timeout_seconds") == 4
            and len(prior.get("sessions", [])) == 1
            and prior["sessions"][0].get("exit_code") == 0
            and prior["sessions"][0].get("unconsumed_bytes") == 0,
            "recovery requires the original initial timeout and normal controller exit")
    calls = [row for row in rows if row.get("phase") in ("intent", "response", "error", "original_request_intent")]
    require(len(calls) == 2 and calls[0].get("phase") == "intent" and calls[1].get("phase") == "response"
            and calls[0].get("tool") == "hia_describe" and calls[0].get("arguments") == {"section": "manifest"}
            and all(calls[0].get(key) == calls[1].get(key) for key in ("sequence", "tool", "arguments")),
            "one complete unchanged initial discovery call required")
    response = calls[1]["response"]
    require(response.get("status") == "unknown"
            and response.get("error", {}).get("code") == "HIA_WORKER_TERMINATED"
            and response["error"].get("retry_action") == "observe_original",
            "original response is not a terminated original Worker")
    return calls[1]


def run(args):
    require(sys.flags.isolated and sys.dont_write_bytecode, "run with Python -I -B")
    original, hepta = args.original.resolve(strict=True), args.hepta.resolve(strict=True)
    raw_report, raw_journal = (original / "report.json").read_bytes(), (original / "journal.jsonl").read_bytes()
    prior = json.loads(raw_report)
    call = original_call(prior, [json.loads(row) for row in raw_journal.splitlines()])
    output = original / "recovery-initial-timeout"
    require(not output.exists(), "original recovery evidence already exists; observe it instead")
    config_raw = (original / "runtime-config.json").read_bytes()
    config = json.loads(config_raw)
    remote_root = Path(config["hia_worker"]["state_root"]).parent
    name, host, worker = gate.validate_config(config, original, remote_root)
    require(worker["timeout_seconds"] == 4 and prior["source"]["hepta_revision"] == args.hepta_revision
            and prior["runtime"] == {"path": str(args.runtime), "sha256": args.runtime_sha256}
            and sha256(args.runtime.read_bytes()).hexdigest() == args.runtime_sha256
            and gate.client_sources(hepta, args.hepta_revision) == prior["source"]["client_files"],
            "recovery changed source, Runtime or original Worker limits")
    job_id = call["response"]["operation"]["job_id"]
    owner, raw_owner = gate.owned_record(config, {"id": job_id, "host": name}, worker, host)
    binding = failure.bind_original(owner, call["tool"], call["arguments"], worker, call["response"])
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.cross-host-failure-recovery.v1", "status": "STARTED", "checks": {},
        "source": prior["source"], "runtime": prior["runtime"], "sessions": [],
        "original_report_sha256": sha256(raw_report).hexdigest(), "original_journal_sha256": sha256(raw_journal).hexdigest(),
        "gate_sha256": sha256(Path(__file__).read_bytes()).hexdigest(), "support_sha256": sha256(SOURCE.read_bytes()).hexdigest(),
        "scope": {"original_initialization_timeout": True, "worker_timeout_seconds": 4,
            "original_lock_fixture_reached": False, "new_worker_permitted": False, "production_activated": False},
        "original": {"job_id": job_id, "call": call, "owner": owner, "request_binding": binding}}
    journal = (output / "journal.jsonl").open("xb")
    transport = None

    def event(row):
        journal.write(wire(row) + b"\n"); journal.flush(); os.fsync(journal.fileno())

    def generic(tool, fields):
        event({"phase": "owner_intent", "tool": tool, "arguments": fields})
        result = gate.generic_result(transport.rpc("tools/call", {"name": tool, "arguments": fields}))
        event({"phase": "owner_response", "tool": tool, "response": result})
        return result

    def inventory():
        value = generic("process_list", {"host": name})
        require(value.get("inventory_complete") is True and len(value.get("jobs", [])) == 1
                and value["jobs"][0]["id"] == job_id, "recovery must observe exactly one original Worker")
        return value["jobs"]

    def capture(label):
        status = failure.failure_terminal(generic("process_status", {"host": name, "job_id": job_id}), job_id, "timed_out")
        _, current_owner = gate.owned_record(config, {"id": job_id, "host": name}, worker, host)
        require(current_owner == raw_owner, "original durable owner changed")
        streams = {"stdout": bytearray(), "stderr": bytearray()}
        for _ in range(512):
            page = generic("process_read", {"host": name, "job_id": job_id, "limit": 16384,
                "stdout_offset": len(streams["stdout"]), "stderr_offset": len(streams["stderr"])})
            require(page.get("job_id") == job_id, "original log owner changed")
            for stream in streams:
                streams[stream].extend(gate.page_bytes(page[stream], len(streams[stream]), status["log_bytes"][stream]["stored"]))
            if all(page[stream]["eof"] for stream in streams): break
        else: raise ValueError("original log exceeded its bound")
        require(status == generic("process_status", {"host": name, "job_id": job_id}), "original terminal changed")
        for key, data in streams.items(): write_new(output / (label + "." + key), data)
        return {"terminal": status, "streams": {key: {"bytes": len(data), "sha256": sha256(data).hexdigest()}
                                                for key, data in streams.items()}}

    def close():
        nonlocal transport
        if transport is None: return
        current, transport = transport, None
        row = {"pid": current.process.pid, "protocol": current.protocol_records}
        try:
            current.process.stdin.close(); row["exit_code"] = current.process.wait(timeout=10)
            tail = current.pending_bytes + current.process.stdout.read()
            row["unconsumed_bytes"], row["stderr"] = len(tail.strip()), current.stderr()
            require(row["exit_code"] == 0 and not tail.strip(), "recovery controller did not exit normally")
        finally:
            report["sessions"].append(row); current.close()

    try:
        require(gate.host_identity() == prior["controller_identity"], "recovery moved controller machines")
        command = [worker["python_executable"], "-I", "-B", "-c", gate.remote_probe_source(),
                   worker["working_directory"], args.hepta_revision, str(remote_root), "observe"]
        remote = gate.retained_command(output, "remote-observe",
            [*gate.ssh_argv(host), shlex.join(command)], event, timeout=45)
        require(remote.returncode == 0 and not remote.stderr and json.loads(remote.stdout) == prior["remote_before"],
                "original remote machine or source differs")
        sys.path.insert(0, str(hepta))
        from tools.hia_agent_native_transport import MCPStdio
        baseline, first = None, None
        for index in (1, 2):
            require((original / "runtime-config.json").read_bytes() == config_raw, "original configuration changed")
            transport = MCPStdio([str(args.runtime), "mcp", "--path", str(original), "--runtime-config",
                                  str(original / "runtime-config.json")], cwd=original, timeout=180)
            observed = inventory()
            before = capture(str(index) + "-before")
            if first is None: baseline, first = observed, before
            require(observed == baseline and before == first, "restart changed original inventory or failure")
            event({"phase": "original_observe_intent", "tool": call["tool"], "arguments": call["arguments"]})
            result = transport.call(call["tool"], call["arguments"])
            event({"phase": "original_observe_response", "response": result})
            require(result == call["response"] and inventory() == baseline and capture(str(index) + "-after") == first,
                    "same original observation changed UNKNOWN or launched a replacement Worker")
            close()
        require(gate.client_sources(hepta, args.hepta_revision) == prior["source"]["client_files"], "source changed")
        write_new(output / "original-owner.json", raw_owner)
        report["capture"], report["inventory"] = first, baseline
        report["checks"] = {"confirmed_original_initialization_timeout": True, "unchanged_original_request_and_budget": True,
            "UNKNOWN_same_key_and_two_restart_sessions": True, "zero_new_workers": True,
            "original_owner_terminal_and_all_log_bytes_unchanged": True}
        report["status"] = "PASSED"
    except BaseException as error:
        report["status"], report["error"] = "INCOMPLETE", {"type": type(error).__name__, "message": str(error)}
        traceback.print_exc()
    finally:
        try: close()
        except BaseException as error:
            report["status"] = "INCOMPLETE"; report["cleanup_error"] = str(error)
        journal.close(); write_new(output / "report.json", wire(report) + b"\n")
    print(json.dumps({"status": report["status"], "job_id": job_id, "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASSED" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "original"): parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-sha256", "hepta-revision"): parser.add_argument("--" + name, required=True)
    return run(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
