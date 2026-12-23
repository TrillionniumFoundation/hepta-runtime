#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain original ARM producer captures after their unchanged process owners.

The bounded failure diagnostics remain a separate observation. This archive
preserves complete successful captures and terminal records for independent
review. It never dispatches, replays, observes, signals or qualifies a process.
Only fixed public fixture paths and exact terminal-indexed owner records are
read. An interrupted producer can additionally retain owners named by complete
status-journal pairs, including the business call journal, without claiming a
complete inventory or qualification.
Supervisor environments, Runtime configs and private SSH files stay out.
"""
from __future__ import annotations

import argparse
import importlib.util
import io
import os
from pathlib import Path
import re
import stat
import sys

HELPER = Path(__file__).with_name("hia_arm64_github_qualification.py")
SPEC = importlib.util.spec_from_file_location("arm_capture_custody", HELPER)
route = importlib.util.module_from_spec(SPEC)
exec(compile(HELPER.read_bytes(), str(HELPER), "exec"), route.__dict__)

CAPTURE_BYTES = 128 << 20
TOTAL_BYTES = 512 << 20
MAX_WORKERS_PER_TARGET = 512
PREPARATION = "hosted-arm64-native-json-core-owners/preparation.json"
ROLES = ("lowering", "container", "core_admission", "json_decode", "json_canonical", "packet")
REQUEST_FIELDS = frozenset({"schema", "runtime", "runtime_source", "hepta", "sources",
    "runtime_binary_sha256", "qualification_sources", "output", "private", "bundle",
    "config_path", "config_sha256", "source_manifest_sha256", "preparation_path",
    "preparation_sha256", "selection", "installation", "cold_report", "cold_report_sha256"})
OBSERVATION_FIELDS = frozenset({"schema", "target", "directory", "source_sha256", "files",
    "agent_socket", "socket_parent", "preparation_elapsed_ns"})
OBSERVATION_FILES = frozenset({"ssh_config", "known_hosts", "profile.json"})
OWNER_FIELDS = frozenset({"execution_mode", "system_jobctl", "id", "host", "ssh_target",
    "unit", "remote_job_dir", "executable", "args", "cwd", "env_keys", "created_unix_ms",
    "idempotency_key", "request_fingerprint", "request_digest", "launch_state", "launch_error"})
FIXED = ("report.json", "original-cold-report.json", PREPARATION) + tuple(
    name for label in ("macos", "android") for name in (
        "requests/" + label + ".json",
        *("targets/" + label + "/" + leaf for leaf in (
            "capture.json", "owned-return.json", "owner-receipt.json", "producer.stdout.json",
            "producer-summary.json", "original-owner-inventory/terminals.json")),
        *("targets/" + label + "/lane-%d/" % lane + leaf
          for lane in range(3) for leaf in ("capture.json", "calls.jsonl")),
        *("targets/" + label + "/original-owner-inventory/terminal-lane-%d.jsonl" % lane
          for lane in range(3))))


def require(condition, message):
    route.require(condition, message)


def public_path(value):
    require(type(value) is str and re.fullmatch(r"/[A-Za-z0-9_./-]+", value)
            and str(Path(value)) == value and ".." not in Path(value).parts,
            "canonical public observation path required")
    return Path(value)


def observation_identity(value, length, mode, uid=None):
    require(type(value) is list and len(value) == length
            and all(type(item) is int and 0 <= item < 1 << 128 for item in value)
            and value[4] < 1 << 32
            and stat.S_IFMT(value[4]) == mode and (uid is None or value[2] == uid),
            "closed public observation identity required")


def admit_public_observation(binding, request):
    """Retain public metadata without reopening a closed agent or private inputs.

    Live profile admission belongs to the original producer. Custody checks the
    closed metadata shape and its request/source/capture joins only; it neither
    loads the SSH files nor revalidates a socket after the original cleanup.
    """
    require(type(binding) is dict and set(binding) == OBSERVATION_FIELDS
            and binding["schema"] == "hepta.qualification.disposable-observation-selection.v1",
            "closed public observation selection required")
    match = (re.fullmatch(r"ssh://([A-Za-z0-9_-]{1,64})@127\.0\.0\.1:([1-9][0-9]{0,4})",
                         binding["target"]) if type(binding["target"]) is str else None)
    require(match is not None and match[1] != "root" and 1024 <= int(match[2]) <= 65535,
            "original non-root loopback observation target required")
    source = "tests/hia_ssh_observation_profile.py"
    require(binding["source_sha256"] == route.PINS["runtime"][source]
            and type(request["qualification_sources"]) is dict
            and request["qualification_sources"].get(source) == binding["source_sha256"],
            "original observation source pin required")
    require(type(binding["preparation_elapsed_ns"]) is str
            and re.fullmatch(r"[0-9]{1,39}", binding["preparation_elapsed_ns"]),
            "bounded original preparation duration required")

    def directory(record, expected=None, uid=None):
        require(type(record) is dict and set(record) == {"path", "identity"},
                "closed public observation directory required")
        path = public_path(record["path"])
        observation_identity(record["identity"], 5, stat.S_IFDIR, uid)
        require(stat.S_IMODE(record["identity"][4]) == 0o700
                and (expected is None or path == expected), "original private directory metadata differs")
        return path, record["identity"][2]

    output = public_path(request["output"])
    require(len(output.parents) >= 2, "public target output requires its original parent")
    root = output.parents[1]
    profile, uid = directory(binding["directory"], root / "observation-ssh")
    socket_parent, _ = directory(binding["socket_parent"], uid=uid)
    require(re.fullmatch(r"/tmp/hio-[A-Za-z0-9_]+", str(socket_parent)),
            "original temporary socket parent required")
    agent = binding["agent_socket"]
    require(type(agent) is dict and set(agent) == {"path", "identity", "parent"},
            "closed public agent socket metadata required")
    private, _ = directory(agent["parent"], public_path(request["private"]).parent, uid)
    require(public_path(agent["path"]) == private / "agent.sock", "original agent socket path differs")
    observation_identity(agent["identity"], 9, stat.S_IFSOCK, uid)
    require(type(binding["files"]) is dict and set(binding["files"]) == OBSERVATION_FILES,
            "closed public observation file set required")
    for name, record in binding["files"].items():
        require(type(record) is dict and set(record) == {"path", "identity", "bytes", "sha256"}
                and public_path(record["path"]) == profile / name,
                "closed public observation file metadata required")
        observation_identity(record["identity"], 9, stat.S_IFREG, uid)
        require(stat.S_IMODE(record["identity"][4]) == 0o600 and record["identity"][5] == 1
                and type(record["bytes"]) is int and 0 < record["bytes"] <= 256 << 10
                and record["identity"][6] == record["bytes"]
                and type(record["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", record["sha256"]),
                "bounded original observation file identity required")


def admit_public_request(raw):
    value = route.document(raw)
    require(type(value) is dict and set(value) in (REQUEST_FIELDS, REQUEST_FIELDS | {"observation_ssh"}),
            "closed public producer request")
    if "observation_ssh" in value:
        admit_public_observation(value["observation_ssh"], value)
    return value


def expected_owner_arguments(request, preparation):
    flags = {"--state-root": str(Path(request["private"]) / "worker-state"),
        "--artifact-root": str(Path(request["output"]).parents[1] / "inputs"),
        "--hosted-scalar-object-profile": request["selection"]["profile"],
        "--hosted-scalar-object-owner-profile": "hepta.hia.program.arm64-scalar-hia-lowering-object.v3"}
    flags.update({"--expected-" + key.replace("_", "-"): value
                  for key, value in request["installation"].items()})
    for role in ROLES:
        identity = preparation[role + "_identity"]
        prefix = "--hosted-scalar-object-" + role.replace("_", "-") + "-manifest"
        flags[prefix] = identity["manifest_path"]
        flags[prefix + "-sha256"] = identity["manifest_sha256"]
    return flags


def admit_owner_shape(raw, ident, request, preparation):
    """Reject arbitrary job commands and environment-bearing records before copying."""
    owner = route.document(raw)
    require(type(owner) is dict and set(owner) == OWNER_FIELDS, "closed original HIA owner schema")
    args = owner["args"]
    require(type(args) is list and args[:5] == ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker"]
            and args[-1:] == ["--request-json-stdin"] and (len(args) - 6) % 2 == 0,
            "original HIA Worker argv required")
    flags = dict(zip(args[5:-1:2], args[6:-1:2]))
    require(len(flags) == (len(args) - 6) // 2 and flags == expected_owner_arguments(request, preparation),
            "original HIA Worker flags differ from retained preparation")
    require(owner["id"] == ident and owner["host"] == "loopback"
            and owner["execution_mode"] == "operator" and owner["system_jobctl"] is False
            and owner["unit"] == "hepta-runtime-job-" + ident
            and owner["remote_job_dir"] == str(Path(request["private"]) / "owner-state/jobs" / ident)
            and owner["executable"] == sys.executable and owner["cwd"] == request["hepta"]
            and owner["env_keys"] == ["HIA_TRANSPORT_ARGUMENTS_SHA256", "LC_ALL"]
            and owner["launch_state"] == "launched" and owner["launch_error"] is None
            and type(owner["ssh_target"]) is str
            and re.fullmatch(r"ssh://[A-Za-z0-9_.-]{1,64}@127\.0\.0\.1:[0-9]{1,5}", owner["ssh_target"])
            and ("observation_ssh" not in request or owner["ssh_target"] == request["observation_ssh"]["target"])
            and type(owner["idempotency_key"]) is str
            and re.fullmatch(r"hia-agent-[0-9a-f]{64}", owner["idempotency_key"])
            and type(owner["request_digest"]) is str
            and re.fullmatch(r"[0-9a-f]{64}", owner["request_digest"])
            and type(owner["created_unix_ms"]) is int and 0 <= owner["created_unix_ms"] < 1 << 128
            and type(owner["request_fingerprint"]) is int and 0 <= owner["request_fingerprint"] < 1 << 64,
            "original disposable HIA owner identity or environment keys differ")


def admit_owner(raw, terminal, request, preparation):
    admit_owner_shape(raw, terminal["owner_id"], request, preparation)
    require(route.digest(raw) == terminal["owner_sha256"], "original terminal owner digest differs")


def partial_terminal_rows(raw, lane):
    """Read the complete prefix of the original flushed status journal only.

    A missing final index cannot authenticate an earlier owner digest. These
    rows locate public original bytes for diagnosis; they do not replace the
    complete producer's indexed-digest checks or any terminal observation.
    """
    rows, pending, seen, offset = [], None, set(), 0
    detail = {"complete_pairs": 0, "complete_index_available": False,
              "stop": "journal_end", "bytes_parsed": 0}
    for line_number, line in enumerate(raw.splitlines(keepends=True), 1):
        if line_number > 2 * MAX_WORKERS_PER_TARGET + 1:
            detail["stop"] = "record_limit"
            break
        if not line.endswith(b"\n"):
            detail["stop"] = "unfinished_line"
            break
        try:
            value = route.document(line)
            require(type(value) is dict and value.get("tool") == "process_status",
                    "original status journal row required")
            if pending is None:
                require(set(value) == {"phase", "tool", "arguments"}
                        and value["phase"] == "owner_intent", "original status intent required")
                arguments = value["arguments"]
                require(type(arguments) is dict and set(arguments) == {"host", "job_id"}
                        and arguments["host"] == "loopback", "closed original status arguments required")
                ident = arguments["job_id"]
                require(type(ident) is str
                        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", ident)
                        and ident not in seen, "unique closed original status identity required")
                pending = (ident, line_number, offset)
            else:
                require(set(value) == {"phase", "tool", "result"}
                        and value["phase"] == "owner_response", "original status response required")
                result = value["result"]
                require(type(result) is dict and set(result) == {"content", "isError"}
                        and result["isError"] is False, "successful original MCP status envelope required")
                content = result["content"]
                require(type(content) is list and len(content) == 1
                        and type(content[0]) is dict and set(content[0]) == {"type", "text"}
                        and content[0]["type"] == "text" and type(content[0]["text"]) is str,
                        "one complete original status document required")
                status_raw = content[0]["text"].encode("utf-8")
                status = route.document(status_raw)
                ident, intent_line, start = pending
                require(type(status) is dict and status.get("job_id") == ident
                        and status.get("state") == "succeeded"
                        and type(status.get("exit_code")) is int and status["exit_code"] == 0
                        and status.get("terminal_publication_confirmed") is True
                        and type(status.get("terminal_publication_protocol")) is int
                        and status["terminal_publication_protocol"] == 1
                        and status.get("output_complete") is True and status.get("output_durable") is True
                        and status.get("timed_out") is False and status.get("cancelled") is False,
                        "complete original successful status required")
                rows.append({"controller_lane": lane, "owner_id": ident,
                             "intent_line": intent_line, "response_line": line_number,
                             "journal_bytes": [start, offset + len(line)],
                             "original_status_sha256": route.digest(status_raw)})
                seen.add(ident)
                pending = None
            offset += len(line)
        except (RuntimeError, ValueError, TypeError, KeyError, RecursionError):
            detail["stop"] = "invalid_journal_row"
            break
    if pending is not None and detail["stop"] == "journal_end":
        detail["stop"] = "unfinished_intent"
    detail.update(complete_pairs=len(rows), bytes_parsed=offset)
    return rows, detail


def partial_business_rows(raw, lane):
    """Locate adjacent original status pairs in the public mixed call journal.

    Business captures already made these calls. Their original journal records
    remain the evidence even when the lane does not request a second status.
    Other complete JSON rows select no owner. An invalid or unfinished row ends
    the prefix; no search resumes beyond it and no observation is fabricated.
    """
    rows, pending, seen, offset = [], None, set(), 0
    detail = {"complete_pairs": 0, "complete_index_available": False,
              "stop": "journal_end", "bytes_parsed": 0}
    for line_number, line in enumerate(io.BytesIO(raw), 1):
        if line_number > 32 * MAX_WORKERS_PER_TARGET:
            detail["stop"] = "record_limit"
            break
        if not line.endswith(b"\n"):
            detail["stop"] = "unfinished_line"
            break
        try:
            value = route.document(line)
            require(type(value) is dict, "original public call journal row required")
        except (RuntimeError, ValueError, TypeError, KeyError, RecursionError):
            detail["stop"] = "invalid_journal_row"
            break
        if pending is not None:
            intent, intent_line, start = pending
            parsed, status_detail = partial_terminal_rows(intent + line, lane)
            if len(parsed) != 1 or status_detail["stop"] != "journal_end":
                detail["stop"] = "invalid_status_pair"
                break
            row = parsed[0]
            if row["owner_id"] in seen:
                detail["stop"] = "duplicate_original_identity"
                break
            row.update(intent_line=intent_line, response_line=line_number,
                       journal_bytes=[start, offset + len(line)])
            rows.append(row)
            seen.add(row["owner_id"])
            pending = None
        elif value.get("tool") == "process_status":
            if len(rows) >= MAX_WORKERS_PER_TARGET:
                detail["stop"] = "worker_limit"
                break
            parsed, status_detail = partial_terminal_rows(line, lane)
            if parsed or status_detail["stop"] != "unfinished_intent":
                detail["stop"] = "invalid_status_pair"
                break
            pending = (line, line_number, offset)
        offset += len(line)
    if pending is not None and detail["stop"] == "journal_end":
        detail["stop"] = "unfinished_intent"
    detail.update(complete_pairs=len(rows), bytes_parsed=offset)
    return rows, detail


BUSINESS_BYTES = 512 << 10
BUSINESS_DIAGNOSTIC_FILES = 2 * 11 * (1 + 3 * 8)
BUSINESS_BINDING_FIELDS = frozenset({"owner_id", "idempotency_key", "request_sha256",
    "profile_sha256", "stdin_bytes", "stdin_sha256", "process_request_sha256", "worker_report_sha256"})
PROCESS_FIELDS = frozenset({"allow_detached_fallback", "allow_job_network", "allowed_cwd_prefixes",
    "args", "cpu_quota_percent", "cwd", "default_cwd", "env", "executable", "execution_mode",
    "job_dir", "job_id", "launch_nonce", "memory_max_bytes", "nice", "platform", "request_digest",
    "request_fingerprint", "stdin_path", "terminal_publication_protocol", "timeout_seconds", "unit"})


def same_json(left, right):
    """Preserve JSON scalar types when joining two original observations."""
    return route.wire(left) == route.wire(right)


def original_request(raw, selected, call, request, profile):
    value = route.document(raw)
    require(type(value) is dict and set(value) == {"schema", "tool", "arguments", "profile_sha256",
                "catalog_sha256", "request_sha256"}
            and raw == route.wire(value) and len(raw) == selected["stdin_bytes"]
            and route.digest(raw) == selected["stdin_sha256"]
            and value["schema"] == "hia-agent-worker-request-v1" and value["tool"] == call["tool"]
            and same_json(value["arguments"], call["arguments"])
            and value["profile_sha256"] == selected["profile_sha256"] == profile
            and value["catalog_sha256"] == request["installation"]["catalog_sha256"]
            and value["request_sha256"] == selected["request_sha256"]
                == route.digest(route.wire({k: v for k, v in value.items() if k != "request_sha256"})[:-1]),
            "original selected stdin differs from its actual call and binding")


def original_process(raw, selected, owner, stdin, status):
    value = route.document(raw)
    worker = route.document(stdin)
    expected_env = {"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256":
                    route.digest(route.wire(worker["arguments"])[:-1])}
    require(type(value) is dict and set(value) == PROCESS_FIELDS
            and route.digest(raw) == selected["process_request_sha256"]
            and same_json(value["env"], expected_env),
            "closed original business process request with only public transport environment required")
    remote = owner["remote_job_dir"]
    require(value["job_id"] == owner["id"] and value["job_dir"] == remote
            and value["unit"] == owner["unit"] and value["stdin_path"] == remote + "/stdin.bin"
            and value["executable"] == owner["executable"] and value["cwd"] == owner["cwd"]
            and same_json(value["args"], owner["args"])
            and value["execution_mode"] == "operator" and value["platform"] == "linux"
            and value["launch_nonce"] == status["launch_nonce"]
            and type(value["launch_nonce"]) is str and re.fullmatch(r"[0-9a-f]{32}", value["launch_nonce"])
            and value["allow_detached_fallback"] is False and value["allow_job_network"] is True
            and value["allowed_cwd_prefixes"] == []
            and type(value["default_cwd"]) is str and str(public_path(value["default_cwd"])) == value["default_cwd"]
            and all(type(value[k]) is int and value[k] == v for k, v in {
                "cpu_quota_percent": 100, "memory_max_bytes": 1 << 30, "nice": 0,
                "terminal_publication_protocol": 1, "timeout_seconds": 120}.items()),
            "original business command, nonce or fixed Worker limits differ")
    binding = {k: value[k] for k in ("args", "cpu_quota_percent", "cwd", "env", "executable",
                                    "memory_max_bytes", "nice", "timeout_seconds")}
    binding.update(host="loopback", stdin=stdin.decode("utf-8"))
    digest = route.digest(route.wire(binding)[:-1])
    require(value["request_digest"] == value["request_fingerprint"] == owner["request_digest"] == digest
            and type(owner["request_fingerprint"]) is int
            and owner["request_fingerprint"] == int(digest[:16], 16),
            "original process request does not bind the retained stdin")


def original_stream_capture(raw, ident, status):
    value = route.document(raw)
    require(type(value) is dict and set(value) == {
                "host", "job_id", "limit_per_stream", "read_calls", "status", "streams"}
            and value["host"] == "loopback" and value["job_id"] == ident and value["status"] == "COMPLETE"
            and type(value["limit_per_stream"]) is int and value["limit_per_stream"] == BUSINESS_BYTES
            and type(value["read_calls"]) is int and 1 <= value["read_calls"] <= BUSINESS_BYTES // 16384
            and type(value["streams"]) is dict and set(value["streams"]) == {"stdout", "stderr"},
            "closed complete original selected stream capture required")
    for stream, pin in value["streams"].items():
        require(type(pin) is dict and set(pin) == {"path", "retained_bytes", "sha256", "observation"}
                and pin["path"] == ident + "." + stream and type(pin["retained_bytes"]) is int
                and 0 <= pin["retained_bytes"] <= BUSINESS_BYTES
                and type(pin["sha256"]) is str and re.fullmatch(r"[0-9a-f]{64}", pin["sha256"])
                and same_json(pin["observation"], {"eof": True, "next_offset": pin["retained_bytes"], "size": pin["retained_bytes"]})
                and same_json(status["log_bytes"][stream], {"seen": pin["retained_bytes"], "stored": pin["retained_bytes"]})
                and status["log_synced"][stream] is True and status["log_truncated"][stream] is False
                and status["log_errors"][stream] is None,
                "original stream path, EOF, size or durable status differs")


def original_worker_stdout(raw, selected, call, request):
    worker = route.document(raw)
    require(type(worker) is dict and set(worker) == {"schema", "tool", "request_sha256", "profile_sha256",
                "catalog_sha256", "complete", "response", "worker_sha256", "backend_sha256"}
            and raw == route.wire(worker) and route.digest(raw) == selected["worker_report_sha256"]
            and worker["schema"] == "hia-agent-worker-report-v1" and worker["complete"] is True
            and worker["tool"] == call["tool"] and worker["request_sha256"] == selected["request_sha256"]
            and worker["profile_sha256"] == selected["profile_sha256"]
            and same_json(worker["response"], call["response"])
            and all(worker[k] == v for k, v in request["installation"].items()),
            "original selected stdout lost its closed Worker/call/source binding")


def retain_business_originals(prefix, capture, request, terminals, keep, retained_raw, retained_json):
    """Copy indexed existing public business snapshots; never read owner-state or an outer env."""
    rows, subjects = capture.get("original_business_workers"), capture.get("subjects")
    require(type(rows) is list and len(rows) == 11 and type(subjects) is list and len(subjects) == 11
            and all(type(row) is dict for row in rows + subjects),
            "complete original eleven-fixture business index required")
    names = [row.get("name") for row in rows]
    require(all(type(name) is str and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,127}", name) for name in names)
            and len(set(names)) == 11 and set(names) == {row["name"] for row in subjects}
            and all(row["target"] == request["selection"]["target"] for row in subjects),
            "closed same-target original fixture names required")
    terminal_index = {row["owner_id"]: row for row in terminals}
    lane_calls = {lane: retained_json(prefix + "lane-%d/capture.json" % lane).get("calls") for lane in range(3)}
    require(all(type(calls) is list and 1 <= len(calls) <= MAX_WORKERS_PER_TARGET for calls in lane_calls.values()),
            "bounded original lane calls required")
    selected_owners = set()
    result = {"status": "INCOMPLETE", "fixtures": 11, "workers": [],
        "outer_supervisor_request_read": False, "all_workers_raw_custody_proved": False,
        "independent_terminal_review_required": True}

    def copy(name, validator, *, empty=False):
        value = keep(name, validator, empty=empty, file_limit=BUSINESS_BYTES)
        require(value is not None, "selected original business file was not retained: " + name)
        require(retained_raw(name, empty=empty) == value, "selected retained bytes changed")
        return value

    def admit_calls(raw, row):
        calls = route.document(raw)
        require(type(calls) is list and len(calls) == 3, "three actual original business calls required")
        for role, tool, call in zip(("import", "core_admission", "emit"),
                                   ("hia_candidate", "hia_verify", "hia_emit"), calls):
            selected = row[role]
            require(type(selected) is dict and set(selected) == BUSINESS_BINDING_FIELDS
                    and type(selected["owner_id"]) is str and selected["owner_id"] in terminal_index
                    and type(selected["stdin_bytes"]) is int and 0 < selected["stdin_bytes"] <= BUSINESS_BYTES
                    and all(type(selected[k]) is str and re.fullmatch(r"[0-9a-f]{64}", selected[k])
                            for k in ("request_sha256", "profile_sha256", "stdin_sha256", "process_request_sha256", "worker_report_sha256")),
                    "closed indexed original business binding required")
            terminal = terminal_index[selected["owner_id"]]
            require(type(call) is dict and set(call) == {"arguments", "elapsed_ns", "response", "tool"}
                    and call["tool"] == tool and type(call["response"]) is dict
                    and call["response"].get("status") == "completed"
                    and any(same_json(call, other) for other in lane_calls[terminal["controller_lane"]]),
                    "business file call is not the actual original lane call")

    for row in rows:
        require(type(row) is dict and set(row) == {"name", "context", "source", "candidate", "import",
                "core_admission", "emit", "verification_receipt_sha256", "target_native_calls"}
                and type(row["target_native_calls"]) is int and row["target_native_calls"] == 0,
                "closed original business fixture binding required")
        # The producer runs each fixture inside its queue-selected lane. Select
        # that directory only from the original, already-bound terminal index.
        lanes = []
        for role in ("import", "core_admission", "emit"):
            selected = row[role]
            require(type(selected) is dict and set(selected) == BUSINESS_BINDING_FIELDS
                    and type(selected["owner_id"]) is str and selected["owner_id"] in terminal_index,
                    "indexed original business owner required before lane path selection")
            lane = terminal_index[selected["owner_id"]]["controller_lane"]
            require(type(lane) is int and 0 <= lane < 3,
                    "closed original business controller lane required")
            lanes.append(lane)
        require(len(set(lanes)) == 1, "one original controller lane required for all three business owners")
        fixture = prefix + "lane-%d/" % lanes[0] + row["name"] + "/"
        calls_raw = copy(fixture + "original-business-calls.json", lambda raw: admit_calls(raw, row))
        calls = route.document(calls_raw)
        for role, directory, tool, call in zip(("import", "core_admission", "emit"),
                ("import-worker", "admission-worker", "emit-worker"), ("hia_candidate", "hia_verify", "hia_emit"), calls):
            selected = row[role]
            require(type(selected) is dict and set(selected) == BUSINESS_BINDING_FIELDS
                    and type(selected["owner_id"]) is str and selected["owner_id"] in terminal_index
                    and selected["owner_id"] not in selected_owners and type(selected["stdin_bytes"]) is int
                    and 0 < selected["stdin_bytes"] <= BUSINESS_BYTES,
                    "unique indexed original business owner required")
            ident = selected["owner_id"]
            selected_owners.add(ident)
            terminal = terminal_index[ident]
            require(type(call) is dict and set(call) == {"arguments", "elapsed_ns", "response", "tool"}
                    and call["tool"] == tool and call["response"].get("status") == "completed"
                    and any(same_json(call, other) for other in lane_calls[terminal["controller_lane"]]),
                    "business file call is not the actual original lane call")
            owner_raw = retained_raw(prefix + "original-owner-inventory/" + ident + ".json")
            owner = route.document(owner_raw)
            require(owner["idempotency_key"] == selected["idempotency_key"] == "hia-agent-" +
                    route.digest(route.wire({"tool": tool, "key": call["arguments"]["request_key"]})[:-1]),
                    "actual request key does not bind original business owner")
            selected_dir = fixture + directory + "/"
            copy(selected_dir + "owner-record.json", lambda raw: require(raw == owner_raw, "original owner copy differs"))
            copy(selected_dir + "binding.json", lambda raw: require(same_json(route.document(raw), selected),
                                                                     "original business binding copy differs"))
            status = terminal["status"]
            require(status.get("job_id") == ident and status.get("state") == "succeeded"
                    and type(status.get("exit_code")) is int and status["exit_code"] == 0
                    and all(status.get(k) is True for k in ("terminal_publication_confirmed", "output_complete", "output_durable"))
                    and status.get("timed_out") is False and status.get("cancelled") is False,
                    "original selected terminal must be confirmed, complete and durable")
            copy(selected_dir + "terminal-observation.json", lambda raw: require(same_json(route.document(raw), status),
                                                                                 "original selected terminal copy differs"))
            stdin = copy(selected_dir + "request.stdin.bin", lambda raw: original_request(raw, selected, call,
                                                                                          request, capture["profile_sha256"]))
            copy(selected_dir + "process-request.json", lambda raw: original_process(raw, selected, owner, stdin, status))
            observed = route.document(copy(selected_dir + ident + ".json",
                                            lambda raw: original_stream_capture(raw, ident, status)))
            for stream in ("stdout", "stderr"):
                pin = observed["streams"][stream]
                def admit_stream(raw):
                    require(len(raw) == pin["retained_bytes"] and route.digest(raw) == pin["sha256"], "original stream digest differs")
                    if stream == "stderr":
                        require(raw == b"", "selected successful Worker has nonempty stderr")
                    else:
                        original_worker_stdout(raw, selected, call, request)
                copy(selected_dir + pin["path"], admit_stream, empty=stream == "stderr")
            result["workers"].append({"fixture": row["name"], "role": role, "owner_id": ident, "path": selected_dir})
    require(len(selected_owners) == 33, "all thirty-three original selected workers required")
    result.update(status="ORIGINAL_BUSINESS_SNAPSHOTS_RETAINED", original_workers=33)
    return result


def original_index_absent(path):
    """Require an absent final directory entry, not a failed path resolution."""
    try:
        parent = path.parent
        require(parent.resolve(strict=True) == parent
                and stat.S_ISDIR(parent.lstat().st_mode), "canonical existing index parent required")
        try:
            path.lstat()
        except FileNotFoundError:
            return True
    except (OSError, RuntimeError, ValueError):
        pass
    return False


def retain_failed_business_diagnostics(prefix, capture, request, terminals, copy,
                                       retained_raw, retained_json):
    """Retain independently verifiable siblings; never repair the required result.

    The caller supplies only its already-admitted complete capture and terminal
    index. No partial journal or new JSON file can expand this authority. The
    original validators still govern stdin, process requests and both streams.
    """
    require(prefix in ("targets/macos/", "targets/android/"), "closed diagnostic target required")
    rows, subjects = capture.get("original_business_workers"), capture.get("subjects")
    require(type(rows) is list and len(rows) == 11 and type(subjects) is list and len(subjects) == 11
            and all(type(row) is dict for row in rows + subjects),
            "complete original eleven-fixture diagnostic index required")
    names = [row.get("name") for row in rows]
    require(all(type(name) is str and re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,127}", name) for name in names)
            and len(set(names)) == 11 and set(names) == {row["name"] for row in subjects}
            and all(row["target"] == request["selection"]["target"] for row in subjects),
            "closed same-target original diagnostic fixture names required")
    terminal_index = {row["owner_id"]: row for row in terminals}
    require(len(terminal_index) == len(terminals), "unique original diagnostic terminal index required")
    lane_calls = {lane: retained_json(prefix + "lane-%d/capture.json" % lane).get("calls") for lane in range(3)}
    require(all(type(calls) is list and 1 <= len(calls) <= MAX_WORKERS_PER_TARGET for calls in lane_calls.values()),
            "bounded original diagnostic lane calls required")
    selected_owners, selections = set(), []
    roles = ("import", "core_admission", "emit")
    tools = ("hia_candidate", "hia_verify", "hia_emit")
    directories = ("import-worker", "admission-worker", "emit-worker")
    # Validate the complete bounded selection before opening any business file.
    for row in rows:
        require(set(row) == {"name", "context", "source", "candidate", "import", "core_admission", "emit",
                "verification_receipt_sha256", "target_native_calls"}
                and type(row["target_native_calls"]) is int and row["target_native_calls"] == 0,
                "closed original diagnostic fixture binding required")
        lanes, workers = [], []
        for role, tool, directory in zip(roles, tools, directories):
            selected = row[role]
            require(type(selected) is dict and set(selected) == BUSINESS_BINDING_FIELDS
                    and type(selected["owner_id"]) is str and selected["owner_id"] in terminal_index
                    and selected["owner_id"] not in selected_owners
                    and type(selected["stdin_bytes"]) is int and 0 < selected["stdin_bytes"] <= BUSINESS_BYTES
                    and all(type(selected[k]) is str and re.fullmatch(r"[0-9a-f]{64}", selected[k])
                            for k in ("request_sha256", "profile_sha256", "stdin_sha256", "process_request_sha256", "worker_report_sha256")),
                    "closed unique indexed original diagnostic binding required")
            ident = selected["owner_id"]
            selected_owners.add(ident)
            terminal = terminal_index[ident]
            lane = terminal["controller_lane"]
            require(type(lane) is int and 0 <= lane < 3, "closed original diagnostic controller lane required")
            lanes.append(lane)
            owner_raw = retained_raw(prefix + "original-owner-inventory/" + ident + ".json")
            owner, status = route.document(owner_raw), terminal["status"]
            require(owner["id"] == ident and owner["idempotency_key"] == selected["idempotency_key"]
                    and type(selected["idempotency_key"]) is str
                    and re.fullmatch(r"hia-agent-[0-9a-f]{64}", selected["idempotency_key"]),
                    "original diagnostic selection does not bind its admitted owner")
            require(status.get("job_id") == ident and status.get("state") == "succeeded"
                    and type(status.get("exit_code")) is int and status["exit_code"] == 0
                    and all(status.get(k) is True for k in ("terminal_publication_confirmed", "output_complete", "output_durable"))
                    and status.get("timed_out") is False and status.get("cancelled") is False,
                    "original diagnostic terminal must be confirmed, complete and durable")
            workers.append((selected, tool, directory, owner_raw, owner, status))
        require(len(set(lanes)) == 1, "one original diagnostic lane required for all three selected owners")
        selections.append((prefix + "lane-%d/" % lanes[0] + row["name"] + "/", lanes[0], workers))
    require(len(selected_owners) == 33, "all thirty-three original diagnostic owners required")

    for fixture, lane, workers in selections:
        def admit_calls(raw):
            calls = route.document(raw)
            require(type(calls) is list and len(calls) == 3, "three original diagnostic calls required")
            for call, (selected, tool, _, _, owner, _) in zip(calls, workers):
                require(type(call) is dict and set(call) == {"arguments", "elapsed_ns", "response", "tool"}
                        and call["tool"] == tool and type(call["response"]) is dict
                        and call["response"].get("status") == "completed"
                        and any(same_json(call, other) for other in lane_calls[lane])
                        and owner["idempotency_key"] == "hia-agent-" + route.digest(route.wire(
                            {"tool": tool, "key": call["arguments"]["request_key"]})[:-1]),
                        "diagnostic call does not bind its original lane and owner")

        calls_raw = copy(fixture + "original-business-calls.json", admit_calls)
        calls = None if calls_raw is None else route.document(calls_raw)
        for index, (selected, tool, directory, owner_raw, owner, status) in enumerate(workers):
            ident = selected["owner_id"]
            selected_dir = fixture + directory + "/"
            call = None if calls is None else calls[index]
            copy(selected_dir + "owner-record.json", lambda raw: require(raw == owner_raw, "original diagnostic owner differs"))
            copy(selected_dir + "binding.json", lambda raw: require(same_json(route.document(raw), selected), "original diagnostic binding differs"))
            copy(selected_dir + "terminal-observation.json", lambda raw: require(same_json(route.document(raw), status), "original diagnostic terminal differs"))
            stdin = copy(selected_dir + "request.stdin.bin",
                         None if call is None else lambda raw: original_request(raw, selected, call, request, capture["profile_sha256"]),
                         unavailable=None if call is not None else "OriginalCallUnavailable")
            copy(selected_dir + "process-request.json",
                 None if stdin is None else lambda raw: original_process(raw, selected, owner, stdin, status),
                 unavailable=None if stdin is not None else "OriginalStdinUnavailable")
            stream_raw = copy(selected_dir + ident + ".json", lambda raw: original_stream_capture(raw, ident, status))
            observed = None if stream_raw is None else route.document(stream_raw)
            for stream in ("stdout", "stderr"):
                unavailable = ("OriginalStreamCaptureUnavailable" if observed is None else
                               "OriginalCallUnavailable" if stream == "stdout" and call is None else None)
                def admit_stream(raw):
                    pin = observed["streams"][stream]
                    require(len(raw) == pin["retained_bytes"] and route.digest(raw) == pin["sha256"], "original diagnostic stream digest differs")
                    if stream == "stderr":
                        require(raw == b"", "selected successful diagnostic Worker has nonempty stderr")
                    else:
                        original_worker_stdout(raw, selected, call, request)
                copy(selected_dir + ident + "." + stream, None if unavailable else admit_stream,
                     empty=stream == "stderr", unavailable=unavailable)
    return {"status": "DIAGNOSTIC_ONLY", "fixtures": 11, "workers": 33, "selected_files": 275,
            "required_originals_repaired": False, "qualification_accepted": False}


def retain(export_output, output, identity, pair, *, business_originals=False, diagnostic_business_originals=False):
    require(type(business_originals) is bool, "explicit business-original selection required")
    require(type(diagnostic_business_originals) is bool and (not diagnostic_business_originals or business_originals),
            "explicit business-original diagnostics require business-original retention")
    require(pair.get("schema") == "hepta.runtime.arm64-github-source-pair.v1"
            and all(pair.get("sources", {}).get(name, {}).get("commit") == identity[name + "_commit"]
                    for name in ("runtime", "hepta")), "original run/source pair required")
    for path in (export_output, output):
        require(path.is_absolute() and path.resolve(strict=False) == path, "canonical custody path required")
    require(not output.exists() and not output.is_relative_to(export_output)
            and not export_output.is_relative_to(output), "new disjoint custody destination required")
    parent = output.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid()
            and not parent.st_mode & 0o022, "owned custody publication parent required")
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.arm64-producer-original-captures.v1",
        "status": "INCOMPLETE", "run": identity, "source_pair_before": pair,
        "limits": {"capture_file_bytes": CAPTURE_BYTES, "archive_bytes": TOTAL_BYTES,
                   "indexed_workers_per_target": MAX_WORKERS_PER_TARGET,
                   "partial_business_journal_records": 32 * MAX_WORKERS_PER_TARGET},
        "files": {}, "targets": {}, "retained_bytes": 0,
        "producer_qualification_accepted": False, "target_execution_qualified": False,
        "processes_started_observed_or_signalled": False,
        "private_configs_or_supervisor_environments_read": False,
        "business_originals_requested": business_originals,
        "business_originals_complete": False,
        "outer_supervisor_request_originals_retained": False,
        "outer_supervisor_request_exclusion": "inherited private environment; not read or copied",
        "original_qualification_or_cleanup_limits_changed": False}
    diagnostics = None
    if diagnostic_business_originals:
        diagnostics = {"schema": "hepta.runtime.arm64-failed-business-diagnostics.v1",
            "scope": "independently_admitted_existing_original_bytes_only", "files": {}, "targets": {},
            "limits": {"selected_files": BUSINESS_DIAGNOSTIC_FILES, "file_bytes": BUSINESS_BYTES,
                       "shared_archive_bytes": TOTAL_BYTES},
            "retained_bytes": 0, "reserved_bytes": 0, "retained_files": 0,
            "required_originals_repaired": False, "qualification_accepted": False}
        report["diagnostic_business_originals"] = diagnostics

    def remaining_bytes():
        return TOTAL_BYTES - report["retained_bytes"] - (0 if diagnostics is None else diagnostics["reserved_bytes"])

    def keep(name, validator=None, *, empty=False, file_limit=None):
        try:
            limit = CAPTURE_BYTES if name.endswith(("/capture.json", "/calls.jsonl")) else route.MAX_FILE
            if file_limit is not None:
                limit = min(limit, file_limit)
            raw = route.ordinary(export_output / name, limit=min(limit, remaining_bytes()),
                                 empty=empty or name.endswith(".jsonl"))
            if validator is not None:
                validator(raw)
            route.create(output / name, raw)
            report["retained_bytes"] += len(raw)
            report["files"][name] = {"state": "retained", "bytes": len(raw), "sha256": route.digest(raw)}
            return raw
        except FileNotFoundError:
            report["files"][name] = {"state": "missing"}
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, RecursionError) as error:
            report["files"][name] = {"state": "unavailable", "error_type": type(error).__name__}
        return None

    for name in FIXED:
        # Public producer requests contain paths and digests, never an env map.
        keep(name, admit_public_request if name.startswith("requests/") else None)

    def retained_raw(name, *, empty=False):
        require(report["files"].get(name, {}).get("state") == "retained", "original bytes unavailable")
        raw = route.ordinary(output / name, limit=CAPTURE_BYTES, empty=empty or name.endswith(".jsonl"))
        expected = report["files"][name]
        require(len(raw) == expected["bytes"] and route.digest(raw) == expected["sha256"],
                "retained original bytes changed")
        return raw

    def retained_json(name):
        return route.document(retained_raw(name))

    def diagnostic_copy(name, validator, *, empty=False, unavailable=None):
        require(diagnostics is not None and name not in diagnostics["files"]
                and len(diagnostics["files"]) < BUSINESS_DIAGNOSTIC_FILES,
                "bounded unique diagnostic file selection required")
        record = {"state": "unavailable"}
        diagnostics["files"][name] = record
        if unavailable is not None:
            record["reason"] = unavailable
            return None
        require(callable(validator), "independent original diagnostic validator required")
        try:
            if report["files"].get(name, {}).get("state") == "retained":
                raw = retained_raw(name, empty=empty)
                validator(raw)
                record.update(state="already_retained", path=name, bytes=len(raw), sha256=route.digest(raw))
                return raw
            raw = route.ordinary(export_output / name, limit=min(BUSINESS_BYTES, remaining_bytes()), empty=empty)
            validator(raw)
            destination = "business-diagnostics/" + name
            # Reserve before publication. A failed write/readback is not known
            # to have no effect, and cannot release this shared byte allowance.
            diagnostics["reserved_bytes"] += len(raw)
            record.update(destination=destination, reserved_bytes=len(raw), publication_effect_unknown=True)
            route.create(output / destination, raw)
            require(route.ordinary(output / destination, limit=BUSINESS_BYTES, empty=empty) == raw,
                    "diagnostic original publication readback differs")
            diagnostics["retained_bytes"] += len(raw)
            diagnostics["retained_files"] += 1
            record.update(state="retained", bytes=len(raw), sha256=route.digest(raw), publication_effect_unknown=False)
            return raw
        except FileNotFoundError:
            record["state"] = "missing" if "destination" not in record else "unavailable"
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, RecursionError) as error:
            record["error_type"] = type(error).__name__
        return None

    def retain_partial(prefix, state, request, preparation):
        inventory = prefix + "original-owner-inventory/"
        partial = {"scope": "completed_status_journal_prefix_original_bytes_only",
                   "complete_inventory_proved": False, "indexed_owner_digest_authenticated": False,
                   "journals": {}, "business_journals": {}, "owners": []}
        state["partial_originals"] = partial
        candidates = []
        for lane in range(3):
            name = inventory + "terminal-lane-%d.jsonl" % lane
            try:
                raw = retained_raw(name)
                rows, detail = partial_terminal_rows(raw, lane)
                partial["journals"][name] = dict(detail, sha256=route.digest(raw))
                candidates.extend(dict(row, journal=name) for row in rows)
            except (OSError, RuntimeError, ValueError, TypeError, KeyError, RecursionError) as error:
                partial["journals"][name] = {"stop": "unavailable", "error_type": type(error).__name__}
            name = prefix + "lane-%d/calls.jsonl" % lane
            try:
                raw = retained_raw(name)
                rows, detail = partial_business_rows(raw, lane)
                partial["business_journals"][name] = dict(detail, sha256=route.digest(raw))
                candidates.extend(dict(row, journal=name) for row in rows)
            except (OSError, RuntimeError, ValueError, TypeError, KeyError, RecursionError) as error:
                partial["business_journals"][name] = {"stop": "unavailable", "error_type": type(error).__name__}
        # Two distinct journals can retain the identical original response in
        # the same lane. Keep both references and read its owner once. Different
        # responses or controllers never select an owner or an additional path.
        grouped = {}
        for row in candidates:
            grouped.setdefault(row["owner_id"], []).append(row)
        for observations in list(grouped.values())[:MAX_WORKERS_PER_TARGET]:
            row = observations[0]
            ident = row["owner_id"]
            if len(observations) != 1:
                matching = (len(observations) == 2
                    and len({item["journal"] for item in observations}) == 2
                    and len({(item["controller_lane"], item["original_status_sha256"])
                             for item in observations}) == 1)
                if not matching:
                    partial["owners"].append(dict(row, state="ambiguous_original_identity",
                                                 conflicting_original_status_references=observations))
                    continue
                row = dict(row, matching_original_status_references=observations)
            if state["original_workers_retained"] >= MAX_WORKERS_PER_TARGET:
                continue
            name = inventory + ident + ".json"
            raw = keep(name, lambda value: admit_owner_shape(value, ident, request, preparation))
            partial["owners"].append(dict(row, path=name, **report["files"][name]))
            state["original_workers_retained"] += raw is not None
        partial["candidate_bound_exceeded"] = len(grouped) > MAX_WORKERS_PER_TARGET
        if state["original_workers_retained"]:
            state.update(state="partial_originals_retained", independent_terminal_review_required=True)

    for label, target in zip(("macos", "android"), route.TARGETS):
        prefix = "targets/" + label + "/"
        state = {"state": "unavailable", "original_workers_retained": 0}
        report["targets"][label] = state
        request_admitted = False
        diagnostic_authority = None
        try:
            request = retained_json("requests/" + label + ".json")
            preparation = retained_json(PREPARATION)
            require(request["schema"] == "hepta.runtime.arm64-six-owner-producer-request.v1"
                    and request["sources"] == {name: {key: pair["sources"][name][key] for key in ("commit", "tree")}
                                               for name in ("hepta", "runtime")}
                    and request["output"] == str(export_output / prefix)
                    and request["private"] == str(export_output.with_name(export_output.name + ".private") / label)
                    and set(request["installation"]) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
                    and request["preparation_path"] == str(export_output / PREPARATION)
                    and request["preparation_sha256"] == report["files"][PREPARATION]["sha256"]
                    and request["selection"]["label"] == label and request["selection"]["target"] == target,
                    "original public request/source/preparation binding differs")
            request_admitted = True
            capture = retained_json(prefix + "capture.json")
            summary = retained_json(prefix + "producer-summary.json")
            stdout = retained_json(prefix + "producer.stdout.json")
            require(capture["schema"] == "hepta.runtime.arm64-six-owner-producer-capture.v1"
                    and capture["status"] == "CAPTURED" and capture["target"] == target
                    and capture["lanes"] == 3 and capture["objects"] == 11 and capture["cases"] == 868
                    and capture["request_sha256"] == report["files"]["requests/" + label + ".json"]["sha256"]
                    and capture["sources"] == request["sources"]
                    and capture.get("observation_ssh") == request.get("observation_ssh")
                        == retained_json("report.json").get("observation_ssh")
                    and stdout["report_sha256"] == summary["original_capture_sha256"]
                        == report["files"][prefix + "capture.json"]["sha256"],
                    "original terminal does not bind the complete target capture")
            inventory = prefix + "original-owner-inventory/"
            terminals = retained_json(inventory + "terminals.json")
            require(type(terminals) is list and 1 <= len(terminals) <= MAX_WORKERS_PER_TARGET
                    and capture["original_owner_inventory"]["workers"] == len(terminals)
                    and capture["original_owner_inventory"]["original_terminals_sha256"]
                        == report["files"][inventory + "terminals.json"]["sha256"],
                    "original complete terminal index differs")
            seen = set()
            for terminal in terminals:
                ident = terminal["owner_id"]
                require(type(ident) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", ident)
                        and ident not in seen and type(terminal["controller_lane"]) is int
                        and 0 <= terminal["controller_lane"] < 3, "unique closed original owner identity required")
                seen.add(ident)
                raw = keep(inventory + ident + ".json",
                           lambda raw: admit_owner(raw, terminal, request, preparation))
                state["original_workers_retained"] += raw is not None
            require(state["original_workers_retained"] == len(terminals), "an original indexed owner was not retained")
            for lane in range(3):
                lane_capture = retained_json(prefix + "lane-%d/capture.json" % lane)
                require(lane_capture["status"] == "CAPTURED" and lane_capture["target"] == target
                        and lane_capture["lane"] == lane and lane_capture["transport"]["returncode"] == 0,
                        "original complete lane capture required")
            state.update(state="originals_retained", indexed_workers=len(terminals),
                         independent_terminal_review_required=True)
            if diagnostics is not None:
                diagnostic_authority = (capture, request, terminals)
            if business_originals:
                state["business_originals"] = {"status": "INCOMPLETE"}
                state["business_originals"] = retain_business_originals(prefix, capture, request, terminals,
                                                                         keep, retained_raw, retained_json)
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, RecursionError) as error:
            state["error_type"] = type(error).__name__
            if business_originals and "business_originals" in state:
                state["state"] = "business_originals_incomplete"
            if diagnostics is not None:
                diagnostic_state = {"status": "UNAVAILABLE", "reason": "CompleteBoundCaptureUnavailable",
                                    "required_originals_repaired": False}
                diagnostics["targets"][label] = diagnostic_state
                if diagnostic_authority is not None:
                    try:
                        diagnostics["targets"][label] = retain_failed_business_diagnostics(
                            prefix, *diagnostic_authority, diagnostic_copy, retained_raw, retained_json)
                    except (OSError, RuntimeError, ValueError, TypeError, KeyError, RecursionError) as diagnostic_error:
                        diagnostic_state.update(reason="OriginalDiagnosticAdmissionFailed", error_type=type(diagnostic_error).__name__)
            index = prefix + "original-owner-inventory/terminals.json"
            # An available final index keeps all its original digest checks.
            # A malformed or changed index must never select this fallback.
            if request_admitted and report["files"].get(index, {}).get("state") == "missing":
                if original_index_absent(export_output / index):
                    retain_partial(prefix, state, request, preparation)
                else:
                    report["files"][index] = {"state": "unavailable",
                                             "error_type": "OriginalIndexAbsenceUnconfirmed"}
        if diagnostics is not None and label not in diagnostics["targets"]:
            diagnostics["targets"][label] = {"status": "NOT_NEEDED", "required_originals_repaired": False}
    report["retained_files"] = sum(row["state"] == "retained" for row in report["files"].values())
    report["business_originals_complete"] = business_originals and all(
        row.get("business_originals", {}).get("status") == "ORIGINAL_BUSINESS_SNAPSHOTS_RETAINED"
        for row in report["targets"].values())
    if (all(row["state"] == "retained" for row in report["files"].values())
            and all(row["state"] == "originals_retained" for row in report["targets"].values())
            and (not business_originals or report["business_originals_complete"])):
        report["status"] = "ORIGINALS_RETAINED"
    if diagnostics is not None:
        report["total_retained_bytes"] = report["retained_bytes"] + diagnostics["retained_bytes"]
        report["total_reserved_bytes"] = report["retained_bytes"] + diagnostics["reserved_bytes"]
    route.create(output / "retention.json", route.wire(report))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source-before", "export-output", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--require-complete", action="store_true")
    parser.add_argument("--business-originals", action="store_true",
                        help="Retain only indexed existing import/admission/emission snapshots; never outer environments")
    parser.add_argument("--diagnostic-business-originals", action="store_true",
                        help="On complete bound targets, retain independently verifiable missing/failed business siblings without repairing the result")
    parser.add_argument("--source-profile", choices=route.SOURCE_PROFILES, default=route.LEGACY_SOURCE_PROFILE)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, "Python -I -B required")
    os.umask(0o077)
    options = {"business_originals": args.business_originals}
    if args.diagnostic_business_originals:
        options["diagnostic_business_originals"] = True
    report = retain(args.export_output, args.output,
                    route.run_identity(os.environ, source_profile=args.source_profile),
                    route.document(route.ordinary(args.source_before)), **options)
    print(route.wire({key: report[key] for key in ("status", "retained_files", "retained_bytes")}).decode(), end="")
    return 1 if args.require_complete and report["status"] != "ORIGINALS_RETAINED" else 0


if __name__ == "__main__":
    raise SystemExit(main())
