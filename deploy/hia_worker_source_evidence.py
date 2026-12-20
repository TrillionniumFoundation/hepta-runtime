#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Pure verification of original cross-host source-owner observations.

This module performs no I/O and never creates a positive installation receipt.
Its exact bytes are shared with Runtime's Mac upgrade evidence policy.
"""
import hashlib
import json
import re

SCHEMA = "hepta.hia.owned-worker-source-observation.v1"
REQUEST_SCHEMA = "hepta.hia.worker-source-observer-request.v1"
REPORT_SCHEMA = "hepta.hia.worker-source-observation.v1"
OBSERVER_SHA256 = "72b99f85b23b6bb08b432f5ad7d37a4a4bc01412166b8328c5bbfd92536c587d"
PROFILE = "hepta.hia.agent.complete-pipeline-source-object.v1"
PIPELINE = (
    "complete_pipeline_source_profile", "complete_pipeline_source_root",
    "complete_pipeline_source_manifest", "complete_pipeline_source_manifest_sha256",
    "complete_pipeline_source_cold_report", "complete_pipeline_source_cold_report_sha256",
)
PINS = {"worker_sha256", "backend_sha256", "catalog_sha256"}
PAGE_BYTES = 16384
MAX_PAGES = 192
MAX_OUTPUT_BYTES = 3 * 1024 * 1024
MAX_STDERR_BYTES = 65536
MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
MAX_STATUS = 32
REQUEST_TIMEOUT = 120
REQUEST_MEMORY = 1024 * 1024 * 1024
SUPPORT_SHA256 = "9e505ef39697fb3f27e05e01e6f363a567c3f0bf90c363e3aaee771741ce709e"
TRANSPORT_SHA256 = "fee7fe26e6f8c52570d678d75572f494e33975deb36fb026f22ae16a8b2d5149"


def require(value, message):
    if not value:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def same(actual, expected, label):
    require(canonical(actual) == canonical(expected), label + " differs")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON member")
            result[key] = value
        return result
    def constant(_value):
        raise ValueError("nonfinite JSON number")
    result = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    canonical(result)
    return result


def hex_bytes(value, maximum, label):
    require(type(value) is str and len(value) <= maximum * 2 and len(value) % 2 == 0
            and re.fullmatch(r"[0-9a-f]*", value), label + ": canonical bounded hexadecimal required")
    return bytes.fromhex(value)


def exact_hash(value, length=64):
    return type(value) is str and re.fullmatch("[0-9a-f]{" + str(length) + "}", value) is not None


def absolute(value):
    require(type(value) is str and value.startswith("/") and len(value.encode()) <= 4096
            and not any(ord(c) < 32 for c in value)
            and not any(part in ("", ".", "..") for part in value.split("/")[1:]),
            "normal named absolute path required")
    return value


def relative(value):
    require(type(value) is str and value and not value.startswith("/")
            and len(value.encode()) <= 4096 and not any(ord(c) < 32 for c in value)
            and not any(part in ("", ".", "..", ".git") for part in value.split("/")),
            "ordinary relative source path required")
    return value


def validate_binding(value):
    require(type(value) is dict and set(value) == {"schema", "observation_id", "phase", "controller",
            "worker", "source_pair", "hepta_tree", "selection"} and value["schema"] == REQUEST_SCHEMA,
            "explicit versioned controller/worker observation required")
    require(type(value["observation_id"]) is str
            and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", value["observation_id"])
            and value["phase"] in ("before", "after"), "fixed observation identity and phase required")
    pair = value["source_pair"]
    require(type(pair) is dict and set(pair) == {"hepta_commit", "runtime_commit", "installation"}
            and all(exact_hash(pair[key], 40) for key in ("hepta_commit", "runtime_commit")),
            "exact source pair required")
    pins = pair["installation"]
    require(type(pins) is dict and set(pins) == PINS and all(exact_hash(x) for x in pins.values()),
            "complete explicit installation pins required")
    require(exact_hash(value["hepta_tree"], 40), "exact worker tree required")
    worker = value["worker"]
    require(type(worker) is dict and set(worker) == {"host", "root", "python_executable", "host_policy_sha256"}
            and type(worker["host"]) is str and re.fullmatch(r"[A-Za-z0-9._@-]{1,128}", worker["host"])
            and exact_hash(worker["host_policy_sha256"]), "configured worker identity required")
    absolute(worker["root"])
    absolute(worker["python_executable"])
    controller = value["controller"]
    require(type(controller) is dict and set(controller) == {"system", "machine", "runtime_root", "runtime_tree",
            "runtime_binary", "runtime_binary_sha256", "configuration_sha256", "transport_sha256"},
            "explicit controller identity required")
    require(type(controller["system"]) is str and 0 < len(controller["system"]) <= 128
            and type(controller["machine"]) is str and 0 < len(controller["machine"]) <= 128
            and exact_hash(controller["runtime_tree"], 40), "controller source/platform required")
    absolute(controller["runtime_root"])
    absolute(controller["runtime_binary"])
    require(all(exact_hash(controller[key]) for key in
                ("runtime_binary_sha256", "configuration_sha256", "transport_sha256")),
            "controller full identity pin required")
    selection = value["selection"]
    require(type(selection) is dict and set(selection) == set(PIPELINE)
            and all(type(item) is str for item in selection.values())
            and selection[PIPELINE[0]] == PROFILE and selection[PIPELINE[1]] == worker["root"],
            "exact complete-pipeline source selection required")
    for key in (PIPELINE[1], PIPELINE[2], PIPELINE[4]):
        absolute(selection[key])
    require(selection[PIPELINE[2]] != selection[PIPELINE[4]]
            and all(exact_hash(selection[key]) for key in (PIPELINE[3], PIPELINE[5])),
            "distinct pinned manifest/cold originals required")
    return value


def process_request(binding, payload):
    validate_binding(binding)
    require(type(payload) is bytes and sha(payload) == OBSERVER_SHA256 and len(payload) <= 1024 * 1024,
            "exact reviewed read-only observer payload required")
    return {"host": binding["worker"]["host"], "executable": binding["worker"]["python_executable"],
            "args": ["-I", "-B", "-", canonical(binding).decode("utf-8")],
            "cwd": binding["worker"]["root"], "env": {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"},
            "stdin": payload.decode("utf-8"), "timeout_seconds": REQUEST_TIMEOUT,
            "memory_max_bytes": REQUEST_MEMORY,
            "idempotency_key": "hia-source-" + binding["observation_id"] + "-" + binding["phase"]}


def request_digest(request):
    # This is the exact c3 ordinary-owner RequestBinding, including explicit
    # nulls. The operation key is separate and cannot substitute for the digest.
    keys = ("args", "cpu_quota_percent", "cwd", "env", "executable", "host",
            "memory_max_bytes", "nice", "stdin", "timeout_seconds")
    return sha(canonical({key: request.get(key, [] if key == "args" else {} if key == "env" else None)
                          for key in keys}))


def rpc_result(record, tool, arguments):
    require(type(record) is dict and set(record) == {"request", "response"},
            "original request/response record required")
    request, response = record["request"], record["response"]
    require(type(request) is dict and type(response) is dict
            and request.get("jsonrpc") == response.get("jsonrpc") == "2.0"
            and type(request.get("id")) in (int, str)
            and type(response.get("id")) is type(request["id"]) and request["id"] == response["id"]
            and request.get("method") == "tools/call" and "error" not in response,
            "original owner RPC identity differs")
    same(request.get("params"), {"name": tool, "arguments": arguments}, "original owner arguments")
    result = response.get("result")
    require(type(result) is dict and result.get("isError") is not True,
            "owner response is a tool error")
    values = []
    if type(result.get("structuredContent")) is dict:
        values.append(result["structuredContent"])
    for block in result.get("content", []):
        if type(block) is dict and block.get("type") == "text":
            require(type(block.get("text")) is str, "ordinary owner text must contain original JSON")
            values.append(decode(block["text"]))
    require(values and all(type(item) is dict and canonical(item) == canonical(values[0]) for item in values),
            "original owner result is absent or ambiguous")
    return values[0]


def terminal(value, job_id):
    require(type(value) is dict and value.get("job_id") == job_id and value.get("state") == "succeeded"
            and type(value.get("exit_code")) is int and value["exit_code"] == 0
            and value.get("timed_out") is False and value.get("cancelled") is False
            and value.get("output_complete") is True and value.get("output_durable") is True
            and value.get("terminal_publication_confirmed") is True
            and type(value.get("terminal_publication_protocol")) is int
            and value["terminal_publication_protocol"] == 1
            and exact_hash(value.get("launch_nonce"), 32) and value.get("audit_recorded") is True,
            "authoritative successful original durable terminal required")
    for name, maximum in (("stdout", MAX_OUTPUT_BYTES), ("stderr", MAX_STDERR_BYTES)):
        count = value.get("log_bytes", {}).get(name, {})
        require(type(count) is dict and set(count) == {"seen", "stored"}
                and type(count["seen"]) is int and type(count["stored"]) is int
                and 0 <= count["seen"] == count["stored"] <= maximum
                and value.get("log_errors", {}).get(name, "missing") is None
                and value.get("log_truncated", {}).get(name) is False
                and value.get("log_synced", {}).get(name) is True,
                "complete synced bounded original logs required")
    return {key: value[key] for key in ("job_id", "state", "exit_code", "timed_out", "cancelled",
            "output_complete", "output_durable", "terminal_publication_confirmed", "terminal_publication_protocol",
            "launch_nonce", "log_bytes", "log_errors", "log_truncated", "log_synced")}


def page(value, name, offset, size):
    require(type(value) is dict and all(key in value for key in ("offset", "next_offset", "size", "eof", "bytes_hex"))
            and all(type(value[key]) is int for key in ("offset", "next_offset", "size"))
            and type(value["eof"]) is bool, "complete original byte page required")
    raw = hex_bytes(value["bytes_hex"], PAGE_BYTES, name + " page")
    require(value["offset"] == offset and value["size"] == size
            and value["next_offset"] == offset + len(raw) <= size
            and value["eof"] == (value["next_offset"] == size)
            and (value["eof"] or raw), "original byte cursor, size or terminal bound differs")
    return raw


def object_id(kind, raw):
    return hashlib.sha1(kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def tree_id(files):
    root = {}
    for path, row in files.items():
        node, parts = root, relative(path).split("/")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
            require(type(node) is dict, "source tree file/directory collision")
        require(parts[-1] not in node, "source tree duplicate file or directory")
        node[parts[-1]] = (row["mode"], row["git_blob"])
    def encode(node):
        rows = []
        for name, value in node.items():
            if type(value) is dict:
                mode, oid, sort_name = "40000", encode(value), name.encode() + b"/"
            else:
                mode, oid = value
                sort_name = name.encode()
            rows.append((sort_name, mode.encode() + b" " + name.encode() + b"\0" + bytes.fromhex(oid)))
        return object_id("tree", b"".join(row for _, row in sorted(rows)))
    return encode(root)


def source(value, *, root, commit, tree):
    require(type(value) is dict and set(value) == {"root", "commit", "tree", "commit_hex", "clean",
            "file_count", "total_bytes", "files_sha256", "files"} and value["root"] == root
            and value["commit"] == commit and value["tree"] == tree and value["clean"] is True,
            "complete original source identity required")
    raw_commit = hex_bytes(value["commit_hex"], 65536, "original commit")
    require(object_id("commit", raw_commit) == commit and raw_commit.startswith(b"tree " + tree.encode() + b"\n"),
            "original commit bytes/tree differ")
    files, total = value["files"], 0
    require(type(files) is dict and 1 <= len(files) <= 16384, "complete bounded source file map required")
    for path, row in files.items():
        relative(path)
        require(type(row) is dict and set(row) == {"mode", "source_mode", "git_blob", "size", "sha256"}
                and row["mode"] in ("100644", "100755") and exact_hash(row["git_blob"], 40)
                and exact_hash(row["sha256"]) and type(row["size"]) is int and 0 <= row["size"] <= 16 * 1024 * 1024
                and type(row["source_mode"]) is str and re.fullmatch(r"[0-7]{4}", row["source_mode"]),
                "ordinary complete source file record required")
        mode = int(row["source_mode"], 8)
        require(not mode & 0o022 and bool(mode & 0o111) == (row["mode"] == "100755"),
                "actual source permissions differ from ordinary Git executable mode")
        total += row["size"]
    require(type(value["file_count"]) is int and value["file_count"] == len(files)
            and type(value["total_bytes"]) is int and value["total_bytes"] == total <= 512 * 1024 * 1024
            and value["files_sha256"] == sha(canonical(files)) and tree_id(files) == tree,
            "full source map, counts or reconstructed original tree differ")
    return value


def report(value, binding):
    validate_binding(binding)
    required = {"schema", "status", "binding", "source_before", "source_after", "worker_source_files",
                "installation", "installation_command", "selected_originals", "selected_originals_after_sha256",
                "platform", "source_files_changed", "production_deployed", "execution_qualified", "interpreter_provenance_attested"}
    require(type(value) is dict and set(value) == required and value["schema"] == REPORT_SCHEMA
            and value["status"] == "observed", "original read-only source report required")
    same(value["binding"], binding, "remote controller/worker binding")
    pins, worker, selection = binding["source_pair"]["installation"], binding["worker"], binding["selection"]
    before = source(value["source_before"], root=worker["root"],
                    commit=binding["source_pair"]["hepta_commit"], tree=binding["hepta_tree"])
    require(before["files"].get("tools/hia_candidate_preflight.py", {}).get("sha256") == SUPPORT_SHA256
            and before["files"].get("tools/hia_agent_native_transport.py", {}).get("sha256") == TRANSPORT_SHA256
            and binding["controller"]["transport_sha256"] == TRANSPORT_SHA256,
            "qualification support or transport requires a newly reviewed implementation")
    same(value["source_after"], {key: item for key, item in before.items() if key != "files"},
         "complete source after original installation command")
    inventory = value["worker_source_files"]
    require(type(inventory) is dict and {"hepta/hia_agent_worker.py", "hepta/hia_agent_store.py",
            "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"} <= set(inventory)
            and sha(canonical(inventory)) == pins["worker_sha256"], "complete measured worker inventory required")
    for path, digest in inventory.items():
        require(path in before["files"] and before["files"][path]["sha256"] == digest,
                "worker inventory differs from full original source")
    require(inventory["docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"] == pins["catalog_sha256"],
            "worker catalog source differs")
    same(value["installation"], pins, "actual worker installation")
    command = value["installation_command"]
    argv = [worker["python_executable"], "-I", "-B", worker["root"] + "/tools/run_hia_complete_pipeline_source_worker.py",
            *[part for key in PIPELINE for part in ("--" + key.replace("_", "-"), selection[key])],
            "--installation-manifest"]
    require(type(command) is dict and set(command) == {"argv", "cwd", "timeout_seconds", "returncode",
            "stdout_hex", "stderr_hex", "stdout_sha256", "stderr_sha256"}
            and command["argv"] == argv and command["cwd"] == worker["root"]
            and type(command["timeout_seconds"]) is int and command["timeout_seconds"] == 60
            and type(command["returncode"]) is int and command["returncode"] == 0,
            "fixed original successful manifest command required")
    command_stdout = hex_bytes(command["stdout_hex"], 65536, "manifest stdout")
    command_stderr = hex_bytes(command["stderr_hex"], 65536, "manifest stderr")
    require(sha(command_stdout) == command["stdout_sha256"] and sha(command_stderr) == command["stderr_sha256"],
            "original manifest command bytes differ")
    same(decode(command_stdout), pins, "original manifest command installation")
    originals = value["selected_originals"]
    require(type(originals) is dict and set(originals) == {"manifest", "cold", "executable"},
            "complete retained producer originals required")
    parsed = {}
    for name, path_key, hash_key in (("manifest", PIPELINE[2], PIPELINE[3]), ("cold", PIPELINE[4], PIPELINE[5])):
        row = originals[name]
        require(type(row) is dict and set(row) == {"path", "bytes", "sha256", "source_mode", "utf8"}
                and row["path"] == selection[path_key] and row["sha256"] == selection[hash_key]
                and type(row["utf8"]) is str, "original producer document identity differs")
        raw = row["utf8"].encode()
        require(type(row["bytes"]) is int and row["bytes"] == len(raw) <= 1024 * 1024
                and sha(raw) == row["sha256"] and type(row["source_mode"]) is str
                and re.fullmatch(r"[0-7]{4}", row["source_mode"]) and not int(row["source_mode"], 8) & 0o022,
                "original producer document bytes or mode differ")
        parsed[name] = decode(raw)
    manifest, cold = parsed["manifest"], parsed["cold"]
    require(type(manifest) is dict and type(cold) is dict
            and manifest.get("schema") == "hepta.hia.core-workspace-pipeline-build.v2"
            and manifest.get("status") == "NATIVE_WORKSPACE_PIPELINE_BUILT"
            and manifest.get("executable_path") == "hia-workspace-compile"
            and manifest.get("cold_report_sha256") == selection[PIPELINE[5]]
            and type(manifest.get("profile")) is str and manifest["profile"]
            and manifest["profile"] == cold.get("profile")
            and cold.get("schema") == "hepta.hia.selfhost-cold-replay.v1"
            and cold.get("status") == "COLD_SELFHOST_REPLAY_PASS"
            and type(cold.get("returncode")) is int and cold["returncode"] == 0,
            "original complete-pipeline manifest/cold binding differs")
    executable = originals["executable"]
    require(type(executable) is dict and set(executable) == {"path", "bytes", "sha256", "source_mode"}
            and executable["path"] == selection[PIPELINE[2]].rsplit("/", 1)[0] + "/hia-workspace-compile"
            and exact_hash(executable["sha256"]) and type(executable["bytes"]) is int
            and 0 < executable["bytes"] <= 16 * 1024 * 1024
            and type(executable["source_mode"]) is str and re.fullmatch(r"[0-7]{4}", executable["source_mode"])
            and int(executable["source_mode"], 8) & 0o100 and not int(executable["source_mode"], 8) & 0o022,
            "actual ordinary selected producer required")
    require(value["selected_originals_after_sha256"] == sha(canonical(originals)),
            "selected originals after observation differ")
    platform = value["platform"]
    require(type(platform) is dict and set(platform) == {"system", "machine", "uid"}
            and platform["system"] == "Linux" and type(platform["machine"]) is str
            and 0 < len(platform["machine"]) <= 128 and type(platform["uid"]) is int and platform["uid"] >= 0,
            "actual worker platform observation required")
    require(all(value[key] is False for key in ("source_files_changed", "production_deployed",
                "execution_qualified", "interpreter_provenance_attested")),
            "source observation cannot expand its qualification scope")
    return value


def verify(value, binding, payload):
    """Reassemble only one original owner, with terminal witnesses on both sides."""
    require(type(value) is dict and set(value) == {"schema", "request", "request_digest", "start", "statuses",
            "terminal_before", "pages", "terminal_after", "stdout_sha256", "stderr_sha256"}
            and value["schema"] == SCHEMA and len(canonical(value)) <= MAX_EVIDENCE_BYTES,
            "bounded complete original owner evidence required")
    expected = process_request(binding, payload)
    same(value["request"], expected, "fixed source observer request")
    require(value["request_digest"] == request_digest(expected), "original request digest differs")
    start = rpc_result(value["start"], "process_start", expected)
    job = start.get("job", {})
    require(type(job) is dict and type(job.get("id")) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", job["id"])
            and job.get("host") == expected["host"] and job.get("request_digest") == value["request_digest"]
            and job.get("idempotency_key") == expected["idempotency_key"]
            and job.get("executable") == expected["executable"] and job.get("args") == expected["args"]
            and job.get("cwd") == expected["cwd"] and job.get("execution_mode") == "operator"
            and job.get("launch_state") == "launched"
            and type(start.get("launch")) is dict and start["launch"].get("backend") == "systemd"
            and start["launch"].get("ok") is True
            and start.get("reused") is False and start.get("local_record_pending") is False
            and start.get("audit_recorded") is True,
            "fresh original configured owner binding required")
    reference = {"host": expected["host"], "job_id": job["id"]}
    statuses = value["statuses"]
    require(type(statuses) is list and len(statuses) <= MAX_STATUS, "bounded original status chain required")
    observed_terminals = []
    for record in statuses:
        request = record.get("request", {}).get("params", {})
        name = request.get("name")
        require(name in ("process_status", "process_wait"), "source observations cannot dispatch another tool")
        arguments = dict(reference)
        if name == "process_wait":
            arguments["timeout_seconds"] = 10
        observed = rpc_result(record, name, arguments)
        require(observed.get("job_id") == job["id"] and observed.get("audit_recorded") is True
                and observed.get("state") in ("running", "starting", "pending", "succeeded"),
                "status chain changed original owner or contains a failed/unknown observation")
        if observed["state"] == "succeeded":
            observed_terminals.append(terminal(observed, job["id"]))
    first_value = rpc_result(value["terminal_before"], "process_status", reference)
    first = terminal(first_value, job["id"])
    for original in observed_terminals:
        same(original, first, "original intermediate successful terminal")
    sizes = {name: first["log_bytes"][name]["stored"] for name in ("stdout", "stderr")}
    chunks = {"stdout": [], "stderr": []}
    offsets = {"stdout": 0, "stderr": 0}
    pages = value["pages"]
    require(type(pages) is list and 1 <= len(pages) <= MAX_PAGES, "complete bounded original byte cursor chain required")
    for index, record in enumerate(pages):
        args = {**reference, "stdout_offset": offsets["stdout"], "stderr_offset": offsets["stderr"], "limit": PAGE_BYTES}
        row = rpc_result(record, "process_read", args)
        require(row.get("job_id") == job["id"] and row.get("audit_recorded") is True,
                "original byte page changed owner or lost its audit")
        for name in chunks:
            raw = page(row.get(name), name, offsets[name], sizes[name])
            chunks[name].append(raw)
            offsets[name] += len(raw)
        require(index == len(pages) - 1 or offsets != sizes, "extra page after complete original logs")
    require(offsets == sizes, "original logs remain incomplete")
    last_value = rpc_result(value["terminal_after"], "process_status", reference)
    same(terminal(last_value, job["id"]), first, "original terminal after complete readback")
    stdout, stderr = b"".join(chunks["stdout"]), b"".join(chunks["stderr"])
    require(sha(stdout) == value["stdout_sha256"] and sha(stderr) == value["stderr_sha256"]
            and not stderr, "original complete source output digest or stderr differs")
    result = report(decode(stdout), binding)
    return {"report": result, "owner": {**reference, "request_digest": value["request_digest"],
            "idempotency_key": expected["idempotency_key"], "launch_nonce": first["launch_nonce"],
            "stdout_sha256": sha(stdout), "stdout_bytes": len(stdout), "stderr_sha256": sha(stderr),
            "stderr_bytes": len(stderr), "complete_original_terminal": True}}


def ordered_sessions(sessions, owners, transcript_sha256):
    """Check controller-local sequencing, without comparing clocks across hosts."""
    require(type(owners) is dict and set(owners) == {"before", "after"}
            and owners["before"]["job_id"] != owners["after"]["job_id"]
            and owners["before"]["request_digest"] != owners["after"]["request_digest"],
            "before/after require distinct explicitly phased original source jobs")
    require(type(sessions) is list and len(sessions) == 3 and exact_hash(transcript_sha256),
            "original ordered controller sessions required")
    previous = 0
    for row, phase in zip(sessions, ("source_before", "discovery", "source_after")):
        fields = {"phase", "started_monotonic_ns", "completed_monotonic_ns",
                  "stdio_transcript_sha256" if phase == "discovery" else "job_id"}
        require(type(row) is dict and set(row) == fields and row["phase"] == phase
                and type(row["started_monotonic_ns"]) is int and type(row["completed_monotonic_ns"]) is int
                and 0 <= previous < row["started_monotonic_ns"] <= row["completed_monotonic_ns"],
                "controller source/discovery observation order differs")
        previous = row["completed_monotonic_ns"]
        if phase == "discovery":
            same(row["stdio_transcript_sha256"], transcript_sha256, "original ordered discovery transcript")
        else:
            same(row["job_id"], owners["before" if phase == "source_before" else "after"]["job_id"],
                 "ordered original source owner")
