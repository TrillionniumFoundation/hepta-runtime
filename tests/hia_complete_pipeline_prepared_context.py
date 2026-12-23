#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Continue a completed source-producer qualification from its original bytes.

Only shared immutable producer inputs can satisfy later readback. A reviewed
Core, its context, proof, object and three owners are always produced by the
new ordinary MCP session. This reader never launches or repairs an old owner.
"""
from __future__ import annotations

from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat


SCHEMA = "hepta.runtime.complete-pipeline-prepared-context.v1"
NAME = "prepared-context.json"
MAX_FILE = 32 << 20
MAX_TOTAL = 64 << 20
MAX_FILES = 128
MAX_DIRECTORIES = 32
TOOLS = ("hia_candidate", "hia_verify", "hia_emit")
CURRENT_FIELDS = frozenset({"sources", "runtime_binary_sha256", "python_source_imports",
                            "cold_source_binding", "python", "environment_profile"})
CHECKS = frozenset({"actual_matching_cold_pipeline_and_worker_installation",
    "actual_tools_list_and_registered_family",
    "actual_MCP_candidate_Core_proof_native_object_and_complete_originals",
    "complete_original_worker_reports_and_confirmed_terminals",
    "same_key_and_restart_keep_original_jobs_results_and_terminals",
    "fixed_sources_and_original_inputs_preserved"})
# These names contain neither a context nor a candidate or execution result.
CACHE_LABELS = frozenset({"backend", "catalog", "examples", "original-cold-report.json",
    "original-hia-workspace-compile", "original-operator-build.json",
    "original-source-binding.json", "original-source-manifest.json"})
READBACK_LABELS = frozenset({"manifest", "backend", "catalog", "examples", "context",
    "canonical-core", "original-core", "candidate-diagnostic", "candidate-binding",
    "original-cold-report.json", "original-hia-workspace-compile", "original-operator-build.json",
    "original-source-binding.json", "original-source-context.json", "original-source-manifest.json",
    "original-workspace.json", "core-verification", "core-evidence", "build-receipt",
    "raw-inventory", "output-core.o", "output-workspace.receipt.json", "native-object"})


def require(value, message):
    if not value:
        raise RuntimeError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(raw):
    return sha256(raw).hexdigest()


def relative_original_path(name):
    return (type(name) is str and re.fullmatch("[A-Za-z0-9_./-]+", name) is not None
            and not PurePosixPath(name).is_absolute()
            and all(part not in {"", ".", ".."} for part in name.split("/")))


def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_nlink,
            value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def read_original(path, *, limit=MAX_FILE):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "prepared original must be a canonical nonsymlink path")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
            and before.st_nlink == 1 and not before.st_mode & 0o022
            and 0 <= before.st_size <= limit, "prepared original is not an owned bounded regular file")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(before), "prepared original changed before read")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        require(len(raw) == before.st_size and stamp(os.fstat(descriptor)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), "prepared original changed during read")
    finally:
        os.close(descriptor)
    return raw


def create(path, raw):
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    require(read_original(path) == raw, "new retained original differs after publication")


def validate_terminal(status, job, launch_nonce):
    require(status.get("job_id") == job and status.get("state") == "succeeded"
            and type(launch_nonce) is str and re.fullmatch("[0-9a-f]{32}", launch_nonce)
            and status.get("launch_nonce") == launch_nonce
            and type(status.get("terminal_publication_protocol")) is int
            and status["terminal_publication_protocol"] == 1
            and type(status.get("exit_code")) is int and status["exit_code"] == 0
            and all(status.get(key) is True for key in
                ("terminal_publication_confirmed", "output_complete", "output_durable"))
            and all(status.get(key) is False for key in ("automatic_retry", "cancelled", "timed_out"))
            and all(type(status.get(key)) is dict and set(status[key]) == {"stdout", "stderr"}
                    for key in ("log_synced", "log_truncated", "log_errors"))
            and all(status.get("log_synced", {}).get(key) is True for key in ("stdout", "stderr"))
            and all(status.get("log_truncated", {}).get(key) is False for key in ("stdout", "stderr"))
            and all(status.get("log_errors", {}).get(key) is None for key in ("stdout", "stderr")),
            "prepared worker lacks its original complete durable successful terminal")


def validate_worker(api, original, config, pins, owner, request_raw, process_raw, report_raw):
    """Check actual stdin, process request and stdout against one original call."""
    request, process, worker = map(api.decode_json, (request_raw, process_raw, report_raw))
    profile = config["hia_worker"]
    require(set(request) == {"schema", "tool", "arguments", "profile_sha256", "catalog_sha256",
                             "request_sha256"}
            and request_raw == encoded(request) + b"\n"
            and request["schema"] == "hia-agent-worker-request-v1"
            and request["tool"] == original["tool"] and request["arguments"] == original["arguments"]
            and request["profile_sha256"] == digest(encoded(profile))
            and request["catalog_sha256"] == pins["catalog_sha256"]
            and request["request_sha256"] == digest(encoded({key: value for key, value in request.items()
                                                            if key != "request_sha256"})),
            "prepared worker stdin changed its original MCP request or profile")
    require(worker.get("schema") == "hia-agent-worker-report-v1" and worker.get("complete") is True
            and report_raw == encoded(worker) + b"\n"
            and all(worker.get(key) == request[key] for key in
                    ("tool", "request_sha256", "profile_sha256", "catalog_sha256"))
            and worker.get("response") == original["response"]
            and original["response"].get("status") == "completed"
            and all(worker.get(key) == value for key, value in pins.items()),
            "prepared worker stdout changed its original result or installation")
    owner_key = "hia-agent-" + digest(encoded({"tool": original["tool"],
                                              "key": original["arguments"]["request_key"]}))
    job = owner.get("id")
    require(type(job) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job)
            and owner.get("host") == "loopback" and owner.get("execution_mode") == "operator"
            and owner.get("idempotency_key") == owner_key and owner.get("launch_state") == "launched",
            "prepared result is not bound to its original ordinary MCP owner")
    remote = str(Path(config["hosts"]["loopback"]["remote_state_dir"]) / "jobs" / job)
    require(owner.get("remote_job_dir") == process.get("job_dir") == remote
            and process.get("job_id") == job and process.get("unit") == owner.get("unit")
            and process.get("stdin_path") == remote + "/stdin.bin" and "stdin" not in process
            and process.get("execution_mode") == "operator" and process.get("platform") == "linux",
            "prepared stdin or process request belongs to another owner")
    require(type(process.get("launch_nonce")) is str
            and re.fullmatch("[0-9a-f]{32}", process["launch_nonce"])
            and type(process.get("terminal_publication_protocol")) is int
            and process["terminal_publication_protocol"] == 1,
            "prepared process lacks its original nonce and publication protocol")
    args = process.get("args")
    prefix = ["-I", "-B", str(Path(profile["working_directory"]) /
                               "tools/run_hia_complete_pipeline_source_worker.py")]
    require(type(args) is list and args[:3] == prefix and args[-1:] == ["--request-json-stdin"]
            and (len(args) - 4) % 2 == 0, "prepared owner changed the source worker entry")
    flags = dict(zip(args[3:-1:2], args[4:-1:2]))
    expected_flags = {"--state-root": profile["state_root"],
        "--expected-worker-sha256": pins["worker_sha256"],
        "--expected-backend-sha256": pins["backend_sha256"],
        "--expected-catalog-sha256": pins["catalog_sha256"],
        "--artifact-root": profile["artifact_roots"][0]}
    expected_flags.update({"--" + name.replace("_", "-"): profile[name] for name in api.FIELDS})
    require(len(flags) == (len(args) - 4) // 2 and flags == expected_flags
            and len(profile["artifact_roots"]) == 1, "prepared owner changed the six source selections")
    environment = {"LC_ALL": "C.UTF-8",
        "HIA_TRANSPORT_ARGUMENTS_SHA256": digest(encoded(original["arguments"]))}
    require(process.get("executable") == owner.get("executable") == profile["python_executable"]
            and process.get("cwd") == owner.get("cwd") == profile["working_directory"]
            and args == owner.get("args") and process.get("env") == environment
            and owner.get("env_keys") == sorted(environment)
            and process.get("timeout_seconds") == profile.get("timeout_seconds") == api.WORKER_WALL_SECONDS
            and process.get("memory_max_bytes") == profile.get("memory_max_bytes") == 1073741824
            and process.get("cpu_quota_percent") == 100 and process.get("nice") == 0,
            "prepared owner changed the actual command, transport binding or original limits")
    binding = {key: process[key] for key in ("args", "cpu_quota_percent", "cwd", "env", "executable",
                                           "memory_max_bytes", "nice", "timeout_seconds")}
    binding.update(host="loopback", stdin=request_raw.decode("utf-8"))
    require(process.get("request_digest") == owner.get("request_digest") == digest(encoded(binding)),
            "prepared process digest differs from the original request bytes")
    return worker


def retain_worker(api, config, original, pins, captured, output):
    """Keep raw owner/request bytes alongside the existing actual stream capture."""
    tool, owner = original["tool"], captured["owner"]
    directory = output / ("worker-" + tool)
    owner_path = Path(config["state_dir"]) / "jobs" / (owner["id"] + ".json")
    owner_raw = read_original(owner_path)
    require(api.decode_json(owner_raw) == owner, "original durable owner changed during retention")
    remote = Path(config["hosts"]["loopback"]["remote_state_dir"]) / "jobs" / owner["id"]
    request_raw = read_original(remote / "stdin.bin", limit=512 << 10)
    process_raw = read_original(remote / "request.json")
    report_raw = read_original(directory / captured["capture"]["streams"]["stdout"]["path"],
                               limit=512 << 10)
    require(validate_worker(api, original, config, pins, owner, request_raw, process_raw, report_raw)
            == captured["worker"], "retained worker differs from its original capture")
    validate_terminal(captured["status"], owner["id"], api.decode_json(process_raw)["launch_nonce"])
    for name, raw in (("owner-record.json", owner_raw), ("request.stdin.bin", request_raw),
                      ("process-request.json", process_raw),
                      ("terminal-observation.json", encoded(captured["status"]) + b"\n")):
        create(directory / name, raw)
    require(read_original(owner_path) == owner_raw
            and read_original(remote / "stdin.bin") == request_raw
            and read_original(remote / "request.json") == process_raw,
            "actual original owner or stdin changed while being retained")


def _module_document(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate field in original worker metadata")
            result[key] = value
        return result
    def constant(value):
        raise RuntimeError("nonfinite field in original worker metadata")
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)
    require(type(value) is dict, "original worker metadata must be an object")
    return value


def _module_worker_argv(profile):
    """Bind the module entry's explicit selections; grant no profile authority."""
    base = {"host", "python_executable", "working_directory", "state_root", "artifact_roots",
            "worker_sha256", "backend_sha256", "catalog_sha256", "timeout_seconds", "memory_max_bytes"}
    require(type(profile) is dict and base <= set(profile) and profile["host"] == "loopback"
            and type(profile["artifact_roots"]) is list and bool(profile["artifact_roots"]),
            "original module profile is incomplete")
    args = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker"]
    for key, flag in (("state_root", "state-root"), ("worker_sha256", "expected-worker-sha256"),
                      ("backend_sha256", "expected-backend-sha256"),
                      ("catalog_sha256", "expected-catalog-sha256")):
        args.extend(["--" + flag, profile[key]])
    for root in profile["artifact_roots"]:
        require(type(root) is str and Path(root).is_absolute(), "original artifact root is not absolute")
        args.extend(["--artifact-root", root])
    fields = set(base)
    def group(names, flags=None):
        fields.update(names)
        present = [name in profile for name in names]
        require(not any(present) or all(present), "original module selection is incomplete")
        if all(present):
            for name, flag in zip(names, flags or [name.replace("_", "-") for name in names]):
                value = profile[name]
                require(type(value) is str and bool(value), "original module selection is not a string")
                if name.endswith("sha256"):
                    require(re.fullmatch("[0-9a-f]{64}", value), "original selection digest differs")
                if name.endswith("manifest"):
                    require(Path(value).is_absolute(), "original selection path is not absolute")
                args.extend(["--" + flag, value])
    group(("native_helpers_manifest", "native_helpers_sha256"),
          ("native-helpers-manifest", "expected-native-helpers-sha256"))
    group(("selfhost_compiler_manifest", "selfhost_compiler_sha256"))
    for name in ("selfhost_module_profile", "selfhost_delivery_profile", "selfhost_execution_profile",
                 "scalar_call_execution_profile", "hosted_scalar_object_profile",
                 "hosted_scalar_object_proof_profile"):
        group((name,))
    group(("hosted_scalar_object_owner_profile", "hosted_scalar_object_lowering_manifest",
           "hosted_scalar_object_lowering_manifest_sha256", "hosted_scalar_object_container_manifest",
           "hosted_scalar_object_container_manifest_sha256"))
    for name in ("core_admission", "json_decode", "json_canonical", "packet"):
        prefix = "hosted_scalar_object_" + name + "_manifest"
        group((prefix, prefix + "_sha256"))
    group(("typed_scalar_workspace_profile",))
    for name in ("graph", "object", "linker"):
        prefix = "typed_scalar_workspace_" + name + "_manifest"
        group((prefix, prefix + "_sha256"))
    require(set(profile) <= fields, "original module profile has an unbound field or another entry")
    require(all(type(profile[name]) is str and Path(profile[name]).is_absolute()
                for name in ("python_executable", "working_directory", "state_root"))
            and all(type(profile[name]) is str and re.fullmatch("[0-9a-f]{64}", profile[name])
                    for name in ("worker_sha256", "backend_sha256", "catalog_sha256")),
            "original module profile paths or installation digests differ")
    return args + ["--request-json-stdin"]


def _validate_original_process(config, owner, process, request_raw, arguments):
    """Bind existing metadata to one exact process request; never issue one."""
    host = config["hosts"]["loopback"]
    fields = {"host", "executable", "args", "cwd", "env", "stdin", "timeout_seconds",
              "memory_max_bytes", "cpu_quota_percent", "nice", "idempotency_key"}
    require(type(arguments) is dict and set(arguments) == fields and arguments["host"] == "loopback"
            and type(arguments["stdin"]) is str and arguments["stdin"].encode("utf-8") == request_raw,
            "original process arguments omit or change the actual stdin")
    owner_fields = {"execution_mode", "system_jobctl", "id", "host", "ssh_target", "unit",
        "remote_job_dir", "executable", "args", "cwd", "env_keys", "created_unix_ms",
        "idempotency_key", "request_fingerprint", "request_digest", "launch_state", "launch_error"}
    require(set(owner) == owner_fields and owner["host"] == "loopback"
            and owner["execution_mode"] == host.get("execution_mode") == "operator"
            and host.get("platform") == "linux" and owner["system_jobctl"] is False
            and owner["ssh_target"] == host.get("ssh_target")
            and type(owner["ssh_target"]) is str and bool(owner["ssh_target"])
            and owner["idempotency_key"] == arguments["idempotency_key"]
            and owner["launch_state"] == "launched" and owner["launch_error"] is None
            and type(owner["created_unix_ms"]) is int and owner["created_unix_ms"] >= 0
            and type(owner["request_fingerprint"]) is int and 0 <= owner["request_fingerprint"] < 1 << 64,
            "original module owner metadata differs from its exact request and configured host")
    process_fields = {"job_id", "job_dir", "request_digest", "unit", "request_fingerprint",
        "platform", "execution_mode", "executable", "args", "cwd", "allowed_cwd_prefixes", "env",
        "timeout_seconds", "nice", "cpu_quota_percent", "memory_max_bytes", "allow_job_network",
        "allow_detached_fallback", "default_cwd", "launch_nonce", "terminal_publication_protocol", "stdin_path"}
    job = owner["id"]
    require(type(job) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job),
            "original module owner id is not a bounded basename")
    remote = str(Path(host["remote_state_dir"]) / "jobs" / job)
    require(set(process) == process_fields and owner["remote_job_dir"] == process["job_dir"] == remote
            and process["job_id"] == job and process["unit"] == owner["unit"]
            and type(process["unit"]) is str and bool(process["unit"])
            and process["stdin_path"] == remote + "/stdin.bin"
            and process["execution_mode"] == "operator" and process["platform"] == "linux"
            and process["allowed_cwd_prefixes"] == host.get("allowed_cwd_prefixes", [])
            and process["allow_job_network"] is host.get("allow_job_network") is True
            and process["allow_detached_fallback"] is host.get("allow_detached_fallback") is False
            and type(process["default_cwd"]) is str and Path(process["default_cwd"]).is_absolute()
            and type(process["launch_nonce"]) is str and re.fullmatch("[0-9a-f]{32}", process["launch_nonce"])
            and type(process["terminal_publication_protocol"]) is int
            and process["terminal_publication_protocol"] == 1,
            "original module process paths, host limits or publication identity differ")
    require(process["executable"] == owner["executable"] == arguments["executable"]
            and process["cwd"] == owner["cwd"] == arguments["cwd"]
            and process["args"] == owner["args"] == arguments["args"]
            and process["env"] == arguments["env"] and owner["env_keys"] == sorted(arguments["env"])
            and all(type(process[name]) is type(arguments[name]) is int
                    and process[name] == arguments[name] == expected for name, expected in (
                        ("timeout_seconds", 120), ("memory_max_bytes", 1073741824),
                        ("cpu_quota_percent", 100), ("nice", 0))),
            "original module process changed its selected argv, environment or original resource limits")
    bound = {key: value for key, value in arguments.items() if key != "idempotency_key"}
    require(process["request_digest"] == owner["request_digest"]
            == process["request_fingerprint"] == digest(encoded(bound)),
            "original module process digest differs from its actual stdin and command")


def _validate_worker_report(config, original, pins, owner, request_raw, process_raw, report_raw, tools):
    request, process, worker = map(_module_document, (request_raw, process_raw, report_raw))
    profile = config["hia_worker"]
    require(type(original) is dict and original.get("tool") in tools
            and type(original.get("arguments")) is dict and type(original.get("response")) is dict
            and original["response"].get("status") in {"completed", "rejected"},
            "original selected module call is incomplete")
    require(set(request) == {"schema", "tool", "arguments", "profile_sha256", "catalog_sha256",
                             "request_sha256"}
            and request_raw == encoded(request) + b"\n"
            and request["schema"] == "hia-agent-worker-request-v1"
            and request["tool"] == original["tool"] and request["arguments"] == original["arguments"]
            and request["profile_sha256"] == digest(encoded(profile))
            and request["catalog_sha256"] == pins["catalog_sha256"]
            and request["request_sha256"] == digest(encoded({key: value for key, value in request.items()
                                                             if key != "request_sha256"})),
            "original module stdin changed its actual MCP request or profile")
    if original["tool"] == "hia_describe":
        require("request_key" not in original["arguments"], "original discovery must remain unkeyed")
        identity = {"tool": original["tool"], "readonly_request_sha256": request["request_sha256"]}
    else:
        key = original["arguments"].get("request_key")
        require(type(key) is str and bool(key), "original mutation must retain its actual request key")
        identity = {"tool": original["tool"], "key": key}
    require(worker.get("schema") == "hia-agent-worker-report-v1" and worker.get("complete") is True
            and report_raw == encoded(worker) + b"\n"
            and all(worker.get(key) == request[key] for key in
                    ("tool", "request_sha256", "profile_sha256", "catalog_sha256"))
            and worker.get("response") == original["response"]
            and all(worker.get(key) == value == profile.get(key) for key, value in pins.items()),
            "original module stdout changed its result or selected installation")
    arguments = {"host": "loopback", "executable": profile["python_executable"],
        "args": _module_worker_argv(profile), "cwd": profile["working_directory"],
        "env": {"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256": digest(encoded(original["arguments"]))},
        "stdin": request_raw.decode("utf-8"), "timeout_seconds": profile["timeout_seconds"],
        "memory_max_bytes": profile["memory_max_bytes"], "cpu_quota_percent": 100, "nice": 0,
        "idempotency_key": "hia-agent-" + digest(encoded(identity))}
    _validate_original_process(config, owner, process, request_raw, arguments)
    return worker, process


def _validate_module_worker(config, original, pins, owner, request_raw, process_raw, report_raw):
    return _validate_worker_report(config, original, pins, owner, request_raw, process_raw, report_raw,
        {"hia_describe", "hia_candidate", "hia_verify", "hia_emit", "hia_slot_status"})


def retain_module_worker(config, original, pins, captured, directory, *, terminal_after_restart=None):
    """Copy checked original bytes, without starting, polling or repairing any job."""
    directory = Path(directory)
    require(directory.is_absolute() and directory.resolve(strict=True) == directory
            and directory.is_dir(), "original module capture directory must be canonical")
    metadata = directory.lstat()
    require(metadata.st_uid == os.geteuid() and not metadata.st_mode & 0o022,
            "original module capture directory custody differs")
    owner = captured["owner"]
    job = owner.get("id")
    require(type(job) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job),
            "original module owner id is not a bounded basename")
    owner_path = Path(config["state_dir"]) / "jobs" / (job + ".json")
    remote = Path(config["hosts"]["loopback"]["remote_state_dir"]) / "jobs" / job
    originals = {"owner-record.json": (owner_path, read_original(owner_path)),
        "request.stdin.bin": (remote / "stdin.bin", read_original(remote / "stdin.bin", limit=512 << 10)),
        "process-request.json": (remote / "request.json", read_original(remote / "request.json", limit=512 << 10))}
    require(_module_document(originals["owner-record.json"][1]) == owner,
            "actual durable module owner differs from its checked original")
    capture = captured["capture"]
    require(capture.get("job_id") == job and capture.get("status") == "COMPLETE"
            and type(capture.get("streams")) is dict and set(capture["streams"]) == {"stdout", "stderr"},
            "original module capture is incomplete or belongs to another owner")
    streams = {}
    for name, row in capture["streams"].items():
        require(type(row) is dict and type(row.get("path")) is str
                and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", row["path"]),
                "original module stream path is not a bounded basename")
        path = directory / row["path"]
        raw = read_original(path, limit=512 << 10)
        require(type(row.get("retained_bytes")) is int and row["retained_bytes"] == len(raw)
                and row.get("sha256") == digest(raw), "original module stream bytes differ")
        streams[name] = (path, raw)
    require(streams["stderr"][1] == b"", "successful original module worker has unexpected stderr")
    worker, process = _validate_module_worker(config, original, pins, owner,
        originals["request.stdin.bin"][1], originals["process-request.json"][1], streams["stdout"][1])
    require(worker == captured["worker"], "original module report differs from its checked capture")
    def terminal(value):
        validate_terminal(value, job, process["launch_nonce"])
        require(type(value.get("log_bytes")) is dict
                and all(type(value["log_bytes"].get(name)) is dict
                        and all(type(value["log_bytes"][name].get(key)) is int
                                for key in ("seen", "stored")) for name in streams)
                and value["log_bytes"] == {name: {"seen": len(raw), "stored": len(raw)}
                    for name, (_, raw) in streams.items()}, "original module terminal log sizes differ")
    terminal(captured["status"])
    retained = {name: raw for name, (_, raw) in originals.items()}
    retained["terminal-observation.json"] = encoded(captured["status"]) + b"\n"
    if terminal_after_restart is None:
        for name, raw in retained.items():
            create(directory / name, raw)
    else:
        require(all(read_original(directory / name) == raw for name, raw in retained.items()),
                "original retained module files changed before actual restart observation")
        terminal(terminal_after_restart)
        create(directory / "terminal-after-restart.json", encoded(terminal_after_restart) + b"\n")
    require(all(read_original(path) == raw for path, raw in (*originals.values(), *streams.values())),
            "actual original module files changed during retention")


INSTALLED_OWNER_SCHEMA = "hepta.runtime.installed-original-owner-custody.v1"
INSTALLED_OWNER_BYTE_BUDGET = 64 << 20
INSTALLED_OWNER_FILES = (
    ("owner-record.json", "controller", None, 32 << 10),
    ("process-request.json", "remote", "request.json", 512 << 10),
    ("request.stdin.bin", "remote", "stdin.bin", 512 << 10),
    ("started.json", "remote", "started.json", 16 << 10),
    ("owner-intent.json", "remote", "owner-intent.json", 16 << 10),
    ("child.json", "remote", "child.json", 4096),
    ("launch.json", "remote", "launch.json", 4096),
    ("exit.json", "remote", "exit.json", 1 << 20),
    ("exit.witness.json", "remote", "exit.witness.json", 4096),
)


def _installed_charge(budget, count):
    require(type(budget) is dict and set(budget) == {"remaining_bytes"}
            and type(budget["remaining_bytes"]) is int
            and 0 <= budget["remaining_bytes"] <= INSTALLED_OWNER_BYTE_BUDGET
            and type(count) is int and 0 <= count <= budget["remaining_bytes"],
            "installed original custody exhausted its shared byte budget")
    budget["remaining_bytes"] -= count


def _installed_directory(stack, path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "installed custody directory is not canonical")
    before = path.lstat()
    require(stat.S_ISDIR(before.st_mode) and before.st_uid == os.geteuid()
            and stat.S_IMODE(before.st_mode) == 0o700,
            "installed custody directory is not private and owned")
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    stack.callback(os.close, descriptor)
    binding = {"path": path, "fd": descriptor, "identity": stamp(before)[:5]}
    _installed_directory_check(binding)
    return binding


def _installed_directory_check(binding):
    path, descriptor = binding["path"], binding["fd"]
    require(path.resolve(strict=True) == path
            and stamp(path.lstat())[:5] == binding["identity"]
            and stamp(os.fstat(descriptor))[:5] == binding["identity"],
            "installed original custody directory changed")


def _installed_read_fd(binding, name, descriptor, original, budget):
    _installed_directory_check(binding)
    _installed_charge(budget, 0)
    require(original[5] + 1 <= budget["remaining_bytes"],
            "installed original read exceeds the shared byte budget")
    require(stamp(os.fstat(descriptor)) == original
            and stamp(os.stat(name, dir_fd=binding["fd"], follow_symlinks=False)) == original,
            "installed original leaf changed before read")
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks, size = [], 0
    while size <= original[5]:
        raw = os.read(descriptor, min(65536, original[5] + 1 - size))
        if not raw:
            break
        _installed_charge(budget, len(raw))
        chunks.append(raw)
        size += len(raw)
    require(size == original[5] and stamp(os.fstat(descriptor)) == original
            and stamp(os.stat(name, dir_fd=binding["fd"], follow_symlinks=False)) == original,
            "installed original leaf changed during read")
    _installed_directory_check(binding)
    return b"".join(chunks)


def _installed_leaf(stack, binding, name, limit, budget):
    require(type(name) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", name),
            "installed original leaf is not a fixed basename")
    _installed_directory_check(binding)
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                         dir_fd=binding["fd"])
    stack.callback(os.close, descriptor)
    before = os.fstat(descriptor)
    require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
            and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600
            and 0 <= before.st_size <= limit,
            "installed original leaf is not an owned bounded private regular file")
    identity = stamp(before)
    raw = _installed_read_fd(binding, name, descriptor, identity, budget)
    return {"directory": binding, "name": name, "fd": descriptor, "identity": identity, "raw": raw}


def _installed_copy(stack, directory, name, raw, budget):
    _installed_directory_check(directory)
    _installed_charge(budget, len(raw))
    descriptor = os.open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=directory["fd"])
    stack.callback(os.close, descriptor)
    before = os.fstat(descriptor)
    require(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
            and before.st_uid == os.geteuid() and before.st_nlink == 1 and before.st_size == 0,
            "new installed original copy lacks exclusive private custody")
    offset = 0
    while offset < len(raw):
        count = os.write(descriptor, raw[offset:offset + 65536])
        require(count > 0, "new installed original copy made no progress")
        offset += count
    os.fsync(descriptor)
    identity = stamp(os.fstat(descriptor))
    require(identity[:5] == stamp(before)[:5]
            and _installed_read_fd(directory, name, descriptor, identity, budget) == raw,
            "new installed original copy differs after fsync and readback")
    return ({"path": name, "bytes": len(raw), "sha256": digest(raw)},
            {"directory": directory, "name": name, "fd": descriptor, "identity": identity, "raw": raw})


def _installed_normal_arguments(config, original, profile):
    arguments = _module_document(encoded(original["arguments"]))
    source = arguments.get("source")
    if original["tool"] == "hia_artifact" and type(source) is dict and source.get("kind") == "path":
        location = source.get("path")
        require(type(location) is str, "installed original artifact path is not a string")
        if location.startswith("ssh://loopback/"):
            location = location[len("ssh://loopback"):]
        path = Path(location)
        require(path.is_absolute() and str(path) == location and ".." not in path.parts
                and all(character not in location for character in ("%", "?", "#", "\x00"))
                and any(path.is_relative_to(Path(root)) for root in profile["artifact_roots"])
                and any(path.is_relative_to(Path(root)) for root in
                        config["hosts"]["loopback"]["allowed_read_path_prefixes"])
                and not any(path.is_relative_to(Path(root)) for root in
                            config["hosts"]["loopback"].get("protected_path_prefixes", [])),
                "installed original artifact path escaped its fixed loopback policy")
        source["path"] = location
    return arguments


def _installed_request(config, original, observation, owner, process, request_raw, directory):
    require(type(original) is dict and set(original) == {
                "tool", "arguments", "response", "profile", "profile_sha256"}
            and type(original["arguments"]) is dict and type(original["response"]) is dict,
            "installed original call is incomplete or contains an unknown field")
    profile = original["profile"]
    fields = {"host", "python_executable", "working_directory", "state_root", "artifact_roots",
        "worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_manifest",
        "native_helpers_sha256", "timeout_seconds", "memory_max_bytes"}
    private = directory.parent.with_name(directory.parent.name + ".private")
    require(type(profile) is dict and set(profile) == fields
            and profile["python_executable"] == str(private / "installed-worker")
            and profile["working_directory"] == str(private / "empty-cwd")
            and profile["state_root"] == str(private / "worker-state")
            and profile["artifact_roots"] == [str(directory.parent / "inputs")]
            and config["state_dir"] == str(private / "controller-state")
            and config["hosts"]["loopback"]["remote_state_dir"] == str(private / "owner-state")
            and type(observation.get("returncode")) is int and observation["returncode"] in {0, 2}
            and type(observation.get("pid")) is int and 1 < observation["pid"] <= 2147483647,
            "installed original profile or entry escaped the selected qualification")
    argv = [profile["python_executable"], *_module_worker_argv(profile)]
    require(observation.get("argv") == argv and observation.get("cwd") == profile["working_directory"],
            "installed original process changed the actual entry argv or cwd")
    request = _module_document(request_raw)
    require(set(request) == {"schema", "tool", "arguments", "profile_sha256", "catalog_sha256", "request_sha256"}
            and request_raw == encoded(request) + b"\n"
            and request["schema"] == "hia-agent-worker-request-v1"
            and request["tool"] == original["tool"]
            and encoded(request["arguments"]) == encoded(_installed_normal_arguments(config, original, profile))
            and request["profile_sha256"] == original["profile_sha256"] == digest(encoded(profile))
            and request["catalog_sha256"] == profile["catalog_sha256"]
            and request["request_sha256"] == digest(encoded({key: value for key, value in request.items()
                                                             if key != "request_sha256"})),
            "installed original stdin changed its exact request, transport arguments or profile")
    arguments_sha256 = digest(encoded(original["arguments"]))
    require(observation.get("transport_arguments_sha256") == arguments_sha256,
            "installed entry changed the original transport argument digest")
    key = request["arguments"].get("request_key")
    require(key is None or type(key) is str and bool(key), "installed original request key differs")
    identity = {"tool": request["tool"], "key": key} if key is not None else {
        "tool": request["tool"], "readonly_request_sha256": request["request_sha256"]}
    arguments = {"host": "loopback", "executable": argv[0], "args": argv[1:],
        "cwd": profile["working_directory"], "stdin": request_raw.decode("utf-8"),
        "env": {"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256": arguments_sha256},
        "timeout_seconds": profile["timeout_seconds"], "memory_max_bytes": profile["memory_max_bytes"],
        "cpu_quota_percent": 100, "nice": 0,
        "idempotency_key": "hia-agent-" + digest(encoded(identity))}
    _validate_original_process(config, owner, process, request_raw, arguments)
    require(owner["request_fingerprint"] == int(owner["request_digest"][:16], 16)
            and encoded(process["env"]) == encoded(arguments["env"]),
            "installed original process environment or legacy fingerprint differs")
    return request


def _installed_publication(original, observation, owner, process, request, raw, streams, terminal):
    started, child, launch, exit_data, witness = map(_module_document,
        (raw[name] for name in ("started.json", "child.json", "launch.json", "exit.json", "exit.witness.json")))
    nonce, job, code = process["launch_nonce"], owner["id"], observation["returncode"]
    identity_pattern = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}:[0-9]+"
    def identity(value):
        return (type(value) is dict and set(value) == {"kind", "value"}
            and value["kind"] == "proc_start_ticks" and type(value["value"]) is str
            and re.fullmatch(identity_pattern, value["value"]) is not None)
    require(raw["started.json"] == raw["owner-intent.json"]
            and set(started) == {"at_unix_ms", "job_id", "launch_nonce", "supervisor_pid",
                                  "supervisor_uid", "supervisor_identity", "invocation_id"}
            and started["job_id"] == job and started["launch_nonce"] == nonce
            and type(started["at_unix_ms"]) is int and started["at_unix_ms"] >= 0
            and type(started["supervisor_pid"]) is int and 1 < started["supervisor_pid"] <= 2147483647
            and type(started["supervisor_uid"]) is int and started["supervisor_uid"] == os.geteuid()
            and identity(started["supervisor_identity"])
            and type(started["invocation_id"]) is str and re.fullmatch("[0-9a-f]{32}", started["invocation_id"]),
            "installed original supervisor intent and actual start binding differ")
    require(set(child) == {"pid", "identity"} and type(child["pid"]) is int
            and child["pid"] == observation["pid"] and child["pid"] != started["supervisor_pid"]
            and identity(child["identity"])
            and child["identity"]["value"].split(":")[0] == started["supervisor_identity"]["value"].split(":")[0]
            and encoded(launch) == encoded({"backend": "systemd", "unit": owner["unit"], "launcher_pid": None}),
            "installed original child PID, boot identity or original systemd launch differs")
    exit_fields = {"at_unix_ms", "exit_code", "cancelled", "timed_out", "log_truncated", "log_errors",
        "log_bytes", "output_complete", "output_durable", "log_synced", "terminal_publication_protocol",
        "job_id", "launch_nonce"}
    require(set(exit_data) == exit_fields and exit_data["job_id"] == job and exit_data["launch_nonce"] == nonce
            and type(exit_data["terminal_publication_protocol"]) is int and exit_data["terminal_publication_protocol"] == 1
            and type(exit_data["exit_code"]) is int and exit_data["exit_code"] == code
            and type(exit_data["at_unix_ms"]) is int and exit_data["at_unix_ms"] >= started["at_unix_ms"]
            and exit_data["output_complete"] is exit_data["output_durable"] is True
            and exit_data["cancelled"] is exit_data["timed_out"] is False
            and encoded(exit_data["log_synced"]) == encoded({"stdout": True, "stderr": True})
            and encoded(exit_data["log_truncated"]) == encoded({"stdout": False, "stderr": False})
            and encoded(exit_data["log_errors"]) == encoded({"stdout": None, "stderr": None})
            and encoded(exit_data["log_bytes"]) == encoded({name: {"seen": len(value), "stored": len(value)}
                                                           for name, value in streams.items()}),
            "installed original exit lacks its exact entry result and complete durable streams")
    require(encoded(witness) == encoded({"terminal_publication_protocol": 1, "job_id": job,
                "launch_nonce": nonce, "exit_sha256": digest(raw["exit.json"])}),
            "installed original exit witness does not bind the original exit bytes")
    expected = {**exit_data, "state": "succeeded" if code == 0 else "failed",
        "terminal_publication_confirmed": True, "automatic_retry": False, "audit_recorded": True}
    require(encoded(terminal) == encoded(expected),
            "installed observed terminal differs from original exit and publication witness")
    if code == 0:
        worker = _module_document(streams["stdout"])
        require(streams["stderr"] == b"" and streams["stdout"] == encoded(worker) + b"\n"
                and worker.get("schema") == "hia-agent-worker-report-v1" and worker.get("complete") is True
                and all(worker.get(name) == request[name] for name in
                        ("tool", "request_sha256", "profile_sha256", "catalog_sha256"))
                and all(worker.get(name) == original["profile"][name] for name in
                        ("worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256"))
                and encoded(worker.get("response")) == encoded(original["response"]),
                "installed original successful Worker envelope differs from the original call")
    else:
        response = original["response"]
        require(request["tool"] == "hia_describe" and streams["stdout"] == b"" and bool(streams["stderr"])
                and response.get("status") == "unknown"
                and response.get("error", {}).get("retry_action") == "observe_original"
                and response.get("operation", {}).get("job_id") == job,
                "installed original exit 2 is not its witnessed admission refusal")


def retain_installed_worker(config, original, observation, owner, terminal, capture, directory,
                            *, request_raw, stdout_raw, budget):
    """Retain only one selected installed owner; no RPC, scan, repair or replay.

    The closed two-key process environment is checked before any private bytes
    are copied. The shared budget charges every read, write and readback. The
    original status determines success or refusal; this reader grants neither.
    """
    directory = Path(directory)
    require(re.fullmatch("installed-owner-[0-9]+", directory.name),
            "installed original capture must be a selected ordinary owner directory")
    _installed_charge(budget, 0)
    remaining_before = budget["remaining_bytes"]
    require(type(owner) is dict and type(owner.get("id")) is str
            and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", owner["id"]),
            "installed original owner id is not a bounded basename")
    job = owner["id"]
    private = directory.parent.with_name(directory.parent.name + ".private")
    require(config["state_dir"] == str(private / "controller-state")
            and config["hosts"]["loopback"]["remote_state_dir"] == str(private / "owner-state"),
            "installed original source directories escaped the selected private qualification")
    with ExitStack() as stack:
        roots = {"output": _installed_directory(stack, directory),
            "controller": _installed_directory(stack, private / "controller-state" / "jobs"),
            "remote": _installed_directory(stack, private / "owner-state" / "jobs" / job)}
        leaves = {}
        for name, parent, selected, limit in INSTALLED_OWNER_FILES:
            leaves[name] = _installed_leaf(stack, roots[parent], selected or job + ".json", limit, budget)
        raw = {name: leaf["raw"] for name, leaf in leaves.items()}
        require(encoded(_module_document(raw["owner-record.json"])) == encoded(owner)
                and raw["request.stdin.bin"] == request_raw,
                "installed original owner or stdin differs from the actual entry observation")
        process = _module_document(raw["process-request.json"])
        request = _installed_request(config, original, observation, owner, process, request_raw, directory)
        require(type(capture) is dict and set(capture) == {
                    "host", "job_id", "status", "limit_per_stream", "read_calls", "streams"}
                and capture["host"] == "loopback" and capture["job_id"] == job and capture["status"] == "COMPLETE"
                and type(capture["limit_per_stream"]) is int and capture["limit_per_stream"] == 512 << 10
                and type(capture["read_calls"]) is int and 1 <= capture["read_calls"] <= 32
                and type(capture["streams"]) is dict and set(capture["streams"]) == {"stdout", "stderr"},
                "installed original stream capture is incomplete or from another owner")
        index = _installed_leaf(stack, roots["output"], job + ".json", 64 << 10, budget)
        require(encoded(_module_document(index["raw"])) == encoded(capture),
                "installed original stream capture index changed")
        checked = [*leaves.values(), index]
        streams = {}
        for label in ("stdout", "stderr"):
            record = capture["streams"][label]
            require(type(record) is dict and set(record) == {"path", "retained_bytes", "sha256", "observation"}
                    and record["path"] == job + "." + label,
                    "installed original captured stream has an unbound path or field")
            kept = _installed_leaf(stack, roots["output"], record["path"], 512 << 10, budget)
            actual = _installed_leaf(stack, roots["remote"], label + ".log", 512 << 10, budget)
            checked.extend((kept, actual))
            streams[label] = kept["raw"]
            require(kept["raw"] == actual["raw"] and type(record["retained_bytes"]) is int
                    and record["retained_bytes"] == len(kept["raw"]) and record["sha256"] == digest(kept["raw"])
                    and encoded(record["observation"]) == encoded({"next_offset": len(kept["raw"]),
                                                                   "size": len(kept["raw"]), "eof": True}),
                    "installed original process stream differs from its complete captured bytes")
        require(streams["stdout"] == stdout_raw, "installed original stdout changed after the entry witness")
        _installed_publication(original, observation, owner, process, request, raw, streams, terminal)
        # Reject a previous or partial publication before creating any new copy.
        for name in raw:
            try:
                os.stat(name, dir_fd=roots["output"]["fd"], follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise RuntimeError("installed original destination already exists; no overwrite or replay")
        retained = {}
        for name, value in raw.items():
            pin, leaf = _installed_copy(stack, roots["output"], name, value, budget)
            retained[name] = pin
            checked.append(leaf)
        os.fsync(roots["output"]["fd"])
        for leaf in checked:
            require(_installed_read_fd(leaf["directory"], leaf["name"], leaf["fd"], leaf["identity"], budget)
                    == leaf["raw"], "installed original source changed during retention")
        for binding in roots.values():
            _installed_directory_check(binding)
        return {"schema": INSTALLED_OWNER_SCHEMA, "job_id": job, "launch_nonce": process["launch_nonce"],
            "originals": retained, "original_process_request_sha256": digest(raw["process-request.json"]),
            "original_stdin_sha256": digest(request_raw), "request_digest": process["request_digest"],
            "actual_entry_pid": observation["pid"], "original_exit_code": observation["returncode"],
            "original_environment_keys": ["HIA_TRANSPORT_ARGUMENTS_SHA256", "LC_ALL"],
            "accounted_read_write_bytes": remaining_before - budget["remaining_bytes"],
            "original_exit_and_witness_verified": True, "original_private_streams_equal_capture": True,
            "source_bytes_preserved": True, "unselected_private_files_read": False,
            "ambient_environment_exported": False, "retained_environment_is_original_request_only": True,
            "new_process_or_rpc": False,
            "child_reap_independently_proved": False, "automatic_replay_authorized": False}


SCALAR_PROFILE = "scalar-call-loaded-execution-v1"
SCALAR_TOOLS = frozenset({"hia_artifact", "hia_context", "hia_candidate", "hia_verify",
                          "hia_emit", "hia_evaluate", "hia_adopt"})
SCALAR_PHASES = {"same-key": "terminal-same-key-replay.json",
                 "runtime-restart": "terminal-after-restart.json"}


def _scalar_profile(config, pins):
    profile = config["hia_worker"]
    require(type(pins) is dict and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
            and type(profile) is dict and set(profile) == {
                "host", "python_executable", "working_directory", "state_root", "artifact_roots",
                "worker_sha256", "backend_sha256", "catalog_sha256", "timeout_seconds",
                "memory_max_bytes", "scalar_call_execution_profile"}
            and profile.get("scalar_call_execution_profile") == SCALAR_PROFILE
            and all(profile.get(key) == value for key, value in pins.items()),
            "scalar originals require only their exact explicitly selected installation")
    _module_worker_argv(profile)
    return profile


def _scalar_raw_inputs(config, owner, capture, directory, existing_owner_raw, *, stdin_limit):
    directory = Path(directory)
    require(directory.is_absolute() and directory.resolve(strict=True) == directory
            and directory.is_dir(), "scalar original directory must be canonical")
    info = directory.lstat()
    require(info.st_uid == os.geteuid() and not info.st_mode & 0o022,
            "scalar original directory custody changed")
    job = owner.get("id")
    require(type(job) is str and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job),
            "scalar original owner id is not a bounded basename")
    owner_path = Path(config["state_dir"]) / "jobs" / (job + ".json")
    remote = Path(config["hosts"]["loopback"]["remote_state_dir"]) / "jobs" / job
    originals = {"owner-record.json": (owner_path, read_original(owner_path, limit=4 << 20)),
        "request.stdin.bin": (remote / "stdin.bin", read_original(remote / "stdin.bin", limit=stdin_limit)),
        "process-request.json": (remote / "request.json", read_original(remote / "request.json", limit=4 << 20))}
    require(type(existing_owner_raw) is bytes
            and existing_owner_raw == originals["owner-record.json"][1]
            == read_original(directory / "owner-record.json", limit=4 << 20)
            and _module_document(existing_owner_raw) == owner,
            "existing scalar owner copy differs from its actual checked original")
    require(capture.get("job_id") == job and capture.get("status") == "COMPLETE"
            and type(capture.get("streams")) is dict and set(capture["streams"]) == {"stdout", "stderr"},
            "scalar original streams are incomplete or name another owner")
    streams = {}
    for name, row in capture["streams"].items():
        require(type(row) is dict and type(row.get("path")) is str
                and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", row["path"]),
                "scalar original stream path is not a bounded basename")
        path = directory / row["path"]
        raw = read_original(path, limit=512 << 10)
        require(type(row.get("retained_bytes")) is int and row["retained_bytes"] == len(raw)
                and row.get("sha256") == digest(raw), "scalar original stream bytes changed")
        streams[name] = (path, raw)
    require(streams["stderr"][1] == b"", "successful scalar original has unexpected stderr")
    return originals, streams


def _scalar_terminal(status, job, nonce, streams):
    validate_terminal(status, job, nonce)
    require(type(status.get("log_bytes")) is dict
            and all(type(status["log_bytes"].get(name)) is dict
                    and all(type(status["log_bytes"][name].get(key)) is int for key in ("seen", "stored"))
                    for name in streams)
            and status["log_bytes"] == {name: {"seen": len(raw), "stored": len(raw)}
                                       for name, (_, raw) in streams.items()},
            "scalar terminal does not bind the original complete stream sizes")


def _publish_scalar_originals(directory, originals, streams, *, kind, job, status, phase=None):
    directory = Path(directory)
    require(phase is None or phase in SCALAR_PHASES, "unknown scalar original observation phase")
    require(all(read_original(path) == raw for path, raw in (*originals.values(), *streams.values())),
            "scalar original files changed before retention")
    files = {name: raw for name, (_, raw) in originals.items()}
    if phase is None:
        # The scalar qualifier already retained this same owner with create(xb).
        # Never replace it or invoke that exclusive writer a second time.
        for name, raw in files.items():
            if name != "owner-record.json":
                create(directory / name, raw)
        terminal_name = "terminal-observation.json"
    else:
        require(all(read_original(directory / name) == raw for name, raw in files.items()),
                "retained scalar originals changed before the observed replay")
        terminal_name = SCALAR_PHASES[phase]
    terminal_raw = encoded(status) + b"\n"
    create(directory / terminal_name, terminal_raw)
    require(all(read_original(path) == raw for path, raw in (*originals.values(), *streams.values()))
            and all(read_original(directory / name) == raw for name, raw in files.items()),
            "scalar original files changed during retention")
    files[terminal_name] = terminal_raw
    return {"schema": "hepta.runtime.scalar-original-custody.v1", "kind": kind,
        "directory": str(directory), "job_id": job, "observation_phase": phase or "original",
        "files": {name: {"bytes": len(raw), "sha256": digest(raw)} for name, raw in files.items()},
        "terminal_is_actual_observation_serialization": True,
        "retained_receipt_authorizes_execution": False}


def retain_scalar_worker(config, original, pins, captured, directory, *, existing_owner_raw):
    """Retain seven explicit scalar mutation tools, without widening module tools."""
    _scalar_profile(config, pins)
    originals, streams = _scalar_raw_inputs(config, captured["owner"], captured["capture"], directory,
                                           existing_owner_raw, stdin_limit=512 << 10)
    worker, process = _validate_worker_report(config, original, pins, captured["owner"],
        originals["request.stdin.bin"][1], originals["process-request.json"][1],
        streams["stdout"][1], SCALAR_TOOLS)
    require(worker == captured["worker"], "scalar Worker differs from its original checked capture")
    job = captured["owner"]["id"]
    _scalar_terminal(captured["status"], job, process["launch_nonce"], streams)
    return _publish_scalar_originals(directory, originals, streams, kind="hia-worker", job=job,
                                     status=captured["status"])


def observe_scalar_worker(config, original, pins, captured, directory, *, phase, actual_terminal):
    """Use only the status already read by an actual same-key or Runtime replay."""
    require(phase in SCALAR_PHASES, "unknown scalar original observation phase")
    _scalar_profile(config, pins)
    directory = Path(directory)
    originals, streams = _scalar_raw_inputs(config, captured["owner"], captured["capture"], directory,
        read_original(directory / "owner-record.json", limit=4 << 20), stdin_limit=512 << 10)
    worker, process = _validate_worker_report(config, original, pins, captured["owner"],
        originals["request.stdin.bin"][1], originals["process-request.json"][1],
        streams["stdout"][1], SCALAR_TOOLS)
    require(worker == captured["worker"]
            and read_original(directory / "terminal-observation.json") == encoded(captured["status"]) + b"\n",
            "original scalar Worker or initial terminal changed before replay")
    job = captured["owner"]["id"]
    _scalar_terminal(captured["status"], job, process["launch_nonce"], streams)
    _scalar_terminal(actual_terminal, job, process["launch_nonce"], streams)
    return _publish_scalar_originals(directory, originals, streams, kind="hia-worker", job=job,
                                     status=actual_terminal, phase=phase)


def retain_scalar_lease_consumer(config, arguments, request, captured, directory, *, existing_owner_raw,
                                  runtime_source, private, replay_original=None):
    """Keep the separately launched lease consumer's actual request and process."""
    directory, runtime_source, private = map(Path, (directory, runtime_source, private))
    pins = request.get("installation")
    profile = _scalar_profile(config, pins)
    require(type(request) is dict and set(request) == {
        "schema", "execution_profile", "case", "action", "installation", "context", "slot", "current",
        "artifact", "core_sha256", "function", "arguments", "expected_values", "lease"}
        and request["schema"] == "hepta.runtime.scalar-call-lease-request.v1"
        and request["execution_profile"] == SCALAR_PROFILE and request["case"] in {"repeated", "depth4"}
        and request["action"] in {"acquire", "invoke", "release", "released-invoke"}
        and (request["lease"] is None) == (request["action"] == "acquire")
        and request["slot"] == "scalar-mcp-" + request["case"]
        and request["current"] == {"generation": "1", "epoch": "1"} and request["arguments"] == [35],
        "scalar lease originals do not describe the fixed actual consumer")
    require(all(path.is_absolute() and path.resolve(strict=True) == path for path in (runtime_source, private)),
            "scalar consumer source and private roots must be original canonical paths")
    owner = captured["owner"]
    originals, streams = _scalar_raw_inputs(config, owner, captured["capture"], directory,
        existing_owner_raw, stdin_limit=65536)
    stdin, process_raw = originals["request.stdin.bin"][1], originals["process-request.json"][1]
    process, report = _module_document(process_raw), _module_document(streams["stdout"][1])
    require(stdin == encoded(request) + b"\n" and report == captured["report"]
            and streams["stdout"][1] == encoded(report) + b"\n"
            and report.get("schema") == "hepta.runtime.scalar-call-lease-consumer.v1"
            and report.get("complete") is True and report.get("process_job_id") == owner["id"]
            and report.get("request_sha256") == digest(encoded(request))
            and report.get("execution_profile") == SCALAR_PROFILE and report.get("installation") == pins
            and report.get("action") == request["action"]
            and report.get("sources") == report.get("sources_after")
            and report.get("native_worker_release_claimed") is False
            and report.get("retained_receipt_authorizes_execution") is False,
            "scalar lease stdout changed its actual request, action or installation")
    sources = report.get("sources", {})
    require(type(sources) is dict and set(sources) == {"runtime", "hepta"}
            and all(type(sources[name]) is dict
                    and all(type(sources[name].get(key)) is str
                            and re.fullmatch("[0-9a-f]{40}", sources[name][key]) for key in ("commit", "tree"))
                    for name in sources), "scalar consumer requires both actual source identities")
    case, action = request["case"], request["action"]
    expected = {"host": "loopback", "executable": profile["python_executable"],
        "args": ["-I", "-B", str(runtime_source / "tests/hia_scalar_call_mcp_integration.py"), "--consumer",
            "--runtime-source", str(runtime_source), "--hepta", profile["working_directory"],
            "--expected-runtime-source", sources["runtime"]["commit"],
            "--expected-hepta-source", sources["hepta"]["commit"],
            "--state-root", profile["state_root"], "--artifact-root", profile["artifact_roots"][0],
            "--import-cache", str(private / ("consumer-import-cache-" + case + "-" + action))],
        "cwd": profile["working_directory"], "env": {}, "stdin": stdin.decode("utf-8"),
        "idempotency_key": "scalar-mcp/" + case + "/lease-" + action,
        "timeout_seconds": 120, "memory_max_bytes": 1073741824, "cpu_quota_percent": 100, "nice": 0}
    require(encoded(arguments) == encoded(expected), "scalar lease original command or process limits changed")
    _validate_original_process(config, owner, process, stdin, arguments)
    _scalar_terminal(captured["status"], owner["id"], process["launch_nonce"], streams)
    if replay_original is None:
        return _publish_scalar_originals(directory, originals, streams, kind="lease-consumer", job=owner["id"],
                                         status=captured["status"])
    previous = directory.with_name("consumer-acquire")
    require(action == "acquire" and directory.name == "consumer-acquire-restart-replay"
            and type(replay_original) is dict and replay_original.get("kind") == "lease-consumer"
            and replay_original.get("directory") == str(previous) and replay_original.get("job_id") == owner["id"]
            and replay_original.get("observation_phase") == "original",
            "lease restart must retain the same original acquire consumer")
    for name, (_, raw) in originals.items():
        require(read_original(previous / name) == raw
                and replay_original.get("files", {}).get(name) == {"bytes": len(raw), "sha256": digest(raw)},
                "lease restart changed an original owner, stdin or process request")
    prior_raw = read_original(previous / "terminal-observation.json")
    require(replay_original["files"].get("terminal-observation.json") == {
        "bytes": len(prior_raw), "sha256": digest(prior_raw)}, "lease original terminal copy changed")
    _scalar_terminal(_module_document(prior_raw), owner["id"], process["launch_nonce"], streams)
    # This is a new capture directory for an already observed reuse, not a new owner.
    selected = _publish_scalar_originals(directory, originals, streams, kind="lease-consumer", job=owner["id"],
                                         status=captured["status"])
    selected["observed_runtime_restart_reuse"] = True
    selected["original_acquire_directory"] = str(previous)
    return selected


def retained_names(root, report):
    names = {"report.json", "calls.jsonl", "readback.json", "runtime-config.json",
             "installation.json", "installation.stdout", "installation.stderr"}
    readbacks = report["scene"]["readback"]
    require(type(readbacks) is list and len(readbacks) == len(READBACK_LABELS),
            "prepared original readback count differs")
    for row in readbacks:
        require(type(row) is dict and relative_original_path(row.get("path")),
                "prepared readback inventory path escapes the original root")
        names.add(row["path"])
    pending = [root / name for name in ("native-pipeline", *("worker-" + tool for tool in TOOLS))]
    directories = 0
    while pending:
        base = pending.pop()
        directories += 1
        require(directories + len(pending) <= MAX_DIRECTORIES,
                "prepared original directory inventory exceeds its fixed cap")
        require(base.resolve(strict=True) == base and base.is_dir(),
                "prepared originals directory is missing or redirected")
        before = base.lstat()
        require(before.st_uid == os.geteuid() and not before.st_mode & 0o022,
                "prepared originals directory custody changed")
        with os.scandir(base) as entries:
            for entry in entries:
                mode = entry.stat(follow_symlinks=False)
                require((stat.S_ISREG(mode.st_mode) or stat.S_ISDIR(mode.st_mode))
                        and mode.st_uid == os.geteuid() and not mode.st_mode & 0o022,
                        "prepared originals directory custody changed")
                path = Path(entry.path)
                if stat.S_ISDIR(mode.st_mode):
                    pending.append(path)
                    require(directories + len(pending) <= MAX_DIRECTORIES,
                            "prepared original directory inventory exceeds its fixed cap")
                else:
                    name = path.relative_to(root).as_posix()
                    require(relative_original_path(name), "prepared original filename is not admitted")
                    names.add(name)
                    require(len(names) <= MAX_FILES, "prepared original inventory exceeds its fixed cap")
        require(stamp(base.lstat()) == stamp(before), "prepared original directory changed during enumeration")
    return names


def validate_report(api, report, raw, *, current, sources, cold_path, cold_raw):
    """Recheck the completed default scene and its original byte bindings."""
    require(report.get("schema") == "hepta.runtime.complete-pipeline-source-mcp.v1"
            and report.get("status") == "PASS" and report.get("cleanup_errors") == []
            and all(report.get("checks", {}).get(key) is True for key in CHECKS),
            "prepared context requires the completed original MCP/restart qualification")
    require(set(current) == CURRENT_FIELDS and all(report.get(key) == value for key, value in current.items())
            and report.get("sources_after") == current["sources"],
            "prepared source, runtime binary, cold binding or import identity differs")
    scope = report.get("scope", {})
    require(scope.get("producer_profile") == api.PROFILE and scope.get("source_export_required") is True
            and all(scope.get(key) is False for key in ("production_deployed", "whole_worker_native",
                "generated_object_executed", "machine_refinement_proved", "fresh_model_learning_test",
                "net_optimization_benefit_proved"))
            and report.get("scene", {}).get("generated_object_executed") is False,
            "prepared context must retain the default unexecuted source-object scope")
    selection, pins = report["selection"], report["installation"]
    require(set(selection) == set(api.FIELDS) and selection[api.FIELDS[0]] == api.PROFILE
            and selection[api.FIELDS[4]] == str(cold_path)
            and selection[api.FIELDS[5]] == digest(cold_raw)
            and set(pins) == {"worker_sha256", "backend_sha256", "catalog_sha256"}
            and all(type(value) is str and re.fullmatch("[0-9a-f]{64}", value) for value in pins.values()),
            "prepared source selection, cold original or installation pins differ")
    rows = report["scene"]["readback"]
    require(rows == api.decode_json(raw["readback.json"]) and type(rows) is list,
            "prepared readback inventory differs from its original report")
    by_label = {}
    for index, row in enumerate(rows, 1):
        require(set(row) == {"artifact", "path", "bytes", "sha256"},
                "prepared scene must contain first-hand actual MCP readback")
        match = re.fullmatch("read-%03d-([a-z0-9_.-]+)\\.bin" % index, row["path"])
        require(match is not None and match[1] not in by_label,
                "prepared readback names or original order differ")
        data = raw[row["path"]]
        require(type(row["bytes"]) is int and row["bytes"] == len(data)
                and row["sha256"] == row["artifact"]["sha256"] == digest(data),
                "prepared actual MCP readback bytes differ")
        by_label[match[1]] = (data, row)
    require(set(by_label) == READBACK_LABELS, "prepared original readback inventory is incomplete")
    def get(label):
        return by_label[label][0]
    def value(label):
        return api.decode_json(get(label))
    originals = {"operator-build.json": get("original-operator-build.json"),
        "cold-report.json": get("original-cold-report.json"),
        "hia-workspace-compile": get("original-hia-workspace-compile"),
        "source-manifest.json": get("original-source-manifest.json")}
    require(originals["cold-report.json"] == cold_raw
            and originals["source-manifest.json"] == api.source_wire(sources)
            and originals["operator-build.json"] == raw["native-pipeline/build.json"]
            and originals["hia-workspace-compile"] == raw["native-pipeline/hia-workspace-compile"]
            and value("manifest")["installation"] == pins
            and digest(get("catalog")) == pins["catalog_sha256"]
            and api.decode_json(raw["installation.stdout"]) == pins
            and raw["installation.stderr"] == b"",
            "prepared producer originals, catalog or installation command changed")
    source_binding = api.validate_discovery(value("backend"), selection=selection,
        originals=originals, sources=sources, pins=pins)
    require(source_binding == report["scene"]["source_binding"], "prepared source binding differs")
    calls = report["scene"].get("original_calls")
    require(type(calls) is list and [row.get("tool") for row in calls] == list(TOOLS),
            "prepared scene lost its three distinct original MCP calls")
    admitted, verified, emitted = (row["response"]["result"] for row in calls)
    candidate = admitted["candidate"]
    context, source = calls[0]["arguments"]["context"], calls[0]["arguments"]["change"]["source"]
    examples = value("examples")
    require(get("original-core") == api.encoded(examples["core"])
            and value("context").get("complete_pipeline_source_entry") == examples["workload"]["entry"]
            and value("context").get("budget", {}).get("max_total_wall_ms") == api.CONTEXT_WALL_MS
            and value("context")["budget"].get("max_native_wall_ms") == api.NATIVE_WALL_MS
            and calls[1]["arguments"]["candidate"] == calls[2]["arguments"]["candidate"] == candidate
            and calls[1]["arguments"]["context"] == calls[2]["arguments"]["context"] == context,
            "prepared default identity scene, context or original budgets changed")
    observations = {name: get("original-" + name) for name in api.ORIGINAL_NAMES}
    binding, diagnostic = value("candidate-binding"), value("candidate-diagnostic")
    require(binding == report["scene"]["candidate_binding"], "prepared candidate binding differs")
    api.validate_originals(binding, observations, originals=originals, source_binding=source_binding,
        pins=pins, context=context, source=source, candidate=candidate,
        raw_core=get("original-core"), canonical=get("canonical-core"))
    checks, verification = verified["checks"], verified["verification_receipt"]
    proof, evidence = value("core-verification"), value("core-evidence")
    require(type(checks) is list and len(checks) == 1
            and checks[0].get("claim") == "core_admission" and checks[0].get("status") == "proved"
            and checks[0].get("subject", {}).get("kind") == "core"
            and checks[0]["subject"].get("candidate") == candidate
            and checks[0]["subject"].get("candidate_core_sha256") == candidate["sha256"]
            and checks[0]["subject"].get("context") == context
            and checks[0]["subject"].get("base_program") is None
            and checks[0]["subject"].get("base_core_sha256") is None
            and checks[0].get("checker", {}).get("method") == "core_admission"
            and checks[0]["checker"].get("installation") == pins
            and proof.get("schema") == "hepta.hia.agent.verification.v1"
            and verified.get("complete_pipeline_source_profile") == api.PROFILE
            and proof.get("installation") == pins and proof.get("context") == context
            and proof.get("candidate") == candidate and proof.get("candidate_core_sha256") == candidate["sha256"]
            and proof.get("base_program") is None and proof.get("subject") == {"kind": "core"}
            and proof.get("checks") == checks
            and evidence.get("complete_pipeline_admission", {}).get("complete_pipeline_binding")
                == diagnostic["complete_pipeline_binding"]
            and evidence["complete_pipeline_admission"].get("observations") == binding["observations"]
            and evidence["complete_pipeline_admission"].get("source") == source,
            "prepared original Core proof changed its subject, checker or bindings")
    files = {name: get("output-" + name) for name in ("core.o", "workspace.receipt.json")}
    build, inventory = value("build-receipt"), value("raw-inventory")
    inner = api.validate_delivery(emitted, build, inventory, files,
        pins=pins, context=context, candidate=candidate, binding_ref=diagnostic["complete_pipeline_binding"],
        observations=observations, verification=verification)
    require(inner == report["scene"]["inner_receipt"] and get("native-object") == files["core.o"],
            "prepared object differs from its original delivered object")
    described = [row["response"]["result"] for row in report["calls"] if row["tool"] == "hia_describe"
                 and row["arguments"] == {"section": "manifest"}]
    frozen = [row["response"]["result"] for row in report["calls"] if row["tool"] == "hia_context"
              and row["response"].get("result", {}).get("context") == context]
    require(len(described) == len(frozen) == 1, "prepared discovery or context origin is ambiguous")
    manifest = value("manifest")
    references = {"manifest": described[0]["manifest"],
        "backend": manifest["profile_manifests"]["backend"],
        "catalog": manifest["resources"]["tool_catalog"], "examples": manifest["resources"]["examples"],
        "context": frozen[0]["manifest"], "canonical-core": candidate, "original-core": source,
        "candidate-diagnostic": admitted["diagnostics"], "candidate-binding": diagnostic["complete_pipeline_binding"],
        "core-verification": verification, "core-evidence": checks[0]["evidence_artifact"],
        "build-receipt": emitted["build_receipt"], "raw-inventory": build["raw_build_files"],
        "native-object": emitted["native_artifact"]}
    references.update({"original-" + name: ref for name, ref in binding["observations"].items()})
    references.update({"output-" + name: row["artifact"] for name, row in inventory["files"].items()})
    require(set(references) == READBACK_LABELS
            and all(by_label[label][1]["artifact"] == ref for label, ref in references.items()),
            "prepared actual readback reference differs from its original issuing response")
    captures, config = report.get("original_workers", {}), api.decode_json(raw["runtime-config.json"])
    require(set(captures) == set(TOOLS) and len({item["owner"]["id"] for item in captures.values()}) == 3,
            "prepared scene lost its three original owners")
    require(all(config["hia_worker"].get(key) == value for key, value in {**pins, **selection}.items()),
            "prepared Runtime configuration changed its installation or source selection")
    for original in calls:
        tool = original["tool"]
        capture = captures[tool]
        base = "worker-" + tool + "/"
        owner = api.decode_json(raw[base + "owner-record.json"])
        require(owner == capture["owner"], "prepared original durable owner differs")
        stream = capture["capture"]["streams"]["stdout"]
        stdout = raw[base + stream["path"]]
        require(capture["capture"].get("status") == "COMPLETE"
                and len(stdout) == stream["retained_bytes"] and digest(stdout) == stream["sha256"]
                and raw[base + capture["capture"]["streams"]["stderr"]["path"]] == b"",
                "prepared original worker stream bytes differ")
        worker = validate_worker(api, original, config, pins, owner,
            raw[base + "request.stdin.bin"], raw[base + "process-request.json"], stdout)
        require(worker == capture["worker"], "prepared complete worker report differs")
        status = api.decode_json(raw[base + "terminal-observation.json"])
        require(status == capture["status"], "prepared original terminal observation differs")
        nonce = api.decode_json(raw[base + "process-request.json"])["launch_nonce"]
        validate_terminal(status, owner["id"], nonce)
        validate_terminal(api.decode_json(raw[base + "terminal-after-restart.json"]), owner["id"], nonce)
        replays = [row for row in report["calls"] if row["tool"] == tool
                   and row["arguments"] == original["arguments"]]
        require(len(replays) == 3 and all(row["response"] == original["response"] for row in replays),
                "prepared completed and restart replay changed an original MCP result")
    require(len(report.get("transport_sessions", [])) == 2,
            "prepared scene lacks its original two closed MCP sessions")
    return by_label


class PreparedContext:
    """A byte-pinned, successful predecessor; it is never a new execution receipt."""
    def __init__(self, api, path, expected_sha256, *, current, sources, cold_path, cold_raw):
        self.api, self.path = api, Path(path)
        require(self.path.name == NAME and type(expected_sha256) is str
                and re.fullmatch("[0-9a-f]{64}", expected_sha256),
                "prepared continuation needs its externally retained descriptor SHA256")
        descriptor_raw = read_original(self.path, limit=1 << 20)
        require(digest(descriptor_raw) == expected_sha256, "prepared context descriptor digest differs")
        descriptor = api.decode_json(descriptor_raw)
        require(type(descriptor) is dict and set(descriptor) == {"schema", "root", "report_sha256", "files"}
                and descriptor["schema"] == SCHEMA and descriptor["root"] == str(self.path.parent),
                "prepared context descriptor is not the closed original schema")
        self.root, self.sha256, self.descriptor_raw = self.path.parent, expected_sha256, descriptor_raw
        require(self.root.resolve(strict=True) == self.root and self.root.is_dir()
                and self.root.stat().st_uid == os.geteuid() and not self.root.stat().st_mode & 0o022,
                "prepared original root custody differs")
        self.inventory = descriptor["files"]
        require(type(self.inventory) is list and 0 < len(self.inventory) <= MAX_FILES,
                "prepared inventory count exceeds its fixed cap")
        self.raw, total = {}, 0
        for row in self.inventory:
            require(type(row) is dict and set(row) == {"path", "bytes", "sha256", "mode"},
                    "prepared original inventory row changed")
            name = row["path"]
            require(relative_original_path(name) and name not in self.raw and name != NAME,
                    "prepared inventory path escapes or duplicates an original")
            data = read_original(self.root / name)
            total += len(data)
            require(type(row["bytes"]) is int and row["bytes"] == len(data)
                    and row["sha256"] == digest(data) and type(row["mode"]) is int
                    and row["mode"] == stat.S_IMODE((self.root / name).stat().st_mode)
                    and total <= MAX_TOTAL, "prepared original bytes, mode or aggregate cap differ")
            self.raw[name] = data
        require([row["path"] for row in self.inventory] == sorted(self.raw)
                and digest(self.raw["report.json"]) == descriptor["report_sha256"],
                "prepared report anchor or original inventory order differs")
        self.report = api.decode_json(self.raw["report.json"])
        require(retained_names(self.root, self.report) == set(self.raw),
                "prepared original pipeline, worker or readback inventory changed")
        selection = self.report["selection"]
        require(selection[api.FIELDS[2]] == str(self.root / "native-pipeline/build.json"),
                "prepared context redirected its original pipeline manifest")
        self.by_label = validate_report(api, self.report, self.raw, current=current,
            sources=sources, cold_path=cold_path, cold_raw=cold_raw)
        self.hits = []
        self.check_preserved()

    def read(self, ref, label):
        if label not in CACHE_LABELS:
            return None
        data, row = self.by_label[label]
        if ref.get("sha256") != row["sha256"]:
            return None
        require(read_original(self.root / row["path"]) == data,
                "prepared actual MCP original changed before continuation readback")
        origin = {"method": "retained_actual_MCP_readback", "prepared_context_sha256": self.sha256,
            "original_artifact": row["artifact"], "original_path": str(self.root / row["path"])}
        self.hits.append({"label": label, "bytes": len(data), "sha256": row["sha256"], **origin})
        return data, origin

    def check_preserved(self):
        require(read_original(self.path, limit=1 << 20) == self.descriptor_raw
                and retained_names(self.root, self.report) == set(self.raw),
                "prepared descriptor or closed original inventory changed")
        for row in self.inventory:
            path = self.root / row["path"]
            require(read_original(path) == self.raw[row["path"]]
                    and stat.S_IMODE(path.stat().st_mode) == row["mode"],
                    "prepared original bytes or permissions changed during continuation")

    def summary(self):
        return {"schema": SCHEMA, "path": str(self.path), "sha256": self.sha256,
            "original_report_sha256": digest(self.raw["report.json"]),
            "original_owners": {tool: self.report["original_workers"][tool]["owner"]["id"] for tool in TOOLS},
            "retained_readbacks": self.hits, "old_owner_reexecuted": False,
            "new_Core_proof_object_and_owners_required": True}


def publish(api, root, *, current, sources, cold_path, cold_raw):
    report_raw = read_original(root / "report.json")
    report = api.decode_json(report_raw)
    files, total = [], 0
    for name in sorted(retained_names(root, report)):
        path = root / name
        raw = read_original(path)
        total += len(raw)
        require(total <= MAX_TOTAL, "prepared originals exceed the fixed aggregate cap")
        files.append({"path": name, "bytes": len(raw), "sha256": digest(raw),
                      "mode": stat.S_IMODE(path.stat().st_mode)})
    data = encoded({"schema": SCHEMA, "root": str(root),
                    "report_sha256": digest(report_raw), "files": files}) + b"\n"
    path = root / NAME
    create(path, data)
    accepted = PreparedContext(api, path, digest(data), current=current, sources=sources,
                               cold_path=cold_path, cold_raw=cold_raw)
    return accepted.summary()
