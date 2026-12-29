#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run a private dedicated HIA MCP lifecycle with an existing remote SSH host.

The controller and Worker have separate source, state and interpreter paths.
This gate never installs a service or edits SSH authentication. Its original
requests, process owners and complete logs remain in the private output. A
failed observation leaves those original identities available for recovery.
"""
from __future__ import annotations

import argparse
import copy
from hashlib import sha256
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import sys
import time
import traceback


SCHEMA = "hepta.runtime.cross-host-lifecycle.v1"
PIN_FIELDS = ("worker_sha256", "backend_sha256", "catalog_sha256")
SSH_OPTIONS = ["-T", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
               "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no",
               "-o", "UpdateHostKeys=no"]
CLIENT_FILES = ("tools/hia_agent_native_transport.py", "tools/hia_agent_native_qualification.py",
                "tools/hia_word_memory_cases.py", "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")


def require(value, message):
    if not value:
        raise ValueError(message)


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def write_new(path, raw):
    with Path(path).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def git(root, *args):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args], timeout=30)


def client_sources(root, expected):
    require(re.fullmatch(r"[0-9a-f]{40}", expected), "complete Hepta source identity required")
    require(git(root, "rev-parse", "HEAD").decode().strip() == expected, "local Hepta revision differs")
    require(not git(root, "status", "--porcelain", "--untracked-files=no"), "local Hepta source is dirty")
    result = {}
    for name in CLIENT_FILES:
        path = root / name
        require(path.resolve(strict=True) == path and path.is_file(), "ordinary client source required")
        raw = path.read_bytes()
        require(raw == git(root, "show", expected + ":" + name), "client differs from selected Git blob: " + name)
        result[name] = sha256(raw).hexdigest()
    return result


def host_identity():
    result = {"system": platform.system(), "machine": platform.machine(), "node": platform.node()}
    if sys.platform == "linux":
        identity = Path("/etc/machine-id").read_bytes().strip()
    elif sys.platform == "darwin":
        identity = subprocess.check_output(["/usr/sbin/sysctl", "-n", "kern.uuid"], timeout=10).strip()
    else:
        raise ValueError("controller identity requires Linux or macOS")
    require(identity, "empty machine identity")
    result["machine_identity_sha256"] = sha256(identity).hexdigest()
    return result


def ssh_argv(host):
    target = host.get("ssh_target")
    require(type(target) is str and target and not target.startswith("-") and "\0" not in target,
            "explicit configured SSH target required")
    command = ["/usr/bin/ssh"]
    if host.get("ssh_config_file") is not None:
        path = Path(host["ssh_config_file"])
        require(path.is_absolute() and path.resolve(strict=True) == path, "canonical existing SSH config required")
        command.extend(["-F", str(path)])
    return [*command, *SSH_OPTIONS, target]


def distinct_hosts(controller, worker, policy):
    require(type(controller) is dict and type(worker) is dict
            and controller.get("machine_identity_sha256") != worker.get("machine_identity_sha256")
            and all(re.fullmatch(r"[0-9a-f]{64}", item.get("machine_identity_sha256", ""))
                    for item in (controller, worker)), "controller and Worker must have different machine identities")
    lines = [line.split(None, 1) for line in policy.splitlines() if line.strip()]
    names = [value for name, value in lines if name == "hostname"]
    require(len(names) == 1, "one observed SSH hostname required")
    hostname = names[0].lower().rstrip(".")
    require(hostname not in {"localhost", "localhost.localdomain"}, "loopback SSH is not cross-host qualification")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        require(not address.is_loopback and not address.is_unspecified, "loopback SSH is not cross-host qualification")


def generic_result(value):
    require(value.get("isError") is not True, "generic MCP call was refused")
    if isinstance(value.get("structuredContent"), dict):
        return value["structuredContent"]
    rows = []
    for item in value.get("content", []):
        if item.get("type") == "text":
            try:
                decoded = json.loads(item["text"])
            except ValueError:
                continue
            if isinstance(decoded, dict):
                rows.append(decoded)
    require(len(rows) == 1, "one complete generic MCP result required")
    return rows[0]


def disconnected_read(name, reply):
    if name not in ("process_status", "process_read", "process_list") or reply.get("isError") is not True:
        return False
    messages = reply.get("content", [])
    return (len(messages) == 1 and messages[0].get("type") == "text"
            and re.fullmatch(r"remote helper on [^\n]+ failed with 255\nstdout:\n\nstderr:\n"
                             r"(?:Connection closed by [^\n]+ port [0-9]+|"
                             r"banner exchange: Connection to UNKNOWN port -1: Broken pipe)\n?",
                             messages[0].get("text", "")) is not None)


def original_read(transport, name, fields, event):
    require(name in ("process_status", "process_read", "process_list"), "only original-owner reads are permitted")
    params = {"name": name, "arguments": fields}
    for attempt in range(5):
        event({"phase": "owner_intent", "tool": name, "arguments": fields})
        reply = transport.rpc("tools/call", copy.deepcopy(params))
        if not disconnected_read(name, reply) or attempt == 4:
            return generic_result(reply)
        event({"phase": "owner_read_disconnected", "tool": name, "arguments": fields})
        time.sleep(0.5 * (2 ** attempt))


def disconnected_status(protocol, fields):
    if not protocol:
        return False
    request, reply = protocol[-1]["request"], protocol[-1]["response"]
    return (request.get("method") == "tools/call" and "id" in request
            and wire(request["id"]) == wire(reply.get("id")) and "error" not in reply
            and request.get("params") == {"name": "process_status", "arguments": fields}
            and disconnected_read("process_status", reply.get("result", {})))


def terminal(value, job_id):
    require(value.get("job_id") == job_id and value.get("state") == "succeeded"
            and value.get("exit_code") == 0 and value.get("terminal_publication_confirmed") is True
            and value.get("output_complete") is True and value.get("output_durable") is True
            and value.get("cancelled") is False and value.get("timed_out") is False,
            "original HIA Worker has no confirmed successful terminal")
    for name in ("stdout", "stderr"):
        size = value.get("log_bytes", {}).get(name, {}).get("stored")
        require(type(size) is int and size >= 0
                and value.get("log_synced", {}).get(name) is True
                and value.get("log_truncated", {}).get(name) is False
                and value.get("log_errors", {}).get(name) is None
                and value.get("log_bytes", {}).get(name, {}).get("seen") ==
                    value.get("log_bytes", {}).get(name, {}).get("stored"),
                "original HIA Worker log is incomplete or nondurable")
    return value


def page_bytes(value, offset, expected_size):
    require(type(value) is dict and value.get("offset") == offset
            and value.get("size") == expected_size, "Worker log cursor or length changed")
    raw = bytes.fromhex(value["bytes_hex"])
    require(value.get("next_offset") == offset + len(raw) <= expected_size,
            "Worker log page does not advance contiguously")
    require(value.get("eof") is (offset + len(raw) == expected_size), "Worker log EOF differs")
    return raw


def index_jobs(jobs, host_name=None):
    """Preserve the inventory cardinality before comparing original owners."""
    require(type(jobs) is list and len(jobs) < 128, "bounded Worker job inventory required")
    indexed = {}
    for job in jobs:
        require(type(job) is dict and type(job.get("id")) is str and job["id"]
                and job["id"] not in indexed, "missing or duplicate Worker job identity")
        require(host_name is None or job.get("host") == host_name, "job inventory changed host")
        indexed[job["id"]] = job
    return indexed


def complete_scene_records(prior, rows, mode):
    require(prior.get("schema") == SCHEMA and prior.get("status") == "INCOMPLETE"
            and prior.get("scope", {}).get("mode") == mode and type(prior.get("scene")) is dict
            and prior.get("sessions") and all(item.get("normal_exit") is True for item in prior["sessions"]),
            "recovery requires a completed scene and confirmed original controller exit")
    pending, records, inventory = None, [], None
    for row in rows:
        phase = row.get("phase")
        if phase == "intent":
            require(pending is None, "original HIA call has no complete response")
            pending = row
        elif phase == "response":
            require(pending is not None and all(wire(row.get(key)) == wire(pending.get(key))
                    for key in ("sequence", "tool", "arguments")), "original HIA response differs from intent")
            require(row.get("response", {}).get("status") in ("completed", "rejected"),
                    "recovery cannot replay an unfinished original Worker")
            records.append({key: row[key] for key in ("tool", "arguments", "response", "elapsed_ns")})
            pending = None
        elif phase == "error":
            raise ValueError("scene has an unknown HIA call; use original-owner observation")
        elif phase == "owner_response" and row.get("tool") == "process_list":
            inventory = row["response"]
    require(pending is None and records and type(inventory) is dict
            and inventory.get("inventory_complete") is True and inventory.get("jobs"),
            "recovery requires the original complete scene and Worker inventory")
    return records, index_jobs(inventory["jobs"])


def owned_record(config, summary, worker, host):
    job_id = summary.get("id", "")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job_id), "invalid original Worker identity")
    path = Path(config["state_dir"]) / "jobs" / (job_id + ".json")
    require(path.resolve(strict=True) == path and path.is_file() and path.stat().st_nlink == 1,
            "ordinary durable Worker owner record required")
    raw = path.read_bytes()
    require(0 < len(raw) <= 4 * 1024 * 1024, "durable Worker owner record exceeds bound")
    owner = json.loads(raw)
    require(all(owner.get(key) == value for key, value in summary.items())
            and owner.get("executable") == worker["python_executable"]
            and owner.get("cwd") == worker["working_directory"]
            and owner.get("ssh_target") == host["ssh_target"]
            and owner.get("remote_job_dir") == str(Path(host["remote_state_dir"]) / "jobs" / job_id)
            and owner.get("args", [])[:5] == ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker"]
            and owner.get("args", [])[-1:] == ["--request-json-stdin"], "dedicated durable Worker owner differs")
    return owner, raw


def request_digest(original, profile, catalog):
    body = {"schema": "hia-agent-worker-request-v1", "tool": original["tool"],
            "arguments": original["arguments"], "profile_sha256": profile, "catalog_sha256": catalog}
    return sha256(wire(body)).hexdigest()


def request_owner(original, worker):
    digest = request_digest(original, sha256(wire(worker)).hexdigest(), worker["catalog_sha256"])
    name = original["tool"]
    key = original["arguments"].get("observation_key" if name == "hia_describe" else "request_key")
    identity = {"tool": name, **({"key": key} if key is not None else {"readonly_request_sha256": digest})}
    return digest, "hia-agent-" + sha256(wire(identity)).hexdigest()


def native_binding(original, worker):
    """Bind the complete input to the selected Worker, including its limits."""
    body = {"schema": "hia-agent-worker-request-v1", "tool": original["tool"],
            "arguments": original["arguments"], "profile_sha256": sha256(wire(worker)).hexdigest(),
            "catalog_sha256": worker["catalog_sha256"]}
    request = {**body, "request_sha256": sha256(wire(body)).hexdigest()}
    argv = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker", "--state-root", worker["state_root"]]
    for name in PIN_FIELDS:
        argv.extend(["--expected-" + name.replace("_", "-"), worker[name]])
    for root in worker["artifact_roots"]:
        argv.extend(["--artifact-root", root])
    if worker.get("native_helpers_manifest"):
        argv.extend(["--native-helpers-manifest", worker["native_helpers_manifest"],
                     "--expected-native-helpers-sha256", worker["native_helpers_sha256"]])
    if worker.get("selfhost_compiler_manifest"):
        argv.extend(["--selfhost-compiler-manifest", worker["selfhost_compiler_manifest"],
                     "--selfhost-compiler-sha256", worker["selfhost_compiler_sha256"]])
    if worker.get("selfhost_module_profile"):
        argv.extend(["--selfhost-module-profile", worker["selfhost_module_profile"]])
    if worker.get("selfhost_delivery_profile"):
        argv.extend(["--selfhost-delivery-profile", worker["selfhost_delivery_profile"]])
    if worker.get("selfhost_execution_profile"):
        argv.extend(["--selfhost-execution-profile", worker["selfhost_execution_profile"]])
    argv.append("--request-json-stdin")
    params = {"args": argv, "cpu_quota_percent": 100, "cwd": worker["working_directory"],
              "env": {"LC_ALL": "C.UTF-8",
                      "HIA_TRANSPORT_ARGUMENTS_SHA256": sha256(wire(original["arguments"])).hexdigest()},
              "executable": worker["python_executable"], "host": worker["host"],
              "memory_max_bytes": worker["memory_max_bytes"], "nice": 0,
              "stdin": (wire(request) + b"\n").decode(), "timeout_seconds": worker["timeout_seconds"]}
    return {"worker_request": request, "native_request": params}


def bind_native_owner(owner, original, worker):
    binding = native_binding(original, worker)
    params = binding["native_request"]
    require(owner.get("args") == params["args"]
            and owner.get("idempotency_key") == request_owner(original, worker)[1]
            and owner.get("request_digest") == sha256(wire(params)).hexdigest(),
            "original owner does not bind the exact request and resource limits")
    return binding


def publication_job(row, worker):
    response = row["response"]
    error = response.get("error", {})
    operation = response.get("operation", {})
    digest, _ = request_owner(row, worker)
    job = operation.get("job_id")
    require(response.get("contract_version") == "hepta.hia.agent-native.v1"
            and response.get("status") == "unknown" and response.get("request_id") == "hia_" + digest
            and error.get("code") == "HIA_OBSERVATION_UNAVAILABLE"
            and error.get("phase") == "runtime_observation" and error.get("retry_action") == "observe_original"
            and re.match(r"^(?:Complete terminal output could not be authenticated\. )?"
                         r"(?:stage=final_publication cause=publication_changed|stage=page_transport cause=unavailable)"
                         r" elapsed_us=[0-9]+(?: |$)", error.get("message", ""))
            and type(job) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", job)
            and operation == {"job_id": job, "host": worker["host"], "request_sha256": digest,
                              "report_artifact": None}, "not a bound publication observation")
    return job


def interrupted_prefix(prior, rows, worker, previous=None):
    require(prior.get("status") == "INCOMPLETE" and prior.get("schema") == SCHEMA
            and prior.get("scope", {}).get("mode") == "default" and "scene" not in prior
            and len(prior.get("sessions", [])) == 1 and prior["sessions"][0].get("normal_exit") is True,
            "recovery requires a single interrupted default scene and normal controller exit")
    pending, records = None, []
    for row in rows:
        if row["phase"] == "intent":
            require(pending is None and row["sequence"] == len(records) + 1, "missing original response")
            pending = row
        elif row["phase"] == "response":
            require(pending and all(wire(pending[k]) == wire(row[k]) for k in ("tool", "arguments", "sequence")),
                    "original intent and response differ")
            records.append(row)
            pending = None
        elif row["phase"] == "error":
            if (previous and pending and row is rows[-1] and row.get("error") == "generic MCP call was refused"
                    and prior.get("resumed_from", {}).get("prefix_calls") == len(previous)
                    and len(records) + 1 == len(previous)):
                # An interrupted read before domain observation retains the
                # parent's final UNKNOWN. No domain call may have been sent.
                protocol = prior["sessions"][0]["protocol"]
                job = publication_job(previous[-1], worker)
                require(all(p["request"].get("method") in ("initialize", "tools/list")
                            or (p["request"].get("method") == "tools/call" and
                                p["request"].get("params", {}).get("name") in ("process_list", "process_status"))
                            for p in protocol)
                        and disconnected_status(protocol, {"host": worker["host"], "job_id": job})
                        and all(wire(x[k]) == wire(y[k]) for x, y in zip(records, previous)
                                for k in ("tool", "arguments", "response"))
                        and all(wire(pending[k]) == wire(row[k]) == wire(previous[-1][k])
                                for k in ("tool", "arguments", "sequence")),
                        "interrupted owner read does not match original history")
                return previous
            # A previous gate stopped on a page observation before journaling
            # its typed response. Use the final original JSON-RPC pair only.
            require(pending and row is rows[-1] and row.get("error_type") == "ValueError"
                    and row.get("error") == "not a bound publication observation"
                    and all(wire(pending[k]) == wire(row[k]) for k in ("tool", "arguments", "sequence")),
                    "unbound transport failure")
            protocol = prior["sessions"][0].get("protocol", [])
            require(protocol, "missing original protocol")
            request, reply = protocol[-1]["request"], protocol[-1]["response"]
            require(request["method"] == "tools/call" and wire(request["id"]) == wire(reply["id"])
                    and wire(request["params"]) == wire({"name": row["tool"], "arguments": row["arguments"]})
                    and "error" not in reply, "original protocol changed")
            records.append({**pending, "response": reply["result"]["structuredContent"]})
            pending = None
    require(records and pending is None and all(r["response"]["status"] in ("completed", "rejected")
            for r in records[:-1]), "original request history is incomplete")
    publication_job(records[-1], worker)
    return records


def bind_prefix(records, jobs, worker):
    expected = {request_owner(row, worker)[1] for row in records}
    found = {owner["idempotency_key"]: owner for owner in jobs.values()}
    job = publication_job(records[-1], worker)
    require(expected == set(found) and len(jobs) == len(expected)
            and jobs.get(job, {}).get("idempotency_key") == request_owner(records[-1], worker)[1],
            "interrupted scene lacks its exact original owners")
    for row in records:
        bind_native_owner(found[request_owner(row, worker)[1]], row, worker)


def require_owner_coverage(originals, worker, owner_requests):
    """Repeated observations of one request share a single durable Worker."""
    profile = sha256(wire(worker)).hexdigest()
    expected = {request_digest(call, profile, worker["catalog_sha256"]) for call in originals}
    require(expected and len(owner_requests) == len(expected)
            and set(owner_requests.values()) == expected,
            "each distinct original HIA request must have exactly one Worker")


def bind_worker_report(raw, owner, originals, worker):
    observed = json.loads(raw)
    profile = sha256(wire(worker)).hexdigest()
    require(observed.get("schema") == "hia-agent-worker-report-v1" and observed.get("complete") is True
            and observed.get("profile_sha256") == profile
            and all(observed.get(key) == worker[key] for key in PIN_FIELDS), "original Worker report identity differs")
    matches = []
    for original in originals:
        digest = request_digest(original, profile, worker["catalog_sha256"])
        if digest == observed.get("request_sha256"):
            require(observed.get("tool") == original["tool"]
                    and wire(observed.get("response")) == wire(original["response"]),
                    "original Worker response differs from MCP delivery")
            key_name = "observation_key" if original["tool"] == "hia_describe" else "request_key"
            key = original["arguments"].get(key_name)
            identity = {"tool": original["tool"], **({"key": key} if key is not None else
                        {"readonly_request_sha256": digest})}
            require(owner.get("idempotency_key") == "hia-agent-" + sha256(wire(identity)).hexdigest(),
                    "original HIA request changed its durable owner key")
            matches.append(digest)
    require(matches, "Worker report does not belong to an original scene call")
    return observed


def leaf_client(worker):
    """Load the local scene from the same captured bytes as its report digest."""
    path = Path(__file__).with_name("leaf_session.py")
    require(path.resolve(strict=True) == path.absolute() and path.is_file(), "ordinary leaf scene source required")
    raw = path.read_bytes()
    spec = importlib.util.spec_from_file_location("cross_host_leaf_session", path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    manifest = worker.get("selfhost_compiler_manifest")
    pin = worker.get("selfhost_compiler_sha256")
    require(type(manifest) is str and Path(manifest).is_absolute() and ".." not in Path(manifest).parts
            and type(pin) is str and re.fullmatch(r"[0-9a-f]{64}", pin)
            and worker.get("selfhost_delivery_profile") == module.DELIVERY
            and worker.get("selfhost_execution_profile") == module.EXECUTION
            and not any(worker.get(key) is not None for key in ("selfhost_module_profile",
                "selfhost_module_native_helpers_sha256", "scalar_call_execution_profile",
                "hosted_scalar_object_profile", "worker_release_manifest", "worker_release_sha256")),
            "scalar leaf requires its own pinned delivery and execution installation")
    return module, sha256(raw).hexdigest()


def require_leaf_receipts(scene, installation, worker):
    records = scene["retained_builds"]
    require(len(records) == 2, "both explicit scalar leaf build receipts required")
    for record, field in zip(records, ("baseline_build", "candidate_build")):
        build = scene[field]
        producer = record.get("producer")
        require(type(producer) is dict and producer == record["native_build"].get("producer")
                and producer.get("producer_manifest_sha256") == worker["selfhost_compiler_sha256"]
                and producer.get("delivery_profile") == worker["selfhost_delivery_profile"]
                and producer.get("execution_profile") == worker["selfhost_execution_profile"]
                and sha256(wire({"producer": producer, "worker_source_sha256": worker["worker_sha256"]})).hexdigest()
                    == worker["backend_sha256"]
                and record.get("installation") == installation
                and record.get("native_artifact") == build["native_artifact"]
                and build.get("linker_used") is True
                and all(build.get(key) is False for key in ("llvm_codegen_used", "external_assembler_used")),
                "scalar leaf receipt does not bind the selected producer and emitted artifact")


def validate_config(config, output, remote_root):
    require(type(config) is dict and type(config.get("hia_worker")) is dict, "dedicated HIA Worker required")
    worker = config["hia_worker"]
    host_name = worker.get("host")
    require(set(config.get("hosts", {})) == {host_name}, "private lifecycle config must select exactly one Worker host")
    host = config["hosts"][host_name]
    require(host.get("execution_mode") == "operator" and host.get("platform") == "linux"
            and host.get("allow_execute") is True and host.get("allow_write") is True
            and host.get("allow_job_network") is True
            and host.get("allow_detached_fallback") is False,
            "existing Linux operator host with systemd ownership required")
    require(not any(host.get(name) for name in ("allowed_cwd_prefixes", "protected_path_prefixes",
                "protected_argument_substrings", "denied_executables", "allowed_dangerous_executables")),
            "operator config cannot claim command or path sandboxing")
    require(Path(config["state_dir"]) == output.parent / (output.name + ".controller-state")
            and config.get("controller_workspace_roots") == [str(output)], "fresh private controller namespace required")
    require(remote_root.is_absolute() and remote_root != Path("/")
            and host.get("remote_state_dir") == str(remote_root / "owner-state")
            and worker.get("state_root") == str(remote_root / "worker-state")
            and worker.get("artifact_roots") == [str(remote_root / "inputs")], "fresh remote private namespace required")
    require(not Path(worker["working_directory"]).is_relative_to(remote_root)
            and not remote_root.is_relative_to(Path(worker["working_directory"])),
            "mutable state must be disjoint from installed source")
    require(host.get("allowed_write_path_prefixes") == [str(remote_root)], "remote writes must remain in the private namespace")
    require(all(re.fullmatch(r"[0-9a-f]{64}", worker.get(key, "")) for key in PIN_FIELDS),
            "three actual Worker installation pins required")
    return host_name, host, worker


def module_profiles(compiler, backend, worker):
    producer = compiler.get("producer")
    require(type(producer) is dict and producer == backend.get("producer")
            and compiler.get("backend") == "hia-selfhost", "issued compiler and backend producers differ")
    generation = producer.get("module_installation", {})
    core = producer.get("native_core_installation", {})
    intake = producer.get("native_json_installation", {})
    scope = generation.get("scope", {})
    require(scope.get("generation") == 3 and type(scope.get("generation")) is int
            and scope.get("object_only_runtime") is True and scope.get("execution_authority") is False
            and scope.get("full_cold_qualification_inherited") is False
            and core.get("module_installation") == generation
            and intake.get("native_core_installation") == core
            and intake.get("manifest_sha256") == worker.get("selfhost_compiler_sha256")
            and core.get("native_helpers_sha256") == worker.get("selfhost_module_native_helpers_sha256"),
            "issued module profiles do not bind the selected M3 JSON/Core installation")
    require(backend.get("output_kinds") == ["object"]
            and backend.get("core_schemas") == ["hepta.hia.program.v8", "hepta.hia.program.v9"]
            and all(backend.get(name) is False for name in ("evaluate_supported", "adopt_supported",
                "rollback_supported", "slot_status_supported", "slot_invocation_supported"))
            and backend.get("native_core_admission") is True
            and backend.get("primitive_core_declaration_and_body_policy_owner") == "HIA"
            and backend.get("hosted_primitive_core_declaration_and_body_policy") is False
            and backend.get("native_raw_core_json_intake") is True
            and backend.get("json_environment_selectors") is False
            and backend.get("private_json_owner_descriptor_sha256") ==
                intake.get("private_json_owner_descriptor_sha256")
            and backend.get("hosted_boundaries") == intake.get("scope", {}).get("hosted_boundaries"),
            "issued backend lacks the explicit object-only native JSON/Core boundaries")
    return {"compiler": compiler, "backend": backend, "producer": producer}


def remote_probe_source():
    # No credentials, ambient configuration or arbitrary program input is read.
    return """import hashlib,json,os,pathlib,platform,subprocess,sys
root=pathlib.Path(sys.argv[1]); expected=sys.argv[2]; fresh=pathlib.Path(sys.argv[3]); mode=sys.argv[4]
assert root.is_absolute() and root.resolve(strict=True)==root
head=subprocess.check_output(['git','--no-replace-objects','-C',str(root),'rev-parse','HEAD'],timeout=20).decode().strip()
assert head==expected
dirty=subprocess.check_output(['git','--no-replace-objects','-C',str(root),'status','--porcelain','--untracked-files=no'],timeout=20)
assert not dirty
identity=hashlib.sha256(pathlib.Path('/etc/machine-id').read_bytes().strip()).hexdigest()
if mode=='prepare':
 assert not fresh.exists()
 fresh.mkdir(mode=0o700)
 (fresh/'inputs').mkdir(mode=0o700)
assert fresh.resolve(strict=True)==fresh and fresh.stat().st_uid==os.getuid() and fresh.stat().st_mode&0o077==0
print(json.dumps({'source':head,'tree':subprocess.check_output(['git','--no-replace-objects','-C',str(root),'rev-parse','HEAD^{tree}'],timeout=20).decode().strip(),'identity':{'system':platform.system(),'machine':platform.machine(),'node':platform.node(),'machine_identity_sha256':identity}},sort_keys=True))
"""


def run(args):
    require(sys.flags.isolated and sys.dont_write_bytecode, "run the gate with Python -I -B")
    original_output, hepta = args.output.resolve(), args.hepta.resolve()
    prior, recovered_calls, recovered_jobs = None, None, None
    if args.resume_after_scene or args.resume_publication:
        prior_dir = original_output
        history = []
        while (prior_dir / "resume-publication").exists():
            child = prior_dir / "resume-publication"
            require(child.resolve(strict=True) == child, "recovery directory cannot be aliased")
            binding = json.loads((child / "report.json").read_bytes()).get("resumed_from", {})
            require(binding.get("path") == str(prior_dir)
                    and binding.get("report_sha256") == sha256((prior_dir / "report.json").read_bytes()).hexdigest()
                    and binding.get("journal_sha256") == sha256((prior_dir / "journal.jsonl").read_bytes()).hexdigest()
                    and (child / "runtime-config.json").read_bytes() == (prior_dir / "runtime-config.json").read_bytes(),
                    "recovery history changed")
            history.append(prior_dir)
            prior_dir = child
        prior_raw = (prior_dir / "report.json").read_bytes()
        prior_journal = (prior_dir / "journal.jsonl").read_bytes()
        prior = json.loads(prior_raw)
        if args.resume_after_scene:
            recovered_calls, recovered_jobs = complete_scene_records(prior,
                [json.loads(row) for row in prior_journal.splitlines()], args.mode)
        output = prior_dir / ("resume-after-scene" if args.resume_after_scene else "resume-publication")
    else:
        output = original_output
        require(not output.exists() and not Path(str(output) + ".controller-state").exists(),
                "original output or controller state already exists; observe it instead of relaunching")
    require(not output.exists(), "recovery evidence already exists; observe the retained original recovery")
    require(sha256(args.runtime.read_bytes()).hexdigest() == args.runtime_sha256, "Runtime binary differs")
    config_raw = args.config.read_bytes()
    config = json.loads(config_raw)
    host_name, host, worker = validate_config(config, original_output, args.remote_root)
    if args.mode == "scalar-leaf":
        leaf, leaf_sha = leaf_client(worker)
        if prior is not None:
            require(prior.get("source", {}).get("leaf_session_sha256") == leaf_sha
                    and prior.get("gate_sha256") == sha256(Path(__file__).read_bytes()).hexdigest(),
                    "scalar leaf recovery changed its gate or original client")
    before = client_sources(hepta, args.hepta_revision)
    require(sha256((hepta / CLIENT_FILES[-1]).read_bytes()).hexdigest() == worker["catalog_sha256"],
            "local client catalog differs from configured Worker")
    output.mkdir(mode=0o700)
    write_new(output / "runtime-config.json", config_raw)
    report = {"schema": SCHEMA, "status": "STARTED", "checks": {}, "sessions": [],
              "gate_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
              "source": {"hepta_revision": args.hepta_revision, "client_files": before},
              "runtime": {"path": str(args.runtime), "sha256": args.runtime_sha256,
                          "binary_build_provenance_attested": False},
              "scope": {"dedicated_rust_mcp": True, "whole_worker_native": False,
                        "production_activated": False, "mode": args.mode}, "owners": {}}
    if args.mode == "scalar-leaf":
        report["source"]["leaf_session_sha256"] = leaf_sha
    if prior is not None:
        require(prior["source"] == report["source"] and prior["runtime"] == report["runtime"]
                and (original_output / "runtime-config.json").read_bytes() == config_raw,
                "recovery changed its original source, executable or runtime configuration")
        report["resumed_from"] = {"path": str(prior_dir), "report_sha256": sha256(prior_raw).hexdigest(),
            "journal_sha256": sha256(prior_journal).hexdigest(), "gate_sha256": prior["gate_sha256"],
            "original_scene_reexecuted": False}
        if args.resume_after_scene:
            report["scene"], report["installation"] = copy.deepcopy(prior["scene"]), prior["installation"]
        else:
            require(args.mode == "default", "publication recovery only supports the default scene")
            for folder in [*history, prior_dir]:
                recovered_calls = interrupted_prefix(json.loads((folder / "report.json").read_bytes()),
                    [json.loads(row) for row in (folder / "journal.jsonl").read_bytes().splitlines()],
                    worker, recovered_calls)
    transport = None
    journal = (output / "journal.jsonl").open("xb")
    counter = 0

    def event(value):
        journal.write(wire(value) + b"\n")
        journal.flush()
        os.fsync(journal.fileno())

    def command(argv, *, data=None, timeout=45):
        nonlocal counter
        counter += 1
        prefix = "%03d" % counter
        event({"phase": "command_intent", "sequence": counter, "argv": argv,
               "stdin_sha256": sha256(data or b"").hexdigest()})
        result = subprocess.run(argv, input=data, capture_output=True, timeout=timeout, check=False)
        write_new(output / (prefix + ".stdout"), result.stdout)
        write_new(output / (prefix + ".stderr"), result.stderr)
        event({"phase": "command_result", "sequence": counter, "returncode": result.returncode,
               "stdout_sha256": sha256(result.stdout).hexdigest(), "stderr_sha256": sha256(result.stderr).hexdigest()})
        require(result.returncode == 0 and result.stderr == b"", "SSH prerequisite failed; original streams retained")
        return result.stdout

    def observe_remote(mode):
        remote = [worker["python_executable"], "-I", "-B", "-c", remote_probe_source(),
                  worker["working_directory"], args.hepta_revision, str(args.remote_root), mode]
        return json.loads(command([*ssh_argv(host), shlex.join(remote)]))

    def close():
        nonlocal transport
        if transport is None:
            return
        current, transport = transport, None
        record = {"pid": current.process.pid, "initialize": current.initialized,
                  "protocol": current.protocol_records, "normal_exit": False}
        report["sessions"].append(record)
        try:
            current.process.stdin.close()
            record["exit_code"] = current.process.wait(timeout=10)
            trailing = current.pending_bytes + current.process.stdout.read()
            record["stdout_eof"] = True
            record["unconsumed_bytes"] = len(trailing.strip())
            record["normal_exit"] = record["exit_code"] == 0 and not trailing.strip()
            require(record["normal_exit"], "controller did not close normally within its original budget")
        finally:
            record["stderr"] = current.stderr()
            current.close()

    try:
        policy = command([*ssh_argv(host)[:1], "-G", *ssh_argv(host)[1:]]).decode()
        report["ssh_policy_sha256"] = sha256(policy.encode()).hexdigest()
        report["controller_identity"] = host_identity()
        report["remote_before"] = observe_remote("prepare" if prior is None else "observe")
        if prior is not None:
            require(prior["remote_before"] == report["remote_before"]
                    and prior["controller_identity"] == report["controller_identity"],
                    "recovery changed the original machines or remote source")
        distinct_hosts(report["controller_identity"], report["remote_before"]["identity"], policy)
        report["checks"]["distinct_machine_identity_and_actual_existing_SSH"] = True
        sys.path.insert(0, str(hepta))
        from tools.hia_agent_native_qualification import ToolClient, Session, scripted_loop
        from tools.hia_agent_native_transport import MCPStdio

        def opened():
            require(client_sources(hepta, args.hepta_revision) == before, "client source changed")
            require(args.config.read_bytes() == config_raw and sha256(args.runtime.read_bytes()).hexdigest()
                    == args.runtime_sha256, "selected config or Runtime binary changed")
            return MCPStdio([str(args.runtime), "mcp", "--path", str(original_output), "--runtime-config",
                             str(original_output / "runtime-config.json")], cwd=original_output, timeout=180)

        def generic(name, fields):
            result = original_read(transport, name, fields, event)
            event({"phase": "owner_response", "tool": name, "arguments": fields, "response": result})
            return result

        def owners():
            listing = generic("process_list", {"host": host_name})
            jobs = listing.get("jobs")
            require(listing.get("inventory_complete") is True and type(jobs) is list
                    and len(jobs) < 128, "complete bounded private job inventory required")
            return index_jobs(jobs, host_name)

        def observe_publication(name, fields, response, sequence, known=None):
            call = {"tool": name, "arguments": fields}
            original_job = None
            for _ in range(3):
                if response["status"] != "unknown":
                    return response
                job = publication_job({**call, "response": response}, worker)
                require(original_job is None or original_job == job, "observation changed Worker")
                original_job = job
                inventory = owners()
                require(known is None or inventory == known, "original inventory changed")
                require(job in inventory, "original Worker missing")
                owner, raw = owned_record(config, inventory[job], worker, host)
                bind_native_owner(owner, call, worker)
                terminal(generic("process_status", {"host": host_name, "job_id": job}), job)
                event({"phase": "observe_publication", "response": response, "sequence": sequence})
                response = transport.call(name, fields)
                require(owners() == inventory and owned_record(config, inventory[job], worker, host)[1] == raw,
                        "publication observation changed original owner")
            return response

        def retain_owners(jobs, phase):
            owner_requests = {}
            calls = {request_owner(row, worker)[0]: row for row in originals}
            for job_id, summary in jobs.items():
                owner, owner_raw = owned_record(config, summary, worker, host)
                status = terminal(generic("process_status", {"host": host_name, "job_id": job_id}), job_id)
                chunks = {"stdout": bytearray(), "stderr": bytearray()}
                for _ in range(512):
                    page = generic("process_read", {"host": host_name, "job_id": job_id, "limit": 16384,
                        "stdout_offset": len(chunks["stdout"]), "stderr_offset": len(chunks["stderr"])})
                    require(page.get("job_id") == job_id, "log read changed original owner")
                    for name in chunks:
                        size = status["log_bytes"][name]["stored"]
                        chunks[name].extend(page_bytes(page[name], len(chunks[name]), size))
                    if all(page[name]["eof"] for name in chunks):
                        break
                else:
                    raise ValueError("Worker log page bound exhausted")
                require(not chunks["stderr"], "original Worker wrote stderr")
                after = terminal(generic("process_status", {"host": host_name, "job_id": job_id}), job_id)
                require(status == after, "terminal changed during complete log read")
                observed = bind_worker_report(chunks["stdout"], owner, originals, worker)
                bind_native_owner(owner, calls[observed["request_sha256"]], worker)
                owner_requests[job_id] = observed["request_sha256"]
                require(owned_record(config, summary, worker, host)[1] == owner_raw, "durable Worker owner changed during observation")
                capture = {"owner": owner, "owner_sha256": sha256(owner_raw).hexdigest(), "terminal": status,
                           "stdout_sha256": sha256(chunks["stdout"]).hexdigest(),
                           "stderr_sha256": sha256(chunks["stderr"]).hexdigest()}
                if phase == "original":
                    write_new(output / (job_id + ".worker.json"), bytes(chunks["stdout"]))
                    write_new(output / (job_id + ".owner.json"), owner_raw)
                    report["owners"][job_id] = capture
                else:
                    require(capture == report["owners"][job_id], "restart changed original owner, terminal or complete logs")
            require_owner_coverage(originals, worker, owner_requests)
            report.setdefault("owner_requests", {})[phase] = owner_requests

        transport = opened()
        tools = transport.list_tools()
        catalog = json.loads((hepta / CLIENT_FILES[-1]).read_bytes())
        expected = {row["name"]: row for row in catalog["tools"]}
        actual = {row["name"]: row for row in tools if row["name"].startswith("hia_")}
        require(set(actual) == set(expected), "dedicated twelve-tool family differs")
        for name in expected:
            require(all(wire(actual[name].get(key)) == wire(expected[name][key])
                        for key in ("description", "inputSchema", "outputSchema")), "live HIA schema differs: " + name)
        if not args.resume_after_scene:
            prefix = recovered_calls or []
            known = owners()
            if prefix:
                bind_prefix(prefix, {k: owned_record(config, v, worker, host)[0] for k, v in known.items()}, worker)
                report["resumed_from"]["prefix_calls"] = len(prefix)
            else:
                require(not known, "private controller namespace already contains jobs")

            def dispatch(name, fields):
                index = len(client.records)
                call = {"tool": name, "arguments": fields}
                if index < len(prefix):
                    row = prefix[index]
                    require(wire(call) == wire({k: row[k] for k in call}), "original request changed")
                    if index + 1 < len(prefix):
                        return row["response"]
                    response = row["response"]
                else:
                    response = transport.call(name, fields)
                return observe_publication(name, fields, response, index + 1, known if index < len(prefix) else None)

            client = ToolClient(dispatch,
                                catalog_path=hepta / CLIENT_FILES[-1], journal=event)
            session = Session(client, prefix=args.campaign)
            installation = session.manifest["installation"]
            require(all(installation.get(key) == worker[key] for key in PIN_FIELDS), "actual Worker discovery differs")
            report["installation"] = installation
            if args.mode == "default":
                require(not worker.get("selfhost_module_profile"), "default lifecycle excludes an object-only module selection")
                report["scene"] = scripted_loop(session, target_slot=args.campaign + "/slot", source_format="hia-asm.v2")
                require(len(client.records) >= len(prefix), "original prefix was not fully consumed")
                require(set(row["tool"] for row in client.records) == set(expected), "default lifecycle did not use all twelve tools")
            elif args.mode == "scalar-leaf":
                report["scene"] = leaf.run(session, target_slot=args.campaign + "/slot")
            else:
                require(worker.get("selfhost_module_profile") ==
                        "module-built-classic-v9-generational-native-json-core-object-development-v1",
                        "module scene requires the explicit M3 JSON/Core installation")
                profiles = module_profiles(session.read_json(session.manifest["profile_manifests"]["compiler"]),
                    session.read_json(session.manifest["profile_manifests"]["backend"]), worker)
                from tools.hia_word_memory_cases import owned_program, expected as word_expected
                cases = [{"function": mode + "_" + order, "arguments": [16, 3, 0x123456789abcdef0, 4],
                          "expected": {"status": "returned", "values": [word_expected(mode, order, 16, 3, 0x123456789abcdef0, 4)]}}
                         for mode in ("load", "store") for order in ("le", "be")]
                session.freeze({"schema": "hepta.hia.agent.workload.v1", "cases": cases,
                                "warmup_iterations": 0, "repetitions": 1})
                candidate = session.import_program(owned_program())
                admitted = session.verify(candidate)
                require(all(row["status"] == "proved" for row in admitted["checks"]), "word Core admission failed")
                build = session.emit(candidate, receipts=[admitted["verification_receipt"]], kind="object")
                checked = session.encoding(candidate, build)
                require(all(row["status"] == "proved" for row in checked["checks"]), "word object encoding check failed")
                image = session.read(build["native_artifact"])
                require(image[:4] == b"\x7fELF", "actual ELF object was not returned")
                built = session.read_json(build["build_receipt"])
                encoded = session.read_json(checked["checks"][0]["evidence_artifact"])
                require(encoded.get("method") == "complete_native_rederivation"
                        and encoded.get("bytes_equal") is True and encoded.get("object_identity_equal") is True,
                        "object encoding lacks its complete fresh native rederivation")
                for observation in (built, encoded):
                    receipt = observation["native_build"]["producer_receipt"]
                    require(all(receipt.get(name) == profiles["producer"][name] for name in
                            ("module_installation", "native_core_installation", "native_json_installation"))
                            and receipt.get("artifact_sha256") == sha256(image).hexdigest()
                            and receipt.get("capture", {}).get("execution") == "sealed-memfd-exec"
                            and receipt.get("capture", {}).get("leader_reaped") is True
                            and receipt.get("capture", {}).get("returncode") == 0,
                            "original object or fresh encoding lacks the actual selected M3 compiler receipt")
                write_new(output / "word.o", image)
                report["scene"] = {"candidate": candidate, "admission": admitted, "build": build,
                    "encoding": checked, "object_bytes": len(image), "object_sha256": sha256(image).hexdigest(),
                    "object_executed": False, "build_receipt": built, "encoding_evidence": encoded,
                    "issued_profiles": profiles}
            originals = copy.deepcopy(client.records)
        else:
            originals = recovered_calls
            if args.mode == "default":
                require(set(row["tool"] for row in originals) == set(expected),
                        "original default scene did not complete all twelve tools")
            require(owners() == recovered_jobs, "recovery changed the original Worker inventory")
        if args.mode == "scalar-leaf":
            require(set(row["tool"] for row in originals) == set(expected),
                    "scalar leaf lifecycle did not use all twelve tools")
            require_leaf_receipts(report["scene"], report["installation"], worker)
        report["original_calls"] = originals
        original_jobs = owners()
        require(original_jobs, "dedicated HIA route produced no owned Workers")
        retain_owners(original_jobs, "original")
        report["checks"]["one_Worker_per_distinct_original_request_before_replay"] = True
        report["checks"]["actual_dedicated_HIA_scene_and_complete_original_Workers"] = True
        report["original_calls"] = originals
        close()
        transport = opened()
        require(owners() == original_jobs, "restart changed the inventory before replay")
        by_request = {digest: job for job, digest in report["owner_requests"]["original"].items()}
        for sequence, row in enumerate(originals, 1):
            job = by_request[request_owner(row, worker)[0]]
            owner, raw = owned_record(config, original_jobs[job], worker, host)
            bind_native_owner(owner, row, worker)
            require(sha256(raw).hexdigest() == report["owners"][job]["owner_sha256"],
                    "original owner changed before replay")
            response = transport.call(row["tool"], row["arguments"])
            response = observe_publication(row["tool"], row["arguments"], response, sequence, original_jobs)
            event({"phase": "restart_replay", "tool": row["tool"], "arguments": row["arguments"], "response": response})
            require(wire(response) == wire(row["response"]), "controller restart changed an original HIA response")
        require(owners() == original_jobs, "controller restart or exact replay created or changed a Worker owner")
        retain_owners(original_jobs, "restart")
        report["checks"]["controller_restart_preserves_original_requests_jobs_results_and_logs"] = True
        close()
        report["remote_after"] = observe_remote("observe")
        require(report["remote_after"] == report["remote_before"] and client_sources(hepta, args.hepta_revision) == before,
                "selected remote or local source changed")
        report["checks"]["same_remote_machine_source_and_clean_controller_exit"] = True
        report["status"] = "PASSED"
    except BaseException as error:
        report["status"] = "INCOMPLETE"
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        report["recovery"] = {"config": str(output / "runtime-config.json"),
            "journal": str(output / "journal.jsonl"), "replacement_launch_authorized": False}
        traceback.print_exc()
    finally:
        try:
            close()
        except BaseException as error:
            report["status"] = "INCOMPLETE"
            report["close_error"] = {"type": type(error).__name__, "message": str(error)}
        journal.close()
        write_new(output / "report.json", wire(report) + b"\n")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "config", "output", "remote-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-sha256", "hepta-revision", "campaign"):
        parser.add_argument("--" + name, required=True)
    recovery = parser.add_mutually_exclusive_group()
    recovery.add_argument("--resume-after-scene", action="store_true", help="Observe completed original scene owners and resume restart checks without rerunning the scene")
    recovery.add_argument("--resume-publication", action="store_true",
                          help="Continue a default scene interrupted by a bound terminal publication change")
    parser.add_argument("--mode", choices=("default", "m3-json-core", "scalar-leaf"), required=True)
    args = parser.parse_args(argv)
    report = run(args)
    print(json.dumps({"schema": SCHEMA, "status": report["status"], "checks": report["checks"],
                      "jobs": len(report["owners"]), "sessions": len(report["sessions"])}, sort_keys=True))
    return 0 if report["status"] == "PASSED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
