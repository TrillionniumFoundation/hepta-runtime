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
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import sys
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
    if args.resume_after_scene:
        prior_raw = (original_output / "report.json").read_bytes()
        prior_journal = (original_output / "journal.jsonl").read_bytes()
        prior = json.loads(prior_raw)
        recovered_calls, recovered_jobs = complete_scene_records(prior,
            [json.loads(row) for row in prior_journal.splitlines()], args.mode)
        output = original_output / "resume-after-scene"
    else:
        output = original_output
        require(not output.exists() and not Path(str(output) + ".controller-state").exists(),
                "original output or controller state already exists; observe it instead of relaunching")
    require(not output.exists(), "recovery evidence already exists; observe the retained original recovery")
    require(sha256(args.runtime.read_bytes()).hexdigest() == args.runtime_sha256, "Runtime binary differs")
    config_raw = args.config.read_bytes()
    config = json.loads(config_raw)
    host_name, host, worker = validate_config(config, original_output, args.remote_root)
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
    if prior is not None:
        require(prior["source"] == report["source"] and prior["runtime"] == report["runtime"]
                and (original_output / "runtime-config.json").read_bytes() == config_raw,
                "recovery changed its original source, executable or runtime configuration")
        report["resumed_from"] = {"path": str(original_output), "report_sha256": sha256(prior_raw).hexdigest(),
            "journal_sha256": sha256(prior_journal).hexdigest(), "gate_sha256": prior["gate_sha256"],
            "original_scene_reexecuted": False}
        report["scene"], report["installation"] = copy.deepcopy(prior["scene"]), prior["installation"]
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
            event({"phase": "owner_intent", "tool": name, "arguments": fields})
            result = generic_result(transport.rpc("tools/call", {"name": name, "arguments": fields}))
            event({"phase": "owner_response", "tool": name, "arguments": fields, "response": result})
            return result

        def owners():
            listing = generic("process_list", {"host": host_name})
            jobs = listing.get("jobs")
            require(listing.get("inventory_complete") is True and type(jobs) is list
                    and len(jobs) < 128, "complete bounded private job inventory required")
            return index_jobs(jobs, host_name)

        def retain_owners(jobs, phase):
            owner_requests = {}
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
        if prior is None:
            require(not owners(), "private controller namespace already contains jobs")
            client = ToolClient(lambda name, fields: transport.call(name, fields),
                                catalog_path=hepta / CLIENT_FILES[-1], journal=event)
            session = Session(client, prefix=args.campaign)
            installation = session.manifest["installation"]
            require(all(installation.get(key) == worker[key] for key in PIN_FIELDS), "actual Worker discovery differs")
            report["installation"] = installation
            if args.mode == "default":
                require(not worker.get("selfhost_module_profile"), "default lifecycle excludes an object-only module selection")
                report["scene"] = scripted_loop(session, target_slot=args.campaign + "/slot", source_format="hia-asm.v2")
                require(set(row["tool"] for row in client.records) == set(expected), "default lifecycle did not use all twelve tools")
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
        report["original_calls"] = originals
        original_jobs = owners()
        require(original_jobs, "dedicated HIA route produced no owned Workers")
        retain_owners(original_jobs, "original")
        report["checks"]["one_Worker_per_distinct_original_request_before_replay"] = True
        report["checks"]["actual_dedicated_HIA_scene_and_complete_original_Workers"] = True
        report["original_calls"] = originals
        close()
        transport = opened()
        for row in originals:
            response = transport.call(row["tool"], row["arguments"])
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
    parser.add_argument("--resume-after-scene", action="store_true", help="Observe completed original scene owners and resume restart checks without rerunning the scene")
    parser.add_argument("--mode", choices=("default", "m3-json-core"), required=True)
    args = parser.parse_args(argv)
    report = run(args)
    print(json.dumps({"schema": SCHEMA, "status": report["status"], "checks": report["checks"],
                      "jobs": len(report["owners"]), "sessions": len(report["sessions"])}, sort_keys=True))
    return 0 if report["status"] == "PASSED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
