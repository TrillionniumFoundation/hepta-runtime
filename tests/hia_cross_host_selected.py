#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualify actual installed Worker selection, frozen owners and native leases.

Two complete operator-supplied installations and two already initialized native
ledgers are required. No fixture subject, replacement job, install mutation,
terminal-proof fabrication or lease-release helper is accepted by this gate.
"""
from __future__ import annotations

import argparse
import base64
import copy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess
import sys
import traceback

import importlib.util

path = Path(__file__).with_name("hia_selected_release_prepare.py")
spec = importlib.util.spec_from_file_location("selected_preparation", path)
prep = importlib.util.module_from_spec(spec)
exec(compile(path.read_bytes(), str(path), "exec"), prep.__dict__)
gate = prep.gate
require, wire, write_new = gate.require, gate.wire, gate.write_new
SCHEMA = "hepta.runtime.cross-host-selected-release.v1"
NATIVE_FIELDS = ("args", "cpu_quota_percent", "cwd", "env", "executable", "host",
                 "memory_max_bytes", "nice", "stdin", "timeout_seconds")
REMOTE_READER = r'''
import base64,hashlib,json,os,pathlib,stat,sys
rows=json.load(sys.stdin); result={}
assert type(rows) is dict and len(rows)<=16
stamp=lambda s:(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
for name,row in rows.items():
 p=pathlib.Path(row['path']); limit=row['limit']
 assert p.is_absolute() and p.resolve(strict=False)==p and type(limit) is int and 0<limit<=4<<20
 try: fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
 except FileNotFoundError:
  assert row.get('optional') is True
  result[name]={'missing':True,'path':str(p)};continue
 with os.fdopen(fd,'rb') as f:
  before=os.fstat(f.fileno())
  assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid in (0,os.geteuid()) and not before.st_mode&0o022 and 0<before.st_size<=limit
  raw=f.read(limit+1);after=os.fstat(f.fileno())
 assert len(raw)==before.st_size and stamp(before)==stamp(after)==stamp(p.lstat())
 result[name]={'path':str(p),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'base64':base64.b64encode(raw).decode(),'mode':stat.S_IMODE(before.st_mode)}
print(json.dumps(result,sort_keys=True,separators=(',',':')))
'''
REMOTE_PREREQUISITES = r'''
import hashlib,json,os,pathlib,platform,subprocess,sys
r=json.load(sys.stdin); source=pathlib.Path(r['source']); root=pathlib.Path(r['root'])
assert source.resolve(strict=True)==source and root.resolve(strict=True)==root
assert root.stat().st_uid==os.geteuid() and root.stat().st_mode&0o7777==0o700
git=lambda *a:subprocess.check_output(['git','--no-replace-objects','-C',str(source),*a],timeout=20)
head=git('rev-parse','HEAD').decode().strip();assert head==r['revision'] and not git('status','--porcelain','--untracked-files=no')
for name in ('owner-state','worker-state'): assert not (root/name).exists()
print(json.dumps({'source':head,'tree':git('rev-parse','HEAD^{tree}').decode().strip(),'identity':{'system':platform.system(),'machine':platform.machine(),'node':platform.node(),'machine_identity_sha256':hashlib.sha256(pathlib.Path('/etc/machine-id').read_bytes().strip()).hexdigest()}},sort_keys=True))
'''


def validate_pair(configs, output, remote_root):
    require(set(configs) == {"a", "b"}, "two explicit real release selections required")
    baseline = None
    for name, config in configs.items():
        worker = config["hia_worker"]
        require(set(config["hosts"]) == {worker["host"]}, "exactly one private remote host required")
        host = config["hosts"][worker["host"]]
        require(host.get("platform") == "linux" and host.get("execution_mode") == "operator"
                and host.get("allow_execute") is True and host.get("allow_write") is True
                and host.get("allow_job_network") is True and host.get("allow_detached_fallback") is False,
                "existing Linux systemd operator authority required")
        require(not any(host.get(key) for key in ("allowed_cwd_prefixes", "protected_path_prefixes",
                "protected_argument_substrings", "denied_executables", "allowed_dangerous_executables")),
                "operator profile cannot claim isolated command restrictions")
        require(Path(config["state_dir"]) == Path(str(output) + ".controller-state")
                and config.get("controller_workspace_roots") == [str(output)]
                and host["remote_state_dir"] == str(remote_root / "owner-state")
                and worker["state_root"] == str(remote_root / "worker-state")
                and host["allowed_write_path_prefixes"] == [str(remote_root)],
                "selection must preserve the same fresh private state and write authority")
        require(remote_root.is_absolute() and remote_root != Path("/")
                and not Path(worker["working_directory"]).is_relative_to(remote_root)
                and not remote_root.is_relative_to(Path(worker["working_directory"])),
                "source and mutable namespaces must be disjoint")
        require(worker["timeout_seconds"] == 120 and worker["memory_max_bytes"] == 1 << 30,
                "retain the ordinary 120-second / 1-GiB Worker budget")
        require(prep.SELECTION_FIELDS <= set(worker)
                and all(re.fullmatch(r"[0-9a-f]{64}", worker[key]) for key in
                        (*gate.PIN_FIELDS, "worker_release_sha256", "worker_release_ledger_sha256")),
                "explicit complete installed-release selection required")
        remaining = copy.deepcopy(config)
        for key in prep.SELECTION_FIELDS | prep.OVERRIDE_FIELDS:
            remaining["hia_worker"].pop(key, None)
        if baseline is None:
            baseline = remaining
        else:
            require(remaining == baseline and prep.authority(config) == prep.authority(configs["a"])
                    and worker["catalog_sha256"] == configs["a"]["hia_worker"]["catalog_sha256"],
                    "release upgrade changed authority, protocol, resources or an unrelated option")
    require(configs["a"]["hia_worker"]["worker_release_sha256"] !=
            configs["b"]["hia_worker"]["worker_release_sha256"], "two different real subjects required")
    return configs["a"]["hia_worker"]["host"], configs["a"]["hosts"][configs["a"]["hia_worker"]["host"]]


def validate_frozen(value, raw, job, config, subject_raw, ledger_raw):
    worker, params = value["prepared"]["worker"], value["prepared"]["params"]
    profile = value["prepared"]["profile"]
    subject = prep.parse_subject(subject_raw, profile["worker_release_sha256"], profile)
    require(value.get("schema") == "hepta.hia.worker-release-request-owner.v1"
            and value["job_id"] == job["id"] and value["owner_key"] == job["idempotency_key"]
            and value["authority"] == prep.authority(config)
            and value["capture"] == {"subject_json": subject_raw.decode(),
                "subject_sha256": sha256(subject_raw).hexdigest(), "profile_json": wire(profile).decode()}
            and profile == config["hia_worker"]
            and value["ledger"] == {"config_path": profile["worker_release_ledger_config"],
                "config_sha256": sha256(ledger_raw).hexdigest(), "config_json": ledger_raw.decode()},
            "frozen original owner differs from its actual selected release or authority")
    body = {key: worker[key] for key in ("schema", "tool", "arguments", "profile_sha256", "catalog_sha256")}
    digest = sha256(wire(body)).hexdigest()
    require(worker["schema"] == "hia-agent-worker-request-v1" and worker["request_sha256"] == digest
            and worker["profile_sha256"] == sha256(wire(profile)).hexdigest()
            and worker["catalog_sha256"] == profile["catalog_sha256"]
            and worker["tool"] == value["tool"] and worker["arguments"] == value["transport_arguments"],
            "frozen original Worker body or profile differs")
    explicit = worker["arguments"].get("observation_key" if worker["tool"] == "hia_describe" else "request_key")
    key = "hia-agent-" + sha256(wire({"tool": worker["tool"], **({"key": explicit} if explicit is not None
                                    else {"readonly_request_sha256": digest})})).hexdigest()
    argv = ["-B", "-E", "-s", "-m", "hepta.hia_agent_worker", "--state-root", profile["state_root"]]
    for name in gate.PIN_FIELDS:
        argv.extend(["--expected-" + name.replace("_", "-"), profile[name]])
    for root in profile["artifact_roots"]:
        argv.extend(["--artifact-root", root])
    argv.extend(["--native-helpers-manifest", profile["native_helpers_manifest"],
                 "--expected-native-helpers-sha256", profile["native_helpers_sha256"], "--request-json-stdin"])
    expected = {"args": argv, "cpu_quota_percent": 100, "cwd": profile["working_directory"],
        "env": {"LC_ALL": "C.UTF-8", "HIA_TRANSPORT_ARGUMENTS_SHA256": sha256(wire(value["transport_arguments"])).hexdigest()},
        "executable": profile["python_executable"], "host": profile["host"],
        "memory_max_bytes": profile["memory_max_bytes"], "nice": 0,
        "stdin": (wire(worker) + b"\n").decode(), "timeout_seconds": profile["timeout_seconds"]}
    require({name: params[name] for name in NATIVE_FIELDS} == expected and params["idempotency_key"] == key
            and key == value["owner_key"] and job["request_digest"] == sha256(wire(expected)).hexdigest(),
            "frozen native request, stdin, limits or key changed")
    lease_subject = {"subject_sha256": sha256(subject_raw).hexdigest(),
        "collection_sha256": subject["collection"]["sha256"], "inventory_sha256": subject["worker"]["inventory_sha256"],
        "authority_sha256": sha256(wire(value["authority"])).hexdigest()}
    require(value["lease_subject"] == lease_subject, "original lease subject differs")
    lease = {"schema": "hepta.hia.worker-release-lease.v1", "owner_key": key, "job_id": job["id"],
             "subject_sha256": lease_subject["subject_sha256"], "authority_sha256": lease_subject["authority_sha256"]}
    return {"owner_key": key, "owner_sha256": sha256(raw).hexdigest(), "job_id": job["id"],
        "job_dir": job["remote_job_dir"], "unit": job["unit"], "request_digest": job["request_digest"],
        **lease_subject, "lease_sha256": sha256(wire(lease)).hexdigest(),
        "job_sha256": sha256(b"hepta.hia.worker-release-job.v1\0" + job["id"].encode()).hexdigest()}


def validate_release(binding, files, observed, ledger, ledger_pin):
    raw = files.get("worker-release-terminal.json")
    require(raw is not None, "MCP completion has no durable original terminal lease proof")
    proof = json.loads(raw)
    require(wire(proof) + b"\n" == raw and proof.get("schema") == "hepta.hia.worker-release-terminal-proof.v1"
            and proof["bindings"] == binding
            and proof["request_sha256"] == sha256(files["request.json"]).hexdigest()
            and proof["started_sha256"] == sha256(files["started.json"]).hexdigest(),
            "terminal proof differs from the exact original owner and remote request")
    evidence = proof["evidence"]
    require(evidence.get("schema") == "hepta.hia.worker-cgroup-observation.v1"
            and all(evidence.get(key) == binding[key] for key in ("job_id", "request_digest", "subject_sha256"))
            and evidence.get("kernel_cgroup_empty") is True
            and evidence.get("origin_sha256") == sha256(files["worker-release-cgroup.json"]).hexdigest()
            and evidence.get("exit_sha256") == sha256(files["exit.json"]).hexdigest()
            and evidence.get("witness_sha256") == sha256(files["exit.witness.json"]).hexdigest()
            and all(evidence.get(key) is False for key in ("lease_release_authorized",
                "installed_release_deletion_authorized", "business_effect_success_claimed",
                "hostile_operator_containment_claimed")), "terminal proof lacks the original kernel custody evidence")
    require(observed.get("schema") == "hepta.hia.installed-release-ledger-helper-result.v1"
            and observed.get("operation") == "observe" and observed.get("status") == "OBSERVED"
            and observed.get("subject_sha256") == binding["subject_sha256"]
            and observed.get("collection_sha256") == binding["collection_sha256"]
            and observed.get("worker_inventory_sha256") == binding["inventory_sha256"]
            and observed.get("authority_sha256") == binding["authority_sha256"]
            and observed.get("lease_sha256") == binding["lease_sha256"]
            and observed.get("body_sha256") == binding["request_digest"]
            and observed.get("job_sha256") == binding["job_sha256"]
            and observed.get("retained_lease") == {"lease": binding["lease_sha256"],
                "body": binding["request_digest"], "job": binding["job_sha256"],
                "receipt": sha256(raw).hexdigest(), "state": 3}
            and observed.get("state_sha256") == sha256(files["ledger.bin"]).hexdigest()
            and observed.get("state_bytes") == len(files["ledger.bin"])
            and type(observed.get("sequence")) is int and observed["sequence"] >= 4
            and observed.get("phase") in (1, 2)
            and all(observed.get(key) is False for key in ("changed", "pending_intent", "recovered_original_update",
                "process_launch_authorized", "installed_release_deletion_authorized"))
            and observed.get("native_policy") is True and observed.get("captured_sources_rechecked") is True
            and observed.get("config_sha256") == ledger_pin
            and all(observed.get(key + "_sha256") == ledger[key]["sha256"]
                    for key in ("helper", "policy_image", "policy_source"))
            and observed.get("module_sha256") == {key: row["sha256"] for key, row in ledger["modules"].items()},
            "native ledger has not released the exact original lease with its durable terminal proof")
    return {"proof_sha256": sha256(raw).hexdigest(), "lease_sha256": binding["lease_sha256"],
            "state": 3, "sequence": observed["sequence"], "state_sha256": observed["state_sha256"]}


def run(args):
    require(sys.flags.isolated and sys.dont_write_bytecode, "run with Python -I -B")
    output, hepta = args.output.resolve(), args.hepta.resolve()
    require(not output.exists() and not Path(str(output) + ".controller-state").exists(),
            "preserve original state; do not rerun an uncertain selected lifecycle")
    inputs = {key: path.read_bytes() for key, path in (("a", args.config_a), ("b", args.config_b))}
    configs = {key: json.loads(raw) for key, raw in inputs.items()}
    host_name, host = validate_pair(configs, output, args.remote_root)
    require(sha256(args.runtime.read_bytes()).hexdigest() == args.runtime_sha256, "explicit Runtime binary differs")
    sources = gate.client_sources(hepta, args.hepta_revision)
    catalog_raw = args.catalog.read_bytes()
    require(sha256(catalog_raw).hexdigest() == args.catalog_sha256 == configs["a"]["hia_worker"]["catalog_sha256"],
            "selected catalog must match the actual compiled Runtime profile")
    output.mkdir(mode=0o700)
    for name, raw in inputs.items():
        write_new(output / ("config-" + name + ".json"), raw)
    write_new(output / "selected-catalog.json", catalog_raw)
    report = {"schema": SCHEMA, "status": "STARTED", "checks": {}, "sessions": [], "phases": {},
        "client_source": {"hepta_revision": args.hepta_revision, "files": sources},
        "working_directory_source": {"root": str(args.worker_source), "revision": args.worker_revision},
        "runtime": {"path": str(args.runtime), "sha256": args.runtime_sha256,
                    "catalog_sha256": args.catalog_sha256},
        "gate_sources": {p.name: sha256(p.read_bytes()).hexdigest() for p in
                         (Path(__file__), Path(prep.__file__), Path(gate.__file__))},
        "scope": {"production_activated": False, "subjects_created": False,
                  "worker_timeout_seconds": 120, "installation_deletion_tested": False,
                  "installed_construction_qualification_inherited": False,
                  "terminal_consumer": "successful-original-native-owner"}, "lease_observations": []}
    journal = (output / "journal.jsonl").open("xb")
    transport = None
    command_number = 0
    captures, initial_business, previous_proofs = {}, {}, {}
    calls_by_release = {}

    def event(row):
        journal.write(wire(row) + b"\n"); journal.flush(); os.fsync(journal.fileno())

    def remote(argv, data=b"", timeout=45):
        nonlocal command_number
        command_number += 1
        prefix = "remote-%04d" % command_number
        event({"phase": "remote_intent", "sequence": command_number, "argv": argv,
               "stdin_sha256": sha256(data).hexdigest()})
        write_new(output / (prefix + ".stdin"), data)
        result = subprocess.run([*gate.ssh_argv(host), shlex.join(argv)], input=data,
                                capture_output=True, timeout=timeout)
        write_new(output / (prefix + ".stdout"), result.stdout)
        write_new(output / (prefix + ".stderr"), result.stderr)
        event({"phase": "remote_result", "sequence": command_number, "returncode": result.returncode,
               "stdout_sha256": sha256(result.stdout).hexdigest(), "stderr_sha256": sha256(result.stderr).hexdigest()})
        require(result.returncode == 0 and not result.stderr, "private remote observation failed; exact streams retained")
        return json.loads(result.stdout)

    def read_remote(rows):
        observed = remote([args.observation_python, "-I", "-S", "-B", "-c", REMOTE_READER], wire(rows))
        require(set(observed) == set(rows), "private file observation members differ")
        result = {}
        for name, row in observed.items():
            if row.get("missing") is True:
                require(rows[name].get("optional") is True, "required original evidence is missing")
                result[name] = None
            else:
                raw = base64.b64decode(row["base64"], validate=True)
                require(len(raw) == row["bytes"] and sha256(raw).hexdigest() == row["sha256"],
                        "private file capture differs from complete bytes")
                result[name] = raw
        return result

    def opened(selection):
        require(gate.client_sources(hepta, args.hepta_revision) == sources
                and sha256(args.runtime.read_bytes()).hexdigest() == args.runtime_sha256
                and args.catalog.read_bytes() == catalog_raw
                and all((output / ("config-" + name + ".json")).read_bytes() == raw
                        for name, raw in inputs.items()), "selected executable or client input changed")
        return MCPStdio([str(args.runtime), "mcp", "--path", str(output), "--runtime-config",
                        str(output / ("config-" + selection + ".json"))], cwd=output, timeout=180)

    def close():
        nonlocal transport
        if transport is None:
            return
        current, transport = transport, None
        row = {"pid": current.process.pid, "protocol": current.protocol_records}
        report["sessions"].append(row)
        try:
            current.process.stdin.close(); row["exit_code"] = current.process.wait(timeout=10)
            tail = current.pending_bytes + current.process.stdout.read()
            row["unconsumed_bytes"] = len(tail.strip()); row["stderr"] = current.stderr()
            require(row["exit_code"] == 0 and not tail.strip(), "controller did not exit normally")
        finally:
            current.close()

    def generic(tool, fields):
        event({"phase": "owner_intent", "tool": tool, "arguments": fields})
        response = gate.generic_result(transport.rpc("tools/call", {"name": tool, "arguments": fields}))
        event({"phase": "owner_response", "tool": tool, "arguments": fields, "response": response})
        return response

    def owners():
        listing = generic("process_list", {"host": host_name})
        require(listing.get("inventory_complete") is True and len(listing.get("jobs", [])) <= 16,
                "complete bounded private original job inventory required")
        return gate.index_jobs(listing["jobs"], host_name)

    def snapshot(jobs, release, phase):
        config = configs[release]
        worker = config["hia_worker"]
        retained = captures[release]
        folder = output / phase
        folder.mkdir(mode=0o700)
        report["phases"][phase] = {}
        results = {}
        owner_requests = {}
        for job_id, summary in jobs.items():
            job, job_raw = gate.owned_record(config, summary, worker, host)
            owner_path = Path(config["state_dir"]) / "hia-worker-release-owners" / (job["idempotency_key"] + ".json")
            frozen_raw, _ = prep.ordinary(owner_path, 4 << 20)
            require(stat.S_IMODE(owner_path.stat().st_mode) == 0o600, "frozen owner is not private")
            frozen = json.loads(frozen_raw)
            binding = validate_frozen(frozen, frozen_raw, job, config, retained["subject"], retained["ledger"])
            status = gate.terminal(generic("process_status", {"host": host_name, "job_id": job_id}), job_id)
            streams = {"stdout": bytearray(), "stderr": bytearray()}
            for _ in range(512):
                page = generic("process_read", {"host": host_name, "job_id": job_id, "limit": 16384,
                    "stdout_offset": len(streams["stdout"]), "stderr_offset": len(streams["stderr"])})
                require(page.get("job_id") == job_id, "log observation changed original job")
                for name in streams:
                    streams[name].extend(gate.page_bytes(page[name], len(streams[name]), status["log_bytes"][name]["stored"]))
                if all(page[name]["eof"] for name in streams):
                    break
            else:
                raise ValueError("original output exceeds fixed observation bound")
            require(not streams["stderr"] and generic("process_status", {"host": host_name, "job_id": job_id}) == status,
                    "original successful terminal or complete logs changed")
            observed = gate.bind_worker_report(bytes(streams["stdout"]), job, calls_by_release[release], worker)
            owner_requests[job_id] = observed["request_sha256"]
            business = {"owner_sha256": sha256(job_raw).hexdigest(), "frozen_owner_sha256": sha256(frozen_raw).hexdigest(),
                "terminal": status, "stdout_sha256": sha256(streams["stdout"]).hexdigest(),
                "stderr_sha256": sha256(streams["stderr"]).hexdigest()}
            if job_id in initial_business:
                require(business == initial_business[job_id], "restart/upgrade changed the frozen original Worker")
            else:
                initial_business[job_id] = business
            for suffix, raw in (("owner.json", job_raw), ("frozen.json", frozen_raw),
                                ("stdout", bytes(streams["stdout"])), ("stderr", bytes(streams["stderr"]))):
                write_new(folder / (job_id + "." + suffix), raw)
            ledger = json.loads(retained["ledger"])
            query = {"schema": "hepta.hia.installed-release-ledger-helper-request.v1", "operation": "observe",
                "subject_sha256": binding["subject_sha256"], "lease_sha256": binding["lease_sha256"],
                "body_sha256": binding["request_digest"], "job_sha256": binding["job_sha256"]}
            observed = remote([args.observation_python, "-I", "-S", "-B", ledger["helper"]["path"],
                "--config", worker["worker_release_ledger_config"], "--config-sha256",
                worker["worker_release_ledger_sha256"]], wire(query) + b"\n", timeout=20)
            rows = {name: {"path": job["remote_job_dir"] + "/" + name, "limit": bound, "optional": optional}
                for name, bound, optional in (("request.json", 4 << 20, False), ("started.json", 16384, False),
                    ("worker-release-cgroup.json", 16384, False), ("exit.json", 1 << 20, False),
                    ("exit.witness.json", 4096, False), ("worker-release-terminal.json", 32768, True))}
            rows["ledger.bin"] = {"path": ledger["journal_root"] + "/ledger.bin", "limit": 1 << 20}
            files = read_remote(rows)
            for name, raw in files.items():
                if raw is not None:
                    write_new(folder / (job_id + ".remote-" + name), raw)
            row = {"business": business, "bindings": binding, "ledger_observation": observed}
            report["phases"][phase][job_id] = row
            try:
                row["release"] = validate_release(binding, files, observed, ledger, worker["worker_release_ledger_sha256"])
                proof = row["release"]["proof_sha256"]
                require(job_id not in previous_proofs or previous_proofs[job_id] == proof,
                        "a consumed lease changed its original durable proof")
                previous_proofs[job_id] = proof
                results[job_id] = True
            except ValueError as error:
                row["release_hold"] = str(error)
                report["lease_observations"].append({"phase": phase, "job_id": job_id, "reason": str(error)})
                results[job_id] = False
            require(owner_path.read_bytes() == frozen_raw and gate.owned_record(config, summary, worker, host)[1] == job_raw,
                    "read-only lease inspection changed original controller records")
        gate.require_owner_coverage(calls_by_release[release], worker, owner_requests)
        report.setdefault("owner_requests", {})[phase] = owner_requests
        return results

    try:
        policy = subprocess.run([*gate.ssh_argv(host)[:1], "-G", *gate.ssh_argv(host)[1:]],
                                capture_output=True, timeout=15, check=True)
        require(not policy.stderr, "existing SSH policy observation failed")
        report["ssh_policy_sha256"] = sha256(policy.stdout).hexdigest()
        report["controller_identity"] = gate.host_identity()
        report["remote_before"] = remote([args.observation_python, "-I", "-S", "-B", "-c", REMOTE_PREREQUISITES],
            wire({"source": str(args.worker_source), "revision": args.worker_revision, "root": str(args.remote_root)}))
        gate.distinct_hosts(report["controller_identity"], report["remote_before"]["identity"], policy.stdout.decode())
        for release in ("a", "b"):
            worker = configs[release]["hia_worker"]
            require(worker["working_directory"] == str(args.worker_source), "actual Worker source locator differs")
            raw = read_remote({"subject": {"path": worker["worker_release_manifest"], "limit": 1 << 20},
                               "ledger": {"path": worker["worker_release_ledger_config"], "limit": 65536},
                               "installation-receipt": {"path": str(getattr(args, "receipt_" + release)), "limit": 1 << 20}})
            subject = prep.parse_subject(raw["subject"], worker["worker_release_sha256"], worker)
            receipt = json.loads(raw["installation-receipt"])
            require(subject["installation_receipt"] == {"schema": "hepta.hia.native-worker-install.v1",
                        "bytes": len(raw["installation-receipt"]), "sha256": sha256(raw["installation-receipt"]).hexdigest()}
                    and receipt.get("schema") == "hepta.hia.native-worker-install.v1",
                    "subject lacks the exact original real Worker installation receipt")
            require(all(worker.get(name) == value for name, value in subject["profile_overrides"].items()),
                    "gate requires the explicit selected profile, not placeholder installation pins")
            ledger = json.loads(raw["ledger"])
            require(wire(ledger) + b"\n" == raw["ledger"] and sha256(raw["ledger"]).hexdigest() == worker["worker_release_ledger_sha256"]
                    and ledger["subject"] == {"path": worker["worker_release_manifest"], "sha256": worker["worker_release_sha256"]}
                    and ledger["authority_sha256"] == sha256(wire(prep.authority(configs[release]))).hexdigest()
                    and Path(ledger["journal_root"]).is_relative_to(args.remote_root),
                    "prepared native ledger differs from its exact subject and private authority")
            captures[release] = raw
            for name, data in raw.items():
                write_new(output / (release + "-" + name + ".json"), data)
        subjects = {name: json.loads(rows["subject"]) for name, rows in captures.items()}
        require(json.loads(captures["a"]["ledger"])["journal_root"] != json.loads(captures["b"]["ledger"])["journal_root"],
                "distinct real release subjects need separate original ledgers")
        report["selection_difference"] = {"different_collection": subjects["a"]["collection"] != subjects["b"]["collection"],
            "different_worker_identity": subjects["a"]["identity"] != subjects["b"]["identity"],
            "different_installation_root": subjects["a"]["worker"]["installation_root"] != subjects["b"]["worker"]["installation_root"]}
        require(any(report["selection_difference"].values()), "selection does not change a real installation identity")
        sys.path.insert(0, str(hepta))
        from tools.hia_agent_native_transport import MCPStdio
        from tools.hia_agent_native_qualification import ToolClient, Session

        def client():
            return ToolClient(lambda tool, fields: transport.call(tool, fields),
                              catalog_path=output / "selected-catalog.json", journal=event)

        transport = opened("a")
        expected = {row["name"]: row for row in json.loads(catalog_raw)["tools"]}
        actual = {row["name"]: row for row in transport.list_tools() if row["name"].startswith("hia_")}
        require(set(actual) == set(expected) and all(all(wire(actual[name][key]) == wire(expected[name][key])
                for key in ("description", "inputSchema", "outputSchema")) for name in expected),
                "actual compiled dedicated catalog differs")
        require(not owners(), "private controller already contains Worker jobs")
        first = client(); first_session = Session(first, prefix=args.campaign + "/a")
        require(all(first_session.manifest["installation"].get(name) == value
                    for name, value in subjects["a"]["identity"].items()), "installed release A discovery differs")
        first_artifact = first_session.artifact("selected release A: " + args.campaign)
        calls_by_release["a"] = copy.deepcopy(first.records)
        mutation_a = copy.deepcopy(first.records[-1])
        require(mutation_a["tool"] == "hia_artifact", "original selected mutation missing")
        jobs_a = owners()
        require(len(jobs_a) == len(first.records), "each original selection must have exactly one Worker")
        snapshot(jobs_a, "a", "a-original")
        close()
        transport = opened("a")
        replay = client()
        for row in calls_by_release["a"]:
            require(replay.call(row["tool"], row["arguments"]) == row["response"], "same-release restart changed a response")
        require(set(owners()) == set(jobs_a), "same-release restart launched a replacement Worker")
        snapshot(jobs_a, "a", "a-restarted")
        close()
        transport = opened("b")
        upgrade = client()
        require(upgrade.call(mutation_a["tool"], mutation_a["arguments"]) == mutation_a["response"],
                "new operator selection changed the old frozen mutation")
        require(set(owners()) == set(jobs_a), "observing old owner after upgrade launched a new Worker")
        snapshot(jobs_a, "a", "a-frozen-under-b")
        second = client(); second_session = Session(second, prefix=args.campaign + "/b")
        require(all(second_session.manifest["installation"].get(name) == value
                    for name, value in subjects["b"]["identity"].items()), "installed release B discovery differs")
        second_artifact = second_session.artifact("selected release B: " + args.campaign)
        calls_by_release["b"] = copy.deepcopy(second.records)
        mutation_b = copy.deepcopy(second.records[-1])
        all_jobs = owners(); jobs_b = {key: value for key, value in all_jobs.items() if key not in jobs_a}
        require(len(jobs_b) == len(second.records) and set(all_jobs) == set(jobs_a) | set(jobs_b),
                "new selected requests did not create exactly their own original Workers")
        snapshot(jobs_b, "b", "b-original")
        close()
        transport = opened("b")
        replay = client()
        for row in (mutation_a, mutation_b):
            require(replay.call(row["tool"], row["arguments"]) == row["response"], "restart changed a frozen mutation")
        require(set(owners()) == set(all_jobs), "final restart allocated a replacement Worker")
        final_a = snapshot(jobs_a, "a", "a-final")
        final_b = snapshot(jobs_b, "b", "b-final")
        report["artifacts"] = {"a": first_artifact, "b": second_artifact}
        report["original_calls"] = calls_by_release
        report["checks"] = {"distinct_machines": True, "exact_current_compiled_catalog": True,
            "real_selected_native_entry": True, "original_jobs_only": True,
            "restart_preserves_original_owner_and_complete_logs": True,
            "upgrade_observes_old_frozen_mutation_before_new_selection": True,
            "both_real_subjects_created_their_own_frozen_owners": True,
            "all_original_terminal_leases_consumed": all(final_a.values()) and all(final_b.values())}
        require(report["checks"]["all_original_terminal_leases_consumed"],
                "business responses passed but at least one original lease remains unconfirmed")
        report["status"] = "PASSED"
    except BaseException as error:
        report.update(status="INCOMPLETE", error_type=type(error).__name__, error=str(error), traceback=traceback.format_exc())
    finally:
        try:
            close()
        except BaseException as error:
            report.update(status="INCOMPLETE", close_error=str(error))
        journal.close()
        write_new(output / "report.json", wire(report) + b"\n")
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASSED" else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("runtime", "hepta", "catalog", "config-a", "config-b", "output", "remote-root", "worker-source",
                 "receipt-a", "receipt-b"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("runtime-sha256", "hepta-revision", "catalog-sha256", "worker-revision", "observation-python", "campaign"):
        parser.add_argument("--" + name, required=True)
    return run(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
