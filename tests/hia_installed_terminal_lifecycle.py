#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Observe four real outcomes through one installed Legacy terminal selection.

This is a stock-VM business gate, not the distinct-physical-host gate. Inputs
must already contain a real installation, subject, initialized native ledger,
ordinary policy manifest and guest admission. Only the ordinary Rust consumer
may consume terminal custody or mutate the native ledger. This observer never
calls a private consume/RELEASE operation and never replaces an uncertain job.
"""
from __future__ import annotations

import argparse
import base64
import copy
from contextlib import contextmanager
import errno
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import shlex
import signal
import stat
import struct
import subprocess
import sys
import time
import traceback
import uuid

_basis = Path(__file__).with_name("hia_cross_host_selected.py")
_spec = importlib.util.spec_from_file_location("installed_terminal_selected", _basis)
selected = importlib.util.module_from_spec(_spec)
exec(compile(_basis.read_bytes(), str(_basis), "exec"), selected.__dict__)
prep, gate = selected.prep, selected.gate
require, wire, write_new = gate.require, gate.wire, gate.write_new
SCHEMA = "hepta.runtime.stock-vm-installed-terminal-lifecycle.v1"
GUEST_SCHEMA = "hepta.runtime.stock-vm-worker-guest-admission.v1"
PROFILE = "same-boot-legacy-worker-system-manager-installed-gateway-terminal-development-v1"
SCOPE = "system-manager-installed-gateway-legacy-terminal-v1"
INSTALLATION_PROFILE = "same-boot-system-manager-installed-gateway-development-v1"
QUERY_SCHEMA = "hepta.hia.worker-terminal-outcome-custody-request.v1"
PROOF_SCHEMA = "hepta.hia.worker-terminal-outcome-custody-proof.v1"
CUSTODY_SCHEMA = "hepta.hia.worker-terminal-outcome-original-keeper.v1"
CUSTODY_FILE = "worker-terminal-outcome-custody.json"
PROOF_FILE = "worker-terminal-outcome-custody-proof.json"
RETAIN_FILE = "worker-terminal-outcome-retain.bin"
SOURCE_SHA256 = "412c77c1042e38b24fed38027cfcbd3c97a000287d27ea37cd1341063c9df7c7"
IMAGE_SHA256 = "3fbd5a7b06feda068656a1015ff69f458c8c3d0b661e8dc815923d9bfda5e24b"
COMPILER_SHA256 = "b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96"
BUSINESS_SECONDS = 600
VM_LAUNCH_SCHEMA = "hepta.runtime.stock-vm-worker-launch-observation.v1"
VM_CAPTURE_SCHEMA = "hepta.runtime.stock-vm-worker-launch-observation-input.v1"
OFFICIAL_IMAGE_SHA256 = "8b30889c4dd7210ebb9a875fb57ea0a678064afcbeea2c73fc921352dacf8757"
OFFICIAL_IMAGE_BYTES = 607831552
OFFICIAL_IMAGE_URL = "https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
CASES = (("failed", 1, 25, 120), ("timeout", 3, 8, 4),
         ("cancel", 2, 8, 120), ("success", 4, 8, 120))
PRIVATE_FILES = {"request.json": 4 << 20, "started.json": 16384,
    "worker-release-cgroup.json": 16384, "exit.json": 1 << 20,
    "exit.witness.json": 4096, CUSTODY_FILE: 16384, PROOF_FILE: 32768,
    RETAIN_FILE: 256, "worker-system-manager-startup.json": 16384,
    "worker-system-manager-observations.jsonl": 131072}


@contextmanager
def readonly_git_environment():
    """Keep the original client helper while disabling optional Git writes."""
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
                 "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
                 "GIT_REPLACE_REF_BASE"):
        require(name not in os.environ, "ambient Git source override is not admitted")
    previous = os.environ.get("GIT_OPTIONAL_LOCKS")
    os.environ["GIT_OPTIONAL_LOCKS"] = "0"
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("GIT_OPTIONAL_LOCKS", None)
        else:
            os.environ["GIT_OPTIONAL_LOCKS"] = previous


def current_client_sources(root, revision):
    with readonly_git_environment():
        return gate.client_sources(root, revision)


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(value):
    return wire(value) + b"\n"


def decode(raw, *, canonical_required=False):
    def pairs(values):
        result = {}
        for key, value in values:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite JSON")))
    require(type(value) is dict, "one complete JSON object required")
    if canonical_required:
        require(canonical(value) == raw, "complete canonical JSON bytes differ")
    return value


def hex_bytes(value, count):
    require(type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % (count * 2), value),
            "fixed lowercase hexadecimal extent differs")
    return bytes.fromhex(value)


def integer(value, minimum=0, maximum=(1 << 64) - 1):
    require(type(value) is int and minimum <= value <= maximum, "bounded integer required")
    return value


def flag(value):
    require(type(value) is bool, "actual boolean required")
    return int(value)


def signed(value):
    return integer(value, -64, 255) % (1 << 64)


def identity(value):
    return [getattr(value, key) for key in ("st_dev", "st_ino", "st_uid", "st_gid",
        "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")]


def validate_config(config, output, remote_root):
    worker = config["hia_worker"]
    require(config.get("hia_native_read") is None
            and config.get("hia_worker_execution") is None
            and config.get("hia_worker_verity_execution") is None,
            "this gate requires the installed Legacy journal, not another execution protocol")
    require(set(config["hosts"]) == {worker["host"]}, "one explicit private VM host required")
    host = config["hosts"][worker["host"]]
    require(host.get("platform") == "linux" and host.get("execution_mode") == "operator"
            and host.get("allow_execute") is True and host.get("allow_write") is True
            and host.get("allow_job_network") is True
            and host.get("allow_detached_fallback") is False,
            "existing installed Linux operator authority required")
    require(not any(host.get(key) for key in ("allowed_cwd_prefixes", "protected_path_prefixes",
            "protected_argument_substrings", "denied_executables", "allowed_dangerous_executables")),
            "operator profile cannot pretend to be an isolated command allowlist")
    require(Path(config["state_dir"]) == Path(str(output) + ".controller-state")
            and config.get("controller_workspace_roots") == [str(output)]
            and host["remote_state_dir"] == str(remote_root / "owner-state")
            and worker["state_root"] == str(remote_root / "worker-state")
            and host["allowed_write_path_prefixes"] == [str(remote_root)],
            "fresh controller, remote owner and Worker namespaces must remain distinct")
    require(remote_root.is_absolute() and remote_root != Path("/")
            and not Path(worker["working_directory"]).is_relative_to(remote_root)
            and not remote_root.is_relative_to(Path(worker["working_directory"])),
            "mutable namespaces must not overlap source")
    require(type(worker["timeout_seconds"]) is int and worker["timeout_seconds"] == 120
            and type(worker["memory_max_bytes"]) is int and worker["memory_max_bytes"] == 1 << 30,
            "retain the original 120-second / 1-GiB Worker profile")
    require(prep.SELECTION_FIELDS <= set(worker), "real selected subject and native ledger required")
    for name in (*gate.PIN_FIELDS, "native_helpers_sha256", "worker_release_sha256", "worker_release_ledger_sha256"):
        hex_bytes(worker[name], 32)
    selection = config["hia_worker_terminal"]
    require(type(selection) is dict and set(selection) == {"profile", "manifest", "manifest_sha256"}
            and selection["profile"] == PROFILE, "one unified terminal selection required before launch")
    hex_bytes(selection["manifest_sha256"], 32)
    require(Path(selection["manifest"]).is_absolute()
            and not Path(selection["manifest"]).is_relative_to(remote_root / "worker-state"),
            "terminal manifest must be outside mutable Worker state")
    return worker["host"], host


def case_config(config, seconds):
    require(seconds in (4, 120), "only the original timeout case may change the 120-second profile")
    value = copy.deepcopy(config)
    value["hia_worker"]["timeout_seconds"] = seconds
    inverse = copy.deepcopy(value)
    inverse["hia_worker"]["timeout_seconds"] = 120
    require(inverse == config and prep.authority(value) == prep.authority(config),
            "case changed subject, profile, authority or resources")
    return value


def terminal_capture(selection, manifest_raw):
    manifest = decode(manifest_raw, canonical_required=True)
    fields = {"schema", "profile", "compiler_sha256", "policy_source", "policy_image",
        "compiler_input", "compiler_output", "compiler_receipt", "cold_qualified",
        "whole_stack_closure", "manager_installation"}
    require(set(manifest) == fields and manifest["schema"] == "hepta.hia.worker-terminal-outcome-native-manifest.v1"
            and manifest["profile"] == selection["profile"] == PROFILE
            and digest(manifest_raw) == selection["manifest_sha256"]
            and manifest["compiler_sha256"] == COMPILER_SHA256
            and manifest["policy_source"]["sha256"] == SOURCE_SHA256
            and manifest["policy_image"]["sha256"] == IMAGE_SHA256
            and manifest["cold_qualified"] is False and manifest["whole_stack_closure"] is False,
            "actual complete outcome policy manifest differs")
    members = [manifest[name] for name in ("policy_source", "policy_image", "compiler_input",
               "compiler_output", "compiler_receipt", "manager_installation")]
    for member in members:
        require(type(member) is dict and set(member) == {"path", "sha256"}
                and Path(member["path"]).is_absolute(), "complete manifest member required")
        hex_bytes(member["sha256"], 32)
    require(len({m["path"] for m in members}) == len(members), "manifest member roles overlap")
    return {"selection": selection, "manifest_json": manifest_raw.decode()}


def frozen_binding(raw, job, config, subject_raw, ledger_raw, manifest_raw):
    frozen = decode(raw)
    binding = selected.validate_frozen(frozen, raw, job, config, subject_raw, ledger_raw)
    require(frozen.get("terminal") == terminal_capture(config["hia_worker_terminal"], manifest_raw)
            and frozen.get("manager_scope") == SCOPE,
            "frozen owner changed terminal profile, manifest bytes or manager authority")
    q = {"schema": QUERY_SCHEMA, "bindings": binding, "ledger": frozen["ledger"],
         "terminal": frozen["terminal"], "timeout_seconds": min(config["hia_worker"]["timeout_seconds"], 15),
         "custody_seconds": config["hia_worker"]["timeout_seconds"] + 60}
    return frozen, binding, q


def validate_status(status, job_id, outcome):
    require(status.get("job_id") == job_id and status.get("state") ==
            {1: "failed", 2: "cancelled", 3: "timed_out", 4: "succeeded"}[outcome]
            and status.get("terminal_publication_confirmed") is True
            and status.get("status_authoritative") is True
            and status.get("launch_confirmed") is True and status.get("child_reaped") is True
            and status.get("output_complete") is True and status.get("output_durable") is True
            and status.get("effect_unknown") is False
            and status.get("supervisor_cleanup_errors") == [],
            "original physical outcome, publication or cleanup is incomplete")
    require(status.get("timed_out") is (outcome == 3) and status.get("cancelled") is (outcome == 2),
            "actual timeout/cancellation outcome differs")
    code = integer(status.get("exit_code"), -64, 255)
    require((code == 0 if outcome == 4 else code == 124 if outcome == 3 else code != 0),
            "actual child result differs from requested case")
    for name in ("stdout", "stderr"):
        size = integer(status.get("log_bytes", {}).get(name, {}).get("stored"), 0, 16 << 20)
        require(status["log_bytes"][name].get("seen") == size
                and status.get("log_synced", {}).get(name) is True
                and status.get("log_truncated", {}).get(name) is False
                and status.get("log_errors", {}).get(name) is None,
                "original stream is incomplete, truncated or not durable")
    return status


def native_result(raw, binding, files, outcome, operation):
    require(len(raw) == 256 and raw[:8] == b"HHTURS01", "wrong terminal result domain or extent")
    words = struct.unpack("<8Q", raw[:64])
    require(words[1:] == (1, 0, operation, outcome, operation, 0, 0),
            "native decision outcome/version/status/authority differs")
    return {"version": words[1], "status": words[2], "action": words[3], "outcome": words[4],
        "operation": words[5], "authority_flags": list(words[6:]),
        "bindings_sha256": raw[64:96].hex(), "exit_sha256": raw[96:128].hex(),
        "origin_sha256": raw[128:160].hex(), "policy_source_sha256": raw[160:192].hex(),
        "request_digest": raw[192:224].hex(), "lease_sha256": raw[224:256].hex()}


def original_binding(binding, files, q, uid, boot_id):
    request = decode(files["request.json"])
    started = decode(files["started.json"])
    origin = decode(files["worker-release-cgroup.json"])
    custody = decode(files[CUSTODY_FILE], canonical_required=True)
    require(request.get("hia_worker_terminal") == q and request.get("manager_scope") == SCOPE
            and all(request.get(k) == binding[k] for k in ("job_id", "job_dir", "unit", "request_digest"))
            and type(request.get("hia_worker_cgroup_protocol")) is int
            and request["hia_worker_cgroup_protocol"] == 1
            and request.get("terminal_publication_protocol") == 1,
            "complete original request or publication domain changed")
    require(request["hia_worker_release"]["subject_sha256"] == binding["subject_sha256"]
            and digest(request["hia_worker_release"]["subject_json"].encode()) == binding["subject_sha256"],
            "original real subject changed")
    fields = {"schema", "bindings", "query_sha256", "request_sha256", "pid", "start_ticks",
        "uid", "boot_id", "socket", "expires_monotonic_ns", "profile", "cold_qualified", "cross_boot_qualified"}
    require(set(custody) == fields and custody["schema"] == CUSTODY_SCHEMA
            and custody["bindings"] == binding and custody["query_sha256"] == digest(canonical(q))
            and custody["request_sha256"] == digest(files["request.json"])
            and custody["profile"] == PROFILE and custody["cold_qualified"] is False
            and custody["cross_boot_qualified"] is False and custody["uid"] == uid
            and custody["boot_id"] == boot_id,
            "original keeper identity/profile/request changed")
    integer(custody["pid"], 2, 2147483647)
    integer(custody["start_ticks"], 1)
    integer(custody["expires_monotonic_ns"], 1)
    require(custody["socket"] == "hepta-terminal-outcome-" + digest(canonical({
        "owner": binding["owner_sha256"], "job": binding["job_id"], "nonce": request["launch_nonce"]})),
        "original keeper socket differs")
    require(origin.get("schema") == "hepta.hia.worker-cgroup-origin.v1"
            and origin.get("job_id") == binding["job_id"] and origin.get("unit") == binding["unit"] + ".service"
            and origin.get("request_digest") == binding["request_digest"]
            and origin.get("subject_sha256") == binding["subject_sha256"]
            and origin.get("launch_nonce") == request["launch_nonce"]
            and origin.get("supervisor_uid") == uid and origin.get("boot_id") == boot_id
            and started.get("job_id") == binding["job_id"]
            and started.get("launch_nonce") == request["launch_nonce"]
            and all(started.get(k) == origin[k] for k in ("supervisor_pid", "supervisor_uid", "invocation_id"))
            and started.get("supervisor_identity") == {"kind": "proc_start_ticks", "value":
                boot_id + ":" + str(origin["supervisor_start_ticks"])},
            "original supervisor/start/origin incarnation differs")
    match = re.fullmatch(r"cgroup:\[([0-9]+)\]", origin["cgroup_namespace"])
    require(match is not None, "exact original kernel namespace spelling required")
    full = sha256(b"hepta.hia.worker-terminal-outcome-custody-binding.v1\0" + canonical(q)
        + files["request.json"] + files["started.json"] + files["worker-release-cgroup.json"] + files[CUSTODY_FILE]).digest()
    body = full + b"".join(hex_bytes(binding[name], 32) for name in ("owner_sha256", "request_digest",
        "subject_sha256", "lease_sha256", "job_sha256", "authority_sha256"))
    body += hex_bytes(origin["launch_nonce"], 16) + hex_bytes(origin["invocation_id"], 16) + uuid.UUID(boot_id).bytes
    body += struct.pack("<6Q", int(match[1]), integer(origin["cgroup_device"], 1), integer(origin["cgroup_inode"], 1),
        integer(origin["supervisor_pid"], 2, 2147483647), integer(int(origin["supervisor_start_ticks"]), 1), integer(uid))
    body += b"".join(sha256(value).digest() for value in (origin["unit"].encode(), origin["cgroup_path"].encode(),
        ("Hepta Runtime job " + request["job_id"] + " " + request["launch_nonce"]).encode(), files["request.json"]))
    require(len(body) == 448, "original native binding extent differs")
    return body, request, started, origin, custody


def kernel_wire(facts, unit):
    props = facts["properties"]
    errors = [integer(facts[k]) for k in ("events_errno", "processes_errno", "original_member_open_errno", "original_path_open_errno")]
    require(errors in ([0, 0, 0, 0], [19, 19, 2, 2]), "original kernel descriptor errors differ")
    fields = {}
    for line in facts["events"].splitlines():
        key, value = line.split(" ")
        require(key not in fields, "duplicate kernel event")
        fields[key] = int(value)
    populated = fields.get("populated", 1 << 63)
    require((errors == [0, 0, 0, 0] and populated == 0)
            or (errors == [19, 19, 2, 2] and facts["events"] == "" and populated == 1 << 63),
            "original terminal cgroup remains populated or unconfirmed")
    require(facts["processes"] == "", "original terminal cgroup still contains a process")
    expected = {"MainPID": "0", "ActiveState": "active", "SubState": "exited", "Result": "success",
        "LoadState": "loaded", "RemainAfterExit": "yes", "Restart": "no", "KillMode": "control-group",
        "ProtectControlGroups": "yes", "NoNewPrivileges": "yes", "Delegate": "no"}
    require(all(props.get(k) == v for k, v in expected.items()), "original kernel properties differ")
    result = uuid.UUID(facts["boot_id"]).bytes + struct.pack("<3Q", integer(facts["namespace"], 1),
        integer(facts["device"], 1), integer(facts["inode"], 1)) + hex_bytes(props["InvocationID"], 16)
    result += struct.pack("<13Q", int(props["ExecMainPID"]), 0, 1, 2, 1, 1, 1, 0, 1, 1, 1, 0, populated)
    result += b"".join(sha256(value.encode()).digest() for value in (unit, props["ControlGroup"], props["Description"]))
    require(len(result) == 256, "kernel observation extent differs")
    return result, struct.pack("<8Q", 1, *errors, 1, 1, 1)


def validate_cleanup(cleanup, request, origin):
    require(type(cleanup) is dict and cleanup.get("schema") == "hepta.hia.worker-owned-parent-cleanup.v1"
            and cleanup.get("manager_scope") == SCOPE and cleanup.get("cleanup_complete") is True
            and cleanup.get("cleanup_errors") == []
            and cleanup.get("parent_unit") == request["system_manager_owner"]["parent_unit"]
            and cleanup.get("unit_invocation") == origin["invocation_id"],
            "original installed manager cleanup is missing or crossed")
    hex_bytes(cleanup["parent_invocation"], 16)
    require(type(cleanup.get("terminal_zero")) is list and len(cleanup["terminal_zero"]) == 2,
            "exactly two original terminal parent zero observations required")
    initial = cleanup["initial"]
    for zero in [*cleanup["terminal_zero"], cleanup["before_cleanup_zero"]]:
        require(zero["kernel"]["state"] == "retained_empty_original" and zero["kernel"]["events"]["populated"] == "0"
                and zero["manager"]["InvocationID"] == cleanup["parent_invocation"],
                "actual original parent zero observation differs")
        for name in ("directory", "events_fd"):
            require(all(zero["kernel"][name][key] == initial[name][key]
                        for key in ("device", "inode", "mode", "mount_id", "link")),
                    "terminal zero belongs to a replacement parent descriptor")
    removed = cleanup["removed"]
    require(removed["kernel"]["state"] == "removed_original_kernel_object"
            and removed["manager_representation"] in ("synthesized_inactive", "inactive_original_invocation")
            and removed["manager"]["InvocationID"] in ("", cleanup["parent_invocation"]),
            "original kernel parent removal is unconfirmed")
    require(removed["kernel"].get("events_read_errno") == errno.ENODEV
            and removed["kernel"].get("original_path_errno") == errno.ENOENT,
            "removed original descriptor lacks its exact kernel evidence")
    for name in ("directory", "events_fd"):
        now, old = removed["kernel"][name], initial[name]
        require(all(now[key] == old[key] for key in ("device", "inode", "mode", "mount_id")),
                "cleanup replaced original descriptor custody")
        require(now["link"] == old["link"] + " (deleted)" if name == "directory"
                else now["link"] in (old["link"], old["link"] + " (deleted)"),
                "original removed descriptor link differs")


def validate_proof(binding, files, streams, q, outcome, uid, boot_id):
    require(set(PRIVATE_FILES) <= set(files) and all(type(files[n]) is bytes and files[n] for n in PRIVATE_FILES),
            "complete original request/keeper/proof evidence required")
    full, request, started, origin, custody = original_binding(binding, files, q, uid, boot_id)
    raw = files[PROOF_FILE]
    proof = decode(raw, canonical_required=True)
    fields = {"schema", "bindings", "query_sha256", "config_sha256", "terminal_source_sha256",
        "terminal_image_sha256", "terminal_request_hex", "native_result_hex", "observations", "manager_scope", "owned_parent_cleanup"}
    require(set(proof) == fields and proof["schema"] == PROOF_SCHEMA and proof["bindings"] == binding
            and proof["query_sha256"] == digest(canonical(q)) and proof["config_sha256"] == q["ledger"]["config_sha256"]
            and proof["terminal_source_sha256"] == SOURCE_SHA256 and proof["terminal_image_sha256"] == IMAGE_SHA256
            and proof["manager_scope"] == SCOPE, "complete new terminal proof has another domain or owner")
    packet = hex_bytes(proof["terminal_request_hex"], 3008)
    result = hex_bytes(proof["native_result_hex"], 256)
    decision = native_result(result, binding, files, outcome, 2)
    retained = native_result(files[RETAIN_FILE], binding, files, outcome, 1)
    terminal = decode(files["exit.json"])
    witness = decode(files["exit.witness.json"])
    require(terminal.get("job_id") == witness.get("job_id") == binding["job_id"]
            and terminal.get("launch_nonce") == witness.get("launch_nonce") == request["launch_nonce"]
            and witness.get("exit_sha256") == digest(files["exit.json"]), "terminal witness or nonce changed")
    metadata = terminal["hia_terminal"]
    require(set(metadata) == {"bindings_hex", "child_wait_errno", "child_exit_code", "log_sha256"}
            and metadata["bindings_hex"] == full.hex(), "original supervisor omitted the full binding")
    validate_status({**terminal, "state": {1: "failed", 2: "cancelled", 3: "timed_out", 4: "succeeded"}[outcome],
                     "terminal_publication_confirmed": True}, binding["job_id"], outcome)
    words = struct.unpack("<32Q", packet[:256])
    expected = [int.from_bytes(b"HHTURQ01", "little"), 1, 2, 1,
        integer(terminal["terminal_publication_protocol"]), flag(terminal["status_authoritative"]),
        flag(terminal["launch_confirmed"]), flag(terminal["child_reaped"]), flag(terminal["output_complete"]),
        flag(terminal["output_durable"]), len(terminal["supervisor_cleanup_errors"]), flag(terminal["effect_unknown"]),
        flag(terminal["timed_out"]), flag(terminal["cancelled"]), signed(terminal["exit_code"]), signed(metadata["child_exit_code"])]
    for name in ("stdout", "stderr"):
        expected.extend([integer(terminal["log_bytes"][name]["seen"]), integer(terminal["log_bytes"][name]["stored"]),
                         len(streams[name]), flag(terminal["log_synced"][name])])
    expected.extend([flag(terminal["log_truncated"]["stdout"]), flag(terminal["log_truncated"]["stderr"]),
        sum(v is not None for v in terminal["log_errors"].values()), integer(metadata["child_wait_errno"]),
        words[28], words[29], integer(witness["terminal_publication_protocol"]), 0])
    require(tuple(expected) == words and words[4] == words[30] == 1 and words[27] == errno.ECHILD
            and 0 < words[28] <= words[29] and words[29] - words[28] <= 15_000_000_000,
            "native request fields or original observation interval changed")
    require((terminal["exit_code"] == metadata["child_exit_code"] if outcome != 3 else terminal["exit_code"] == 124),
            "native result differs from the original reaped child")
    require(packet[256:704] == packet[704:1152] == packet[2304:2752] == full,
            "all three complete 448-byte bindings must match")
    facts = proof["observations"]
    require(set(facts) == {"before", "after", "input_sha256", "private_evidence_sha256"}
            and facts["input_sha256"] == digest(packet)
            and facts["private_evidence_sha256"] == {name: digest(value) for name, value in {
                "request": files["request.json"], "started": files["started.json"], "origin": files["worker-release-cgroup.json"],
                "exit": files["exit.json"], "witness": files["exit.witness.json"], "custody": files[CUSTODY_FILE], "query": canonical(q)}.items()},
            "original private evidence bytes or input digest changed")
    for name, offset, descriptor in (("before", 1152, 2880), ("after", 1408, 2944)):
        fact = facts[name]
        kernel, fd = kernel_wire(fact, origin["unit"])
        require(packet[offset:offset+256] == kernel and packet[descriptor:descriptor+64] == fd,
                "complete kernel/descriptor observations differ from native input")
        require(fact["boot_id"] == boot_id and fact["namespace"] == int(re.fullmatch(r"cgroup:\[([0-9]+)\]", origin["cgroup_namespace"])[1])
                and fact["device"] == origin["cgroup_device"] and fact["inode"] == origin["cgroup_inode"]
                and fact["properties"]["InvocationID"] == origin["invocation_id"]
                and fact["properties"]["ExecMainPID"] == str(origin["supervisor_pid"])
                and fact["properties"]["ControlGroup"] in ("", origin["cgroup_path"])
                and fact["properties"]["Description"] == "Hepta Runtime job " + binding["job_id"] + " " + request["launch_nonce"],
                "kernel observation crossed the original supervisor/cgroup")
    require(packet[1152:1408] == packet[1408:1664] and packet[2880:2944] == packet[2944:3008],
            "original paired kernel observations differ")
    hashes = [digest(files["exit.json"]), witness["exit_sha256"], digest(files["exit.json"]), digest(files["exit.witness.json"]),
        digest(files["request.json"]), binding["owner_sha256"], digest(files["worker-release-cgroup.json"]), SOURCE_SHA256, SOURCE_SHA256, SOURCE_SHA256]
    require(packet[1664:1984] == b"".join(hex_bytes(h, 32) for h in hashes)
            and packet[1984:2048] == bytes(64) and packet[2048:2304] == files[RETAIN_FILE],
            "policy/request/lease/exit/origin or original retention bytes changed")
    for name, offset in (("stdout", 2752), ("stderr", 2816)):
        require(metadata["log_sha256"][name] == digest(streams[name])
                and packet[offset:offset+64] == bytes.fromhex(digest(streams[name])) * 2,
                "complete original log bytes differ from proof")
    expected_hashes = {"bindings_sha256": full[:32].hex(), "exit_sha256": hashes[0], "origin_sha256": hashes[6],
        "policy_source_sha256": SOURCE_SHA256, "request_digest": binding["request_digest"], "lease_sha256": binding["lease_sha256"]}
    require(all(row[k] == v for row in (decision, retained) for k, v in expected_hashes.items()),
            "native retention/decision hashes differ from original evidence")
    validate_cleanup(proof["owned_parent_cleanup"], request, origin)
    startup = decode(files["worker-system-manager-startup.json"], canonical_required=True)
    require(startup.get("schema") == "hepta.hia.worker-original-startup.v1"
            and startup.get("bindings") == binding and startup.get("query_sha256") == digest(canonical(q))
            and all(startup["keeper"].get(k) == custody[k] for k in ("pid", "start_ticks", "boot_id"))
            and startup["keeper"].get("request_sha256") == digest(files["request.json"])
            and startup["keeper"].get("custody_sha256") == digest(files[CUSTODY_FILE]),
            "retained keeper differs from the first installed startup")
    for line in files["worker-system-manager-observations.jsonl"].splitlines(keepends=True):
        observation = decode(line, canonical_required=True)
        require(observation.get("schema") == "hepta.hia.worker-system-manager-observation.v1"
                and observation.get("bindings") == binding
                and observation.get("request_sha256") == digest(files["request.json"]),
                "manager observation belongs to another original request")
    return {"proof_sha256": digest(raw), "outcome": outcome, "native_decision": decision,
            "keeper": custody, "owned_parent_cleanup": proof["owned_parent_cleanup"]}


def validate_ledger(binding, files, observed, ledger, ledger_pin):
    """Read-only original Legacy observation, bound directly to the new proof."""
    raw = files[PROOF_FILE]
    require(observed.get("schema") == "hepta.hia.installed-release-ledger-helper-result.v1"
            and observed.get("operation") == "observe" and observed.get("status") == "OBSERVED"
            and observed.get("subject_sha256") == binding["subject_sha256"]
            and observed.get("collection_sha256") == binding["collection_sha256"]
            and observed.get("worker_inventory_sha256") == binding["inventory_sha256"]
            and observed.get("authority_sha256") == binding["authority_sha256"]
            and observed.get("lease_sha256") == binding["lease_sha256"]
            and observed.get("body_sha256") == binding["request_digest"] and observed.get("job_sha256") == binding["job_sha256"]
            and observed.get("retained_lease") == {"lease": binding["lease_sha256"], "body": binding["request_digest"],
                "job": binding["job_sha256"], "receipt": digest(raw), "state": 3}
            and observed.get("state_sha256") == digest(files["ledger.bin"]) and observed.get("state_bytes") == len(files["ledger.bin"])
            and type(observed.get("sequence")) is int and observed["sequence"] >= 4 and observed.get("phase") in (1, 2)
            and all(observed.get(key) is False for key in ("changed", "pending_intent", "recovered_original_update",
                "process_launch_authorized", "installed_release_deletion_authorized"))
            and observed.get("native_policy") is True and observed.get("captured_sources_rechecked") is True
            and observed.get("config_sha256") == ledger_pin
            and all(observed.get(key + "_sha256") == ledger[key]["sha256"] for key in ("helper", "policy_image", "policy_source"))
            and observed.get("module_sha256") == {key: row["sha256"] for key, row in ledger["modules"].items()},
            "read-only native ledger did not retain RELEASE with the exact new proof")
    return {"proof_sha256": digest(raw), "lease_sha256": binding["lease_sha256"], "state": 3,
            "sequence": observed["sequence"], "state_sha256": observed["state_sha256"]}


def validate_replay(first, now):
    require(now["stable_bytes"] == first["stable_bytes"] and now["proof"] == first["proof"]
            and now["ledger_release"] == first["ledger_release"]
            and now["manager_observations"].startswith(first["manager_observations"]),
            "replay changed original owner, keeper, proof, logs or committed lease")
    keeper = now["keeper_observation"]
    require(all(keeper[k] == first["keeper_observation"][k] for k in
            ("pid", "start_ticks", "uid", "boot_id", "custody_sha256", "expires_monotonic_ns"))
            and keeper["observed_monotonic_ns"] < keeper["expires_monotonic_ns"],
            "replay recreated a keeper or exceeded its original finite lifetime")


SQLITE_HOLDER = r'''
import hashlib,json,os,pathlib,select,sqlite3,stat,sys,time
wire=lambda v:json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'
stamp=lambda s:[s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def emit(v):sys.stdout.buffer.write(wire(v));sys.stdout.buffer.flush()
def ticks():return int(pathlib.Path('/proc/self/stat').read_text().rsplit(') ',1)[1].split()[19])
q=json.loads(sys.stdin.buffer.readline());p=pathlib.Path(q['database']);root=p.parent
assert set(q)=={'database','seconds','create','expected_identity'}
assert type(q['seconds']) in (int,float) and 0<q['seconds']<=25 and type(q['create']) is bool
assert p.name=='state.sqlite3' and root.is_absolute() and root.resolve(strict=True)==root
st=root.lstat();assert stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700
for suffix in ('-wal','-shm','-journal'):assert not pathlib.Path(str(p)+suffix).exists()
os.umask(0o077)
flags=os.O_RDWR|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK
fd=os.open(p,flags|(os.O_CREAT|os.O_EXCL if q['create'] else 0),0o600)
c=None;started=time.monotonic_ns();eof=False;reason=None
try:
 before=os.fstat(fd)
 assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and stat.S_IMODE(before.st_mode)==0o600 and before.st_uid==os.geteuid() and before.st_size==0
 assert stamp(before)==stamp(p.lstat())
 if q['expected_identity'] is not None:assert stamp(before)==q['expected_identity']
 c=sqlite3.connect(p,timeout=0)
 assert c.execute('PRAGMA journal_mode').fetchone()==('delete',) and c.execute('SELECT name FROM sqlite_master').fetchall()==[]
 c.execute('BEGIN IMMEDIATE');ready=time.monotonic_ns();deadline=time.monotonic()+q['seconds']
 locked=stamp(os.fstat(fd));assert locked==stamp(p.lstat())
 emit({'schema':'hepta.runtime.private-initial-sqlite-holder.v1','state':'locked','pid':os.getpid(),'start_ticks':ticks(),
       'uid':os.geteuid(),'fd':fd,'database':str(p),'before':stamp(before),'locked':locked,'ready_monotonic_ns':ready,
       'hold_seconds':q['seconds'],'journal_mode':'delete','tables':[],'begin_immediate':True})
 while True:
  remaining=deadline-time.monotonic()
  if remaining<=0:reason='fixed_deadline';break
  available,_,_=select.select([sys.stdin.buffer],[],[],remaining)
  if available:
   incoming=os.read(sys.stdin.fileno(),1)
   assert incoming==b''
   eof=True;reason='eof';break
 c.execute('ROLLBACK');rolled=time.monotonic_ns();c.close();c=None
 after=stamp(os.fstat(fd));assert after==stamp(p.lstat()) and after[:6]==locked[:6]
 emit({'schema':'hepta.runtime.private-initial-sqlite-holder.v1','state':'released','pid':os.getpid(),'start_ticks':ticks(),
       'database':str(p),'fd':fd,'before':stamp(before),'locked':locked,'after':after,'stdin_eof':eof,'release_reason':reason,
       'rollback':True,'connection_closed':True,'ready_monotonic_ns':ready,'rollback_monotonic_ns':rolled,
       'elapsed_ns':time.monotonic_ns()-started})
finally:
 if c is not None:
  try:c.rollback()
  finally:c.close()
 os.close(fd)
'''

REMOTE_READER = r'''
import base64,hashlib,json,os,pathlib,stat,sys,time
q=json.load(sys.stdin);rows=q['files'];result={}
assert set(q)=={'files','keeper'} and type(rows) is dict and 0<len(rows)<=64
stamp=lambda s:[s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
for name,row in rows.items():
 p=pathlib.Path(row['path']);limit=row['limit']
 assert p.is_absolute() and p.resolve(strict=True)==p and type(limit) is int and 0<limit<=64<<20
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
 with os.fdopen(fd,'rb') as f:
  before=os.fstat(f.fileno())
  assert stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid in (0,os.geteuid()) and not before.st_mode&0o022 and 0<=before.st_size<=limit
  raw=f.read(limit+1);after=os.fstat(f.fileno())
 assert len(raw)==before.st_size and stamp(before)==stamp(after)==stamp(p.lstat())
 if row.get('private'):assert before.st_uid==os.geteuid() and stat.S_IMODE(before.st_mode)==0o600
 result[name]={'path':str(p),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'base64':base64.b64encode(raw).decode(),'native9':stamp(before)}
keeper=None
if q['keeper'] is not None:
 row=result[q['keeper']];raw=base64.b64decode(row['base64']);k=json.loads(raw)
 assert k['boot_id']==pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip() and k['uid']==os.geteuid()
 proc=pathlib.Path('/proc')/str(k['pid']);a=(proc/'stat').read_bytes();state=a.rsplit(b') ',1)[1].split()
 assert proc.stat().st_uid==k['uid'] and state[0] not in (b'Z',b'X',b'x') and int(state[19])==k['start_ticks']
 now=time.monotonic_ns();assert now<k['expires_monotonic_ns']
 b=(proc/'stat').read_bytes();second=b.rsplit(b') ',1)[1].split()
 assert second[0] not in (b'Z',b'X',b'x') and int(second[19])==k['start_ticks'] and proc.stat().st_uid==k['uid']
 assert pathlib.Path(row['path']).read_bytes()==raw
 keeper={'pid':k['pid'],'start_ticks':k['start_ticks'],'uid':k['uid'],'boot_id':k['boot_id'],
   'custody_sha256':row['sha256'],'observed_monotonic_ns':now,'expires_monotonic_ns':k['expires_monotonic_ns'],
   'proc_stat_before_base64':base64.b64encode(a).decode(),'proc_stat_after_base64':base64.b64encode(b).decode()}
print(json.dumps({'files':result,'keeper':keeper},sort_keys=True,separators=(',',':')))
'''

REMOTE_IDENTITY = r'''
import hashlib,json,os,pathlib,platform,stat,subprocess,sys,time
q=json.load(sys.stdin)
assert sys.platform=='linux' and platform.machine()=='x86_64'
def text(path):
 with open(path,'rb') as f:raw=f.read(4097);assert 0<len(raw)<=4096
 return raw.strip().decode('ascii')
def git(root,*a):
 for name in ('GIT_DIR','GIT_WORK_TREE','GIT_INDEX_FILE','GIT_OBJECT_DIRECTORY','GIT_ALTERNATE_OBJECT_DIRECTORIES','GIT_CONFIG_PARAMETERS','GIT_CONFIG_COUNT','GIT_REPLACE_REF_BASE'):assert name not in os.environ
 p=subprocess.run(['/usr/bin/git','--no-replace-objects','-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false','-C',root,*a],stdin=subprocess.DEVNULL,capture_output=True,timeout=20,env={**os.environ,'GIT_OPTIONAL_LOCKS':'0'})
 assert p.returncode==0 and not p.stderr
 return p.stdout
sources={}
for name,row in q['sources'].items():
 root=pathlib.Path(row['root']);assert root.resolve(strict=True)==root and root.is_dir()
 assert git(str(root),'rev-parse','HEAD').decode().strip()==row['revision'] and not git(str(root),'status','--porcelain=v1','--untracked-files=all')
 tree=git(str(root),'rev-parse','HEAD^{tree}').decode().strip();assert tree==row['tree']
 sources[name]={'root':str(root),'revision':row['revision'],'tree':tree}
root=pathlib.Path(q['remote_root']);assert root.resolve(strict=True)==root
st=root.lstat();assert stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700
if q['fresh']:
 assert not (root/'owner-state').exists() and not (root/'worker-state').exists()
v=subprocess.run(['/usr/bin/systemd-detect-virt','--vm'],stdin=subprocess.DEVNULL,capture_output=True,timeout=10)
assert v.returncode==0 and not v.stderr and v.stdout==b'kvm\n'
print(json.dumps({'uid':os.geteuid(),'gid':os.getegid(),'boot_id':text('/proc/sys/kernel/random/boot_id'),
 'machine_identity_sha256':hashlib.sha256(text('/etc/machine-id').encode()).hexdigest(),
 'platform':{'system':platform.system(),'machine':platform.machine(),'release':platform.release()},
 'kernel_release':platform.release(),'virtualization':'kvm',
 'apparmor_enabled':text('/sys/module/apparmor/parameters/enabled'),
 'restrict_unprivileged_userns':int(text('/proc/sys/kernel/apparmor_restrict_unprivileged_userns')),
 'sources':sources,'observation_monotonic_ns':time.monotonic_ns()},sort_keys=True,separators=(',',':')))
'''

# These operations address the native Store namespace, never the separate
# installed-release journal. They cannot initialize or repair a Store. The
# first real hia_describe must have published the existing three capabilities.
NATIVE_STORE_IO = r'''
import hashlib,json,os,pathlib,stat,sys,time
stamp=lambda s:[s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
def file(p,limit):
 assert p.resolve(strict=True)==p
 fd=os.open(p,os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK|os.O_NOFOLLOW)
 with os.fdopen(fd,'rb') as f:
  a=os.fstat(f.fileno());assert stat.S_ISREG(a.st_mode) and a.st_uid==os.geteuid() and a.st_nlink==1 and not a.st_mode&0o7022 and 0<=a.st_size<=limit
  raw=f.read(limit+1);z=os.fstat(f.fileno())
 assert stamp(a)==stamp(z)==stamp(p.lstat()) and len(raw)==a.st_size
 return {'path':str(p),'native9':stamp(a),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def inspect(root):
 assert root.is_absolute() and root.resolve(strict=True)==root
 directories={}
 for name,p in (('root',root),('store',root/'store')):
  s=p.lstat();assert stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o7022 and p.resolve(strict=True)==p
  directories[name]={'path':str(p),'native9':stamp(s)}
 for name in ('state.sqlite3','state.sqlite3-wal','state.sqlite3-shm','state.sqlite3-journal'):
  assert not os.path.lexists(root/name)
 rows={name:file(root/'store'/name,64<<20 if name=='wal.data' else 1<<20) for name in ('namespace.bin','wal.lock','wal.data')}
 assert rows['namespace.bin']['bytes']>0
 return {'schema':'hepta.runtime.native-store-physical-observation.v1','root':str(root),'directories':directories,'files':rows}
'''

REMOTE_STATE = NATIVE_STORE_IO + r'''
q=json.load(sys.stdin);assert set(q)=={'root'}
print(json.dumps(inspect(pathlib.Path(q['root'])),sort_keys=True,separators=(',',':')))
'''

NATIVE_STORE_HOLDER = NATIVE_STORE_IO + r'''
import fcntl,select
wire=lambda v:json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'
def emit(v):sys.stdout.buffer.write(wire(v));sys.stdout.buffer.flush()
q=json.loads(sys.stdin.buffer.readline());assert set(q)=={'root','seconds','expected','forbidden_roots'}
assert type(q['seconds']) in (int,float) and 0<q['seconds']<=25
root=pathlib.Path(q['root']);p=root/'store'/'wal.lock'
assert type(q['forbidden_roots']) is list and q['forbidden_roots']
for value in q['forbidden_roots']:
 f=pathlib.Path(value);assert f.is_absolute() and f.resolve(strict=True)==f
 assert not root.is_relative_to(f) and not f.is_relative_to(root)
before=inspect(root);assert before==q['expected']
fd=os.open(p,os.O_RDONLY|os.O_CLOEXEC|os.O_NONBLOCK|os.O_NOFOLLOW)
locked=False;released=False
try:
 assert stamp(os.fstat(fd))==before['files']['wal.lock']['native9']
 fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);locked=True
 assert file(p,1<<20)==before['files']['wal.lock']
 proc=pathlib.Path('/proc/self/stat').read_bytes();fields=proc.rsplit(b') ',1)[1].split()
 assert fields[0] not in (b'Z',b'X',b'x')
 started=time.monotonic_ns();deadline=time.monotonic()+q['seconds']
 ready={'schema':'hepta.runtime.original-native-store-lock-holder.v1','state':'locked',
  'pid':os.getpid(),'start_ticks':int(fields[19]),'uid':os.geteuid(),
  'boot_id':pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
  'fd':fd,'fd_link':os.readlink('/proc/self/fd/'+str(fd)),
  'fd_flags':fcntl.fcntl(fd,fcntl.F_GETFL),'lock_path':str(p),'hold_seconds':q['seconds'],
  'ready_monotonic_ns':started,'original_store':before,'lock_native9':stamp(os.fstat(fd)),
  'exclusive_nonblocking':True,'write_performed':False,'file_created':False}
 assert ready['fd_link']==str(p)
 emit(ready);eof=False
 while True:
  remaining=deadline-time.monotonic()
  if remaining<=0:reason='fixed_deadline';break
  available,_,_=select.select([sys.stdin.buffer],[],[],remaining)
  if available:
   assert os.read(sys.stdin.fileno(),1)==b''
   reason='eof';eof=True;break
 # Check the held original FD and path before unlocking, then check the same
 # immutable lock again. No writable Store byte is changed by this holder.
 assert stamp(os.fstat(fd))==ready['lock_native9']==stamp(p.lstat())
 assert file(p,1<<20)==before['files']['wal.lock']
 fcntl.flock(fd,fcntl.LOCK_UN);released=True;at=time.monotonic_ns()
 after=file(p,1<<20);assert after==before['files']['wal.lock']
 os.close(fd);fd=-1
 emit({**ready,'state':'released','release_reason':reason,'stdin_eof':eof,
  'unlocked':True,'fd_closed':True,'released_monotonic_ns':at,'lock_after':after})
finally:
 if fd>=0:
  if locked and not released:fcntl.flock(fd,fcntl.LOCK_UN)
  os.close(fd)
'''


def validate_guest(admission, actual, args, host, runtime_tree):
    require(admission.get("schema") == GUEST_SCHEMA
            and admission.get("scope") == "read-only-stock-vm-prerequisites"
            and admission.get("core_revision") == args.hepta_revision
            and admission.get("runtime_revision") == args.runtime_revision
            and admission.get("runtime_tree") == runtime_tree
            and admission.get("ssh_target") == host["ssh_target"]
            and admission.get("virtualization") == "kvm"
            and admission.get("apparmor_enabled") == "Y"
            and admission.get("restrict_unprivileged_userns") == 1
            and admission.get("worker_started") is False
            and admission.get("manager_installation_performed") is False
            and admission.get("policy_changed") is False
            and admission.get("physical_cross_host_qualification") is False,
            "actual prior guest/source/security admission differs")
    require(admission.get("platform", {}).get("system") == "Linux"
            and admission["platform"].get("machine") == "x86_64"
            and admission.get("kernel_image_provenance_checked") is False,
            "guest metadata must not invent stock-image provenance")
    hex_bytes(admission["machine_identity_sha256"], 32)
    require(str(uuid.UUID(admission["boot_id"])) == admission["boot_id"], "canonical boot identity required")
    integer(admission["uid"], 1); integer(admission["gid"], 1)
    for name in ("uid", "gid", "boot_id", "machine_identity_sha256", "platform", "kernel_release", "virtualization",
                 "apparmor_enabled", "restrict_unprivileged_userns"):
        require(actual.get(name) == admission[name], "current guest changed: " + name)
    require(actual["sources"] == {
        "core": {"root": str(args.worker_source), "revision": args.hepta_revision, "tree": admission["core_tree"]},
        "runtime": {"root": str(args.remote_runtime_source), "revision": args.runtime_revision, "tree": runtime_tree}},
        "current guest ordinary source pair differs")


def validate_installation(subject, receipt_raw, manifest, manager_raw, args, admission):
    receipt = decode(receipt_raw)
    require(subject.get("installation_receipt") == {"schema": "hepta.hia.native-worker-install.v1",
            "bytes": len(receipt_raw), "sha256": digest(receipt_raw)}
            and receipt.get("schema") == "hepta.hia.native-worker-install.v1",
            "real subject lacks its exact original native Worker installation receipt")
    manager = decode(manager_raw, canonical_required=True)
    require(digest(manager_raw) == manifest["manager_installation"]["sha256"]
            and manager.get("schema") == "hepta.hia.worker-manager-installation.v1"
            and manager.get("profile") == INSTALLATION_PROFILE
            and manager.get("runtime_commit") == args.runtime_revision
            and manager.get("runtime_tree") == admission["runtime_tree"]
            and manager.get("core_commit") == args.hepta_revision
            and manager.get("operator_uid") == admission["uid"] and manager.get("operator_gid") == admission["gid"],
            "actual manager installation belongs to another source pair or operator")
    return manager


def parse_domain(value, previous=None):
    require(value.get("contract_version") == "hepta.hia.agent-native.v1"
            and value.get("status") in ("accepted", "completed", "unknown"),
            "real typed HIA operation was not accepted")
    if value["status"] != "completed":
        op = value.get("operation")
        require(type(op) is dict and type(op.get("host")) is str and type(op.get("job_id")) is str,
                "accepted/unknown operation lacks its original job")
        hex_bytes(op.get("request_sha256"), 32)
        require(value.get("request_id") == "hia_" + op["request_sha256"], "typed operation request changed")
        if value["status"] == "unknown":
            error = value.get("error", {})
            require(error.get("phase") == "runtime_observation" and error.get("retry_action") == "observe_original",
                    "unknown operation does not permit original observation")
    if previous is not None:
        require(value.get("request_id") == previous["request_id"], "same-key observation changed original request")
        if "operation" in value:
            require("operation" in previous and value["operation"] == previous["operation"],
                    "same-key observation changed original job")
    return value


class Holder:
    """One actual SSH child; EOF releases only its own initial SQLite lock."""
    def __init__(self, argv, query, directory, deadline):
        self.directory, self.deadline = directory, deadline
        self.pending, self.rows, self.closed = b"", [], False
        self.cleanup_deadline = None
        self.stderr = (directory / "holder.stderr").open("xb")
        self.stdout = (directory / "holder.stdout").open("xb")
        self.query = query
        write_new(directory / "holder.input.json", canonical(query))
        self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=self.stderr, bufsize=0, start_new_session=True)
        try:
            self.process.stdin.write(canonical(query)); self.process.stdin.flush()
            self.ready = self.next(min(deadline, time.monotonic() + 10))
            require(self.ready.get("schema") == "hepta.runtime.private-initial-sqlite-holder.v1"
                    and self.ready.get("state") == "locked" and self.ready["database"] == query["database"]
                    and self.ready["hold_seconds"] == query["seconds"]
                    and self.ready["tables"] == [] and self.ready["journal_mode"] == "delete"
                    and self.ready["begin_immediate"] is True,
                    "actual fresh SQLite BEGIN IMMEDIATE was not acknowledged")
        except BaseException as exc:
            self.abort(type(exc).__name__ + ": " + str(exc))
            raise

    def next(self, deadline):
        while b"\n" not in self.pending:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "holder observation deadline expired")
            available, _, _ = select.select([self.process.stdout], [], [], min(remaining, 1))
            if not available:
                require(self.process.poll() is None, "original SQLite holder exited without acknowledgement")
                continue
            raw = os.read(self.process.stdout.fileno(), 65536)
            require(raw, "original holder output ended before its complete record")
            self.stdout.write(raw); self.stdout.flush()
            self.pending += raw
            require(len(self.pending) <= 65536, "holder observation exceeded bound")
        line, self.pending = self.pending.split(b"\n", 1)
        value = decode(line)
        self.rows.append(value)
        return value

    def release(self):
        if self.process.stdin is not None and not self.process.stdin.closed:
            self.process.stdin.close()

    def cleanup_seconds(self):
        if self.cleanup_deadline is None:
            self.cleanup_deadline = min(self.deadline, time.monotonic() + 3)
        return max(0, self.cleanup_deadline - time.monotonic())

    def abort(self, failure):
        """EOF only; preserve the real child if the same cleanup bound expires."""
        self.release()
        row = {"failure": failure, "pid": self.process.pid, "records": self.rows,
               "cleanup_seconds": 3, "extra_signal_sent": False}
        try:
            row["returncode"] = self.process.wait(timeout=self.cleanup_seconds())
            tail = self.process.stdout.read(65537)
            self.stdout.write(tail); self.stdout.flush(); os.fsync(self.stdout.fileno())
            self.stderr.flush(); os.fsync(self.stderr.fileno())
            row["tail_within_bound"] = len(tail) <= 65536
            row["stdout_sha256"] = digest((self.directory / "holder.stdout").read_bytes())
            row["stderr_sha256"] = digest((self.directory / "holder.stderr").read_bytes())
            row["cleanup"] = "ORIGINAL_CHILD_REAPED"
        except subprocess.TimeoutExpired:
            row["cleanup"] = "HOLD_ORIGINAL_CHILD_EXIT_UNCONFIRMED"
        finally:
            if self.process.poll() is not None:
                self.stdout.close(); self.stderr.close(); self.process.stdout.close()
                self.closed = True
            write_new(self.directory / "holder.failure.json", canonical(row))
        return row

    def finish(self, expected_reason):
        try:
            result = self.next(min(self.deadline, time.monotonic() + self.query["seconds"] + 3))
            self.release()
            rc = self.process.wait(timeout=self.cleanup_seconds())
            tail = self.process.stdout.read(65537)
            self.stdout.write(tail); self.stdout.flush(); os.fsync(self.stdout.fileno())
            self.stderr.flush(); os.fsync(self.stderr.fileno())
            require(rc == 0 and not tail and not self.pending and (self.directory / "holder.stderr").stat().st_size == 0,
                    "holder original exit or complete streams are unconfirmed")
            require(result.get("state") == "released" and result.get("rollback") is True
                    and result.get("connection_closed") is True and result.get("release_reason") == expected_reason
                    and result.get("stdin_eof") is (expected_reason == "eof")
                    and all(result.get(k) == self.ready[k] for k in ("pid", "start_ticks", "database", "fd", "before", "locked", "ready_monotonic_ns"))
                    and result["after"][:6] == self.ready["locked"][:6],
                    "holder replaced its original PID/FD/file or failed ROLLBACK")
            if expected_reason == "fixed_deadline":
                require(result["rollback_monotonic_ns"] - result["ready_monotonic_ns"] >= self.query["seconds"] * 1e9,
                        "fixed SQLite hold was shortened")
            write_new(self.directory / "holder.report.json", canonical({"input": self.query, "records": self.rows,
                "returncode": rc, "complete_stdout_sha256": digest((self.directory / "holder.stdout").read_bytes()),
                "complete_stderr_sha256": digest((self.directory / "holder.stderr").read_bytes())}))
            return result
        except BaseException as exc:
            self.abort(type(exc).__name__ + ": " + str(exc))
            raise
        finally:
            self.release()
            if self.process.poll() is not None:
                self.stdout.close(); self.stderr.close(); self.process.stdout.close()
                self.closed = True


class NativeStoreHolder(Holder):
    """Hold only an existing native Store lock; no SQLite or ledger mutation."""
    def __init__(self, argv, query, directory, deadline):
        self.directory, self.deadline = directory, deadline
        self.pending, self.rows, self.closed = b"", [], False
        self.cleanup_deadline = None
        self.stderr = (directory / "holder.stderr").open("xb")
        self.stdout = (directory / "holder.stdout").open("xb")
        self.query = query
        write_new(directory / "holder.input.json", canonical(query))
        self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=self.stderr, bufsize=0, start_new_session=True)
        try:
            self.process.stdin.write(canonical(query)); self.process.stdin.flush()
            self.ready = self.next(min(deadline, time.monotonic() + 10))
            require(self.ready.get("schema") == "hepta.runtime.original-native-store-lock-holder.v1"
                    and self.ready.get("state") == "locked"
                    and self.ready.get("lock_path") == str(Path(query["root"]) / "store" / "wal.lock")
                    and self.ready.get("hold_seconds") == query["seconds"]
                    and self.ready.get("original_store") == query["expected"]
                    and self.ready.get("exclusive_nonblocking") is True
                    and self.ready.get("write_performed") is False
                    and self.ready.get("file_created") is False
                    and self.ready.get("fd_link") == self.ready["lock_path"]
                    and self.ready.get("lock_native9") == query["expected"]["files"]["wal.lock"]["native9"],
                    "actual original native Store flock was not acknowledged")
            integer(self.ready["pid"], 1); integer(self.ready["start_ticks"], 1)
            integer(self.ready["fd"], 0); integer(self.ready["ready_monotonic_ns"], 1)
            require(self.ready["fd_flags"] & os.O_ACCMODE == os.O_RDONLY,
                    "Store holder must not open a writable capability")
        except BaseException as exc:
            self.abort(type(exc).__name__ + ": " + str(exc))
            raise

    def finish(self, expected_reason):
        try:
            result = self.next(min(self.deadline, time.monotonic() + self.query["seconds"] + 3))
            self.release()
            rc = self.process.wait(timeout=self.cleanup_seconds())
            tail = self.process.stdout.read(65537)
            self.stdout.write(tail); self.stdout.flush(); os.fsync(self.stdout.fileno())
            self.stderr.flush(); os.fsync(self.stderr.fileno())
            require(rc == 0 and not tail and not self.pending
                    and (self.directory / "holder.stderr").stat().st_size == 0,
                    "native holder original exit or complete streams are unconfirmed")
            require(result.get("state") == "released" and result.get("release_reason") == expected_reason
                    and result.get("stdin_eof") is (expected_reason == "eof")
                    and result.get("unlocked") is True and result.get("fd_closed") is True
                    and result.get("lock_after") == self.query["expected"]["files"]["wal.lock"]
                    and all(result.get(k) == v for k, v in self.ready.items() if k != "state")
                    and set(result) == set(self.ready) | {"release_reason", "stdin_eof", "unlocked",
                        "fd_closed", "released_monotonic_ns", "lock_after"},
                    "native holder changed its original PID/FD/file or failed to unlock")
            elapsed = integer(result["released_monotonic_ns"], self.ready["ready_monotonic_ns"]) - self.ready["ready_monotonic_ns"]
            if expected_reason == "fixed_deadline":
                require(elapsed >= self.query["seconds"] * 1e9, "fixed native Store hold was shortened")
            write_new(self.directory / "holder.report.json", canonical({"input": self.query, "records": self.rows,
                "returncode": rc, "complete_stdout_sha256": digest((self.directory / "holder.stdout").read_bytes()),
                "complete_stderr_sha256": digest((self.directory / "holder.stderr").read_bytes())}))
            return result
        except BaseException as exc:
            self.abort(type(exc).__name__ + ": " + str(exc))
            raise
        finally:
            self.release()
            if self.process.poll() is not None:
                self.stdout.close(); self.stderr.close(); self.process.stdout.close()
                self.closed = True


def same_native_store(original, current):
    require(current["schema"] == original["schema"] == "hepta.runtime.native-store-physical-observation.v1"
            and current["root"] == original["root"]
            and set(current["files"]) == set(original["files"]) == {"wal.lock", "wal.data", "namespace.bin"},
            "actual native Store namespace changed")
    for name in ("root", "store"):
        require(current["directories"][name]["path"] == original["directories"][name]["path"]
                and current["directories"][name]["native9"][:5] == original["directories"][name]["native9"][:5],
                "original native Store directory identity changed")
    for name in ("namespace.bin", "wal.lock"):
        require(current["files"][name] == original["files"][name], "immutable Store capability changed")
    require(current["files"]["wal.data"]["native9"][:6] == original["files"]["wal.data"]["native9"][:6],
            "original WAL file was replaced")


REMOTE_INSTALLATION = r'''
import hashlib,json,os,pathlib,stat,sys,time
q=json.load(sys.stdin);root=pathlib.Path(q['root']);expected=q['inventory'];started=time.monotonic();deadline=started+45
assert set(q)=={'root','inventory','collection_sha256'} and root.is_absolute() and root.resolve(strict=True)==root
stamp=lambda s:[s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns]
files=[];directories=[];total=0
def visit(p,relative):
 global total
 assert time.monotonic()<deadline and p.resolve(strict=True)==p
 before=p.lstat();assert stat.S_ISDIR(before.st_mode) and before.st_uid in (0,os.geteuid()) and not before.st_mode&0o7022
 names=sorted(os.listdir(p));assert len(names)<=768 and len(directories)<768
 directories.append({'path':relative,'mode':stat.S_IMODE(before.st_mode),'native9':stamp(before),'members':names})
 for name in names:
  child=p/name;rel=relative+'/'+name if relative else name
  info=child.lstat()
  if stat.S_ISDIR(info.st_mode):visit(child,rel);continue
  assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_uid in (0,os.geteuid()) and not info.st_mode&0o7022
  assert child.resolve(strict=True)==child and len(files)<768 and 0<=info.st_size<=512<<20
  fd=os.open(child,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC);h=hashlib.sha256();count=0;head=b''
  with os.fdopen(fd,'rb') as f:
   assert stamp(os.fstat(f.fileno()))==stamp(info)
   while True:
    assert time.monotonic()<deadline
    block=f.read(1048576)
    if not block:break
    if not head:head=block[:16]
    count+=len(block);h.update(block);assert count<=512<<20
   assert count==info.st_size and stamp(os.fstat(f.fileno()))==stamp(child.lstat())==stamp(info)
  total+=count;assert total<=1<<30
  files.append({'path':rel,'mode':stat.S_IMODE(info.st_mode),'bytes':count,'sha256':h.hexdigest(),'native9':stamp(info),'header_hex':head.hex()})
 assert names==sorted(os.listdir(p)) and stamp(p.lstat())==stamp(before)
visit(root,'')
files.sort(key=lambda r:r['path']);directories.sort(key=lambda r:r['path'])
actual={'files':[{k:r[k] for k in ('path','mode','bytes','sha256')}for r in files],
        'directories':[{k:r[k]for k in ('path','mode')}for r in directories]}
assert actual==expected
table={r['path']:r for r in files};prefix='store/'+q['collection_sha256']+'/'
roles=('hia-agent-store','hia-agent-store-init','hia-agent-discovery-bootstrap-carrier')
for name in ('hia-agent-worker',*[prefix+role for role in roles]):
 assert name in table and table[name]['header_hex'].startswith('7f454c46') and table[name]['mode']&0o100
for name in ('worker.json','evaluate-full-worker.json','evaluate-full-worker-capsule.bin',prefix+'hia-agent-evaluate-full-launcher'):assert name in table
print(json.dumps({'schema':'hepta.runtime.complete-installed-native-worker-observation.v1','root':str(root),'files':files,
 'directories':directories,'total_bytes':total,'native_store_roles':{r:prefix+r for r in roles},'qualification_inherited':False},sort_keys=True,separators=(',',':')))
'''


def validate_ledger_config(raw, config, subject, remote_root):
    ledger = decode(raw, canonical_required=True)
    worker = config["hia_worker"]
    require(ledger.get("schema") == "hepta.hia.installed-release-ledger-helper-config.v1"
            and set(ledger) == {"schema", "subject", "policy_image", "policy_source", "helper",
                "authority_sha256", "journal_root", "modules"}
            and digest(raw) == worker["worker_release_ledger_sha256"]
            and ledger["subject"] == {"path": worker["worker_release_manifest"], "sha256": worker["worker_release_sha256"]}
            and ledger["authority_sha256"] == digest(wire(prep.authority(config)))
            and set(ledger["modules"]) == {"hepta." + name for name in prep.MODULES},
            "complete original Legacy v1 ledger configuration differs")
    journal = Path(ledger["journal_root"])
    forbidden = [Path(worker["state_root"]), Path(worker["working_directory"]), Path(subject["worker"]["installation_root"])]
    require(journal.is_absolute() and journal.is_relative_to(remote_root)
            and all(not journal.is_relative_to(root) and not root.is_relative_to(journal) for root in forbidden),
            "release journal overlaps source, installation or Worker Store")
    for value in (ledger["helper"], ledger["policy_image"], ledger["policy_source"], *ledger["modules"].values()):
        require(set(value) == {"path", "sha256"} and Path(value["path"]).is_absolute()
                and not Path(value["path"]).is_relative_to(journal)
                and not Path(value["path"]).is_relative_to(Path(worker["state_root"])),
                "immutable native ledger input overlaps mutable state")
        hex_bytes(value["sha256"], 32)
    return ledger


def validate_catalog(expected_raw, actual):
    expected = decode(expected_raw)["tools"]
    require(type(expected) is list and type(actual) is list, "complete tool arrays required")
    expected_map = {row["name"]: row for row in expected}
    actual_rows = [row for row in actual if row["name"].startswith("hia_")]
    actual_map = {row["name"]: row for row in actual_rows}
    require(len(expected_map) == len(expected) and len(actual_map) == len(actual_rows)
            and set(expected_map) == set(actual_map) and "hia_describe" in actual_map,
            "complete compiled HIA catalog differs")
    for name, row in expected_map.items():
        require(all(wire(actual_map[name][key]) == wire(row[key]) for key in
            ("description", "inputSchema", "outputSchema")), "compiled tool schema differs: " + name)
    names = [row["name"] for row in actual]
    require(len(set(names)) == len(names) and {"process_list", "process_status", "process_wait", "process_read", "process_cancel"} <= set(names),
            "actual public original-job observation and cancellation tools required")
    return {"hia_tools": sorted(expected_map), "actual_tools": names, "catalog_sha256": digest(expected_raw)}


def file_observation(path, limit=1 << 30, *, expected=None, git_blob=None, deadline=None):
    """Hash a complete ordinary file without retaining large executable bytes."""
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path, "ordinary absolute input required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid in (0, os.geteuid()) and not before.st_mode & 0o7022
                and 0 <= before.st_size <= limit, "bounded immutable file required")
        full, blob, count = sha256(), sha1(b"blob " + str(before.st_size).encode() + b"\0"), 0
        while True:
            require(deadline is None or time.monotonic() < deadline, "file observation deadline expired")
            block = stream.read(1 << 20)
            if not block:
                break
            count += len(block); full.update(block); blob.update(block)
            require(count <= limit, "file grew beyond its original bound")
        require(count == before.st_size and identity(before) == identity(os.fstat(stream.fileno()))
                == identity(path.lstat()), "file changed during full observation")
    value = {"path": str(path), "bytes": count, "sha256": full.hexdigest(), "native9": identity(before)}
    if expected is not None:
        require(value["bytes"] == expected["bytes"] and value["sha256"] == expected["sha256"],
                "complete original file bytes differ")
    if git_blob is not None:
        require(blob.hexdigest() == git_blob, "actual source differs from its Git blob")
        value["git_blob"] = git_blob
    return value


def input_ref(row):
    require(type(row) is dict and {"path", "bytes", "sha256"} <= set(row), "complete original input reference required")
    require(Path(row["path"]).is_absolute(), "absolute original input reference required")
    integer(row["bytes"], 1, 1 << 30); hex_bytes(row["sha256"], 32)
    return {key: row[key] for key in ("path", "bytes", "sha256")}


def reference_bytes(row, limit=8 << 20):
    row = input_ref(row)
    require(row["bytes"] <= limit, "metadata exceeds its original bound")
    raw, _ = prep.ordinary(Path(row["path"]), limit, row["sha256"])
    require(len(raw) == row["bytes"], "metadata extent differs")
    return raw


def ordinary_source(root, revision, deadline):
    """Verify each tracked source byte against the complete ordinary tip tree."""
    root = Path(root)
    require(root.is_absolute() and root.resolve(strict=True) == root and root.is_dir(), "ordinary source directory required")
    before = identity(root.lstat())
    def git(*argv):
        require(time.monotonic() < deadline, "source observation deadline expired")
        with readonly_git_environment():
            result = subprocess.run(["/usr/bin/git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null",
                "-c", "core.fsmonitor=false", "-C", str(root), *argv], stdin=subprocess.DEVNULL,
                capture_output=True, timeout=min(30, deadline - time.monotonic()))
        require(result.returncode == 0 and not result.stderr, "ordinary source Git observation failed")
        return result.stdout
    require(git("rev-parse", "HEAD").decode().strip() == revision
            and not git("status", "--porcelain=v1", "--untracked-files=all"), "source HEAD or clean checkout differs")
    tree = git("rev-parse", "HEAD^{tree}").decode().strip()
    require(re.fullmatch(r"[0-9a-f]{40}", tree), "full source tree identity required")
    table = git("ls-tree", "-r", "-z", "--full-tree", revision)
    rows = []
    for record in table.split(b"\0"):
        if not record:
            continue
        header, name = record.split(b"\t", 1)
        mode, kind, blob = header.decode("ascii").split()
        name = name.decode("utf-8")
        require(kind == "blob" and mode in ("100644", "100755") and name
                and not name.startswith("/") and all(p not in ("", ".", "..", ".git") for p in name.split("/")),
                "only complete ordinary tracked source files are admitted")
        row = file_observation(root / name, git_blob=blob, deadline=deadline)
        require(stat.S_IMODE(row["native9"][4]) == (0o755 if mode == "100755" else 0o644),
                "source mode differs from its canonical checkout")
        rows.append({**row, "relative": name, "git_mode": mode})
    require(rows and len({row["relative"] for row in rows}) == len(rows)
            and identity(root.lstat()) == before and git("rev-parse", "HEAD").decode().strip() == revision
            and not git("status", "--porcelain=v1", "--untracked-files=all"), "complete source closure changed")
    git_root = root / ".git"
    require(git_root.is_dir() and not git_root.is_symlink(), "ordinary complete Git directory required")
    git_rows, git_directories = [], []
    for parent, dirs, names in os.walk(git_root, followlinks=False):
        parent = Path(parent)
        first = identity(parent.lstat())
        require(not first[4] & 0o7022 and first[2] in (0, os.geteuid()), "unsafe Git directory")
        members = sorted(dirs + names)
        require(all(not (parent / name).is_symlink() for name in members), "Git link refused")
        for name in sorted(names):
            git_rows.append(file_observation(parent / name, 8 << 30, deadline=deadline))
        require(identity(parent.lstat()) == first and sorted(os.listdir(parent)) == members,
                "Git directory changed during observation")
        git_directories.append({"path": str(parent), "native9": first, "members": members})
    require(identity(root.lstat()) == before, "source root changed during Git closure")
    return {"root": str(root), "revision": revision, "tree": tree, "directory_native9": before,
            "files": rows, "file_count": len(rows), "total_bytes": sum(row["bytes"] for row in rows),
            "ls_tree_sha256": digest(table), "git_files": sorted(git_rows, key=lambda row: row["path"]),
            "git_directories": sorted(git_directories, key=lambda row: row["path"])}


def validate_stock_material(material, planned, request):
    """Use the actual prepared base chain; a guest uname is not provenance."""
    require(material.get("schema") == "hepta.audit.new-legacy-stock-materialization.v1"
            and material.get("status") == "PASS_STOCK_MATERIAL_PREPARED_NO_VM"
            and material.get("vm_started") is False and material.get("kernel_modified") is False
            and material.get("host_security_changed") is False and material.get("host_packages_installed") is False
            and material.get("guest_cpu") == 2 and material.get("guest_memory_mib") == 4096
            and material.get("original_vm_seconds") == 5400, "complete original stock preparation required")
    require(planned.get("schema") == "hepta.audit.new-stock-launch-pending-product.v1"
            and planned.get("ready") is False and planned.get("host_security_changed") is False
            and planned.get("old_custom_kernel_qualification_inherited") is False
            and planned.get("original_vm_seconds") == 5400 and planned.get("safety_margin_seconds") == 60
            and request == planned["request"], "actual launch must preserve the complete prepared request")
    base, overlay, seed = (material[key] for key in ("base_before", "overlay", "seed"))
    require(material["base_after"] == base and base["bytes"] == OFFICIAL_IMAGE_BYTES
            and base["sha256"] == OFFICIAL_IMAGE_SHA256, "original official image bytes differ")
    chain = material["overlay_chain"]
    require(type(chain) is list and len(chain) == 2 and chain[0]["filename"] == overlay["path"]
            and chain[0]["format"] == "qcow2" and chain[0]["full-backing-filename"] == base["path"]
            and chain[0]["backing-filename"] == base["path"] and chain[1]["filename"] == base["path"]
            and chain[1]["format"] == "qcow2" and not any(key in chain[1] for key in
                ("backing-filename", "full-backing-filename")), "custom or incomplete backing chain refused")
    require(request.get("executable") == "/usr/bin/qemu-system-x86_64" and request.get("host") == "desktop"
            and request.get("timeout_seconds") == 5400 and request.get("cpu_quota_percent") == 200
            and request.get("memory_max_bytes") == 5368709120 and request.get("nice") == 10
            and request.get("env") == {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/bin:/bin"},
            "original VM owner, limits or environment differ")
    argv = request["args"]
    require(type(argv) is list and all(type(arg) is str for arg in argv), "complete QEMU argv required")
    for key, value in (("-machine", "pc,accel=kvm"), ("-cpu", "host"), ("-smp", "2"), ("-m", "4096")):
        require(argv.count(key) == 1 and argv[argv.index(key) + 1] == value, "original stock VM option differs: " + key)
    require(not any(arg in ("-kernel", "-initrd", "-append", "-bios", "-pflash", "-loadvm")
                    or arg.startswith(("-kernel=", "-initrd=", "-append=")) for arg in argv),
            "custom kernel/firmware/snapshot override refused")
    drives = [argv[i + 1] for i, arg in enumerate(argv[:-1]) if arg == "-drive"]
    require(drives == ["if=none,id=system,file=" + overlay["path"] + ",format=qcow2,cache=none",
                       "if=none,id=seed,file=" + seed["path"] + ",format=raw,readonly=on"],
            "only the new overlay and original read-only seed are admitted")
    port = integer(material["port"]["port"], 1024, 65535)
    require(material["port"]["host"] == "127.0.0.1" and argv.count("-netdev") == 1
            and argv[argv.index("-netdev") + 1] == "user,id=tasknet,hostfwd=tcp:127.0.0.1:%d-:22" % port,
            "private stock VM loopback forwarding differs")
    return {"base": input_ref(base), "overlay_initial": input_ref(overlay), "seed": input_ref(seed), "port": port}


def process_identity(pid):
    integer(pid, 1)
    root = Path("/proc") / str(pid)
    raw = (root / "stat").read_bytes()
    fields = raw.rsplit(b") ", 1)[1].split()
    require(fields[0] not in (b"Z", b"X", b"x"), "original process is no longer alive")
    return {"pid": pid, "uid": root.stat().st_uid, "start_ticks": int(fields[19]),
            "parent_pid": int(fields[1]), "nice": int(fields[16]),
            "cgroup": (root / "cgroup").read_text(),
            "cmdline_base64": base64.b64encode((root / "cmdline").read_bytes()).decode(),
            "executable": str((root / "exe").resolve(strict=True))}


def current_vm(cfg, material, request, started, child, *, minimum_seconds):
    """Read the original QEMU and supervisor. Never signal or extend a lease."""
    job = cfg["job_id"]
    require(type(job) is str and re.fullmatch(r"[0-9a-f-]{8,80}", job), "original native VM job required")
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    qemu = process_identity(integer(child["pid"], 1))
    parent = process_identity(qemu["parent_pid"])
    require(child == {"pid": qemu["pid"], "identity": {"kind": "proc_start_ticks",
            "value": boot + ":" + str(qemu["start_ticks"])}}
            and started["job_id"] == job and started["supervisor_pid"] == parent["pid"]
            and started["supervisor_uid"] == parent["uid"] == qemu["uid"] == os.geteuid()
            and started["supervisor_identity"] == {"kind": "proc_start_ticks",
                "value": boot + ":" + str(parent["start_ticks"])}
            and parent["start_ticks"] <= qemu["start_ticks"], "original native parent/child identity differs")
    marker = "hepta-runtime-job-" + job
    require(marker in qemu["cgroup"] and marker in parent["cgroup"]
            and qemu["executable"] == request["executable"] and qemu["nice"] == 10
            and base64.b64decode(qemu["cmdline_base64"], validate=True) ==
                b"\0".join(arg.encode() for arg in [request["executable"], *request["args"]]) + b"\0",
            "actual QEMU is not the original prepared native job")
    expected = {key: material[key] for key in ("seed", "overlay")}
    expected["base"] = material["base_before"]
    observed_fds = {}
    fd_root = Path("/proc") / str(qemu["pid"]) / "fd"
    names = os.listdir(fd_root)
    require(len(names) <= 512, "QEMU descriptor observation exceeds its bound")
    for name in names:
        path = fd_root / name
        try:
            link = os.readlink(path)
        except FileNotFoundError:
            continue
        for role, ref in expected.items():
            if link != ref["path"]:
                continue
            st = path.stat(); original = ref["physical"]
            require(all(getattr(st, field) == original[field] for field in
                ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink")),
                "QEMU does not hold the original " + role)
            info = (Path("/proc") / str(qemu["pid"]) / "fdinfo" / name).read_text()
            flags = [line.split()[1] for line in info.splitlines() if line.startswith("flags:")]
            require(len(flags) == 1, "complete descriptor flags required")
            mode = int(flags[0], 8) & os.O_ACCMODE
            require(mode == (os.O_RDWR if role == "overlay" else os.O_RDONLY),
                    "original base/seed read-only or overlay write mode differs")
            observed_fds.setdefault(role, []).append({"fd": int(name), "path": link,
                "identity6": identity(st)[:6], "access_mode": mode})
    require(set(observed_fds) == set(expected), "actual QEMU must hold the complete original image chain")
    ticks = os.sysconf("SC_CLK_TCK")
    uptime = float(Path("/proc/uptime").read_text().split()[0])
    elapsed = uptime - parent["start_ticks"] / ticks
    remaining = 5400 - elapsed - 60
    require(0 <= elapsed < 5400 and remaining > minimum_seconds,
            "original 5400-second lease cannot contain this bounded phase")
    require(process_identity(qemu["pid"]) == qemu and process_identity(parent["pid"]) == parent,
            "original process identity changed during observation")
    return {"host_boot_id": boot, "qemu": qemu, "parent": parent, "image_descriptors": observed_fds,
            "window": {"original_vm_seconds": 5400, "safety_margin_seconds": 60,
                "elapsed_from_original_parent_seconds": elapsed, "conservative_remaining_seconds": remaining,
                "deadline_extended": False}, "observation_monotonic_ns": time.monotonic_ns()}


def observe_vm_launch(cfg, *, minimum_seconds=BUSINESS_SECONDS + 240 + 3):
    start = time.monotonic()
    deadline = start + 30
    required = {"schema", "job_id", "materialization", "materialization_report", "prepared_launch",
                "launch_request", "started_owner", "child_owner", "guest_admission", "runtime_binary_sha256"}
    require(set(cfg) == required and cfg["schema"] == VM_CAPTURE_SCHEMA, "explicit actual launch observation input required")
    hex_bytes(cfg["runtime_binary_sha256"], 32)
    captures = {name: reference_bytes(cfg[name]) for name in required - {"schema", "job_id", "runtime_binary_sha256"}}
    values = {name: decode(raw) for name, raw in captures.items()}
    material, report = values["materialization"], values["materialization_report"]
    require(report.get("status") == "PASS_STOCK_MATERIALIZATION_NO_VM" and report.get("closure_errors") == []
            and report.get("virtual_machines_started") == 0
            and input_ref(report["materialization"]) == input_ref(cfg["materialization"])
            and input_ref(report["launch_ready_false"]) == input_ref(cfg["prepared_launch"]),
            "actual original stock materialization report differs")
    require(input_ref(material["launch"]) == input_ref(cfg["prepared_launch"]), "prepared launch is not the materialized original")
    images = validate_stock_material(material, values["prepared_launch"], values["launch_request"])
    guest = values["guest_admission"]
    require(guest.get("schema") == GUEST_SCHEMA and guest.get("virtualization") == "kvm"
            and guest.get("kernel_image_provenance_checked") is False and guest.get("worker_started") is False
            and guest.get("policy_changed") is False, "original read-only guest admission required")
    immutable = {}
    for name in ("base_before", "seed", "private_config", "known_hosts"):
        ref = material[name]
        row = file_observation(ref["path"], expected=ref, deadline=deadline)
        require(row["native9"] == [ref["physical"][field] for field in
            ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")],
            "original immutable stock input physical identity differs")
        immutable[name] = row
    runtime = current_vm(cfg, material, values["launch_request"], values["started_owner"], values["child_owner"],
                         minimum_seconds=minimum_seconds)
    for name, raw in captures.items():
        require(reference_bytes(cfg[name]) == raw, "original VM input bytes changed during observation")
    require(time.monotonic() < deadline, "original 30-second metadata observation deadline expired")
    return {"schema": VM_LAUNCH_SCHEMA, "status": "PASS_ACTUAL_STOCK_LAUNCH_OBSERVATION",
        "capture_input": cfg, "actual_request": values["launch_request"], "official_base_url": OFFICIAL_IMAGE_URL,
        "images": images, "immutable_inputs": immutable, "original_native_owner": runtime,
        "guest": {key: guest[key] for key in ("boot_id", "machine_identity_sha256", "runtime_revision",
            "runtime_tree", "core_revision", "core_tree", "ssh_target", "uid", "gid")},
        "runtime_binary_sha256": cfg["runtime_binary_sha256"], "worker_dispatched_by_observer": False,
        "lease_or_security_modified": False, "qualification_inherited": False,
        "whole_seconds": time.monotonic() - start}


def validate_launch_relation(original, current, admission, args, host):
    for row in (original, current):
        require(row.get("schema") == VM_LAUNCH_SCHEMA and row.get("status") == "PASS_ACTUAL_STOCK_LAUNCH_OBSERVATION"
                and row.get("worker_dispatched_by_observer") is False and row.get("lease_or_security_modified") is False
                and row.get("qualification_inherited") is False and 0 <= row["whole_seconds"] < 30,
                "actual launch observation failed or exceeded its metadata budget")
    for key in ("capture_input", "actual_request", "official_base_url", "images", "immutable_inputs", "guest", "runtime_binary_sha256"):
        require(original[key] == current[key], "actual stock launch input changed: " + key)
    for key in ("host_boot_id", "qemu", "parent", "image_descriptors"):
        require(original["original_native_owner"][key] == current["original_native_owner"][key],
                "original live VM custody changed: " + key)
    require(current["guest"] == {key: admission[key] for key in current["guest"]}
            and current["runtime_binary_sha256"] == args.runtime_sha256
            and current["guest"]["runtime_revision"] == args.runtime_revision
            and current["guest"]["core_revision"] == args.hepta_revision
            and current["guest"]["ssh_target"] == host["ssh_target"]
            and current["immutable_inputs"]["private_config"]["path"] == host.get("ssh_config_file"),
            "launch observation belongs to another source, binary, boot or private SSH configuration")


class Campaign:
    def __init__(self, args):
        self.args = args
        self.start = time.monotonic()
        self.deadline = self.start + BUSINESS_SECONDS
        self.output = args.output.absolute()
        require(self.output.resolve(strict=False) == self.output and self.output.parent.is_dir()
                and not self.output.exists() and not Path(str(self.output) + ".controller-state").exists(),
                "fresh output and controller namespace required; never replace an uncertain campaign")
        require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", args.campaign), "bounded unique campaign required")
        self.config_raw, _ = prep.ordinary(args.config, 1 << 20)
        self.config = decode(self.config_raw)
        self.host_name, self.host = validate_config(self.config, self.output, args.remote_root)
        self.runtime_raw, self.runtime_pin = prep.ordinary(args.runtime, 512 << 20, args.runtime_sha256)
        self.catalog_raw, _ = prep.ordinary(args.catalog, 4 << 20, args.catalog_sha256)
        require(args.catalog_sha256 == self.config["hia_worker"]["catalog_sha256"], "actual selected catalog differs")
        self.admission_raw, _ = prep.ordinary(args.guest_admission, 4 << 20)
        self.admission = decode(self.admission_raw)
        self.launch_raw, _ = prep.ordinary(args.vm_launch_receipt, 8 << 20, args.vm_launch_sha256)
        self.launch = decode(self.launch_raw, canonical_required=True)
        for key in ("runtime_revision", "hepta_revision"):
            require(re.fullmatch(r"[0-9a-f]{40}", getattr(args, key)), "complete immutable source identity required")
        for key in ("hepta", "runtime_source", "worker_source", "remote_runtime_source", "remote_root"):
            require(getattr(args, key).is_absolute(), "explicit absolute source and output locators required")
        for root in (args.hepta, args.runtime_source, Path(__file__).parent):
            require(not self.output.is_relative_to(root) and not root.is_relative_to(self.output),
                    "new observations must not write into a frozen source directory")
        require(str(args.worker_source) == self.config["hia_worker"]["working_directory"], "selected Worker checkout differs")
        self.output.mkdir(mode=0o700)
        self.journal = (self.output / "journal.jsonl").open("xb")
        self.report = {"schema": SCHEMA, "status": "STARTED", "checks": {}, "cases": {}, "sessions": [],
            "scope": {"qualification": "stock-vm-installed-legacy-terminal", "physical_cross_host_qualification": False,
                "business_seconds": BUSINESS_SECONDS, "ordinary_worker_seconds": 120, "timeout_case_seconds": 4,
                "memory_max_bytes": 1 << 30, "private_consume_called": False, "ledger_mutation_called": False,
                "host_policy_modified": False, "replacement_job_permitted": False},
            "inputs": {"runtime": self.runtime_pin, "runtime_revision": args.runtime_revision,
                "core_revision": args.hepta_revision, "catalog_sha256": args.catalog_sha256,
                "guest_admission_sha256": digest(self.admission_raw), "config_sha256": digest(self.config_raw)}}
        self.transport = self.holder = None
        self.controller_pidfd = None
        self.controller_identity = None
        self.controller_cleanup_deadline = None
        self.controller_record = None
        self.number = 0
        self.known = set()
        self.dispatch_permitted = True
        self.local_inputs = {}
        self.source_before = {}
        self.remote_input_rows = {}
        self.remote_input_before = None
        self.installed_before = None
        self.guest_before = None
        self.capture = {}
        self.MCPStdio = None
        self.active_config = None
        self.failure_cleanup_deadline = None
        for name, raw in (("original-config.json", self.config_raw), ("catalog.json", self.catalog_raw),
                          ("guest-admission.json", self.admission_raw), ("vm-launch-observation.json", self.launch_raw)):
            write_new(self.output / name, raw)

    def budget(self, seconds):
        remaining = self.deadline - time.monotonic()
        require(remaining > 0, "original 600-second business deadline expired")
        return min(seconds, remaining)

    def event(self, value):
        self.journal.write(canonical({"elapsed_ns": int((time.monotonic() - self.start) * 1e9), **value}))
        self.journal.flush(); os.fsync(self.journal.fileno())

    def remote(self, argv, raw=b"", seconds=30):
        self.number += 1
        stem = self.output / ("remote-%04d" % self.number)
        write_new(Path(str(stem) + ".stdin"), raw)
        self.event({"phase": "remote_intent", "sequence": self.number, "argv": argv, "stdin_sha256": digest(raw)})
        try:
            result = subprocess.run([*gate.ssh_argv(self.host), shlex.join(argv)], input=raw,
                capture_output=True, timeout=self.budget(seconds))
        except subprocess.TimeoutExpired as exc:
            write_new(Path(str(stem) + ".stdout"), exc.stdout or b"")
            write_new(Path(str(stem) + ".stderr"), exc.stderr or b"")
            self.event({"phase": "remote_timeout", "sequence": self.number, "outcome": "unknown", "retry": False})
            raise
        write_new(Path(str(stem) + ".stdout"), result.stdout)
        write_new(Path(str(stem) + ".stderr"), result.stderr)
        self.event({"phase": "remote_result", "sequence": self.number, "returncode": result.returncode,
            "stdout_sha256": digest(result.stdout), "stderr_sha256": digest(result.stderr)})
        require(result.returncode == 0 and not result.stderr, "actual remote observation failed; original streams retained")
        return decode(result.stdout)

    def python(self, source, value, seconds=30):
        return self.remote([self.args.observation_python, "-I", "-S", "-B", "-c", source], canonical(value), seconds)

    def read_remote(self, rows, keeper=False):
        observed = self.python(REMOTE_READER, {"files": rows, "keeper": CUSTODY_FILE if keeper else None})
        require(set(observed) == {"files", "keeper"} and set(observed["files"]) == set(rows),
                "complete remote observation fields differ")
        values = {}
        for name, row in observed["files"].items():
            raw = base64.b64decode(row["base64"], validate=True)
            require(row["path"] == rows[name]["path"] and len(raw) == row["bytes"] and digest(raw) == row["sha256"],
                    "actual full remote bytes differ")
            require(type(row["native9"]) is list and len(row["native9"]) == 9, "complete physical file identity required")
            values[name] = raw
        return values, observed

    def current_guest(self, fresh=False):
        a = self.args
        observed = self.python(REMOTE_IDENTITY, {"sources": {
            "core": {"root": str(a.worker_source), "revision": a.hepta_revision, "tree": self.admission["core_tree"]},
            "runtime": {"root": str(a.remote_runtime_source), "revision": a.runtime_revision, "tree": self.runtime_tree}},
            "remote_root": str(a.remote_root), "fresh": fresh}, 90)
        validate_guest(self.admission, observed, a, self.host, self.runtime_tree)
        return observed

    def controller_close(self, crash=False):
        if self.transport is None:
            return
        current = self.transport
        if self.controller_record is None:
            self.controller_record = {"pid": current.process.pid, "identity": self.controller_identity,
                "intentional_sigkill": crash, "protocol": current.protocol_records}
            self.report["sessions"].append(self.controller_record)
            self.controller_cleanup_deadline = self.controller_cleanup_deadline or time.monotonic() + 3
        record = self.controller_record
        cleanup_deadline = self.controller_cleanup_deadline
        require(record["intentional_sigkill"] is crash, "original cleanup intent cannot be replaced")
        try:
            if crash:
                require(self.controller_pidfd is not None and current.process.poll() is None,
                        "only this still-live original controller may be killed")
                signal.pidfd_send_signal(self.controller_pidfd, signal.SIGKILL)
                record["signal"] = "SIGKILL via original pidfd"
            elif not current.process.stdin.closed:
                current.process.stdin.close()
            rc = current.process.wait(timeout=max(0, cleanup_deadline - time.monotonic()))
            tail = bytearray(current.pending_bytes)
            os.set_blocking(current.process.stdout.fileno(), False)
            while True:
                remaining = cleanup_deadline - time.monotonic()
                require(remaining > 0, "original controller stream cleanup deadline expired")
                readable, _, _ = select.select([current.process.stdout], [], [], remaining)
                require(readable, "original controller stdout EOF not confirmed")
                block = os.read(current.process.stdout.fileno(), 65536)
                if not block:
                    break
                tail.extend(block)
                require(len(tail) <= 4 << 20, "controller tail exceeded bound")
            tail = bytes(tail)
            current.stderr_file.flush(); current.stderr_file.seek(0)
            stderr = current.stderr_file.read((16 << 20) + 1)
            require(len(stderr) <= 16 << 20, "complete controller stderr exceeded bound")
            number = len(self.report["sessions"])
            write_new(self.output / ("controller-%02d.tail" % number), tail)
            write_new(self.output / ("controller-%02d.stderr" % number), stderr)
            record.update(returncode=rc, tail_sha256=digest(tail), stderr_sha256=digest(stderr), complete_streams=True)
            require(rc == (-signal.SIGKILL if crash else 0), "original controller exit differs")
            require(crash or not tail.strip(), "normal controller left an unconsumed response")
        finally:
            if current.process.poll() is not None:
                current.close()
                self.transport = None
                if self.controller_pidfd is not None:
                    os.close(self.controller_pidfd); self.controller_pidfd = None
            else:
                record["cleanup_status"] = "HOLD_ORIGINAL_CONTROLLER_EXIT_UNCONFIRMED"

    def opened(self, config, path):
        self.budget(1)
        require(self.transport is None, "one original controller at a time")
        require(current_client_sources(self.args.hepta, self.args.hepta_revision) == self.client_sources
                and prep.ordinary(self.args.runtime, 512 << 20, self.args.runtime_sha256)[0] == self.runtime_raw
                and prep.ordinary(self.args.catalog, 4 << 20)[0] == self.catalog_raw
                and prep.ordinary(self.args.config, 1 << 20)[0] == self.config_raw,
                "source, executable, catalog or original authority changed")
        require(path.read_bytes() == canonical(config), "actual controller config differs from explicit case projection")
        self.transport = self.MCPStdio([str(self.args.runtime), "mcp", "--path", str(self.output),
            "--runtime-config", str(path)], cwd=self.output,
            env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"}, timeout=self.budget(180))
        self.active_config = config
        pid = self.transport.process.pid
        self.controller_pidfd = os.pidfd_open(pid, 0)
        raw = Path("/proc/%d/stat" % pid).read_bytes()
        fields = raw.rsplit(b") ", 1)[1].split()
        require(fields[0] not in (b"Z", b"X", b"x") and Path("/proc/%d" % pid).stat().st_uid == os.geteuid(),
                "actual controller ownership is unconfirmed")
        self.controller_identity = {"pid": pid, "start_ticks": int(fields[19]), "uid": os.geteuid(),
            "proc_stat_base64": base64.b64encode(raw).decode(), "pidfd": identity(os.fstat(self.controller_pidfd))}
        self.controller_cleanup_deadline = self.controller_record = None
        actual = self.transport.list_tools()
        self.report.setdefault("catalog_observations", []).append(validate_catalog(self.catalog_raw, actual))
        self.budget(1)

    def generic(self, tool, fields):
        self.event({"phase": "generic_intent", "tool": tool, "arguments": fields})
        deadline = min(self.deadline, self.failure_cleanup_deadline) if self.failure_cleanup_deadline is not None else self.deadline
        require(time.monotonic() < deadline, "original bounded observation deadline expired")
        value = gate.generic_result(self.transport.rpc("tools/call", {"name": tool, "arguments": fields}, deadline=deadline))
        self.event({"phase": "generic_response", "tool": tool, "arguments": fields, "response": value})
        return value

    def domain(self, arguments, previous=None, initial=False):
        require(self.dispatch_permitted or not initial, "new business dispatch forbidden after uncertainty")
        self.event({"phase": "hia_intent", "initial": initial, "tool": "hia_describe", "arguments": arguments})
        try:
            raw = self.transport.rpc("tools/call", {"name": "hia_describe", "arguments": arguments}, deadline=self.deadline)
            value = parse_domain(self.transport._domain_result(raw), previous)
            if initial and value["status"] == "unknown":
                self.dispatch_permitted = False
        except BaseException:
            self.dispatch_permitted = False
            raise
        self.event({"phase": "hia_response", "initial": initial, "arguments": arguments, "response": value, "raw": raw})
        return value

    def owners(self):
        observed = self.generic("process_list", {"host": self.host_name})
        rows = observed.get("jobs")
        require(observed.get("inventory_complete") is True and type(rows) is list and len(rows) <= 5,
                "one private warmup plus four original target jobs required")
        require(len({row["id"] for row in rows}) == len(rows), "duplicate original job identity")
        require(all(type(row.get("id")) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,100}", row["id"]) for row in rows),
                "ordinary original job identifiers required")
        return {row["id"]: row for row in rows}

    def wait_running(self, job_id, limit):
        until = min(self.deadline, time.monotonic() + limit)
        while time.monotonic() < until:
            value = self.generic("process_status", {"host": self.host_name, "job_id": job_id})
            require(value.get("job_id") == job_id, "running observation changed job")
            if value.get("state") == "running":
                return value
            require(value.get("state") in ("pending", "starting", "queued"),
                    "original job did not remain in a known live launch state")
            time.sleep(min(0.05, max(0, until - time.monotonic())))
        raise ValueError("accepted original job did not reach running before the fixed holder window")

    def wait_terminal(self, job_id, outcome):
        while True:
            self.budget(1)
            value = self.generic("process_wait", {"host": self.host_name, "job_id": job_id, "timeout_seconds": 1})
            require(value.get("job_id") == job_id, "terminal observation changed job")
            if value.get("state") in ("failed", "cancelled", "timed_out", "succeeded"):
                return validate_status(value, job_id, outcome)
            require(value.get("state") in ("running", "starting", "pending", "queued", "finalizing"),
                    "unknown original physical state; no replacement dispatch allowed")

    def logs(self, job_id, status):
        values = {"stdout": bytearray(), "stderr": bytearray()}
        for _ in range(2048):
            page = self.generic("process_read", {"host": self.host_name, "job_id": job_id, "limit": 16384,
                "stdout_offset": len(values["stdout"]), "stderr_offset": len(values["stderr"])})
            require(page.get("job_id") == job_id, "original stream observation changed job")
            before = sum(map(len, values.values()))
            for name in values:
                values[name].extend(gate.page_bytes(page[name], len(values[name]), status["log_bytes"][name]["stored"]))
            if all(page[name]["eof"] for name in values):
                return {name: bytes(raw) for name, raw in values.items()}
            require(sum(map(len, values.values())) > before, "original log read did not progress")
        raise ValueError("original logs exceeded complete bounded pagination")

    def snapshot(self, folder, config, job_id, outcome, response, arguments):
        folder.mkdir(mode=0o700)
        inventory = self.owners()
        require(set(inventory) == self.known, "same-key observation created or lost a job")
        worker = config["hia_worker"]
        job, job_raw = gate.owned_record(config, inventory[job_id], worker, self.host)
        owner_path = Path(config["state_dir"]) / "hia-worker-release-owners" / (job["idempotency_key"] + ".json")
        frozen_raw, _ = prep.ordinary(owner_path, 4 << 20)
        require(stat.S_IMODE(owner_path.stat().st_mode) == 0o600 and job.get("manager_scope") == SCOPE,
                "original frozen owner or manager profile is not private and exact")
        frozen, binding, q = frozen_binding(frozen_raw, job, config, self.capture["subject"], self.capture["ledger"], self.capture["manifest"])
        require(frozen["tool"] == "hia_describe" and frozen["transport_arguments"] == arguments,
                "original response belongs to another tool/request")
        status = validate_status(self.generic("process_status", {"host": self.host_name, "job_id": job_id}), job_id, outcome)
        streams = self.logs(job_id, status)
        if outcome == 4:
            require(response["status"] == "completed", "success did not produce its complete typed domain response")
            gate.bind_worker_report(streams["stdout"], job, [{"tool": "hia_describe", "arguments": arguments, "response": response}], worker)
            require(not streams["stderr"], "successful original Worker stderr differs")
        else:
            require(response["status"] == "unknown" and response["error"]["retry_action"] == "observe_original",
                    "physical failure must remain the original typed observation outcome")
        if outcome == 1:
            require(status["exit_code"] == 4 and streams["stderr"],
                    "the actual original launcher must produce its nonzero refusal and complete stderr")
        ledger = decode(self.capture["ledger"], canonical_required=True)
        query = {"schema": "hepta.hia.installed-release-ledger-helper-request.v1", "operation": "observe",
            "subject_sha256": binding["subject_sha256"], "lease_sha256": binding["lease_sha256"],
            "body_sha256": binding["request_digest"], "job_sha256": binding["job_sha256"]}
        observed = self.remote([self.args.observation_python, "-I", "-S", "-B", ledger["helper"]["path"],
            "--config", worker["worker_release_ledger_config"], "--config-sha256", worker["worker_release_ledger_sha256"]],
            canonical(query), 20)
        rows = {name: {"path": job["remote_job_dir"] + "/" + name, "limit": size, "private": True}
                for name, size in PRIVATE_FILES.items()}
        rows["ledger.bin"] = {"path": ledger["journal_root"] + "/ledger.bin", "limit": 1 << 20, "private": True}
        files, observations = self.read_remote(rows, keeper=True)
        for name, raw in {**files, "stdout.log": streams["stdout"], "stderr.log": streams["stderr"],
                "job.json": job_raw, "frozen-owner.json": frozen_raw, "response.json": canonical(response),
                "status.json": canonical(status), "ledger-observation.json": canonical(observed),
                "physical-observations.json": canonical(observations)}.items():
            write_new(folder / name, raw)
        proof = validate_proof(binding, files, streams, q, outcome, self.admission["uid"], self.admission["boot_id"])
        release = validate_ledger(binding, files, observed, ledger, worker["worker_release_ledger_sha256"])
        require(observations["keeper"]["custody_sha256"] == digest(files[CUSTODY_FILE]), "live original keeper was replaced")
        require(self.generic("process_status", {"host": self.host_name, "job_id": job_id}) == status
                and prep.ordinary(owner_path, 4 << 20)[0] == frozen_raw
                and gate.owned_record(config, inventory[job_id], worker, self.host)[1] == job_raw,
                "original terminal, owner or frozen profile changed during read-only inspection")
        stable = {name: digest(raw) for name, raw in {**{n: files[n] for n in PRIVATE_FILES if n != "worker-system-manager-observations.jsonl"},
            "stdout.log": streams["stdout"], "stderr.log": streams["stderr"], "job.json": job_raw,
            "frozen-owner.json": frozen_raw, "response.json": canonical(response), "status.json": canonical(status)}.items()}
        value = {"bindings": binding, "proof": proof, "ledger_release": release, "stable_bytes": stable,
            "keeper_observation": observations["keeper"], "manager_observations": files["worker-system-manager-observations.jsonl"].decode()}
        write_new(folder / "CHECK.json", canonical(value))
        return value

    def replay(self, folder, config, job_id, outcome, response, arguments, first):
        initial = self.report["cases"][folder.parent.name]["initial_response"]
        previous = initial if initial["status"] == "accepted" else {"request_id": response["request_id"]}
        actual = self.domain(arguments, previous)
        require(actual == response, "same original request replay changed its typed response")
        now = self.snapshot(folder, config, job_id, outcome, actual, arguments)
        validate_replay(first, now)
        return now

    def state(self):
        return self.python(REMOTE_STATE, {"root": self.config["hia_worker"]["state_root"]})

    def case(self, name, outcome, hold_seconds, seconds, original_store):
        directory = self.output / name
        directory.mkdir(mode=0o700)
        config = case_config(self.config, seconds)
        config_path = directory / "runtime-config.json"
        write_new(config_path, canonical(config))
        row = self.report["cases"][name] = {"expected_outcome": outcome, "worker_seconds": seconds,
            "hold_seconds": hold_seconds, "original_authority": prep.authority(config), "status": "STARTED"}
        self.opened(config, config_path)
        require(set(self.owners()) == self.known, "a previous private job was replaced or added")
        if original_store is not None:
            before = self.state()
            same_native_store(original_store, before)
            q = {"root": config["hia_worker"]["state_root"], "seconds": hold_seconds, "expected": before,
                 "forbidden_roots": [self.ledger["journal_root"], self.subject["worker"]["installation_root"]]}
            command = [*gate.ssh_argv(self.host), shlex.join([self.args.observation_python, "-I", "-S", "-B", "-c", NATIVE_STORE_HOLDER])]
            self.holder = NativeStoreHolder(command, q, directory, self.deadline)
        arguments = {"section": "manifest", "observation_key": self.args.campaign + "/" + name}
        row["arguments"] = arguments
        accepted = self.domain(arguments, initial=True)
        row["initial_response"] = accepted
        if name == "warmup" and accepted["status"] == "completed":
            inventory = self.owners()
            new_jobs = set(inventory) - self.known
            require(len(new_jobs) == 1 and self.known <= set(inventory),
                    "completed warmup must retain exactly its one original job")
            job_id = next(iter(new_jobs))
        else:
            require(accepted["status"] == "accepted" and accepted["operation"]["host"] == self.host_name,
                    "target case must first produce a confirmed accepted original operation")
            job_id = accepted["operation"]["job_id"]
        row["original_job_id"] = job_id
        require(job_id not in self.known, "different case reused a job identity")
        self.known.add(job_id)
        # Parent monotonic clocks are never compared across hosts. The holder's
        # own release record later proves whether its fixed window was retained.
        if original_store is not None:
            row["running"] = self.wait_running(job_id, hold_seconds)
        if outcome == 2:
            row["cancel"] = self.generic("process_cancel", {"host": self.host_name, "job_id": job_id, "grace_seconds": 1})
            require(row["cancel"].get("job_id") == job_id, "public cancel changed original job")
        if outcome == 4 and original_store is not None:
            self.controller_close(crash=True)
            self.holder.release()
            row["holder"] = self.holder.finish("eof")
            self.holder = None
            self.opened(config, config_path)
            recovered = self.domain(arguments, accepted)
            row["recovered"] = recovered
            require(recovered["status"] in ("accepted", "completed"), "same-key crash recovery lost original operation")
        terminal = self.wait_terminal(job_id, outcome)
        row["physical_terminal"] = terminal
        if self.holder is not None:
            row["holder"] = self.holder.finish("fixed_deadline")
            self.holder = None
        response = self.domain(arguments, accepted if accepted["status"] == "accepted"
                               else {"request_id": accepted["request_id"]})
        row["response"] = response
        first = self.snapshot(directory / "terminal", config, job_id, outcome, response, arguments)
        row["terminal"] = first
        row["same_controller_replay"] = self.replay(directory / "replay", config, job_id, outcome, response, arguments, first)
        self.controller_close()
        self.opened(config, config_path)
        row["restart_replay"] = self.replay(directory / "restart", config, job_id, outcome, response, arguments, first)
        self.controller_close()
        state = self.state()
        row["state_after"] = state
        if original_store is not None:
            same_native_store(original_store, state)
        else:
            require(name == "warmup" and outcome == 4 and hold_seconds == 0,
                    "only the real warmup may establish a new Store")
        row["status"] = "PASSED"
        row["trigger_scope"] = {"actual_original_store_lock": original_store is not None,
            "selected_entry_reached_store": True, "causal_kernel_event_attribution": False,
            "synthetic_worker": False, "sqlite_reachability_assumed": False}
        write_new(directory / "report.json", canonical(row))
        return state

    def capture_local_inputs(self):
        paths = [self.args.runtime, self.args.config, self.args.catalog, self.args.guest_admission,
            self.args.vm_launch_receipt, Path(__file__), _basis, Path(prep.__file__), Path(gate.__file__),
            Path(self.host["ssh_config_file"])]
        # Direct executables are explicit here. The surrounding stock owner
        # retains the complete admitted Python/system-library tool epoch.
        paths.extend(Path(name).resolve(strict=True) for name in (sys.executable, "/usr/bin/git", "/usr/bin/ssh"))
        return {str(path): file_observation(path, deadline=self.deadline) for path in sorted(set(paths))}

    def installation_observation(self):
        subject = self.subject
        return self.python(REMOTE_INSTALLATION, {"root": subject["worker"]["installation_root"],
            "inventory": subject["worker"]["inventory"], "collection_sha256": subject["collection"]["sha256"]}, 45)

    def preflight(self):
        a = self.args
        require(sys.platform == "linux" and os.uname().machine == "x86_64" and sys.flags.isolated
                and sys.flags.no_site and sys.dont_write_bytecode, "run on the stock controller with Python -I -S -B")
        require(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"), "original controller pidfd custody required")
        self.local_inputs = self.capture_local_inputs()
        for name, root, revision in (("core", a.hepta, a.hepta_revision), ("runtime", a.runtime_source, a.runtime_revision)):
            observed = ordinary_source(root, revision, self.deadline)
            self.source_before[name] = observed
            write_new(self.output / (name + "-source-before.json"), canonical(observed))
        self.runtime_tree = self.source_before["runtime"]["tree"]
        require(self.source_before["core"]["tree"] == self.admission["core_tree"]
                and self.runtime_tree == self.admission["runtime_tree"], "local and guest source trees differ")
        self.client_sources = current_client_sources(a.hepta, a.hepta_revision)
        current_launch = observe_vm_launch(self.launch["capture_input"])
        validate_launch_relation(self.launch, current_launch, self.admission, a, self.host)
        write_new(self.output / "vm-launch-current-before.json", canonical(current_launch))
        # This gate deliberately admits a same-controller loopback VM. It does
        # not call or weaken distinct_hosts, whose physical-host guard remains.
        command = gate.ssh_argv(self.host)
        ssh = subprocess.run([command[0], "-G", *command[1:]], stdin=subprocess.DEVNULL,
            capture_output=True, timeout=self.budget(15))
        write_new(self.output / "ssh-policy.stdout", ssh.stdout)
        write_new(self.output / "ssh-policy.stderr", ssh.stderr)
        require(ssh.returncode == 0 and not ssh.stderr, "actual private SSH policy observation failed")
        fields = {}
        for line in ssh.stdout.decode().splitlines():
            name, value = line.split(" ", 1)
            fields.setdefault(name, []).append(value)
        for key, expected in (("hostname", "127.0.0.1"), ("port", str(current_launch["images"]["port"])),
            ("batchmode", "yes"), ("stricthostkeychecking", "true"), ("forwardagent", "no"),
            ("controlmaster", "false")):
            require(fields.get(key) == [expected], "private VM SSH policy differs: " + key)
        for key in ("proxycommand", "proxyjump", "localcommand", "remotecommand", "controlpath"):
            require(key not in fields or fields[key] == ["none"], "SSH forwarding/command override refused: " + key)
        require(fields.get("permitlocalcommand") == ["no"], "SSH local command execution is not admitted")
        self.guest_before = self.current_guest(fresh=True)
        write_new(self.output / "guest-current-before.json", canonical(self.guest_before))
        worker = self.config["hia_worker"]
        rows = {"subject": {"path": worker["worker_release_manifest"], "limit": 1 << 20},
            "ledger": {"path": worker["worker_release_ledger_config"], "limit": 65536},
            "manifest": {"path": self.config["hia_worker_terminal"]["manifest"], "limit": 1 << 20},
            "installation-receipt": {"path": str(a.installation_receipt), "limit": 4 << 20},
            "worker-configuration": {"path": worker["native_helpers_manifest"], "limit": 4 << 20}}
        raw, _ = self.read_remote(rows)
        self.subject = prep.parse_subject(raw["subject"], worker["worker_release_sha256"], worker)
        require(all(worker.get(key) == value for key, value in self.subject["profile_overrides"].items())
                and digest(raw["worker-configuration"]) == worker["native_helpers_sha256"],
                "installed selection must use all actual subject overrides and Worker configuration")
        terminal_capture(self.config["hia_worker_terminal"], raw["manifest"])
        self.manifest = decode(raw["manifest"], canonical_required=True)
        self.ledger = validate_ledger_config(raw["ledger"], self.config, self.subject, a.remote_root)
        declared = {"terminal-" + name: value for name, value in self.manifest.items()
                    if type(value) is dict and set(value) == {"path", "sha256"}}
        declared.update({"ledger-" + name: self.ledger[name] for name in ("helper", "policy_image", "policy_source")})
        declared.update({"ledger-module-" + name: value for name, value in self.ledger["modules"].items()})
        require(len({value["path"] for value in declared.values()}) == len(declared), "immutable role paths overlap")
        for name, value in declared.items():
            rows[name] = {"path": value["path"], "limit": 16 << 20}
        self.capture, self.remote_input_before = self.read_remote(rows)
        require(all(self.capture[name] == data for name, data in raw.items()), "selected input changed between captures")
        for name, value in declared.items():
            require(digest(self.capture[name]) == value["sha256"], "declared complete input hash differs: " + name)
        manager = validate_installation(self.subject, self.capture["installation-receipt"], self.manifest,
            self.capture["terminal-manager_installation"], a, self.admission)
        manager_row = self.remote_input_before["files"]["terminal-manager_installation"]
        require(manager_row["native9"][2] == 0, "system manager installation must be root-owned")
        self.report["manager_installation"] = manager
        self.remote_input_rows = rows
        folder = self.output / "captured-installation"
        folder.mkdir(mode=0o700)
        for name, data in self.capture.items():
            write_new(folder / (name + ".bin"), data)
        write_new(self.output / "remote-inputs-before.json", canonical(self.remote_input_before))
        self.installed_before = self.installation_observation()
        write_new(self.output / "installed-inventory-before.json", canonical(self.installed_before))
        module_path = a.hepta / "tools/hia_agent_native_transport.py"
        spec = importlib.util.spec_from_file_location("installed_terminal_actual_transport", module_path)
        module = importlib.util.module_from_spec(spec)
        source_raw, _ = prep.ordinary(module_path, 1 << 20, self.client_sources["tools/hia_agent_native_transport.py"])
        exec(compile(source_raw, str(module_path), "exec"), module.__dict__)
        self.MCPStdio = module.MCPStdio
        self.report["checks"]["current_source_binary_catalog_and_complete_installation_admitted"] = True
        self.report["checks"]["actual_original_stock_image_qemu_and_lease_admitted"] = True
        self.report["scope"]["direct_tool_observation"] = "Python executable, Git, SSH; complete tool epoch belongs to outer stock owner"
        self.budget(1)

    def final_closure(self):
        require(self.capture_local_inputs() == self.local_inputs, "original local input/native identity changed")
        for name, root, revision in (("core", self.args.hepta, self.args.hepta_revision),
                                    ("runtime", self.args.runtime_source, self.args.runtime_revision)):
            after = ordinary_source(root, revision, self.deadline)
            write_new(self.output / (name + "-source-after.json"), canonical(after))
            require(after == self.source_before[name], "complete ordinary source bytes or identity changed: " + name)
        captured, observations = self.read_remote(self.remote_input_rows)
        require(captured == self.capture and observations == self.remote_input_before,
                "immutable installed selection, policy, authority or original file identity changed")
        write_new(self.output / "remote-inputs-after.json", canonical(observations))
        installed = self.installation_observation()
        write_new(self.output / "installed-inventory-after.json", canonical(installed))
        require(installed == self.installed_before, "complete actual installed files or directories changed")
        guest = self.current_guest()
        write_new(self.output / "guest-current-after.json", canonical(guest))
        require({k: v for k, v in guest.items() if k != "observation_monotonic_ns"} ==
                {k: v for k, v in self.guest_before.items() if k != "observation_monotonic_ns"},
                "guest boot, security, identity or ordinary source pair changed")
        current_launch = observe_vm_launch(self.launch["capture_input"], minimum_seconds=3)
        validate_launch_relation(self.launch, current_launch, self.admission, self.args, self.host)
        write_new(self.output / "vm-launch-current-after.json", canonical(current_launch))
        self.report["checks"]["complete_source_installation_boot_and_input_closure"] = True
        self.budget(1)

    def observe_failure_jobs(self):
        """Account only for retained originals; never retry a business start."""
        if self.transport is None or self.transport.process.poll() is not None:
            return {"state": "ORIGINAL_CONTROLLER_UNAVAILABLE", "business_call_reissued": False}
        folder = self.output / "failure-original-observations"
        folder.mkdir(mode=0o700)
        rows = self.owners()
        result = {"business_call_reissued": False, "new_controller_started": False, "jobs": {}}
        write_new(folder / "inventory.json", canonical(rows))
        for job_id, summary in rows.items():
            job, raw = gate.owned_record(self.active_config, summary, self.active_config["hia_worker"], self.host)
            write_new(folder / (job_id + ".job.json"), raw)
            status = self.generic("process_status", {"host": self.host_name, "job_id": job_id})
            require(status.get("job_id") == job_id, "failure observation changed original job identity")
            write_new(folder / (job_id + ".status.json"), canonical(status))
            result["jobs"][job_id] = {"job_sha256": digest(raw), "status": status}
            if status.get("output_complete") is True and status.get("output_durable") is True:
                streams = self.logs(job_id, status)
                for name, data in streams.items():
                    write_new(folder / (job_id + "." + name), data)
                result["jobs"][job_id]["stream_sha256"] = {key: digest(value) for key, value in streams.items()}
            # The existing controller's record names the real frozen owner.
            owner = Path(self.active_config["state_dir"]) / "hia-worker-release-owners" / (job["idempotency_key"] + ".json")
            if owner.exists():
                owner_raw, _ = prep.ordinary(owner, 4 << 20)
                write_new(folder / (job_id + ".frozen-owner.json"), owner_raw)
        return result

    def run(self):
        failure = None
        try:
            self.preflight()
            original = self.case("warmup", 4, 0, 120, None)
            write_new(self.output / "original-native-store.json", canonical(original))
            for name, outcome, hold, seconds in CASES:
                require(self.dispatch_permitted, "no new business after an uncertain original operation")
                self.case(name, outcome, hold, seconds, original)
            require(set(self.report["cases"]) == {"warmup", *(row[0] for row in CASES)}
                    and len(self.known) == 5 and all(row["status"] == "PASSED" for row in self.report["cases"].values()),
                    "one warmup plus all four original physical outcomes required")
            self.report["checks"].update(actual_warmup_then_original_store_lock=True,
                all_four_physical_outcomes_observed=True, one_subject_authority_and_unified_profile=True,
                native_original_cleanup_and_release_observed=True, all_same_key_and_restart_replays_complete=True,
                five_original_jobs_no_replacement=True)
            self.final_closure()
            self.report["status"] = "PASSED"
        except BaseException as error:
            failure = error
            self.dispatch_permitted = False
            self.report.update(status="INCOMPLETE", error_type=type(error).__name__, error=str(error), traceback=traceback.format_exc())
        finally:
            self.dispatch_permitted = False
            self.report["known_original_job_ids"] = sorted(self.known)
            self.report["cleanup"] = {}
            self.failure_cleanup_deadline = min(self.deadline + 3, time.monotonic() + 3)
            if self.holder is not None:
                self.holder.cleanup_deadline = min(self.holder.cleanup_deadline or self.failure_cleanup_deadline,
                                                   self.failure_cleanup_deadline)
            if self.transport is not None:
                self.controller_cleanup_deadline = min(self.controller_cleanup_deadline or self.failure_cleanup_deadline,
                                                       self.failure_cleanup_deadline)
            if self.holder is not None and not self.holder.closed:
                try:
                    self.report["cleanup"]["holder"] = self.holder.abort("campaign ended; no new business permitted")
                except BaseException as error:
                    self.report["cleanup"]["holder_error"] = repr(error)
                    self.report["status"] = "INCOMPLETE"
            if failure is not None:
                try:
                    self.report["failure_original_observations"] = self.observe_failure_jobs()
                except BaseException as error:
                    self.report["failure_original_observation_error"] = repr(error)
            if self.transport is not None:
                try:
                    self.controller_close()
                except BaseException as error:
                    self.report["cleanup"]["controller_error"] = repr(error)
                    self.report["status"] = "INCOMPLETE"
                    if self.transport is not None:
                        self.report["cleanup"]["original_controller"] = self.controller_identity
                        self.report["cleanup"]["new_signal_sent"] = False
            # An unknown initial call may have created a job without returning
            # its ID. Preserve the intent/protocol and local record inventory;
            # do not issue that business call again or manufacture a key.
            try:
                root = Path(self.config["state_dir"])
                retained = []
                if root.exists():
                    for parent, dirs, names in os.walk(root, followlinks=False):
                        require(time.monotonic() < self.failure_cleanup_deadline and len(retained) <= 10,
                                "original retained-record observation deadline or count exceeded")
                        require(all(not Path(parent, name).is_symlink() for name in dirs + names),
                                "controller evidence contains a link")
                        for name in names:
                            if name == "job.json" or "hia-worker-release-owners" in Path(parent).parts:
                                retained.append(file_observation(Path(parent, name), 4 << 20,
                                    deadline=self.failure_cleanup_deadline))
                self.report["retained_original_controller_records"] = retained
            except BaseException as error:
                self.report["cleanup"]["record_observation_error"] = repr(error)
                self.report["status"] = "INCOMPLETE"
            if failure is not None and self.remote_input_before is not None and self.installed_before is not None:
                self.failure_cleanup_deadline = None
                try:
                    self.final_closure()
                except BaseException as error:
                    self.report["failure_closure_error"] = repr(error)
            self.report["complete_input_closure_confirmed"] = self.report["checks"].get(
                "complete_source_installation_boot_and_input_closure", False)
            elapsed = time.monotonic() - self.start
            self.report["whole_seconds"] = elapsed
            self.report["original_business_seconds"] = BUSINESS_SECONDS
            self.report["original_cleanup_seconds"] = 3
            if elapsed >= BUSINESS_SECONDS or failure is not None:
                self.report["status"] = "INCOMPLETE"
            self.journal.flush(); os.fsync(self.journal.fileno()); self.journal.close()
            write_new(self.output / "report.json", canonical(self.report))
        print(json.dumps({"status": self.report["status"], "report": str(self.output / "report.json"),
            "physical_cases": 4, "warmup_jobs": 1, "known_original_jobs": len(self.known),
            "checks": self.report["checks"]}, sort_keys=True), flush=True)
        return 0 if self.report["status"] == "PASSED" else 1


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "observe-vm-launch":
        parser = argparse.ArgumentParser(description="Read the actual original stock launch; no launch, signal or lease mutation.", allow_abbrev=False)
        parser.add_argument("--input", required=True, type=Path)
        parser.add_argument("--input-sha256", required=True)
        parser.add_argument("--output", required=True, type=Path)
        args = parser.parse_args(argv[1:])
        require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "use Python -I -S -B")
        raw, _ = prep.ordinary(args.input, 1 << 20, args.input_sha256)
        require(args.output.is_absolute() and args.output.resolve(strict=False) == args.output
                and args.output.parent.is_dir() and not args.output.exists(), "new observation output required")
        result = observe_vm_launch(decode(raw), minimum_seconds=1500 + 240 + 3)
        result_raw = canonical(result)
        write_new(args.output, result_raw)
        print(json.dumps({"status": result["status"], "path": str(args.output), "bytes": len(result_raw),
            "sha256": digest(result_raw), "worker_dispatched_by_observer": False}, sort_keys=True), flush=True)
        return 0
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("runtime", "runtime-source", "hepta", "config", "catalog", "installation-receipt", "remote-root",
                 "worker-source", "remote-runtime-source", "guest-admission", "vm-launch-receipt", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    for name in ("runtime-sha256", "runtime-revision", "hepta-revision", "catalog-sha256", "vm-launch-sha256",
                 "observation-python", "campaign"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    require(Path(args.observation_python).is_absolute(), "explicit absolute guest observation Python required")
    return Campaign(args).run()


if __name__ == "__main__":
    raise SystemExit(main())
