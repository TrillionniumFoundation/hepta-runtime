#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Consume original default-twelve evidence for the Mac upgrade policy.

This module never starts a service, Worker, interpreter or source observer.
The original complete-pipeline branch is a different qualification profile.
P/C/Q are the pinned observer, contract and upgrade-policy modules.
"""
import builtins
import copy
import hashlib
import json
from pathlib import PurePosixPath
import re
import sys
import types

PROFILE = "hepta.mac.hia.default-twelve-native-helpers.v1"
SELECTION = {"native_helpers_manifest", "native_helpers_sha256"}
PINS = {"worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_sha256"}
BASE = {"host", "working_directory", "python_executable", "state_root",
        "artifact_roots", "timeout_seconds", "memory_max_bytes",
        "worker_sha256", "backend_sha256", "catalog_sha256"}
FIXED = {"host", "state_root", "artifact_roots", "timeout_seconds", "memory_max_bytes"}
QUALIFICATION_SHA256 = "6c3cc066fec04a9a70963c0c974c14a81af73a5dc3a21ae295cfd9dbaab05dbd"
TRANSPORT_SHA256 = "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4"
OWNER_EVIDENCE_SHA256 = "2160ac9fbb31a56cb9e3badc21d1d60ce98e95a200efc776fc53ae66f5af8846"
SOURCE_OBSERVER_SHA256 = "6bbabbfd2f1fd8bb5ee5734dcda6e3996105192726a556703d3faa62f85cb738"
PROBE_SHA256 = "d92a15894836a1e6cc9aa9741869b3f3ba451dc4ce55eb9dbc8e7b5dd065c168"
PREFLIGHT_SCHEMA = "hepta.mac.default12-cross-host-preflight.v1"
PREFLIGHT_ORIGIN = "actual_configured_stdio_mcp_with_remote_source_owners"
PREFLIGHT_SHA256 = "9e505ef39697fb3f27e05e01e6f363a567c3f0bf90c363e3aaee771741ce709e"
HELPERS = {
    "HEPTA_HIA_AGENT_IDENTITY_MANIFEST": "hepta.hia.agent-identity-native.v1",
    "HEPTA_HIA_AGENT_JOURNAL_MANIFEST": "hepta.hia.agent-journal-native.v2",
    "HEPTA_HIA_SLOT_LEDGER_MANIFEST": "hepta.hia.slot-ledger-native.v1",
}
EXECUTION_CHECKS = {
    "selected_release_live_binary_catalog_and_twelve_tools",
    "original_v2_loop_all_twelve_tools_proof_emit_evaluate_adopt_rollback_slot",
    "actual_service_restart_original_request_receipt_and_job_identity_replay",
    "fresh_slot_status_observes_persisted_rollback",
    "independent_recovery_package_client_and_installed_selection_unchanged",
}

def require(value, message):
    if not value:
        raise ValueError(message)

def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode()

def same(actual, expected, label):
    require(canonical(actual) == canonical(expected), label + " differs")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def path(value):
    require(type(value) is str and value.startswith("/") and len(value.encode()) <= 4096
            and not any(ord(c) < 32 for c in value)
            and str(PurePosixPath(value)) == value and ".." not in PurePosixPath(value).parts,
            "canonical absolute worker path required")
    return value

def inside(value, roots):
    return any(value == root.rstrip("/") or value.startswith(root.rstrip("/") + "/")
               for root in roots if type(root) is str and root.startswith("/"))

def profile_delta(before_raw, after_raw):
    old, new = P.decode(before_raw), P.decode(after_raw)
    left, right = copy.deepcopy(old), copy.deepcopy(new)
    a, b = left.pop("hia_worker"), right.pop("hia_worker")
    same(left, right, "unchanged complete non-HIA configuration")
    require(type(a) is dict and set(a) in (BASE, BASE | SELECTION)
            and type(b) is dict and set(b) == BASE | SELECTION,
            "explicit ordinary default Worker and exactly one native-helper bundle required")
    for key in FIXED:
        same(a[key], b[key], "preserved default Worker " + key)
    require(type(b["timeout_seconds"]) is int and b["timeout_seconds"] == 120
            and type(b["memory_max_bytes"]) is int and b["memory_max_bytes"] == 1024**3,
            "original 120-second, 1-GiB default Worker limits required")
    require(type(new.get("hosts")) is dict and b["host"] in new["hosts"],
            "the original configured worker host is required")
    host = new["hosts"][b["host"]]
    require(host.get("platform", "linux") == "linux"
            and host.get("execution_mode") == "operator"
            and host.get("allow_execute") is True and host.get("allow_write") is True,
            "an unchanged executing writable Linux host is required")
    roots = b["artifact_roots"]
    require(type(roots) is list and 1 <= len(roots) <= 32
            and all(type(item) is str for item in roots) and len(set(roots)) == len(roots),
            "original complete artifact roots required")
    source, state = path(b["working_directory"]), path(b["state_root"])
    require(state != "/" and not inside(state, [source]) and not inside(source, [state]),
            "source and mutable Worker state must be disjoint")
    checked = [source, state, path(b["python_executable"]), path(b["native_helpers_manifest"]),
               *[path(item) for item in roots]]
    for item in checked:
        require(inside(item, host.get("allowed_read_path_prefixes", []))
                and not inside(item, host.get("protected_path_prefixes", [])),
                "default Worker input exceeds preserved read policy")
    require(inside(state, host.get("allowed_write_path_prefixes", [])),
            "original Worker state exceeds preserved write policy")
    for item in (source, b["python_executable"], b["native_helpers_manifest"]):
        require(not inside(item, [state]), "installed input is inside mutable Worker state")
    if host.get("allowed_cwd_prefixes"):
        require(inside(source, host["allowed_cwd_prefixes"]), "installed source exceeds preserved cwd policy")
    for name in PINS:
        require(type(b[name]) is str and re.fullmatch(r"[0-9a-f]{64}", b[name]),
                "explicit full default Worker pin required")
    return old, new

def retained(ref, name, originals, cap=16 * 1024 * 1024):
    raw, meta = Q.reference(ref, cap)
    require(name not in originals, "duplicate original evidence name")
    originals[name] = meta
    return raw

def known_module(ref, expected, name, originals, imports=None):
    raw = retained(ref, name, originals, 1024 * 1024)
    require(sha(raw) == expected, "reviewed qualification implementation pin differs")
    result = types.ModuleType(name)
    result.__file__ = ref["path"]
    # Only exact reviewed observation/client bytes are evaluated here, never
    # a candidate program. Private import bindings do not mutate sys.modules.
    if imports:
        def selected_import(module_name, globals=None, locals=None, fromlist=(), level=0):
            if module_name in imports:
                return imports[module_name]
            return builtins.__import__(module_name, globals, locals, fromlist, level)
        result.__dict__["__builtins__"] = {**vars(builtins), "__import__": selected_import}
    exec(compile(raw, ref["path"], "exec"), result.__dict__)
    return result

def replay_calls(transcript, transport, *, allow_stale_refusal=False):
    """Use the original MCP resolver on retained responses, with no live RPC."""
    require(type(transcript) is list and 1 <= len(transcript) <= 4096
            and len(canonical(transcript)) <= 32 * 1024 * 1024,
            "bounded complete original protocol records required")
    def allowed_refusal(name, domain):
        error = domain.get("error")
        return (allow_stale_refusal and name == "hia_adopt"
                and domain.get("contract_version") == "hepta.hia.agent-native.v1"
                and domain.get("status") == "rejected" and type(error) is dict
                and error.get("code") == "E_HIA_GENERATION_STALE"
                and error.get("phase") == "adoption"
                and error.get("retry_action") == "refresh_context")
    class Recorded(transport.MCPStdio):
        def __init__(self):
            self.timeout, self.offset, self.protocol_records = 180, 0, []
        def rpc(self, method, params, *, deadline=None):
            require(self.offset < len(transcript), "original protocol ends before completion")
            row = transcript[self.offset]
            self.offset += 1
            require(type(row) is dict and set(row) == {"request", "response"},
                    "original request/response pair required")
            request, response = row["request"], row["response"]
            require(type(request) is dict and type(response) is dict
                    and request.get("jsonrpc") == response.get("jsonrpc") == "2.0"
                    and type(request.get("id")) in (int, str)
                    and type(response.get("id")) is type(request["id"])
                    and response["id"] == request["id"] and "error" not in response,
                    "original RPC response identity/error differs")
            same([request.get("method"), request.get("params")], [method, params],
                 "original replay method and arguments")
            result = response.get("result")
            require(type(result) is dict and ("isError" not in result or type(result["isError"]) is bool),
                    "original MCP result is absent or malformed")
            if method == "tools/call":
                domains = []
                structured = result.get("structuredContent")
                if type(structured) is dict and "contract_version" in structured:
                    domains.append(structured)
                for block in result.get("content", []):
                    if type(block) is dict and block.get("type") == "text":
                        try:
                            domain = json.loads(block["text"])
                        except (ValueError, TypeError, KeyError):
                            continue
                        if type(domain) is dict and "contract_version" in domain:
                            domains.append(domain)
                require(domains and all(canonical(x) == canonical(domains[0]) for x in domains),
                        "original typed HIA result is absent or ambiguous")
                require(result.get("isError") is not True
                        or allowed_refusal(params.get("name"), domains[0]),
                        "original MCP error flag contradicts the typed HIA outcome")
                if domains[0].get("status") in {"accepted", "unknown"}:
                    require(transport.MCPStdio._pending_operation_identity(domains[0]) is not None,
                            "pending original HIA operation identity is incomplete")
            else:
                require(result.get("isError") is not True, "non-HIA RPC returned an error")
            self.protocol_records.append(row)
            return copy.deepcopy(result)
    client, calls = Recorded(), []
    listings = []
    while client.offset < len(transcript):
        request = transcript[client.offset].get("request", {})
        method, params = request.get("method"), request.get("params")
        if method == "initialize":
            require(type(params) is dict, "original initialize parameters required")
            client.rpc(method, params)
        elif method == "tools/list":
            listings.append(client.list_tools())
        else:
            require(method == "tools/call" and type(params) is dict
                    and set(params) == {"name", "arguments"} and params["name"] in Q.HIA_TOOLS
                    and type(params["arguments"]) is dict,
                    "unreviewed protocol action in default HIA evidence")
            result = client.call(params["name"], params["arguments"])
            refused = allowed_refusal(params["name"], result)
            require((result.get("status") == "completed" or refused)
                    and result.get("contract_version") == "hepta.hia.agent-native.v1",
                    "default HIA evidence is accepted, unknown or otherwise incomplete")
            calls.append({"tool": params["name"], "arguments": copy.deepcopy(params["arguments"]),
                          "response": copy.deepcopy(result)})
    require(calls, "no actual HIA calls were retained")
    return calls, listings

def manifest_and_pages(calls, resources, pins):
    """The existing manifest/page checks consume resolved original responses."""
    selected = [(dict(name=row["tool"], arguments=row["arguments"]), row["response"])
                for row in calls if row["response"].get("status") == "completed"]
    return Q.manifest_from_calls(selected, resources, pins)

def source_owner(record, expected, expected_stdout, evidence):
    """Reassemble one real original prepare owner using the existing byte guards."""
    require(type(record) is dict and set(record) == {
        "schema", "request", "request_digest", "start", "statuses", "terminal_before",
        "pages", "terminal_after", "stdout_sha256", "stderr_sha256"}
        and record["schema"] == "hepta.mac.default12-source-owner.v1"
        and len(canonical(record)) <= evidence.MAX_EVIDENCE_BYTES,
        "complete original default source preparation required")
    same(record["request"], expected, "fixed ordinary source preparation request")
    require(record["request_digest"] == evidence.request_digest(expected),
            "source preparation request digest differs")
    started = evidence.rpc_result(record["start"], "process_start", expected)
    job = started.get("job", {})
    require(type(job) is dict and type(job.get("id")) is str
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", job["id"])
            and all(job.get(key) == expected[key] for key in
                    ("host", "executable", "args", "cwd", "idempotency_key"))
            and job.get("request_digest") == record["request_digest"]
            and job.get("execution_mode") == "operator" and job.get("launch_state") == "launched"
            and started.get("launch", {}).get("backend") == "systemd"
            and started["launch"].get("ok") is True and started.get("reused") is False
            and started.get("local_record_pending") is False and started.get("audit_recorded") is True,
            "fresh original source preparation owner required")
    owner = {"host": expected["host"], "job_id": job["id"]}
    statuses = record["statuses"]
    require(type(statuses) is list and len(statuses) <= evidence.MAX_STATUS,
            "source status bound exceeded")
    successful = []
    for item in statuses:
        name = item.get("request", {}).get("params", {}).get("name")
        require(name in {"process_status", "process_wait"}, "source observer cannot run another tool")
        arguments = {**owner, **({"timeout_seconds": 10} if name == "process_wait" else {})}
        result = evidence.rpc_result(item, name, arguments)
        require(result.get("job_id") == job["id"] and result.get("audit_recorded") is True
                and result.get("state") in {"running", "starting", "pending", "succeeded"},
                "source status is failed or unknown")
        if result["state"] == "succeeded":
            successful.append(evidence.terminal(result, job["id"]))
    first = evidence.terminal(evidence.rpc_result(record["terminal_before"], "process_status", owner), job["id"])
    for terminal in successful:
        same(terminal, first, "source intermediate terminal")
    sizes = {name: first["log_bytes"][name]["stored"] for name in ("stdout", "stderr")}
    chunks, offsets = {"stdout": [], "stderr": []}, {"stdout": 0, "stderr": 0}
    require(type(record["pages"]) is list and 1 <= len(record["pages"]) <= evidence.MAX_PAGES,
            "complete source log pages required")
    for index, page in enumerate(record["pages"]):
        arguments = {**owner, "stdout_offset": offsets["stdout"], "stderr_offset": offsets["stderr"],
                     "limit": evidence.PAGE_BYTES}
        observed = evidence.rpc_result(page, "process_read", arguments)
        require(observed.get("job_id") == job["id"] and observed.get("audit_recorded") is True,
                "source read changed original owner")
        for name in chunks:
            raw = evidence.page(observed.get(name), name, offsets[name], sizes[name])
            chunks[name].append(raw)
            offsets[name] += len(raw)
        require(index == len(record["pages"]) - 1 or offsets != sizes,
                "extra source byte page after completion")
    require(offsets == sizes, "source original output is incomplete")
    last = evidence.terminal(evidence.rpc_result(record["terminal_after"], "process_status", owner), job["id"])
    same(last, first, "source terminal after complete read")
    stdout, stderr = b"".join(chunks["stdout"]), b"".join(chunks["stderr"])
    require(not stderr and sha(stdout) == record["stdout_sha256"]
            and sha(stderr) == record["stderr_sha256"], "source original output digest/stderr differs")
    same(P.decode(stdout), expected_stdout, "actual unchanged source-loader result")
    return {**owner, "request_digest": record["request_digest"], "launch_nonce": first["launch_nonce"]}

def physical_source(document, evidence, root, commit, tree):
    source, physical = document
    evidence.source(source, root=root, commit=commit, tree=tree)
    require(type(physical) is dict and set(physical) == {"root", "files"}
            and type(physical["files"]) is dict and set(physical["files"]) == set(source["files"]),
            "complete original source physical map required")
    fields = {"device", "inode", "bytes", "mtime_ns", "ctime_ns", "uid", "mode", "links"}
    directory = physical["root"]
    require(type(directory) is dict and set(directory) == fields
            and all(type(x) is int and x >= 0 for x in directory.values())
            and directory["inode"] > 0 and not directory["mode"] & 0o022,
            "original source root physical identity required")
    for relative, row in source["files"].items():
        original = physical["files"][relative]
        require(type(original) is dict and set(original) == fields | {"path", "sha256"}
                and all(type(original[k]) is int and original[k] >= 0 for k in fields)
                and original["path"] == root + "/" + relative
                and original["sha256"] == row["sha256"] and original["bytes"] == row["size"]
                and original["mode"] == int(row["source_mode"], 8)
                and original["links"] == 1 and original["inode"] > 0
                and original["uid"] == directory["uid"],
                "original source file physical binding differs")

def source_observations(document, candidate, candidate_meta, probe, originals, evidence, helper_records):
    rows = document.get("source_observations")
    require(type(rows) is dict and set(rows) == {"before", "after"},
            "fresh original source observations on both sides required")
    observer_raw = retained(document["source_observer"], "default-source-observer", originals, 1024 * 1024)
    require(sha(observer_raw) == SOURCE_OBSERVER_SHA256, "source observer implementation differs")
    profile, pair = probe["hia_worker"], candidate["source_pair"]
    require(candidate.get("preflight_tool_sha256") == PREFLIGHT_SHA256
            and candidate.get("transport_sha256") == TRANSPORT_SHA256,
            "original source preparation implementation differs")
    owners, observed = {}, {}
    for phase in ("before", "after"):
        row = rows[phase]
        require(type(row) is dict and set(row) == {"owner", "custody"},
                "original source owner/custody references required")
        raw = retained(row["custody"], "default-source-custody-" + phase, originals, 32 * 1024 * 1024)
        custody = P.decode(raw)
        require(type(custody) is dict and set(custody) == {
            "schema", "status", "binding", "sources", "physical", "inputs",
            "complete_source_after_sha256", "original_load_candidate_before_and_after",
            "production_deployed", "execution_qualified"}
            and custody["schema"] == "hepta.mac.default12-source-custody.v1"
            and custody["status"] == "observed"
            and custody["original_load_candidate_before_and_after"] is True
            and custody["production_deployed"] is False and custody["execution_qualified"] is False,
            "complete actual original source-loader observation required")
        binding = custody["binding"]
        expected_fields = {"schema", "phase", "observation_id", "host", "python_executable",
            "hepta_root", "runtime_root", "source_pair", "source_trees", "candidate_path",
            "candidate_sha256", "configuration_path", "configuration_sha256",
            "worker_profile_sha256", "output_directory"}
        require(type(binding) is dict and set(binding) == expected_fields
                and binding["schema"] == "hepta.mac.default12-source-binding.v1"
                and binding["phase"] == phase and type(binding["observation_id"]) is str
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", binding["observation_id"]),
                "source observer explicit phase binding differs")
        for key, expected in {
            "host": profile["host"], "python_executable": profile["python_executable"],
            "hepta_root": profile["working_directory"],
            "runtime_root": candidate["source"]["runtime"]["root"], "source_pair": pair,
            "candidate_sha256": candidate_meta["sha256"],
            "configuration_sha256": candidate["configuration_sha256"],
            "worker_profile_sha256": candidate["worker_profile_sha256"],
        }.items():
            same(binding[key], expected, "source observation " + key)
        for key in ("candidate_path", "configuration_path", "output_directory"):
            path(binding[key])
        require(not inside(binding["output_directory"], [
            binding["hepta_root"], binding["runtime_root"], profile["state_root"]]),
            "source observation writes into installed source or worker state")
        trees = binding["source_trees"]
        require(type(trees) is dict and set(trees) == {"hepta", "runtime"}
                and all(type(x) is str and re.fullmatch(r"[0-9a-f]{40}", x) for x in trees.values())
                and type(custody["sources"]) is dict and set(custody["sources"]) == set(trees)
                and type(custody["physical"]) is dict and set(custody["physical"]) == set(trees),
                "complete source pair inventories required")
        for name in ("hepta", "runtime"):
            identity = candidate["source"][name]
            require(identity.get("root") == binding[name + "_root"]
                    and identity.get("commit") == pair[name + "_commit"]
                    and identity.get("clean") is True and identity.get("changes") == [],
                    "candidate original source identity differs")
            physical_source((custody["sources"][name], custody["physical"][name]), evidence,
                            binding[name + "_root"], pair[name + "_commit"], trees[name])
        original_h = custody["sources"]["hepta"]["files"]
        original_r = custody["sources"]["runtime"]["files"]
        for name, expected in (("tools/hia_candidate_preflight.py", PREFLIGHT_SHA256),
                               ("tools/hia_agent_native_transport.py", TRANSPORT_SHA256)):
            require(original_h.get(name, {}).get("sha256") == expected,
                    "original language qualification implementation differs")
        require(original_r.get("deploy/mac_default_hia_source_observer.py", {}).get("sha256")
                == SOURCE_OBSERVER_SHA256
                and original_r.get("deploy/mac_default_hia_probe.py", {}).get("sha256") == PROBE_SHA256,
                "actual Runtime source does not contain this qualification implementation")
        inventory = candidate.get("worker_source_files")
        require(type(inventory) is dict and inventory and sha(canonical(inventory)) == pair["installation"]["worker_sha256"]
                and all(original_h.get(name, {}).get("sha256") == digest for name, digest in inventory.items())
                and inventory.get("docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json") == pair["installation"]["catalog_sha256"],
                "complete measured Worker source inventory differs")
        require(custody["complete_source_after_sha256"] == sha(canonical({
            "sources": custody["sources"], "physical": custody["physical"]})),
            "complete source before/after identity differs")
        expected_inputs = {
            "candidate": (binding["candidate_path"], candidate_meta["sha256"]),
            "configuration": (binding["configuration_path"], candidate["configuration_sha256"]),
            "python": (profile["python_executable"], None),
            "native_helpers": (profile["native_helpers_manifest"], profile["native_helpers_sha256"])}
        for selector, helper in helper_records.items():
            expected_inputs[selector + ":manifest"] = (helper["worker_manifest_path"], helper["manifest_sha256"])
            expected_inputs[selector + ":image"] = (helper["worker_image_path"], helper["image_sha256"])
        inputs = custody["inputs"]
        require(type(inputs) is dict and set(inputs) == set(expected_inputs), "complete original source inputs required")
        physical_fields = {"device", "inode", "bytes", "mtime_ns", "ctime_ns", "uid", "mode", "links"}
        for name, (expected_path, expected_sha) in expected_inputs.items():
            item = inputs[name]
            require(type(item) is dict and set(item) == physical_fields | {"path", "sha256"}
                    and all(type(item[k]) is int and item[k] >= 0 for k in physical_fields)
                    and item["path"] == expected_path and item["links"] == 1 and item["inode"] > 0
                    and not item["mode"] & 0o6022 and type(item["sha256"]) is str
                    and re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
                    and (expected_sha is None or item["sha256"] == expected_sha),
                    "selected original source input physical binding differs")
        require(inputs["python"]["mode"] & 0o100, "actual dedicated interpreter is not executable")
        request = {"host": profile["host"], "executable": profile["python_executable"],
            "args": ["-I", "-B", binding["runtime_root"] + "/deploy/mac_default_hia_source_observer.py",
                     canonical(binding).decode()], "cwd": profile["working_directory"], "env": {},
            "timeout_seconds": 120, "memory_max_bytes": 1024**3, "nice": 10,
            "idempotency_key": "hia-default-source-" + binding["observation_id"] + "-" + phase}
        stdout = {"schema": custody["schema"], "status": "observed", "phase": phase,
            "source_pair_sha256": candidate["source_pair_sha256"], "candidate_sha256": candidate_meta["sha256"],
            "configuration_sha256": candidate["configuration_sha256"],
            "custody_sha256": sha(raw), "custody_bytes": len(raw),
            "production_deployed": False, "execution_qualified": False}
        original = P.decode(retained(row["owner"], "default-source-owner-" + phase, originals))
        owners[phase] = source_owner(original, request, stdout, evidence)
        observed[phase] = custody
    left, right = observed["before"], observed["after"]
    require(owners["before"]["job_id"] != owners["after"]["job_id"]
            and owners["before"]["request_digest"] != owners["after"]["request_digest"]
            and left["binding"]["output_directory"] != right["binding"]["output_directory"],
            "source before/after must be two fresh explicitly retained owners")
    for name in ("sources", "physical", "inputs"):
        same(left[name], right[name], "original entire " + name + " across actual qualification")
    for key in ("source_trees", "observation_id", "candidate_path", "configuration_path"):
        same(left["binding"][key], right["binding"][key], "same source observation " + key)
    sessions = document.get("ordered_sessions")
    require(type(sessions) is list and len(sessions) == 4, "ordered source/business/discovery sessions required")
    expected = (
        ("source_before", "job_id", owners["before"]["job_id"]),
        ("worker_execution", "report_sha256", document["execution_report"]["sha256"]),
        ("controller_discovery", "preflight_sha256", document["preflight_sha256"]),
        ("source_after", "job_id", owners["after"]["job_id"]),
    )
    previous = 0
    for row, (phase, field, expected_value) in zip(sessions, expected):
        require(type(row) is dict and set(row) == {"phase", field, "started_monotonic_ns", "completed_monotonic_ns"}
                and row["phase"] == phase and row[field] == expected_value
                and type(row["started_monotonic_ns"]) is int and type(row["completed_monotonic_ns"]) is int
                and previous < row["started_monotonic_ns"] <= row["completed_monotonic_ns"],
                "controller-local source/qualification order differs")
        previous = row["completed_monotonic_ns"]
    return {"owners": owners, "source_trees": left["binding"]["source_trees"]}

def helpers(document, profile, originals):
    bundle_raw = retained(document["native_helpers_manifest"], "default-native-helpers", originals, 65536)
    require(sha(bundle_raw) == profile["native_helpers_sha256"], "selected native helper bundle differs")
    bundle = P.decode(bundle_raw)
    require(type(bundle) is dict and set(bundle) == {"schema", "abi", "target", "helpers"}
            and bundle["schema"] == "hepta.hia.native-helpers.v1"
            and bundle["abi"] == "hia-byte-six-argument-v1" and bundle["target"] == "linux-x86_64-lp64",
            "exact current three-helper native bundle required")
    rows = bundle["helpers"]
    require(type(rows) is list and len(rows) == 3
            and {row.get("selector") for row in rows} == set(HELPERS),
            "complete identity/journal/slot-ledger selector set required")
    captured = document.get("helpers")
    require(type(captured) is dict and set(captured) == set(HELPERS), "all three original helpers required")
    result = {}
    for row in rows:
        require(type(row) is dict and set(row) == {"selector", "manifest_path", "manifest_sha256"},
                "native helper selector fields differ")
        selector, record = row["selector"], captured[row["selector"]]
        path(row["manifest_path"])
        require(type(record) is dict and set(record) == {"worker_manifest_path", "manifest", "image"},
                "helper original manifest/image references required")
        same(record["worker_manifest_path"], row["manifest_path"], "actual selected helper manifest path")
        raw = retained(record["manifest"], "default-helper-manifest-" + selector, originals, 65536)
        require(sha(raw) == row["manifest_sha256"], "helper manifest bytes differ")
        manifest = P.decode(raw)
        require(type(manifest) is dict and set(manifest) == {
            "schema", "compiler_sha256", "source_sha256", "image_path", "image_sha256"}
            and manifest["schema"] == HELPERS[selector], "helper manifest schema differs")
        require(type(manifest["image_path"]) is str
                and PurePosixPath(manifest["image_path"]).name == manifest["image_path"]
                and manifest["image_path"] not in {"", ".", ".."},
                "fixed relative native helper image required")
        for name in ("compiler_sha256", "source_sha256", "image_sha256"):
            require(type(manifest[name]) is str and re.fullmatch(r"[0-9a-f]{64}", manifest[name]),
                    "complete native helper identity required")
        image = retained(record["image"], "default-helper-image-" + selector, originals, 8 * 1024 * 1024)
        require(sha(image) == manifest["image_sha256"], "actual helper image bytes differ")
        result[selector] = {**manifest, "manifest_sha256": sha(raw),
                            "worker_manifest_path": row["manifest_path"],
                            "worker_image_path": str(PurePosixPath(row["manifest_path"]).parent / manifest["image_path"])}
    return result

def native_slot(call, helper_records):
    response, arguments = call["response"], call["arguments"]
    require(call["tool"] == "hia_slot_status" and response.get("status") == "completed",
            "completed original slot observation required")
    result = response["result"]
    same(result.get("request_key"), arguments.get("request_key"), "native slot request key")
    same(result.get("catalog_sha256"), arguments.get("catalog_sha256"), "native slot catalog")
    same(result.get("target_slot"), arguments.get("target_slot"), "native slot target")
    observed = result.get("native_observation", {})
    require(observed.get("observation_scope") == "original_request"
            and observed.get("execution_authority_granted") is False
            and observed.get("is_formal_proof") is False
            and result.get("snapshot_is_adoption_authority") is False,
            "native slot observation scope differs")
    for key, selector in (("journal", "HEPTA_HIA_AGENT_JOURNAL_MANIFEST"),
                          ("slot_ledger", "HEPTA_HIA_SLOT_LEDGER_MANIFEST")):
        row, manifest = observed.get(key, {}), helper_records[selector]
        for field in ("schema", "source_sha256", "image_sha256", "manifest_sha256"):
            same(row.get(field), manifest[field], "native " + key + " " + field)
    journal, ledger = observed["journal"], observed["slot_ledger"]
    require(type(journal.get("tool_ordinal")) is int and journal["tool_ordinal"] == 13
            and type(journal.get("stage")) is int and journal["stage"] == 5
            and type(journal.get("action")) is int and journal["action"] == 1
            and type(ledger.get("opcode")) is int and ledger["opcode"] == 2,
            "original native read-only slot operation differs")
    digest = journal.get("request_digest")
    require(type(digest) is str and re.fullmatch(r"[0-9a-f]{64}", digest)
            and response.get("request_id") == "r-" + digest,
            "native journal is not bound to the complete original request identity")
    for row, field in ((journal, "state_sha256"), (ledger, "receipt_sha256")):
        require(type(row.get(field)) is str and re.fullmatch(r"[0-9a-f]{64}", row[field]),
                "native slot retained receipt identity required")

def scripted_replay(report, calls, qualification, originals):
    """Execute every original client assertion against retained original RPCs.

    The callback can only consume this fixed transcript. It cannot start a
    Worker or contact a service; exact original arguments are required.
    """
    campaign = qualification.campaign_binding(report["campaign"]["id"])
    same(report["campaign"], campaign, "original client campaign and request namespace")
    position = 0
    def observed_call(tool, arguments):
        nonlocal position
        require(position < len(calls), "original scripted loop exceeds retained calls")
        row = calls[position]
        position += 1
        same([tool, arguments], [row["tool"], row["arguments"]],
             "complete original scripted-loop call and argument")
        return copy.deepcopy(row["response"])
    catalog_metadata = originals["hia_catalog"]
    catalog_raw, before = Q.reference({"path": catalog_metadata["path"], "sha256": catalog_metadata["sha256"]})
    client = qualification.ToolClient(observed_call, catalog_path=before["path"])
    same(client.catalog, P.decode(catalog_raw), "original client schema catalog")
    session = qualification.Session(client, prefix=campaign["request_prefix"])
    scenario = qualification.scripted_loop(session, target_slot=campaign["target_slot"], source_format="hia-asm.v2")
    same(scenario, report["scenario"], "complete original twelve-tool scenario")
    receipt = session.read_json(scenario["candidate_build"]["build_receipt"])
    same(receipt, report["candidate_build_receipt"], "original complete candidate build-receipt bytes")
    require(position == len(calls) - 3, "complete original loop/restart call boundary differs")
    require(P.snapshot(before["path"], 16 * 1024 * 1024)[1] == before,
            "original schema catalog physical identity changed during replay")

def execution_report(document, profile, candidate, originals, transport, helper_records, qualification):
    raw = retained(document["execution_report"], "default-execution-report", originals, 32 * 1024 * 1024)
    report = P.decode(raw)
    pair = candidate["source_pair"]
    require(report.get("schema") == "hepta.installed-http-twelve-tool-qualification.v1"
            and report.get("status") == "PASS" and "error" not in report
            and report.get("hepta_source") == pair["hepta_commit"]
            and report.get("runtime_source") == pair["runtime_commit"],
            "actual same-source default twelve-tool report required")
    checks = report.get("checks")
    require(type(checks) is dict and set(checks) == EXECUTION_CHECKS
            and all(value is True for value in checks.values()), "complete original default execution checks required")
    for name in ("context_budgets_changed", "original_client_changed", "other_services_modified",
                 "configuration_modified_by_driver", "github_workflow_qualification_inherited"):
        require(report.get(name) is False, "default execution scope changed: " + name)
    same(report.get("installation_pins"), pair["installation"], "executed default installation")
    config_raw = retained(document["execution_configuration"], "default-execution-config", originals)
    require(sha(config_raw) == report.get("configuration", {}).get("sha256"),
            "actual execution configuration bytes differ")
    same(P.decode(config_raw)["hia_worker"], profile, "actual executing worker descriptor")
    selection = report.get("release_selection", {})
    require(selection.get("source_commit") == pair["runtime_commit"]
            and selection.get("hia_source_pair", {}).get("hepta_source_sha") == pair["hepta_commit"],
            "executed controller source pair differs")
    # This is Linux Worker evidence. It does not stand in for the separately
    # required nine-gate Mac binary qualification or loaded Mac process proof.
    binary_sha = selection.get("binary_sha256")
    require(type(binary_sha) is str and re.fullmatch(r"[0-9a-f]{64}", binary_sha),
            "actual qualification controller image identity required")
    before, after = report.get("service_before", {}), report.get("service_after", {})
    for value in (before, after):
        require(type(value.get("pid")) is int and value["pid"] > 1
                and type(value.get("start_ticks")) is str and value["start_ticks"].isdigit()
                and value.get("active") == "active" and value.get("binary_sha256") == binary_sha,
                "actual same-image restart process identities required")
    require((before["pid"], before["start_ticks"]) != (after["pid"], after["start_ticks"]),
            "default qualification did not observe a fresh controller process")
    calls, listings = replay_calls(report.get("http_protocol_records"), transport, allow_stale_refusal=True)
    recorded = report.get("calls")
    require(type(recorded) is list and len(recorded) == len(calls), "complete actual HIA call ledger required")
    for old, replayed in zip(recorded, calls):
        same({key: old.get(key) for key in ("tool", "arguments", "response")}, replayed,
             "call ledger versus original MCP replies")
    require({row["tool"] for row in calls if row["response"]["status"] == "completed"} == Q.HIA_TOOLS,
            "all twelve tools must actually complete")
    require(listings and all({row["name"] for row in items if row["name"].startswith("hia_")} == Q.HIA_TOOLS
                             for items in listings), "actual default discovery omitted a HIA tool")
    scripted_replay(report, calls, qualification, originals)
    scenario = report.get("scenario", {})
    require(scenario.get("source_format") == "hia-asm.v2", "original assembly-v2 subject required")
    for name, tool in (("evaluation", "hia_evaluate"), ("adoption", "hia_adopt"), ("rollback", "hia_rollback")):
        require(any(row["tool"] == tool and row["response"]["status"] == "completed"
                    and row["response"].get("result") == scenario.get(name) for row in calls),
                "scenario has no matching original " + tool + " response")
    evaluation = scenario["evaluation"]
    require(evaluation.get("outcome") == "improved" and evaluation.get("report_complete") is True
            and evaluation.get("planned_workload_complete") is True
            and evaluation.get("termination_confirmed") is True, "complete original native evaluation required")
    same(report.get("candidate_build_receipt", {}).get("installation"), pair["installation"],
         "actual candidate build receipt installation")
    # The original driver ends with candidate replay, snapshot replay, then a
    # fresh slot request. This fixed tail also binds the unchanged request keys.
    require(len(calls) >= 3 and [row["tool"] for row in calls[-3:]] ==
            ["hia_candidate", "hia_slot_status", "hia_slot_status"], "original restart tail differs")
    earlier = calls[:-3]
    replayed_candidate, replayed_slot, fresh = calls[-3:]
    for current in (replayed_candidate, replayed_slot):
        require(any(row == current for row in earlier), "restart response/arguments are not an original replay")
    require(fresh["arguments"].get("request_key") != replayed_slot["arguments"].get("request_key"),
            "post-restart slot status must be a fresh original observation")
    require(not any(row["tool"] == "hia_slot_status" and row["arguments"] == fresh["arguments"] for row in calls[:-1]),
            "fresh post-restart slot request was already used")
    same(fresh["response"].get("result"), report.get("fresh_slot_status_after_restart"), "actual fresh slot report")
    same(fresh["response"]["result"].get("current"), scenario["rollback"].get("current"), "persisted rollback generation")
    same(fresh["response"]["result"].get("active_artifact"),
         scenario["baseline_build"].get("native_artifact"), "persisted baseline artifact")
    require(fresh["response"]["result"].get("present") is True, "actual persisted slot must be present")
    native_slot(replayed_slot, helper_records)
    native_slot(fresh, helper_records)
    # The successful native driver already checks no job was created by replay;
    # retain its complete job inventory, and allow only the one fresh observation.
    jobs, final = report.get("jobs_before_restart"), report.get("jobs_after")
    require(type(jobs) is list and type(final) is list and all(type(x) is str and x for x in jobs + final)
            and len(set(jobs)) == len(jobs) and len(set(final)) == len(final)
            and set(jobs) < set(final) and len(set(final) - set(jobs)) == 1,
            "restart/fresh observation durable job inventory differs")
    return {"report_sha256": sha(raw), "actual_calls": len(calls),
            "fresh_request_id": fresh["response"]["request_id"], "scope": "Linux default Worker; not Mac lifecycle"}

def qualify(document, profile, candidate, candidate_meta, probe, preflight, preflight_meta,
            captured, originals):
    require(type(document) is dict and set(document) == {
        "schema", "source_pair_sha256", "worker_profile_sha256", "candidate_sha256", "preflight_sha256",
        "transport", "qualification_client", "owner_evidence", "source_observer", "source_observations", "ordered_sessions",
        "execution_report", "execution_configuration", "native_helpers_manifest", "helpers"}
        and document["schema"] == "hepta.mac.default12-qualification.v1",
        "explicit original default-twelve qualification document required")
    same(document["source_pair_sha256"], candidate["source_pair_sha256"], "default source pair")
    same(document["worker_profile_sha256"], sha(canonical(profile)), "default production worker profile")
    same(document["candidate_sha256"], candidate_meta["sha256"], "default original candidate bytes")
    same(document["preflight_sha256"], preflight_meta["sha256"], "default original preflight bytes")
    transport = known_module(document["transport"], TRANSPORT_SHA256, "default-transport", originals)
    owner_module = known_module(document["owner_evidence"], OWNER_EVIDENCE_SHA256, "default-owner-evidence", originals)
    private_sys = types.ModuleType("sys")
    private_sys.__dict__.update(vars(sys))
    private_sys.path = list(sys.path)
    qualification = known_module(document["qualification_client"], QUALIFICATION_SHA256,
        "default-original-client", originals, {"hia_agent_native_transport": transport, "sys": private_sys})
    observed_helpers = helpers(document, profile, originals)
    executed = execution_report(document, profile, candidate, originals, transport, observed_helpers, qualification)
    require(preflight.get("schema") == PREFLIGHT_SCHEMA and preflight.get("status") == "observed"
            and preflight.get("required_remote_source_schema") == "hepta.mac.default12-source-custody.v1"
            and preflight.get("source_admission") == "requires_separate_original_before_and_after_owners"
            and preflight.get("local_load_candidate_executed") is False
            and preflight.get("production_deployed") is False,
            "explicit cross-host observation cannot claim the original local-source preflight")
    for key, expected in (("cross_host_probe_sha256", PROBE_SHA256),
                          ("transport_sha256", TRANSPORT_SHA256),
                          ("original_preflight_sha256", PREFLIGHT_SHA256)):
        same(preflight.get("evidence", {}).get(key), expected, "actual cross-host probe " + key)
    source = source_observations(document, candidate, candidate_meta, probe, originals, owner_module, observed_helpers)
    calls, _ = replay_calls(captured["stdio-transcript.json"], transport)
    manifest = manifest_and_pages(calls, captured["discovery-resources.json"], candidate["source_pair"]["installation"])
    Q.discovery(captured["discovery-resources.json"], candidate["source_pair"]["installation"], manifest)
    return {"profile": PROFILE, "source_owners": source["owners"], "source_trees": source["source_trees"],
            "execution": executed,
            "production_activation_inherited": False, "mac_lifecycle_qualified": False}
