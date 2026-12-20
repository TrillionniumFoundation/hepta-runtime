#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Evidence policy for a new Mac binary/configuration/catalog transition.

This module does not create positive review receipts or execute any candidate.
Its caller supplies the SHA-pinned observer and whole-contract modules as P/C.
"""
import copy
import hashlib
import json
import re

HASH = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"[0-9a-f]{40}")
PINS = {"worker_sha256", "backend_sha256", "catalog_sha256"}
PIPELINE = (
    "complete_pipeline_source_profile", "complete_pipeline_source_root",
    "complete_pipeline_source_manifest", "complete_pipeline_source_manifest_sha256",
    "complete_pipeline_source_cold_report", "complete_pipeline_source_cold_report_sha256",
)
PROFILE = "hepta.hia.agent.complete-pipeline-source-object.v1"
LEGACY_CATALOG = "61325aadc2fa6740c84037227c9410f5e299267d908cfbbd0be6b05eedfbfbf8"
FIXED_PREDECESSOR_CATALOG = "8b880cc02efc93e10d920bf812bccbb33197aa00f6b92282536a000238ba5e9e"
FIXED_PREDECESSOR_PROFILE_SHA256 = "9aa23fc9d98a7ebf8db12cb8825d5d9ef5cba0233f4f71fa19a1d8c51907239b"
FIXED_PREDECESSOR_PROVENANCE_SHA256 = "94930bd4c63cd6276315bd7328c5a3a1b4167a76d42eee0224d5ff8fe8adc7de"
FIXED_PREDECESSOR_CONTROLLER = "/Users/qianqi/.local/state/hepta-runtime-mac"
FIXED_PREDECESSOR_HOST = {"platform": "linux", "execution_mode": "operator",
                          "ssh_target": "x230-ts",
                          "remote_state_dir": "/home/qian/.local/state/hepta-runtime-mac-worker"}
LEGACY_FIELDS = {"host", "python_executable", "working_directory", "state_root",
                 "artifact_roots", "worker_sha256", "backend_sha256", "catalog_sha256",
                 "timeout_seconds", "memory_max_bytes"}
HIA_TOOLS = {"hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
             "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt",
             "hia_rollback", "hia_slot_status"}
OWNER_TOOLS = {"process_start", "process_status", "process_read", "process_wait",
               "process_cancel", "host_list", "effective_config"}
GATES = {
    "locked_check_all_features", "locked_check_no_default_features",
    "locked_clippy_all_features", "locked_clippy_no_default_features",
    "isolated_nextest_all_features", "isolated_nextest_no_default_features",
    "native_mac_readonly_owners", "release_binary_ordinary_mcp_view",
    "complete_source_identity",
}
CROSS_HOST_PREFLIGHT_SHA256 = "5b74d79e3302a3f8241754f6096cc7bd0b7bfe62783bbde7571574d62e243c27"
CROSS_HOST_EVIDENCE_SHA256 = "2160ac9fbb31a56cb9e3badc21d1d60ce98e95a200efc776fc53ae66f5af8846"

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

def reference(ref, cap=16 * 1024 * 1024):
    require(type(ref) is dict and set(ref) == {"path", "sha256"}
            and type(ref["sha256"]) is str and HASH.fullmatch(ref["sha256"]),
            "explicit immutable input reference required")
    raw, meta = P.snapshot(ref["path"], cap)
    require(meta["sha256"] == ref["sha256"], "input SHA differs: " + ref["path"])
    return raw, meta

def value(ref, cap=16 * 1024 * 1024):
    raw, meta = reference(ref, cap)
    return P.decode(raw), meta

def legacy_observation_delta(old, new, installed):
    """Bind one ordinary predecessor without adding execution authority.

    Paths are identity data and are never opened here. A first selector must
    equal the actual before configuration's Worker profile. A supplied digest
    or a self-described historical receipt cannot replace that original input.
    """
    name = "hia_legacy_observation"
    if name not in old and name not in new:
        return
    require(name in new, "retained predecessor observation cannot be removed")
    selected = new[name]
    require(type(selected) is dict and set(selected) == {"schema", "profile", "profile_sha256"}
            and selected["schema"] == "hepta.hia.legacy-observation-profile.v1",
            "closed ordinary predecessor observation selector required")
    profile = selected["profile"]
    require(type(profile) is dict and set(profile) == LEGACY_FIELDS
            and profile["catalog_sha256"] == LEGACY_CATALOG,
            "fixed ten-field ordinary predecessor profile required")
    for key in PINS:
        require(type(profile[key]) is str and HASH.fullmatch(profile[key]),
                "ordinary predecessor source pin differs")
    require(type(selected["profile_sha256"]) is str
            and HASH.fullmatch(selected["profile_sha256"])
            and selected["profile_sha256"] == sha(canonical(profile)),
            "complete ordinary predecessor profile digest differs")
    require(type(profile["timeout_seconds"]) is int and 1 <= profile["timeout_seconds"] <= 3600
            and type(profile["memory_max_bytes"]) is int
            and 64 * 1024 * 1024 <= profile["memory_max_bytes"] <= 16 * 1024 * 1024 * 1024
            and type(profile["artifact_roots"]) is list and len(profile["artifact_roots"]) <= 32,
            "ordinary predecessor original resource bounds differ")
    for path in [profile["python_executable"], profile["working_directory"], profile["state_root"],
                 *profile["artifact_roots"]]:
        require(type(path) is str, "ordinary predecessor path must be a string")
        P.absolute(path)
    state, source = profile["state_root"], profile["working_directory"]
    require(state != source and not state.startswith(source + "/") and not source.startswith(state + "/"),
            "ordinary predecessor source and state roots overlap")
    host = profile["host"]
    require(type(host) is str and re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}", host),
            "ordinary predecessor host name differs")
    original_host = old.get("hosts", {}).get(host)
    require(type(original_host) is dict and original_host.get("platform") == "linux"
            and original_host.get("execution_mode") in {"operator", "isolated"}
            and type(original_host.get("ssh_target")) is str and original_host["ssh_target"]
            and type(original_host.get("remote_state_dir")) is str,
            "original predecessor native host binding required")
    P.absolute(original_host["remote_state_dir"])
    same(new.get("hosts", {}).get(host), original_host, "preserved predecessor native host binding")
    same(new.get("state_dir"), old.get("state_dir"), "preserved predecessor controller namespace")
    if name in old:
        same(selected, old[name], "retained predecessor observation selector")
    else:
        same(profile, installed, "actual before-configuration predecessor profile")

def fixed_predecessor_observation_delta(old, new):
    """Preserve or add only the two source-embedded original request bindings.

    This fixed provenance predates the current disk Worker profile. It is not an
    assertion about the old service's loaded configuration, terminal domain
    result, cost, reservation settlement, or absence of other jobs. No profile,
    request, receipt, or catalog supplied by the caller can extend this set.
    """
    name = "hia_fixed_predecessor_observation"
    if name not in old and name not in new:
        return
    require(name in new, "fixed predecessor observation cannot be removed")
    selected = new[name]
    require(type(selected) is dict
            and set(selected) == {"schema", "profile", "profile_sha256", "request_provenance_sha256"}
            and selected["schema"] == "hepta.hia.fixed-predecessor-observation.v1",
            "closed fixed predecessor observation selector required")
    profile = selected["profile"]
    require(type(profile) is dict and set(profile) == LEGACY_FIELDS
            and profile["catalog_sha256"] == FIXED_PREDECESSOR_CATALOG
            and selected["profile_sha256"] == FIXED_PREDECESSOR_PROFILE_SHA256
            and sha(canonical(profile)) == FIXED_PREDECESSOR_PROFILE_SHA256
            and selected["request_provenance_sha256"] == FIXED_PREDECESSOR_PROVENANCE_SHA256,
            "fixed predecessor full original profile or request provenance differs")
    same(old.get("state_dir"), FIXED_PREDECESSOR_CONTROLLER,
         "original fixed predecessor controller namespace")
    same(new.get("state_dir"), old.get("state_dir"),
         "preserved fixed predecessor controller namespace")
    host = old.get("hosts", {}).get(profile["host"])
    require(type(host) is dict and all(host.get(key) == value
            for key, value in FIXED_PREDECESSOR_HOST.items()),
            "original fixed predecessor native destination or namespace differs")
    same(new.get("hosts", {}).get(profile["host"]), host,
         "preserved fixed predecessor host policy")
    if name in old:
        same(selected, old[name], "retained fixed predecessor observation selector")

def profile_delta(before, after):
    old, new = P.decode(before), P.decode(after)
    left, right = copy.deepcopy(old), copy.deepcopy(new)
    a, b = left.pop("hia_worker"), right.pop("hia_worker")
    legacy_observation_delta(old, new, a)
    fixed_predecessor_observation_delta(old, new)
    left.pop("hia_legacy_observation", None)
    right.pop("hia_legacy_observation", None)
    left.pop("hia_fixed_predecessor_observation", None)
    right.pop("hia_fixed_predecessor_observation", None)
    same(left, right, "non-HIA policy")
    fixed = {"timeout_seconds", "memory_max_bytes"}
    mutable = {"host", "state_root", "artifact_roots", "working_directory", "python_executable", *PINS, *PIPELINE}
    require(type(a) is dict and type(b) is dict and set(a) <= fixed | mutable
            and set(b) == fixed | mutable, "unsupported production worker profile")
    for key in fixed:
        same(a.get(key), b.get(key), "preserved worker policy " + key)
    hosts = new.get("hosts", {})
    require(type(hosts) is dict and b["host"] in hosts,
            "candidate worker must select an unchanged administrator-configured host")
    selected_host = hosts[b["host"]]
    require(selected_host.get("execution_mode") == "operator"
            and selected_host.get("allow_execute") is True,
            "candidate worker host is not authorized for execution")
    P.absolute(b["state_root"])
    require(type(b["artifact_roots"]) is list and b["artifact_roots"]
            and len(set(b["artifact_roots"])) == len(b["artifact_roots"]),
            "explicit nonempty candidate artifact roots required")
    for path in b["artifact_roots"]:
        P.absolute(path)
    def inside(path, roots):
        return any(path == root.rstrip("/") or path.startswith(root.rstrip("/") + "/")
                   for root in roots if type(root) is str and root.startswith("/"))
    require(inside(b["state_root"], selected_host.get("allowed_write_path_prefixes", []))
            and all(inside(path, selected_host.get("allowed_read_path_prefixes", []))
                    for path in b["artifact_roots"]),
            "candidate namespace exceeds unchanged host policy")
    migrated = b["host"] != a.get("host") or b["state_root"] != a.get("state_root")
    if migrated and b["host"] == a.get("host"):
        original_roots = [a["state_root"], *a["artifact_roots"]]
        for path in [b["state_root"], *b["artifact_roots"]]:
            require(not inside(path, original_roots)
                    and not any(inside(old_path, [path]) for old_path in original_roots),
                    "new worker namespace overlaps preserved original state/artifacts")
    require(b[PIPELINE[0]] == PROFILE and b[PIPELINE[1]] == b["working_directory"],
            "explicit complete-pipeline source selection required")
    for key in (PIPELINE[1], PIPELINE[2], PIPELINE[4], "working_directory", "python_executable"):
        P.absolute(b[key])
    require(b[PIPELINE[2]] != b[PIPELINE[4]], "manifest and cold report must be distinct")
    for key in PINS | {PIPELINE[3], PIPELINE[5]}:
        require(type(b[key]) is str and HASH.fullmatch(b[key]), "invalid source pin")
    return old, new

def discovery(document, pins, manifest):
    require(document.get("schema") == "hepta.hia.discovery-resource-observation.v1"
            and document.get("status") == "completed", "complete discovery observation required")
    same(document.get("installation"), pins, "discovery installation")
    require(document.get("catalog_sha256") == pins["catalog_sha256"],
            "discovery catalog differs")
    require(type(manifest) is dict and manifest.get("schema") == "hepta.hia.agent.manifest.v1"
            and manifest.get("catalog_sha256") == pins["catalog_sha256"],
            "the original full server-issued manifest is required")
    same(manifest.get("installation"), pins, "original manifest installation")
    profiles = manifest.get("profiles")
    groups = {name: manifest.get(name) for name in ("profile_manifests", "resources")}
    require(type(profiles) is dict and profiles and all(type(g) is dict and g for g in groups.values())
            and set(profiles) == set(groups["profile_manifests"]),
            "full manifest profiles and resource groups required")
    expected_names = {}
    for group_name, group in groups.items():
        for name, artifact in group.items():
            require(type(name) is str and name, "invalid manifest resource name")
            expected_names[group_name + "/" + name] = artifact
            if group_name == "profile_manifests":
                require(profiles[name].get("sha256") == artifact.get("sha256"),
                        "manifest profile resource SHA differs")
    require(len(expected_names) <= 64, "original manifest reference bound exceeded")
    rows = document.get("resources")
    require(type(rows) is list and 1 <= len(rows) <= 64, "bounded resource inventory required")
    seen, names, byte_count, page_count = set(), set(), 0, 0
    for row in rows:
        artifact = row["artifact"]
        require(type(artifact) is dict and set(artifact) == {"id", "sha256", "uri"}
                and HASH.fullmatch(artifact["sha256"]), "issued artifact identity required")
        key = canonical(artifact)
        require(key not in seen and artifact["uri"].startswith("hia://artifacts/"),
                "conflicting or unissued resource")
        seen.add(key)
        require(type(row["names"]) is list and row["names"] and
                len(set(row["names"])) == len(row["names"]) and
                all(type(n) is str and n not in names for n in row["names"]),
                "duplicate discovery names")
        for name in row["names"]:
            same(expected_names.get(name), artifact, "server-issued resource alias " + name)
        names.update(row["names"])
        pages, cursor, cursors, chunks = row["pages"], None, set(), []
        require(type(pages) is list and pages and type(row["page_count"]) is int and row["page_count"] == len(pages),
                "complete resource pages required")
        for index, page in enumerate(pages):
            args, response = page["arguments"], page["response"]
            expected = {"catalog_sha256": pins["catalog_sha256"], "artifact": artifact,
                        "max_bytes": 65536}
            if cursor is not None:
                expected["cursor"] = cursor
            same(args, expected, "issued cursor arguments")
            require(response.get("status") == "completed", "incomplete original resource owner")
            result = response["result"]
            same(result.get("artifact"), artifact, "resource result identity")
            require(result.get("encoding") == "utf8" and type(result.get("content")) is str
                    and "next_cursor" in result, "incomplete resource result")
            raw = result["content"].encode()
            require(len(raw) <= 65536, "resource page exceeds original bound")
            chunks.append(raw)
            cursor = result["next_cursor"]
            if index + 1 == len(pages):
                require(cursor is None, "last resource page is incomplete")
            else:
                require(type(cursor) is str and 0 < len(cursor) <= 4096 and
                        cursor not in cursors and raw, "cursor does not progress")
                cursors.add(cursor)
        raw = b"".join(chunks)
        require(type(row["bytes"]) is int and len(raw) == row["bytes"] and sha(raw) == artifact["sha256"],
                "retained resource bytes differ")
        byte_count += len(raw)
        page_count += len(pages)
    require(names == set(expected_names), "complete manifest resource set differs")
    require(byte_count <= 8 * 1024 * 1024 and page_count <= 512,
            "discovery exceeds original bounded scope")
    same([document.get(k) for k in ("resource_count", "reference_count", "total_bytes", "total_pages")],
         [len(rows), len(names), byte_count, page_count], "complete discovery counts")

def completed_hia_calls(transcript):
    require(type(transcript) is list and 1 <= len(transcript) <= 4096,
            "bounded original stdio transcript required")
    calls = []
    for record in transcript:
        request, response = record.get("request", {}), record.get("response", {})
        if (request.get("method") != "tools/call" or not matching_rpc_id(request, response)
                or "error" in response):
            continue
        result = response.get("result", {})
        require(result.get("isError") is not True, "original MCP tool result is an error")
        domains = []
        structured = result.get("structuredContent")
        if type(structured) is dict and "contract_version" in structured:
            domains.append(structured)
        for block in result.get("content", []):
            if block.get("type") == "text":
                try:
                    value = json.loads(block["text"])
                except (ValueError, TypeError):
                    continue
                if type(value) is dict and "contract_version" in value:
                    domains.append(value)
        require(domains and all(canonical(x) == canonical(domains[0]) for x in domains),
                "original typed HIA envelope is absent or ambiguous")
        if domains[0].get("status") == "completed":
            calls.append((request["params"], domains[0]))
    return calls

def matching_rpc_id(request, response):
    identity = request.get("id")
    return (type(identity) in {int, str} and type(response.get("id")) is type(identity)
            and response["id"] == identity)

def original_native_tools(transcript):
    """Validate one original complete MCP tools/list cursor chain."""
    require(type(transcript) is list and 1 <= len(transcript) <= 4096,
            "bounded original stdio transcript required")
    tools, names, cursors, params = [], set(), set(), {}
    terminal, pages, total_bytes = False, 0, 0
    for record in transcript:
        request, response = record.get("request", {}), record.get("response", {})
        if request.get("method") != "tools/list":
            continue
        require(matching_rpc_id(request, response) and "error" not in response,
                "original tools/list response identity differs")
        same(request.get("params"), params, "original tools/list cursor arguments")
        page = response.get("result", {})
        require(not terminal and type(page.get("tools")) is list,
                "ambiguous original tools/list pages")
        pages += 1
        total_bytes += len(canonical(page))
        require(pages <= 128 and total_bytes <= 4 * 1024 * 1024
                and len(tools) + len(page["tools"]) <= 4096,
                "original tool discovery bounds exceeded")
        for tool in page["tools"]:
            name = tool.get("name") if type(tool) is dict else None
            require(type(name) is str and name and name not in names,
                    "original tool name is absent or duplicated")
            names.add(name)
            tools.append(tool)
        if "nextCursor" not in page:
            terminal = True
        else:
            cursor = page["nextCursor"]
            require(type(cursor) is str and cursor not in cursors,
                    "original tool cursor is invalid or repeated")
            cursors.add(cursor)
            params = {"cursor": cursor}
    require(terminal, "original native tools/list transcript is incomplete")
    return tools

def original_manifest_and_pages(transcript, resources, pins):
    calls = completed_hia_calls(transcript)
    refs = []
    for params, domain in calls:
        if params.get("name") == "hia_describe" and params.get("arguments") == {"section": "manifest"}:
            ref = domain.get("result", {}).get("manifest")
            require(type(ref) is dict, "original describe did not issue a manifest")
            refs.append(ref)
    require(refs and all(canonical(ref) == canonical(refs[0]) for ref in refs),
            "original describe manifest is absent or changes within preflight")
    ref = refs[0]
    same(resources.get("manifest"), ref, "discovery manifest artifact")
    manifests = []
    reads = {}
    for params, domain in calls:
        if params.get("name") != "hia_read":
            continue
        arguments = params.get("arguments", {})
        reads.setdefault(canonical(arguments), set()).add(canonical(domain))
        if arguments.get("artifact") != ref:
            continue
        same(arguments, {"catalog_sha256": pins["catalog_sha256"],
                        "artifact": ref, "max_bytes": 65536}, "original manifest read arguments")
        page = domain.get("result", {})
        same(page.get("artifact"), ref, "original manifest page identity")
        require(page.get("encoding") == "utf8" and type(page.get("content")) is str
                and "next_cursor" in page and page["next_cursor"] is None,
                "original manifest read did not complete")
        raw = page["content"].encode()
        require(sha(raw) == ref["sha256"] == resources.get("manifest_sha256"),
                "original full manifest bytes differ")
        manifests.append(P.decode(raw))
    require(manifests and all(canonical(m) == canonical(manifests[0]) for m in manifests),
            "full original manifest was not read")
    for row in resources.get("resources", []):
        for page in row.get("pages", []):
            require(canonical(page["response"]) in reads.get(canonical(page["arguments"]), set()),
                    "resource page has no matching original stdio response")
    return manifests[0]

def cross_host_source(refs, candidate, preflight, probe, binary, retained):
    """Verify v4's original remote owners separately from the product source pair."""
    require(type(refs) is dict and set(refs) == {"source-before-owner.json", "source-after-owner.json",
            "observer_payload", "preflight_implementation", "evidence_implementation"},
            "complete original v4 source owners and qualification implementation required")
    payload, payload_meta = reference(refs["observer_payload"], 1024 * 1024)
    implementation_raw, implementation_meta = reference(refs["preflight_implementation"], 1024 * 1024)
    evidence_raw, evidence_meta = reference(refs["evidence_implementation"], 1024 * 1024)
    require(sha(payload) == E.OBSERVER_SHA256
            and sha(implementation_raw) == CROSS_HOST_PREFLIGHT_SHA256
            and sha(evidence_raw) == CROSS_HOST_EVIDENCE_SHA256,
            "cross-host qualification implementation requires independent exact source review")
    retained.update({"cross_host:observer_payload": payload_meta,
                     "cross_host:preflight_implementation": implementation_meta,
                     "cross_host:evidence_implementation": evidence_meta})
    implementation = candidate.get("qualification_implementation", {})
    require(implementation.get("schema") == "hepta.hia.cross-host-preflight-implementation.v1",
            "separate qualification implementation identity required")
    same(implementation.get("files"), {
        "hia_candidate_cross_host.py": CROSS_HOST_PREFLIGHT_SHA256,
        "hia_worker_source_observer.py": E.OBSERVER_SHA256,
        "hia_worker_source_evidence.py": CROSS_HOST_EVIDENCE_SHA256,
        "hia_candidate_preflight.py": E.SUPPORT_SHA256,
    }, "reviewed qualification implementation file identities")
    pair, profile = candidate["source_pair"], probe["hia_worker"]
    controller, worker = candidate.get("controller"), candidate.get("worker")
    require(type(controller) is dict and controller.get("system") == "Darwin"
            and controller.get("machine") == "arm64"
            and controller.get("runtime_binary_sha256") == binary["sha256"]
            and controller.get("runtime_binary") == binary["path"]
            and controller.get("configuration_sha256") == candidate["configuration_sha256"]
            and controller.get("transport_sha256") == E.TRANSPORT_SHA256,
            "actual Mac controller identity and selected native binary required")
    same(worker, {"host": profile["host"], "root": profile["working_directory"],
                  "python_executable": profile["python_executable"],
                  "host_policy_sha256": sha(canonical(probe["hosts"][profile["host"]]))},
         "remote worker must use the unchanged explicit configured host policy")
    runtime = E.source(candidate["source"]["runtime"], root=controller["runtime_root"],
                       commit=pair["runtime_commit"], tree=controller["runtime_tree"])
    require(runtime["files"].get("src/mcp/hia_tool_catalog.json", {}).get("sha256") == pair["installation"]["catalog_sha256"]
            and candidate.get("controller_source_after_sha256") == sha(canonical(runtime)),
            "complete controller source/catalog after actual MCP differs")
    require(candidate.get("transport_sha256") == E.TRANSPORT_SHA256,
            "v4 must use the reviewed original MCP transport")
    observation_names = {"source-before-owner.json", "source-after-owner.json"}
    require(type(candidate.get("source_observations")) is dict
            and set(candidate["source_observations"]) == observation_names,
            "v4 must retain both complete original source observations")
    same(preflight.get("evidence", {}).get("source_observations"), candidate["source_observations"],
         "preflight original source observations")
    observed, owners = {}, {}
    for phase in ("before", "after"):
        name = "source-" + phase + "-owner.json"
        raw, metadata = reference(refs[name], E.MAX_EVIDENCE_BYTES)
        require(metadata["sha256"] == candidate["source_observations"][name],
                "original source-owner bytes differ")
        retained["cross_host:" + name] = metadata
        binding = {"schema": E.REQUEST_SCHEMA, "observation_id": candidate.get("source_observation_id"),
                   "phase": phase, "controller": controller, "worker": worker, "source_pair": pair,
                   "hepta_tree": candidate["source"]["hepta"]["tree"],
                   "selection": candidate["worker_selection"]["options"]}
        checked = E.verify(E.decode(raw), binding, payload)
        observed[phase], owners[phase] = checked["report"], checked["owner"]
    for key in ("source_before", "source_after", "worker_source_files", "installation", "selected_originals",
                "selected_originals_after_sha256", "platform"):
        same(observed["before"][key], observed["after"][key], "remote source around actual MCP " + key)
    same(candidate["source"]["hepta"], observed["before"]["source_before"], "remote original complete Hepta source")
    same(candidate.get("worker_source_files"), observed["before"]["worker_source_files"], "remote worker source inventory")
    same(preflight["evidence"].get("source_owners"), owners, "original preflight source owners")
    E.ordered_sessions(preflight["evidence"].get("ordered_sessions"), owners,
                       preflight["evidence"]["captures"]["stdio-transcript.json"])
    return {"schema": "hepta.hia.cross-host-source-review.v1", "controller": controller, "worker": worker,
            "owners": owners, "qualification_implementation": implementation,
            "product_pair_identity_changed": False, "production_deployed": False}


def qualify(request, before_raw, after_raw, binary):
    """Check original candidate/preflight bytes, then separate native build review."""
    old, new = profile_delta(before_raw, after_raw)
    refs = request["qualification"]
    required = {"candidate", "probe_config", "preflight", "whole_contract",
                "baseline_whole_contract", "native_build_review", "hia_catalog", "captures"}
    require(type(refs) is dict and set(refs) in (required, required | {"cross_host"}),
            "qualification input set differs")
    documents, retained = {}, {}
    for key in required - {"captures"}:
        document, metadata = value(refs[key])
        documents[key], retained[key] = document, metadata
    candidate, preflight = documents["candidate"], documents["preflight"]
    cross_host = candidate.get("schema") == "hepta.hia.unified-candidate.v4"
    require(candidate.get("schema") in {"hepta.hia.unified-candidate.v3", "hepta.hia.unified-candidate.v4"}
            and candidate.get("source_qualified") is True
            and candidate.get("worker_matches_commit") is True,
            "source-qualified versioned candidate required")
    require(("cross_host" in refs) == cross_host,
            "v4 requires explicit remote source evidence; v3 cannot acquire it implicitly")
    pair = candidate["source_pair"]
    require(type(pair) is dict and set(pair) == {"hepta_commit", "runtime_commit", "installation"}
            and all(type(pair[k]) is str and COMMIT.fullmatch(pair[k])
                    for k in ("hepta_commit", "runtime_commit")),
            "exact source commits required")
    require(candidate.get("source_pair_sha256") == sha(canonical(pair)),
            "candidate source-pair digest differs")
    pins = pair["installation"]
    require(type(pins) is dict and set(pins) == PINS
            and all(type(x) is str and HASH.fullmatch(x) for x in pins.values()),
            "candidate installation pins differ")
    for name in ("hepta", "runtime"):
        require(candidate["source"][name].get("clean") is True,
                "dirty source cannot qualify an installation")
    for key in PINS:
        require(new["hia_worker"][key] == pins[key], "production source pin differs")
    selection = candidate.get("worker_selection", {})
    require(selection.get("schema") == "hepta.hia.worker-selection.v2",
            "v3 must use complete-pipeline selection v2")
    same(selection.get("options"), {k: new["hia_worker"][k] for k in PIPELINE},
         "candidate complete-pipeline selection")
    probe = copy.deepcopy(documents["probe_config"])
    require(probe["state_dir"] != new["state_dir"]
            and probe["hia_worker"]["state_root"] != new["hia_worker"]["state_root"],
            "preflight must use independent controller and worker state")
    original_probe = copy.deepcopy(probe)
    probe["state_dir"] = new["state_dir"]
    probe["hia_worker"]["state_root"] = new["hia_worker"]["state_root"]
    same(probe, new, "isolated preflight policy")
    require(candidate.get("configuration_sha256") == retained["probe_config"]["sha256"]
            and candidate.get("worker_profile_sha256") == sha(canonical(original_probe["hia_worker"])),
            "candidate whole configuration/profile digest differs")
    contract = C.ToolContract(documents["whole_contract"])
    baseline_contract = C.ToolContract(documents["baseline_whole_contract"])
    require(OWNER_TOOLS <= set(contract.by_name) and OWNER_TOOLS <= set(baseline_contract.by_name),
            "HIA-only contract cannot qualify a Runtime update")
    hia = {name for name in contract.by_name if name.startswith("hia_")}
    require(hia == HIA_TOOLS, "exact current 12-tool HIA family required")
    source_catalog = documents["hia_catalog"]
    require(source_catalog.get("schema") == "hepta.hia.agent-native-tool-catalog.v1"
            and retained["hia_catalog"]["sha256"] == pins["catalog_sha256"],
            "actual source catalog bytes must match the installation pin")
    definitions = source_catalog.get("tools")
    require(type(definitions) is list and len(definitions) == 12
            and {item.get("name") for item in definitions} == HIA_TOOLS,
            "source catalog definitions differ from current HIA family")
    for definition in definitions:
        actual = contract.by_name[definition["name"]]
        for key in ("name", "description", "inputSchema", "outputSchema"):
            same(actual.get(key), definition.get(key), "whole-contract HIA " + key)
        same(actual.get("title"), definition["name"].replace("_", " ").upper(),
             "whole-contract HIA title")
        for key in C.ANNOTATIONS:
            require(type(actual["annotations"].get(key)) is bool
                    and type(definition["annotations"].get(key)) is bool,
                    "explicit operation annotation booleans required")
            same(actual["annotations"][key], definition["annotations"][key],
                 "whole-contract HIA annotation")
    checks = preflight.get("checks", {})
    evidence = preflight.get("evidence", {})
    require(preflight.get("schema") == ("hepta.hia.candidate-preflight.v4" if cross_host else "hepta.hia.candidate-preflight.v3")
            and preflight.get("status") == "passed"
            and preflight.get("entrypoint_observed") is True
            and evidence.get("origin") == "actual_configured_stdio_mcp",
            "actual original versioned MCP preflight required")
    for key, expected in {
        "source_pair_sha256": candidate["source_pair_sha256"],
        "candidate_sha256": retained["candidate"]["sha256"],
        "configuration_sha256": retained["probe_config"]["sha256"],
        "full_contract_file_sha256": retained["whole_contract"]["sha256"],
    }.items():
        require(preflight.get(key) == expected, "preflight subject differs: " + key)
    same(checks.get("hia_tool_count"), 12, "HIA tool count")
    same(checks.get("tool_count"), len(contract.tools), "whole tool count")
    require(checks.get("whole_server_catalog_sha256") == contract.catalog_sha256
            and checks.get("hia_catalog_sha256") == pins["catalog_sha256"]
            and evidence.get("runtime_binary", {}).get("sha256") == binary["sha256"],
            "preflight binary or catalogs differ")
    capture_names = {"native-tools.json", "worker-manifest.json",
                     "stdio-transcript.json", "discovery-resources.json"}
    require(set(refs["captures"]) == capture_names
            and set(evidence.get("captures", {})) == capture_names,
            "all original captures including complete resource reads required")
    captured = {}
    for name in sorted(capture_names):
        raw, metadata = reference(refs["captures"][name])
        require(metadata["sha256"] == evidence["captures"][name],
                "preflight capture differs: " + name)
        captured[name] = json.loads(raw) if name == "stdio-transcript.json" else P.decode(raw)
        retained["capture:" + name] = metadata
    tools = captured["native-tools.json"]
    require(tools.get("nextCursor") is None and "error" not in tools, "incomplete tools/list")
    contract.verify(tools["tools"])
    contract.verify(original_native_tools(captured["stdio-transcript.json"]))
    same(captured["worker-manifest.json"], pins, "actual worker manifest")
    manifest = original_manifest_and_pages(captured["stdio-transcript.json"],
                                            captured["discovery-resources.json"], pins)
    discovery(captured["discovery-resources.json"], pins, manifest)
    cross_host_review = (cross_host_source(refs["cross_host"], candidate, preflight,
                         original_probe, binary, retained) if cross_host else None)
    review = documents["native_build_review"]
    require(review.get("schema") == "hepta.mac.runtime-binary-qualification.v1"
            and review.get("status") == "verified"
            and review.get("platform") == "macos-arm64"
            and review.get("runtime_commit") == pair["runtime_commit"]
            and review.get("runtime_binary_sha256") == binary["sha256"]
            and type(review.get("runtime_tree")) is str
            and COMMIT.fullmatch(review["runtime_tree"]),
            "independent same-source native binary qualification required")
    if cross_host:
        require(review["runtime_tree"] == candidate["controller"]["runtime_tree"],
                "native build tree differs from observed controller product source")
    same(review.get("candidate_binding"), {
        "candidate_sha256": retained["candidate"]["sha256"],
        "preflight_sha256": retained["preflight"]["sha256"],
        "whole_contract_file_sha256": retained["whole_contract"]["sha256"],
        "hia_catalog_file_sha256": retained["hia_catalog"]["sha256"],
        "source_pair_sha256": candidate["source_pair_sha256"],
    }, "independently reviewed candidate and original preflight")
    require(type(review.get("gates")) is dict and set(review["gates"]) == GATES,
            "both feature suites and ordinary release-MCP gates required")
    for name, gate in review["gates"].items():
        require(type(gate) is dict and gate.get("status") == "passed"
                and type(gate.get("originals")) is list and gate["originals"],
                "unpassed or unattached native gate: " + name)
        for index, ref in enumerate(gate["originals"]):
            _, metadata = reference(ref, 64 * 1024 * 1024)
            retained["gate:" + name + ":" + str(index)] = metadata
    result = {"source_pair": pair, "runtime_tree": review["runtime_tree"],
            "whole_contract_sha256": contract.catalog_sha256,
            "baseline_whole_contract_sha256": baseline_contract.catalog_sha256,
            "retained_inputs": retained,
            "authenticity": "independently reviewed original producer/custody evidence",
            "production_state_compatibility_proven": False,
            "client_registry_refreshed": False}
    if cross_host:
        result["cross_host_source"] = cross_host_review
    return result

def window(document, now):
    start, end = document.get("issued_unix"), document.get("expires_unix")
    require(type(start) is int and type(end) is int and start <= now < end <= start + 900,
            "maintenance admission is absent, future or expired")

def attestation(ref, config_sha, service):
    att, metadata = value(ref)
    require(att.get("schema") == "hepta.mac.runtime-upgrade.loaded-configuration.v1"
            and att.get("status") == "verified"
            and att.get("basis") in {"runtime_loaded_configuration_attestation", "guarded_startup_receipt"}
            and att.get("configuration_scope") == "entire_runtime_configuration"
            and att.get("configuration_sha256") == config_sha
            and att.get("service_target") == service["target"]
            and type(att.get("producer_source_sha256")) is str
            and HASH.fullmatch(att["producer_source_sha256"]),
            "independently authenticated loaded whole-configuration evidence required")
    same(att.get("process"), service["process"], "loaded configuration process")
    same(att.get("loaded_image"), service["loaded_image"], "loaded configuration image")
    require(type(att.get("originals")) is list and att["originals"],
            "original startup/observer evidence must be retained")
    for source in att["originals"]:
        reference(source)
    return metadata

def prospective_rollback_target(ref, plan):
    """Verify a future rollback target; never infer the old process's consumed bytes.

    The original release already pins its complete on-disk configuration. A fresh
    private stdio instance qualifies that target's public contract and manifest.
    Historical loaded bytes and uncompleted legacy documentation reads stay unknown.
    The narrow v2 producer records its source and complete process/image captures;
    missing fields in an older broader probe are never backfilled here.
    """
    evidence, metadata = value(ref)
    require(evidence.get("schema") == "hepta.mac.runtime-upgrade.rollback-target-evidence.v1"
            and evidence.get("status") == "observed"
            and evidence.get("basis") == "original_release_and_new_private_stdio_probe"
            and evidence.get("historical_loaded_configuration_sha256") is None
            and evidence.get("historical_loaded_configuration_attested") is False,
            "explicit prospective rollback evidence required")
    same(evidence.get("scope"), ["frozen_disk_configuration", "baseline_binary",
         "whole_native_tools", "current_hia_manifest"], "prospective rollback scope")
    require(evidence.get("legacy_discovery_resources_qualified") is False,
            "partial legacy resource reads cannot become a completed discovery qualification")
    refs = evidence.get("originals")
    expected_refs = {"release_manifest", "baseline_configuration", "probe_configuration",
                     "probe_report", "private_process", "private_process_end", "native_tools", "whole_contract",
                     "manifest", "stdio_transcript", "probe_runner", "transport_source"}
    require(type(refs) is dict and set(refs) == expected_refs, "complete original rollback inputs required")
    raw, docs, recorded = {}, {}, {}
    for name, source in refs.items():
        data, info = reference(source, 64 * 1024 * 1024)
        raw[name], recorded[name] = data, info
        if name not in {"stdio_transcript", "probe_runner", "transport_source"}:
            docs[name] = P.decode(data)
    require(recorded["baseline_configuration"]["sha256"] ==
            plan["resources"]["config"]["before"]["sha256"],
            "prospective rollback config differs from frozen on-disk baseline")
    release = docs["release_manifest"]
    require(release.get("schema") == "hepta-runtime.local-successor-release.v1"
            and release.get("runtime_config_sha256") == recorded["baseline_configuration"]["sha256"]
            and release.get("launch_plist_sha256") == plan["resources"]["plist"]["before"]["sha256"]
            and release.get("artifacts", {}).get("hepta-runtime") == plan["images"]["before"]["sha256"]
            and type(release.get("base_commit")) is str and COMMIT.fullmatch(release["base_commit"]),
            "original release does not bind the exact rollback binary/config/plist")
    baseline, probe = docs["baseline_configuration"], copy.deepcopy(docs["probe_configuration"])
    require(probe.get("state_dir") != baseline.get("state_dir")
            and probe["hia_worker"]["state_root"] != baseline["hia_worker"]["state_root"],
            "legacy probe must use new private controller and worker state")
    probe["state_dir"] = baseline["state_dir"]
    probe["hia_worker"]["state_root"] = baseline["hia_worker"]["state_root"]
    same(probe, baseline, "prospective legacy probe policy")
    report = docs["probe_report"]
    require(report.get("schema") == "hepta.mac.rollback-target-probe.v2"
            and report.get("original_configuration", {}).get("sha256") ==
                recorded["baseline_configuration"]["sha256"]
            and report.get("probe_configuration", {}).get("sha256") ==
                recorded["probe_configuration"]["sha256"]
            and report.get("binary", {}).get("sha256") == plan["images"]["before"]["sha256"]
            and report.get("release_manifest", {}).get("sha256") ==
                recorded["release_manifest"]["sha256"]
            and report.get("original_private_runtime_exit") == 0
            and type(report.get("original_private_runtime_exit")) is int
            and report.get("original_private_process_group_retired") is True
            and report.get("guarded_inputs_unchanged") is True
            and report.get("unknown_request_replay_authorized") is False
            and report.get("production_state_opened") is False
            and report.get("service_changed") is False,
            "actual private old-release probe subjects/retirement differ")
    require(report.get("status") == "PASSED" and report.get("actual_configured_stdio_mcp") is True
            and report.get("historical_loaded_configuration_sha256") is None
            and report.get("historical_loaded_configuration_attested") is False
            and report.get("legacy_discovery_resources_qualified") is False,
            "complete narrow prospective probe required without historical/discovery promotion")
    same(report.get("scope"), evidence["scope"], "actual prospective probe scope")
    earlier = report.get("retained_earlier_broader_reports", [])
    require(type(earlier) is list and len(earlier) <= 8, "bounded earlier observations required")
    for source in earlier:
        value(source)  # Retain originals; they are not qualifications for this scope.
    _, private_input = P.snapshot(refs["probe_configuration"]["path"], 16 * 1024 * 1024)
    same(private_input, report.get("probe_input_guard"), "original private input inode/bytes/mode")
    process_record = docs["private_process"]
    process = process_record.get("process", {})
    birth = process.get("start_identity", {})
    require(type(process.get("pid")) is int and 0 < process["pid"] < (1 << 31)
            and type(report.get("private_process_pid")) is int
            and process["pid"] == report["private_process_pid"]
            and process.get("loaded_path") == plan["images"]["before"]["path"]
            and type(process.get("euid")) is int and type(process.get("ruid")) is int
            and process["euid"] == process["ruid"] == private_input["uid"]
            and type(birth) is dict and set(birth) == {"kind", "seconds", "microseconds"}
            and birth["kind"] == "darwin_proc_bsdinfo"
            and type(birth["seconds"]) is int and birth["seconds"] > 0
            and type(birth["microseconds"]) is int and 0 <= birth["microseconds"] < 1000000,
            "original private process observation differs")
    same(process, report.get("private_process"), "original reported private process")
    same(process, docs["private_process_end"], "private process remained the original birth")
    same(process_record.get("input_guard"), private_input, "private process input custody")
    same(process_record.get("loaded_image"), report["binary"], "private loaded image metadata")
    require(type(process_record.get("lsof_original_hex")) is str,
            "actual loaded image descriptor observation required")
    try:
        image_rows = P.parse_lsof(bytes.fromhex(process_record["lsof_original_hex"]), process["pid"])
    except (ValueError, TypeError) as exc:
        raise ValueError("original private loaded image observation is invalid") from exc
    require(sum(row["fd"] == "txt" and row["path"] == process["loaded_path"]
                and row["device"] == report["binary"]["device"]
                and row["inode"] == report["binary"]["inode"] for row in image_rows) == 1,
            "original private loaded executable inode differs")
    require(recorded["transport_source"]["sha256"] ==
            report.get("transport_source", {}).get("sha256"),
            "original stdio source differs")
    require(recorded["probe_runner"]["sha256"] == report.get("producer_source", {}).get("sha256"),
            "actual private probe producer source differs")
    captures = report.get("captures", {})
    for name, capture in (("private_process", "private-process-start.json"),
                          ("private_process_end", "private-process-end.json"),
                          ("native_tools", "native-tools.json"), ("whole_contract", "whole-contract.json"),
                          ("manifest", "manifest.original.json"), ("stdio_transcript", "stdio-transcript.json")):
        require(recorded[name]["sha256"] == captures.get(capture, {}).get("sha256"),
                "retained private capture differs: " + name)
    contract = C.ToolContract(docs["whole_contract"])
    require(contract.catalog_sha256 == plan["qualification"]["baseline_whole_contract_sha256"],
            "prospective baseline whole contract differs")
    native = docs["native_tools"]
    require("nextCursor" not in native and "error" not in native, "complete legacy tool capture required")
    contract.verify(native["tools"])
    require(type(report.get("tool_count")) is int and report["tool_count"] == len(native["tools"])
            and report.get("whole_contract_sha256") == contract.catalog_sha256,
            "reported prospective native catalog differs")
    transcript = json.loads(raw["stdio_transcript"])
    require(type(transcript) is list and len(transcript) <= 4096, "bounded original stdio transcript required")
    # Successful staged observations remain evidence; every original error is separately retained.
    successful = [record for record in transcript
        if record.get("response", {}).get("result", {}).get("isError") is not True
        and "error" not in record.get("response", {})]
    calls = completed_hia_calls(successful)
    manifest = docs["manifest"]
    pins = {key: baseline["hia_worker"][key] for key in PINS}
    require(manifest.get("schema") == "hepta.hia.agent.manifest.v1"
            and manifest.get("catalog_sha256") == pins["catalog_sha256"],
            "legacy manifest family differs")
    same(manifest.get("installation"), pins, "legacy manifest installation")
    described = [domain["result"]["manifest"] for params, domain in calls
                 if params.get("name") == "hia_describe"
                 and params.get("arguments") == {"section": "manifest"}]
    require(described and all(canonical(x) == canonical(described[0]) for x in described),
            "original private describe is absent or changes")
    manifest_ref = described[0]
    require(manifest_ref.get("sha256") == recorded["manifest"]["sha256"],
            "original private manifest digest differs")
    matching = []
    for params, domain in calls:
        arguments = params.get("arguments", {})
        if params.get("name") != "hia_read" or arguments.get("artifact") != manifest_ref:
            continue
        same(arguments, {"catalog_sha256": pins["catalog_sha256"],
                         "artifact": manifest_ref, "max_bytes": 65536},
             "original prospective manifest read arguments")
        page = domain.get("result", {})
        require(page.get("encoding") == "utf8" and type(page.get("content")) is str
                and "next_cursor" in page and page["next_cursor"] is None,
                "original private full manifest read is incomplete")
        same(page.get("artifact"), manifest_ref, "private manifest artifact")
        require(page["content"].encode() == raw["manifest"], "private manifest raw bytes differ")
        matching.append(page)
    require(matching, "original private manifest was not read")
    contract.verify(original_native_tools(transcript))
    return {**metadata, "scope": evidence["scope"],
            "historical_loaded_configuration_attested": False,
            "legacy_discovery_resources_qualified": False}


def admit(ref, plan, plan_sha, now, direction):
    document, metadata = value(ref)
    require(document.get("schema") == "hepta.mac.runtime-upgrade.maintenance.v1"
            and document.get("status") == "admitted", "independent maintenance admission required")
    same(document.get("binding"), {"operation_id": plan["operation_id"], "plan_sha256": plan_sha,
         "helper_identity": plan["helper_identity"], "direction": direction},
         "maintenance admission binding")
    window(document, now)
    writers = document.get("writers", {})
    require(writers.get("model") == "cooperating_same_uid_deployment_lock"
            and writers.get("all_actual_writers_joined") is True
            and writers.get("unknown_writer_present") is False
            and writers.get("lease_path") == plan["lease_path"],
            "actual writer cooperation is not established")
    state = document.get("state", {})
    require(state.get("schema_compatibility") == "confirmed"
            and state.get("inflight_operations") in {"compatible", "drained"}
            and state.get("rollback_compatibility") == "confirmed"
            and state.get("actual_state_dir") == plan["controller_state"],
            "actual state/in-flight/rollback compatibility is unknown")
    recovery = document.get("recovery", {})
    require(recovery.get("independent_of_target_service") is True
            and recovery.get("owner_identity") and recovery.get("originals"),
            "durable independent recovery owner required")
    reviewed = document.get("reviewed_originals")
    require(type(reviewed) is list and reviewed, "actual reviewed original evidence required")
    evidence = set()
    for source in reviewed + recovery["originals"]:
        _, original = reference(source)
        evidence.add(original["sha256"])
    basis = document.get("baseline_basis", "historical_loaded_attestation")
    if basis == "historical_loaded_attestation":
        baseline = attestation(document.get("baseline_loaded_configuration"),
                               plan["resources"]["config"]["before"]["sha256"],
                               plan["baseline_service"])
    elif basis == "prospective_rollback_target":
        baseline = prospective_rollback_target(document.get("rollback_target_evidence"), plan)
        require(document.get("historical_loaded_configuration_attested") is False
                and document.get("rollback_target_scope") ==
                "frozen_disk_configuration_and_observed_behavior",
                "prospective target must not claim unknown historical loaded bytes")
    else:
        raise ValueError("unsupported baseline evidence basis")
    require(baseline["sha256"] in evidence, "actual baseline evidence is not reviewed")
    return document, metadata

def complete(ref, plan, plan_sha, direction, service):
    document, metadata = value(ref)
    require(document.get("schema") == "hepta.mac.runtime-upgrade.completion.v1"
            and document.get("status") == "verified", "independent completion required")
    same(document.get("binding"), {"operation_id": plan["operation_id"],
         "plan_sha256": plan_sha, "direction": direction}, "completion binding")
    side = "after" if direction == "forward" else "before"
    config_sha = plan["resources"]["config"][side]["sha256"]
    if direction == "rollback" and document.get("configuration_binding_scope") == "guarded_startup_and_observed_behavior":
        prospective_rollback_target(document.get("rollback_target_evidence"), plan)
        require(document.get("historical_loaded_configuration_attested") is False
                and document.get("current_loaded_configuration_directly_attested") is False,
                "legacy rollback observation must retain its direct-attestation limit")
        guarded = document.get("guarded_startup", {})
        require(guarded.get("configuration_sha256") == config_sha
                and guarded.get("source_qualified_loader") is True
                and guarded.get("cooperating_writer_boundary_held") is True,
                "legacy rollback startup input custody is not established")
        same(guarded.get("process"), service["process"], "legacy rollback startup process")
        same(guarded.get("loaded_image"), service["loaded_image"], "legacy rollback startup image")
        require(type(guarded.get("originals")) is list and guarded["originals"],
                "original guarded rollback intent/observations required")
        for source in guarded["originals"]:
            reference(source)
    else:
        attestation(document["loaded_configuration"], config_sha, service)
    contract = (plan["qualification"]["whole_contract_sha256"] if direction == "forward"
                else plan["qualification"]["baseline_whole_contract_sha256"])
    review = document.get("ordinary_mcp", {})
    require(review.get("status") == "passed" and review.get("configuration_sha256") == config_sha
            and review.get("whole_contract_sha256") == contract,
            "current ordinary MCP completion differs")
    same(review.get("process"), service["process"], "ordinary MCP process")
    require(type(review.get("originals")) is list and review["originals"],
            "original MCP transcript/results required")
    for source in review["originals"]:
        reference(source, 64 * 1024 * 1024)
    registry = document.get("client_registry", {})
    require(registry.get("status") == "matched"
            and registry.get("whole_contract_sha256") == contract
            and registry.get("fresh_model_origin_calls_observed") is True
            and type(registry.get("originals")) is list and registry["originals"],
            "installed client registry and fresh model calls remain unqualified")
    for source in registry["originals"]:
        reference(source, 64 * 1024 * 1024)
    return metadata
