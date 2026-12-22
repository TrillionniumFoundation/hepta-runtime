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


def retain(export_output, output, identity, pair):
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
        "original_qualification_or_cleanup_limits_changed": False}

    def keep(name, validator=None):
        try:
            limit = CAPTURE_BYTES if name.endswith(("/capture.json", "/calls.jsonl")) else route.MAX_FILE
            raw = route.ordinary(export_output / name, limit=min(limit, TOTAL_BYTES - report["retained_bytes"]),
                                 empty=name.endswith(".jsonl"))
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

    def retained_raw(name):
        require(report["files"].get(name, {}).get("state") == "retained", "original bytes unavailable")
        raw = route.ordinary(output / name, limit=CAPTURE_BYTES, empty=name.endswith(".jsonl"))
        expected = report["files"][name]
        require(len(raw) == expected["bytes"] and route.digest(raw) == expected["sha256"],
                "retained original bytes changed")
        return raw

    def retained_json(name):
        return route.document(retained_raw(name))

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
        except (OSError, RuntimeError, ValueError, TypeError, KeyError, RecursionError) as error:
            state["error_type"] = type(error).__name__
            index = prefix + "original-owner-inventory/terminals.json"
            # An available final index keeps all its original digest checks.
            # A malformed or changed index must never select this fallback.
            if request_admitted and report["files"].get(index, {}).get("state") == "missing":
                if original_index_absent(export_output / index):
                    retain_partial(prefix, state, request, preparation)
                else:
                    report["files"][index] = {"state": "unavailable",
                                             "error_type": "OriginalIndexAbsenceUnconfirmed"}
    report["retained_files"] = sum(row["state"] == "retained" for row in report["files"].values())
    if (all(row["state"] == "retained" for row in report["files"].values())
            and all(row["state"] == "originals_retained" for row in report["targets"].values())):
        report["status"] = "ORIGINALS_RETAINED"
    route.create(output / "retention.json", route.wire(report))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source-before", "export-output", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, "Python -I -B required")
    os.umask(0o077)
    report = retain(args.export_output, args.output, route.run_identity(os.environ),
                    route.document(route.ordinary(args.source_before)))
    print(route.wire({key: report[key] for key in ("status", "retained_files", "retained_bytes")}).decode(), end="")
    return 1 if args.require_complete and report["status"] != "ORIGINALS_RETAINED" else 0


if __name__ == "__main__":
    raise SystemExit(main())
