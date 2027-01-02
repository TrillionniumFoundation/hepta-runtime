#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Carry fresh ordinary-MCP subjects to the unchanged native ARM consumer.

This orchestration adds source/run/artifact custody and an external original
90-second process terminal. It does not emit target objects, replace either
producer's 180/3 owner, or qualify installation or the native Worker release.
"""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
SOURCE_PAIR = "config/hia-source-pair.json"
REPOSITORY = "TrillionniumFoundation/hepta-runtime"
TARGET = "arm64-apple-macos13"
TARGETS = (TARGET, "aarch64-linux-android")
MODE = "macos-arm64-scalar-object-retained-six-owner"
WHOLE_SECONDS = 90
MAX_FILE = 8 << 20
DIAGNOSTIC_FILE_BYTES = 1 << 20
DIAGNOSTIC_FILES = ("report.json",) + tuple(
    "targets/" + target + "/" + name
    for target in ("macos", "android")
    for name in ("owned-return.json", "owner-receipt.json", "producer.stdout.json",
                 "producer.stderr.log", "owner-receipt.json.stderr.log",
                 "installation.stdout", "installation.stderr", "progress.jsonl", "timing.jsonl")
)
RUNTIME_PHASE_BYTES = 2 << 20
RUNTIME_PHASE_EVENTS = 8192
RUNTIME_PHASES = frozenset(('provider_prepare', 'provider_original_lookup', 'provider_original_launch', 'provider_bound_output', 'native_initial_lookup', 'native_complete_output_read', 'native_final_lookup', 'bound_worker_report_validation', 'pool_roundtrip', 'pool_admission_profile', 'pool_master_admission', 'pool_prelease_profile', 'pool_original_peer_check', 'pool_ssh_capture_and_reap', 'pool_response_profile', 'profile_full_file_reads', 'profile_agent_observation'))
RUNTIME_PHASE_FILES = tuple(
    "targets/" + target + "/lane-%d/runtime-phase-%s.jsonl" % (lane, stage)
    for target in ("macos", "android") for lane in range(3) for stage in ("initial", "terminal")
)
DIAGNOSTIC_FILES += RUNTIME_PHASE_FILES
PRODUCER_ORIGINAL_NAMES = ("capture.json", "original-owner-inventory/terminals.json") + tuple(
    "lane-%d/capture.json" % index for index in range(3))
PRODUCER_ORIGINAL_FILES = tuple(
    "targets/" + label + "/" + name
    for label in ("macos", "android") for name in PRODUCER_ORIGINAL_NAMES
)
DIAGNOSTIC_FILES += PRODUCER_ORIGINAL_FILES
ORIGINAL_OWNER_FIELDS = frozenset({
    "execution_mode", "system_jobctl", "id", "host", "ssh_target", "unit",
    "remote_job_dir", "executable", "args", "cwd", "env_keys", "created_unix_ms",
    "idempotency_key", "request_fingerprint", "request_digest", "launch_state", "launch_error",
    "manager_scope", "hia_worker_execution_protocol", "hia_worker_verity_execution_protocol",
    "hia_native_read_execution_protocol",
})
TIMING_EVENTS = 4096
TIMING_BYTES = 768 << 10
TIMING_SCOPES = frozenset({"transport_open", "transport_close", "discovery", "tool", "rpc"})
TIMING_TOOLS = frozenset({"none", "other", "initialize", "tools/list", "hia_describe",
    "hia_read", "hia_artifact", "hia_context", "hia_candidate", "hia_verify", "hia_emit",
    "process_status", "process_read", "process_observe_hia"})
TIMING_STATUSES = frozenset({"completed", "accepted", "rejected", "unknown", "succeeded",
                           "failed", "running", "queued", "cancelled", "not_applicable"})
PROGRESS_EVENTS = 128
PROGRESS_BYTES = 64 << 10
PROGRESS_PHASES = {
    "target": frozenset({"target_started", "source_verified", "owners_verified",
        "terminal_inventory_started", "terminal_inventory_complete", "source_rechecked", "target_complete",
        "complete_source_check_started", "complete_source_check_complete",
        "import_source_check_started", "import_source_check_complete",
        "original_inputs_check_started", "original_inputs_check_complete"}),
    "lane": frozenset({"lane_started", "discovery_complete", "lane_complete"}),
    "fixture": frozenset({"fixture_started", "context_created", "source_uploaded",
        "candidate_imported", "core_admitted", "object_emitted", "readback_complete",
        "business_workers_retained", "fixture_complete"}),
}
EXPORTER = "tests/hia_arm64_subject_export.py"
CONSUMER = "tools/qualify_hia_macos_arm64_scalar.py"
PINS = {
    "runtime": {
        EXPORTER: '392dcbfdf933e66b532338447a5ea83668d51dcc71e674abc5777bb2774e7e9f',
        "tests/hia_native_helper_mcp_integration.py": "0f5911e8ed4bc9da9c00246835978e19d3adfc1619e40af35abe0626e84e7c52",
        "tests/hia_complete_pipeline_mcp_integration.py": "11538be08866950f274470bebb1b78994474a808d50b8cf8a98dd4d740423c0f",
    },
    "hepta": {
        CONSUMER: "db5c01cd822c98888bdc080baed6fd287026a1b2e2a3aa3e372896f2a422a3de",
        "tools/hia_arm64_scalar_subjects.py": "c0ead5c6533389aa500800f06e547def0f2c6ddfc9a6237525bf1c7eb9d4c05d",
        "tools/replay_hia_selfhost_cold.py": "323ee376deda0661723baadf7cf6c9bf40dedcab81efb098ec8f7900df287aa5",
        "tools/hia_selfhost_process_owner.py": "415fc329ce3feae64dc6d3dc10aa1863a992d7b6ac1e83bc0df6a4fbaf72ceea",
        "hepta/clang_capture.py": "9e57d955ec8456ebee4b78148c8542faaf3142f9521b17e171749ca7349733a7",
    },
}
SCOPE = {
    "fresh_ordinary_MCP_objects": True,
    "target_objects_reemitted": False,
    "prior_qualification_inherited": False,
    "native_worker_release_qualified": False,
    "target_installation_or_restoration_qualified": False,
    "production_deployed": False,
    "whole_language_or_ABI_proved": False,
    "detached_descendant_containment": False,
}


JOURNAL_FILE_BYTES = 8 << 20
JOURNAL_PROJECTION_BYTES = 1 << 20
JOURNAL_EVENTS = 4096
DIAGNOSTIC_JOURNALS = tuple(
    "targets/" + target + "/lane-" + str(lane) + "/" + name
    for target in ("macos", "android") for lane in range(3)
    for name in ("calls.jsonl", "original-observations.jsonl")
)
JOURNAL_HIA_TOOLS = frozenset({
    "hia_describe", "hia_read", "hia_artifact", "hia_context",
    "hia_candidate", "hia_verify", "hia_emit",
})
JOURNAL_OWNER_TOOLS = frozenset({"process_list", "process_status", "process_read"})
JOURNAL_STATUSES = frozenset({"completed", "accepted", "unknown", "rejected", "failed"})


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def wire(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False, allow_nan=False) + "\n").encode()


def document(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON key")
            result[key] = value
        return result

    def constant(_value):
        raise RuntimeError("nonfinite JSON")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def digest(raw):
    return sha256(raw).hexdigest()


def ordinary(path, *, limit=MAX_FILE, empty=False):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path,
            "canonical nonsymlink file required: " + str(path))
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid()
            and before.st_nlink == 1 and not before.st_mode & 0o022
            and (0 if empty else 1) <= before.st_size <= limit,
            "owned bounded ordinary file required: " + str(path))
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    signature = lambda item: tuple(getattr(item, key) for key in fields)
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(signature(os.fstat(descriptor)) == signature(before), "file changed before read")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(limit + 1)
        require(len(raw) == before.st_size and signature(os.fstat(descriptor)) == signature(before)
                and signature(path.lstat()) == signature(before), "file changed during read")
        return raw
    finally:
        os.close(descriptor)


def selected_hepta_source(runtime):
    """Read the current committed pair; execution still requires the full source checks."""
    value = document(ordinary(Path(runtime) / SOURCE_PAIR, limit=65536))
    require(type(value) is dict and value.get("schema") == "hepta.runtime.source-pair.v1"
            and value.get("hepta_repository") == "TrillionniumFoundation/Hepta"
            and type(value.get("hepta_source_sha")) is str
            and re.fullmatch("[0-9a-f]{40}", value["hepta_source_sha"]) is not None
            and value.get("production_activated") is False,
            "exact declared source pair and original scope required")
    return value["hepta_source_sha"]


HEPTA_SOURCE = selected_hepta_source(ROOT)


def create(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def git(root, *args):
    environment = {"PATH": os.defpath, "LANG": "C", "LC_ALL": "C",
                   "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_NO_REPLACE_OBJECTS": "1"}
    return subprocess.check_output(["git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null",
        "-c", "core.fsmonitor=false", "-C", str(root), *args], env=environment, timeout=30)


def inventory(root, *, skip=()):
    require(root.is_absolute() and root.resolve(strict=True) == root, "canonical inventory root")
    result = set()
    for parent, directories, files in os.walk(root, followlinks=False):
        relative = Path(parent).relative_to(root)
        if relative == Path("."):
            directories[:] = [name for name in directories if name not in skip]
        for name in directories + files:
            path = Path(parent) / name
            item = path.lstat()
            require(not path.is_symlink() and (stat.S_ISDIR(item.st_mode) or stat.S_ISREG(item.st_mode)),
                    "nonordinary inventory member")
            if stat.S_ISREG(item.st_mode):
                result.add(path.relative_to(root).as_posix())
    return result


def source_snapshot(root, expected, *, runtime=False):
    require(re.fullmatch("[0-9a-f]{40}", expected) is not None, "exact source commit required")
    require(git(root, "rev-parse", "HEAD").decode().strip() == expected, "source HEAD differs")
    rows = {}
    for item in git(root, "ls-tree", "-r", "-z", "HEAD").split(b"\0"):
        if not item:
            continue
        metadata, raw_name = item.split(b"\t", 1)
        mode, kind, blob = metadata.decode("ascii").split(" ")
        name = raw_name.decode("utf-8")
        parts = PurePosixPath(name).parts
        require(kind == "blob" and mode in ("100644", "100755") and name == "/".join(parts)
                and not name.startswith("/") and all(part not in (".", "..") for part in parts)
                and name not in rows, "closed ordinary Git source member required")
        raw = ordinary(root / name, empty=True)
        actual_mode = "100755" if (root / name).stat().st_mode & 0o111 else "100644"
        require(actual_mode == mode and sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == blob,
                "actual source bytes or mode differ from Git: " + name)
        rows[name] = {"mode": mode, "size": len(raw), "sha256": digest(raw), "git_blob": blob}
    require(1 <= len(rows) <= 20000, "bounded complete source inventory required")
    require(inventory(root, skip=(".git", "target") if runtime else (".git",)) == set(rows),
            "untracked source or generated import member present")
    return {"commit": expected, "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip(),
            "files": len(rows), "bytes": sum(row["size"] for row in rows.values()),
            "manifest_sha256": digest(wire(rows))}, rows


def source_pair(runtime, hepta, expected_runtime):
    require(selected_hepta_source(runtime) == HEPTA_SOURCE, "selected source pair changed")
    result = {"schema": "hepta.runtime.arm64-github-source-pair.v1", "sources": {}}
    maps = {}
    for name, root, expected in (("runtime", runtime, expected_runtime), ("hepta", hepta, HEPTA_SOURCE)):
        result["sources"][name], maps[name] = source_snapshot(root, expected, runtime=name == "runtime")
        require(all(maps[name].get(path, {}).get("sha256") == pin for path, pin in PINS[name].items()),
                "original producer/consumer contract source changed: " + name)
    left = ordinary(runtime / "src/mcp/hia_tool_catalog.json")
    require(left == ordinary(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"), "catalog pair differs")
    result["catalog_sha256"] = digest(left)
    return result, maps


def run_identity(environment):
    require(environment.get("HEPTA_SOURCE_SHA") == HEPTA_SOURCE
            and selected_hepta_source(ROOT) == HEPTA_SOURCE, "selected source pair differs from workflow")
    require(environment.get("GITHUB_ACTIONS") == "true"
            and environment.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and environment.get("GITHUB_REPOSITORY") == REPOSITORY, "actual expected GitHub-hosted workflow required")
    result = {key: environment.get(name) for key, name in (
        ("repository", "GITHUB_REPOSITORY"), ("run_id", "GITHUB_RUN_ID"),
        ("run_attempt", "GITHUB_RUN_ATTEMPT"), ("runtime_commit", "RUNTIME_SOURCE_SHA"))}
    require(all(type(result[key]) is str and re.fullmatch("[1-9][0-9]*", result[key])
                for key in ("run_id", "run_attempt"))
            and type(result["runtime_commit"]) is str
            and re.fullmatch("[0-9a-f]{40}", result["runtime_commit"]), "complete original run identity required")
    result["hepta_commit"] = HEPTA_SOURCE
    return result


def producer_run_identity(environment):
    """Bind the artifact to the successful dependency's explicit attempt."""
    consumer = run_identity(environment)
    attempt = environment.get("PRODUCER_RUN_ATTEMPT")
    require(type(attempt) is str and re.fullmatch("[1-9][0-9]*", attempt),
            "explicit original producer attempt required")
    current = consumer["run_attempt"]
    require((len(attempt), attempt) <= (len(current), current),
            "producer attempt cannot follow the current consumer attempt")
    return dict(consumer, run_attempt=attempt)



def file_map(root):
    rows = {}
    for name in sorted(inventory(root)):
        raw = ordinary(root / name)
        rows[name] = {"bytes": len(raw), "sha256": digest(raw)}
    require(len(rows) <= 1024 and sum(row["bytes"] for row in rows.values()) <= 64 << 20,
            "bounded transport inventory required")
    return rows


def summarize_producer_progress(raw, target):
    """Project bounded original events without inferring an owner terminal.

    A killed writer may leave a final incomplete line. Only complete preceding
    records are observed, and that byte boundary remains explicit. A malformed
    complete record invalidates the projection, never the retained original.
    """
    result = {"schema": "hepta.runtime.arm64-producer-progress-observation.v1",
              "source_bytes": len(raw), "source_sha256": digest(raw),
              "producer_qualification_accepted": False}
    if not raw:
        return dict(result, state="empty")
    if len(raw) > PROGRESS_BYTES:
        return dict(result, state="unavailable", reason="progress_byte_bound")
    boundary = raw.rfind(b"\n") + 1
    lines = raw[:boundary].split(b"\n")[:-1]
    if len(lines) > PROGRESS_EVENTS:
        return dict(result, state="unavailable", reason="progress_event_bound")
    last = None
    lanes = {}
    previous_elapsed = -1
    try:
        require(target in TARGETS, "closed progress target")
        for sequence, line in enumerate(lines, 1):
            row = document(line)
            require(type(row) is dict and row.get("schema") == "hepta.runtime.arm64-producer-progress.v1"
                    and row.get("target") == target, "original progress schema and target")
            stage = row.get("stage")
            require(type(stage) is str, "closed progress phase")
            fields = {"schema", "target", "stage", "sequence", "elapsed_ns"}
            if stage in PROGRESS_PHASES["fixture"]:
                fields |= {"lane", "fixture"}
                require(type(row.get("fixture")) is str
                        and re.fullmatch("[A-Za-z_][A-Za-z0-9_]{0,63}", row["fixture"]),
                        "closed progress fixture")
            elif stage in PROGRESS_PHASES["lane"]:
                fields.add("lane")
            else:
                require(stage in PROGRESS_PHASES["target"], "closed progress phase")
            require(set(row) == fields and type(row["sequence"]) is int
                    and row["sequence"] == sequence, "complete ordered progress record")
            require(type(row["elapsed_ns"]) is str
                    and re.fullmatch("0|[1-9][0-9]{0,19}", row["elapsed_ns"]),
                    "bounded progress clock")
            elapsed = int(row["elapsed_ns"])
            require(previous_elapsed <= elapsed < 1 << 64, "monotonic progress clock")
            previous_elapsed = elapsed
            observation = {key: row[key] for key in ("stage", "sequence", "elapsed_ns")}
            if "lane" in fields:
                require(type(row["lane"]) is int and 0 <= row["lane"] < 3, "closed progress lane")
                observation["lane"] = row["lane"]
                if "fixture" in fields:
                    observation["fixture"] = row["fixture"]
                lanes[str(row["lane"])] = dict(observation)
            last = observation
    except (RuntimeError, ValueError, TypeError, KeyError, RecursionError):
        return dict(result, state="invalid", reason="invalid_complete_record")
    return dict(result, state="observed", complete_records=len(lines),
                complete_record_bytes=boundary, incomplete_trailing_bytes=len(raw) - boundary,
                last_observed=last, lanes=lanes)


def summarize_producer_timing(raw, target):
    """Count only closed caller observations, not internal Worker durations.

    RPC intervals are nested inside inherited call intervals and must not be
    added as disjoint costs. Absent ends, stopped writers and incomplete final
    lines retain an unknown outcome. This projection grants no qualification.
    """
    unknown = {scope: {"state": "unknown"} for scope in sorted(TIMING_SCOPES)}
    result = {"schema": "hepta.runtime.arm64-producer-timing-observation.v1",
        "source_bytes": len(raw), "source_sha256": digest(raw), "stages": unknown,
        "worker_internal_timing": "unknown", "original_worker_count": "unknown",
        "interval_scope": "caller wall including nested observation writes",
        "nested_durations_are_disjoint": False, "producer_qualification_accepted": False}
    if not raw:
        return dict(result, state="unknown", reason="empty")
    if len(raw) > TIMING_BYTES:
        return dict(result, state="unavailable", reason="timing_byte_bound")
    boundary = raw.rfind(b"\n") + 1
    lines = raw[:boundary].split(b"\n")[:-1]
    if len(lines) > TIMING_EVENTS:
        return dict(result, state="unavailable", reason="timing_event_bound")
    stages, segments, opened, children = {}, {}, {}, {}
    previous_elapsed = -1
    calls = 0
    stopped = None

    def count():
        return {"state": "observed", "starts": 0, "returns": 0, "raises": 0,
                "unfinished": 0, "observed_duration_ns": "0",
                "deadline_counts": {key: 0 for key in ("unknown", "before", "at_or_after")},
                "exception_counts": {key: 0 for key in ("none", "timeout", "exception")},
                "status_counts": {status: 0 for status in sorted(TIMING_STATUSES)}}

    def integer(value):
        require(type(value) is str and re.fullmatch("0|[1-9][0-9]{0,19}", value)
                and int(value) < 1 << 64, "bounded timing clock")
        return int(value)

    try:
        require(target in TARGETS, "closed timing target")
        for sequence, line in enumerate(lines, 1):
            row = document(line)
            require(type(row) is dict and row.get("schema") == "hepta.runtime.arm64-producer-timing.v1"
                    and row.get("target") == target and type(row.get("sequence")) is int
                    and row["sequence"] == sequence and stopped is None, "ordered timing identity")
            elapsed = integer(row.get("elapsed_ns"))
            require(previous_elapsed <= elapsed, "monotonic timing clock")
            previous_elapsed = elapsed
            common = {"schema", "target", "sequence", "event", "elapsed_ns"}
            event = row.get("event")
            if event == "stopped":
                require(set(row) == common | {"reason"} and row["reason"] in ("event_bound", "byte_bound"),
                        "closed timing stop")
                stopped = row["reason"]
                continue
            fields = common | {"call", "parent", "scope", "tool", "lane"}
            require(type(event) is str and event in ("start", "return", "raise")
                    and type(row.get("scope")) is str and row["scope"] in TIMING_SCOPES
                    and type(row.get("tool")) is str and row["tool"] in TIMING_TOOLS
                    and type(row.get("lane")) is int and 0 <= row["lane"] < 3
                    and type(row.get("call")) is int and 1 <= row["call"] <= TIMING_EVENTS
                    and type(row.get("parent")) is int and 0 <= row["parent"] < row["call"],
                    "closed timing segment")
            identity = {key: row[key] for key in ("call", "parent", "scope", "tool", "lane")}
            segment = (row["lane"], row["scope"], row["tool"])
            if event == "start":
                require(set(row) == fields and row["call"] == calls + 1, "complete timing start")
                if row["parent"]:
                    require(row["parent"] in opened and
                            opened[row["parent"]][0]["lane"] == row["lane"], "original timing parent")
                    children[row["parent"]] += 1
                calls += 1
                opened[row["call"]] = identity, elapsed
                children[row["call"]] = 0
                for item in (stages.setdefault(row["scope"], count()), segments.setdefault(segment, count())):
                    item["starts"] += 1
                    item["unfinished"] += 1
            else:
                require(set(row) == fields | {"duration_ns", "deadline_state", "status", "error"}
                        and row["call"] in opened and opened[row["call"]][0] == identity
                        and children[row["call"]] == 0, "original timing end")
                duration = integer(row["duration_ns"])
                require(duration == elapsed - opened[row["call"]][1]
                        and row["deadline_state"] in ("unknown", "before", "at_or_after")
                        and type(row["status"]) is str and row["status"] in TIMING_STATUSES
                        and ((event == "return" and row["error"] == "none") or
                             (event == "raise" and row["error"] in ("timeout", "exception")
                              and row["status"] == "unknown")), "bounded timing result")
                for item in (stages[row["scope"]], segments[segment]):
                    item["returns" if event == "return" else "raises"] += 1
                    item["unfinished"] -= 1
                    item["status_counts"][row["status"]] += 1
                    item["deadline_counts"][row["deadline_state"]] += 1
                    item["exception_counts"][row["error"]] += 1
                    item["observed_duration_ns"] = str(int(item["observed_duration_ns"]) + duration)
                del opened[row["call"]]
                del children[row["call"]]
                if row["parent"]:
                    children[row["parent"]] -= 1
    except (RuntimeError, ValueError, TypeError, KeyError, RecursionError):
        return dict(result, state="invalid", reason="invalid_complete_record")
    for item in (*stages.values(), *segments.values()):
        item["unfinished_result"] = "unknown" if item["unfinished"] else "not_applicable"
    return dict(result, state="observed" if lines else "unknown", stages={**unknown, **stages},
        complete_records=len(lines), complete_record_bytes=boundary,
        incomplete_trailing_bytes=len(raw) - boundary, stopped_reason=stopped,
        open_calls=[identity for identity, _ in opened.values()],
        segments=[dict(lane=lane, scope=scope, tool=tool, **counts)
                  for (lane, scope, tool), counts in sorted(segments.items())])


def summarize_runtime_phase_timing(raw):
    """Retain closed code intervals only; returned never means business success.

    This is a lossy, independent process clock. It cannot identify Worker
    execution time, replace an owner receipt or be added to overlapping caller
    intervals. Missing records and the killed writer's final suffix stay unknown.
    """
    unknown = {phase: {"state": "unknown"} for phase in sorted(RUNTIME_PHASES)}
    result = {"schema": "hepta.runtime.observation-phase-summary.v1",
        "source_bytes": len(raw), "source_sha256": digest(raw), "phases": unknown,
        "worker_internal_timing": "unknown", "process_clock_alignment": "unknown",
        "returned_implies_business_success": False, "nested_durations_are_disjoint": False,
        "producer_qualification_accepted": False, "processes_started_or_signalled": False}
    if not raw:
        return dict(result, state="unknown", reason="empty")
    if len(raw) > RUNTIME_PHASE_BYTES:
        return dict(result, state="unavailable", reason="runtime_phase_byte_bound")
    boundary = raw.rfind(b"\n") + 1
    lines = raw[:boundary].split(b"\n")[:-1]
    if len(lines) > RUNTIME_PHASE_EVENTS:
        return dict(result, state="unavailable", reason="runtime_phase_event_bound")
    previous_sequence, previous_elapsed, previous_dropped, previous_call = 0, -1, 0, 0
    stages, opened, seen, ended = {}, {}, set(), set()
    stopped, lost, missing_parent = None, False, False

    def integer(value):
        require(type(value) is str and re.fullmatch("0|[1-9][0-9]{0,19}", value)
                and int(value) < 1 << 64, "bounded runtime phase clock")
        return int(value)

    def counts():
        return {"state": "observed", "starts": 0, "returned": 0, "abandoned": 0,
                "unfinished": 0, "unmatched_ends": 0, "observed_interval_ns": "0"}

    try:
        for line in lines:
            row = document(line)
            require(type(row) is dict and row.get("schema") == "hepta.runtime.observation-phase-timing.v1"
                    and stopped is None and type(row.get("sequence")) is int
                    and previous_sequence < row["sequence"] <= RUNTIME_PHASE_EVENTS
                    and type(row.get("dropped")) is int and previous_dropped <= row["dropped"] < 1 << 64,
                    "ordered runtime phase identity")
            elapsed = integer(row.get("elapsed_ns"))
            require(elapsed >= previous_elapsed, "monotonic runtime phase clock")
            lost |= row["sequence"] != previous_sequence + 1 or row["dropped"] != 0
            previous_sequence, previous_elapsed, previous_dropped = row["sequence"], elapsed, row["dropped"]
            common = {"schema", "sequence", "event", "elapsed_ns", "dropped"}
            event = row.get("event")
            if event == "stopped":
                require(set(row) == common | {"reason"}
                        and row["reason"] in ("observer_closed", "event_limit", "byte_limit"),
                        "closed runtime phase stop")
                stopped = row["reason"]
                continue
            require(set(row) == common | {"call", "parent", "phase", "duration_ns"}
                    and type(event) is str and event in ("start", "returned", "abandoned")
                    and type(row.get("phase")) is str and row["phase"] in RUNTIME_PHASES
                    and type(row.get("call")) is int and 1 <= row["call"] <= RUNTIME_PHASE_EVENTS
                    and type(row.get("parent")) is int and 0 <= row["parent"] < row["call"],
                    "closed runtime phase fields")
            stage = stages.setdefault(row["phase"], counts())
            identity = (row["phase"], row["parent"])
            if event == "start":
                require(row["duration_ns"] is None and row["call"] > previous_call
                        and row["call"] not in ended and (row["call"] == previous_call + 1 or lost),
                        "unique runtime phase start")
                if row["parent"] and row["parent"] not in seen:
                    require(lost, "runtime phase parent was never observed")
                    missing_parent = True
                previous_call = row["call"]
                seen.add(row["call"])
                opened[row["call"]] = identity, elapsed
                stage["starts"] += 1
                stage["unfinished"] += 1
            else:
                duration = integer(row["duration_ns"])
                require(row["call"] not in ended, "runtime phase end replayed")
                ended.add(row["call"])
                if row["call"] not in opened:
                    require(lost and row["call"] not in seen, "runtime phase end has no original start")
                    stage["unmatched_ends"] += 1
                    continue
                original, started = opened.pop(row["call"])
                require(original == identity and duration == elapsed - started,
                        "runtime phase end changed identity or duration")
                stage[event] += 1
                stage["unfinished"] -= 1
                stage["observed_interval_ns"] = str(int(stage["observed_interval_ns"]) + duration)
    except (RuntimeError, ValueError, TypeError, KeyError, RecursionError):
        return dict(result, state="invalid", reason="invalid_complete_record")
    incomplete = len(raw) - boundary
    abandoned = sum(item["abandoned"] for item in stages.values())
    return dict(result, state="observed" if lines else "unknown", phases={**unknown, **stages},
        complete_records=len(lines), complete_record_bytes=boundary, incomplete_trailing_bytes=incomplete,
        stopped_reason=stopped, loss_observed=lost, missing_parent_observed=missing_parent,
        open_calls=sorted(opened), returned_calls=sum(item["returned"] for item in stages.values()),
        abandoned_calls=abandoned, incomplete_outcomes="unknown",
        complete_observation=bool(stopped == "observer_closed" and not lost and not incomplete
                                  and not opened and not abandoned))


def summarize_producer_journal(raw, kind):
    """Project closed timing fields; original payloads are never published.

    A valid prefix does not establish a complete request inventory. Interrupted,
    malformed, reordered or unpaired records remain explicitly incomplete or
    invalid, even if some earlier calls reported success.
    """
    result = {"schema": "hepta.runtime.arm64-producer-journal-observation.v1",
              "source_bytes": len(raw), "source_sha256": digest(raw),
              "original_journal_retained": False, "request_payloads_retained": False,
              "producer_qualification_accepted": False,
              "complete_172_request_inventory_confirmed": False}
    if len(raw) > JOURNAL_FILE_BYTES:
        return dict(result, state="unavailable", reason="journal_byte_bound")
    boundary = raw.rfind(b"\n") + 1
    lines = raw[:boundary].split(b"\n")[:-1]
    result.update(complete_record_bytes=boundary, incomplete_trailing_bytes=len(raw) - boundary)
    if len(lines) > JOURNAL_EVENTS:
        return dict(result, state="unavailable", reason="journal_event_bound")
    events, counts, durations = [], {}, {}
    active = original = None
    next_sequence, observation_step = 1, 0
    terminal_error = False

    def decimal(value):
        require(type(value) is str and re.fullmatch("0|[1-9][0-9]{0,19}", value)
                and int(value) < 1 << 64, "bounded journal clock")
        return int(value)

    def status(response):
        require(type(response) is dict and type(response.get("status")) is str
                and response["status"] in JOURNAL_STATUSES, "closed journal status")
        return response["status"]

    try:
        require(kind in ("calls", "observations"), "closed journal kind")
        for index, line in enumerate(lines, 1):
            row = document(line)
            require(type(row) is dict and not terminal_error, "ordered journal record")
            phase, tool = row.get("phase"), row.get("tool")
            require(type(phase) is str and type(tool) is str, "closed journal labels")
            event = {"record": index, "phase": phase, "tool": tool}
            if kind == "calls":
                if phase == "intent":
                    require(set(row) == {"phase", "sequence", "tool", "arguments"}
                            and tool in JOURNAL_HIA_TOOLS and type(row["arguments"]) is dict
                            and type(row["sequence"]) is int and row["sequence"] == next_sequence
                            and next_sequence <= 172 and active is None, "ordered HIA intent")
                    active = {"tool": tool, "sequence": row["sequence"], "arguments": row["arguments"]}
                    event["sequence"] = next_sequence
                    next_sequence += 1
                elif phase in ("response", "error"):
                    fields = {"phase", "sequence", "tool", "arguments", "elapsed_ns"}
                    fields |= {"response"} if phase == "response" else {"outcome", "error_type", "error"}
                    require(set(row) == fields and active is not None and "sequence" in active
                            and tool == active["tool"] and type(row["sequence"]) is int
                            and row["sequence"] == active["sequence"]
                            and row["arguments"] == active["arguments"], "matched HIA terminal record")
                    elapsed = decimal(row["elapsed_ns"])
                    if phase == "response":
                        observed_status = status(row["response"])
                    else:
                        require(row["outcome"] == "unknown" and type(row["error_type"]) is str
                                and type(row["error"]) is str, "original HIA error record")
                        observed_status = "unknown"
                        terminal_error = True
                    event.update(sequence=row["sequence"], elapsed_ns=row["elapsed_ns"], status=observed_status)
                    values = durations.setdefault(tool, {"calls": 0, "elapsed_ns": 0})
                    values["calls"] += 1
                    values["elapsed_ns"] += elapsed
                    active = None
                elif phase == "owner_intent":
                    require(set(row) == {"phase", "tool", "arguments"} and tool in JOURNAL_OWNER_TOOLS
                            and type(row["arguments"]) is dict and active is None, "ordered owner intent")
                    active = {"tool": tool}
                elif phase == "owner_response":
                    require(set(row) == {"phase", "tool", "result"} and active is not None
                            and "sequence" not in active and tool == active["tool"]
                            and type(row["result"]) is dict, "matched owner response")
                    event["status"] = "tool_error" if row["result"].get("isError") is True else "tool_response"
                    active = None
                else:
                    raise RuntimeError("closed call phase")
            else:
                if phase == "original_unknown":
                    require(set(row) == {"phase", "tool", "arguments", "response", "deadline_monotonic_ns"}
                            and tool in JOURNAL_HIA_TOOLS and type(row["arguments"]) is dict
                            and status(row["response"]) == "unknown" and original is None and active is None,
                            "ordered original observation")
                    decimal(row["deadline_monotonic_ns"])
                    original = {"tool": tool, "arguments": row["arguments"],
                                "deadline": row["deadline_monotonic_ns"]}
                    observation_step = 0
                    event["status"] = "unknown"
                elif phase == "intent":
                    require(set(row) == {"phase", "tool", "arguments", "deadline_monotonic_ns"}
                            and original is not None and active is None and observation_step < 2
                            and tool == ("process_status", "process_observe_hia")[observation_step]
                            and type(row["arguments"]) is dict
                            and row["deadline_monotonic_ns"] == original["deadline"], "ordered readonly intent")
                    active = {"tool": tool}
                elif phase in ("response", "error"):
                    fields = {"phase", "tool"} | ({"response"} if phase == "response" else {"error_type", "error"})
                    require(set(row) == fields and original is not None and active is not None
                            and tool == active["tool"], "matched readonly response")
                    if phase == "response":
                        require(type(row["response"]) is dict, "original readonly response")
                        observation_step += 1
                    else:
                        require(type(row["error_type"]) is str and type(row["error"]) is str,
                                "original readonly error")
                        terminal_error = True
                    active = None
                elif phase == "original_observed":
                    require(set(row) == {"phase", "tool", "arguments", "original", "response",
                                         "deadline_monotonic_ns"}
                            and original is not None and active is None and observation_step == 2
                            and tool == original["tool"] and row["arguments"] == original["arguments"]
                            and row["deadline_monotonic_ns"] == original["deadline"]
                            and type(row["original"]) is dict, "matched original observed record")
                    operation = row["original"]
                    require(set(operation) == {"host", "job_id", "request_sha256", "launch_nonce"}
                            and operation["host"] == "loopback" and type(operation["job_id"]) is str
                            and re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", operation["job_id"])
                            and type(operation["request_sha256"]) is str
                            and re.fullmatch("[0-9a-f]{64}", operation["request_sha256"])
                            and type(operation["launch_nonce"]) is str
                            and re.fullmatch("[0-9a-f]{32}", operation["launch_nonce"]), "closed original identity")
                    event["status"] = status(row["response"])
                    original = None
                    observation_step = 0
                else:
                    raise RuntimeError("closed observation phase")
            counts[phase] = counts.get(phase, 0) + 1
            events.append(event)
    except (RuntimeError, ValueError, TypeError, KeyError, RecursionError):
        return dict(result, state="invalid", reason="invalid_complete_record",
                    validated_prefix_records=len(events), complete_stream=False)
    complete = boundary == len(raw) and active is None and original is None and not terminal_error
    return dict(result, state=("empty" if not raw else "observed") if complete else "incomplete",
                complete_stream=complete, complete_records=len(lines), phase_counts=counts, events=events,
                tool_durations={tool: {"calls": values["calls"], "elapsed_ns": str(values["elapsed_ns"])}
                                for tool, values in durations.items()})


def retain_producer_diagnostics(export_output, output, identity, pair):
    """Copy a closed set of existing owner observations, never qualification.

    A failed owner has no published subject bundle. Its original return and
    receipt still explain deadlines, child exits or cleanup refusal. Retain
    those bytes without opening private state or supervisor request environments.
    Missing, oversized and unsafe files remain explicitly unavailable; no read,
    producer, supervisor or Worker is retried here.
    """
    require(pair.get("schema") == "hepta.runtime.arm64-github-source-pair.v1"
            and pair.get("sources", {}).get("runtime", {}).get("commit") == identity["runtime_commit"]
            and pair.get("sources", {}).get("hepta", {}).get("commit") == identity["hepta_commit"],
            "diagnostics must retain the original run/source pair")
    for path in (export_output, output):
        require(path.is_absolute() and path.resolve(strict=False) == path,
                "canonical diagnostic path required")
    require(not output.exists() and not output.is_relative_to(export_output)
            and not export_output.is_relative_to(output),
            "diagnostic destination must be new and disjoint from original output")
    parent = output.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid()
            and not parent.st_mode & 0o022, "owned diagnostic publication parent required")
    output.mkdir(mode=0o700)
    report = {
        "schema": "hepta.runtime.arm64-github-producer-diagnostics.v1",
        "status": "OBSERVATIONS_RETAINED", "run": identity, "source_pair_before": pair,
        "export_output": str(export_output), "file_limit_bytes": DIAGNOSTIC_FILE_BYTES,
        "maximum_files": len(DIAGNOSTIC_FILES) + 2 * 512, "files": {}, "producer_progress": {}, "producer_timing": {},
        "runtime_phase_file_limit_bytes": RUNTIME_PHASE_BYTES, "runtime_phases": {},
        "producer_original_file_limit_bytes": MAX_FILE,
        "producer_qualification_accepted": False, "subjects_published_by_diagnostics": False,
        "target_execution_qualified": False, "processes_started_or_signalled": False,
        "private_state_or_request_environments_read": False,
        "original_qualification_or_cleanup_limits_changed": False,
    }
    retained_originals = {}
    for name in DIAGNOSTIC_FILES:
        try:
            raw = ordinary(export_output / name,
                limit=(MAX_FILE if name in PRODUCER_ORIGINAL_FILES else
                       RUNTIME_PHASE_BYTES if name in RUNTIME_PHASE_FILES else DIAGNOSTIC_FILE_BYTES), empty=True)
        except FileNotFoundError:
            report["files"][name] = {"state": "missing"}
        except (OSError, RuntimeError) as error:
            report["files"][name] = {"state": "unavailable", "error_type": type(error).__name__}
        else:
            create(output / name, raw)
            if name in PRODUCER_ORIGINAL_FILES:
                retained_originals[name] = raw
            report["files"][name] = {"state": "retained", "bytes": len(raw), "sha256": digest(raw)}
            if name in RUNTIME_PHASE_FILES:
                report["runtime_phases"][name] = dict(summarize_runtime_phase_timing(raw), source=name)
            elif name.endswith("/progress.jsonl"):
                label = name.split("/")[1]
                target = TARGETS[("macos", "android").index(label)]
                report["producer_progress"][label] = dict(summarize_producer_progress(raw, target), source=name)
            elif name.endswith("/timing.jsonl"):
                label = name.split("/")[1]
                target = TARGETS[("macos", "android").index(label)]
                report["producer_timing"][label] = dict(summarize_producer_timing(raw, target), source=name)
    # The original terminal file alone chooses additional owner filenames.
    # Never enumerate jobs, controller roots, SSH files or request environments.
    for label in ("macos", "android"):
        terminal_name = "targets/" + label + "/original-owner-inventory/terminals.json"
        if terminal_name not in retained_originals:
            continue
        try:
            references = original_owner_references(document(retained_originals[terminal_name]))
        except (RuntimeError, ValueError, TypeError) as error:
            report.setdefault("owner_allowlist_errors", {})[label] = type(error).__name__
            continue
        for owner_id, expected in references.items():
            name = "targets/" + label + "/original-owner-inventory/" + owner_id + ".json"
            try:
                raw = ordinary(export_output / name, limit=65536)
                require(digest(raw) == expected, "original owner metadata SHA differs")
                value = document(raw)
                require(type(value) is dict and value.get("id") == owner_id
                        and set(value) <= ORIGINAL_OWNER_FIELDS
                        and "env_keys" in value and type(value["env_keys"]) is list,
                        "closed original owner metadata required")
            except FileNotFoundError:
                report["files"][name] = {"state": "missing"}
            except (OSError, RuntimeError, ValueError, TypeError) as error:
                report["files"][name] = {"state": "unavailable", "error_type": type(error).__name__}
            else:
                create(output / name, raw)
                report["files"][name] = {"state": "retained", "bytes": len(raw), "sha256": digest(raw)}
    for label in ("macos", "android"):
        name = "targets/" + label + "/progress.jsonl"
        if label not in report["producer_progress"]:
            report["producer_progress"][label] = dict(report["files"][name], source=name,
                                                       producer_qualification_accepted=False)
        timing_name = "targets/" + label + "/timing.jsonl"
        if label not in report["producer_timing"]:
            missing_timing = dict(
                summarize_producer_timing(b"", TARGETS[("macos", "android").index(label)]),
                source=timing_name, source_state=report["files"][timing_name]["state"])
            # No file was read: do not invent an empty-file content identity.
            del missing_timing["source_bytes"]
            del missing_timing["source_sha256"]
            report["producer_timing"][label] = missing_timing
    for name in RUNTIME_PHASE_FILES:
        if name not in report["runtime_phases"]:
            report["runtime_phases"][name] = dict(report["files"][name], source=name,
                worker_internal_timing="unknown", producer_qualification_accepted=False)
    report["journal_input_file_limit_bytes"] = JOURNAL_FILE_BYTES
    report["journal_record_limit"] = JOURNAL_EVENTS
    report["journal_projection_file_limit_bytes"] = JOURNAL_PROJECTION_BYTES
    report["maximum_journal_projections"] = len(DIAGNOSTIC_JOURNALS)
    report["journal_observations"] = {}
    for name in DIAGNOSTIC_JOURNALS:
        try:
            raw = ordinary(export_output / name, limit=JOURNAL_FILE_BYTES, empty=True)
        except FileNotFoundError:
            observed = {"state": "missing"}
        except (OSError, RuntimeError):
            observed = {"state": "unavailable", "reason": "unsafe_or_changed_journal"}
        else:
            kind = "calls" if name.endswith("/calls.jsonl") else "observations"
            observed = summarize_producer_journal(raw, kind)
            if (observed["state"] in ("observed", "incomplete", "empty")
                    and (observed["state"] != "incomplete" or observed["complete_records"] > 0)):
                projected_name = "journal-observations/" + name + ".json"
                projected_raw = wire(observed)
                if len(projected_raw) > JOURNAL_PROJECTION_BYTES:
                    observed = {key: observed[key] for key in ("source_bytes", "source_sha256")}
                    observed.update(state="unavailable", reason="projection_byte_bound")
                else:
                    create(output / projected_name, projected_raw)
                    observed = {key: value for key, value in observed.items() if key != "events"}
                    observed["projection"] = {"path": projected_name,
                        "bytes": len(projected_raw), "sha256": digest(projected_raw)}
        report["journal_observations"][name] = dict(observed, source=name,
            producer_qualification_accepted=False, complete_172_request_inventory_confirmed=False)
    report["retained_files"] = sum(row["state"] == "retained" for row in report["files"].values())
    create(output / "diagnostics.json", wire(report))
    return report


def validate_export(report, pair, manifest_sha):
    require(report.get("schema") == "hepta.runtime.arm64-six-owner-subject-export.v1"
            and report.get("status") == "PASS" and report.get("subjects_published") is True,
            "original exporter has not published successful subjects")
    require(report.get("environment_profile") == "github-disposable-ssh-v1", "actual GitHub producer profile required")
    require(report.get("limits") == {
        "per_target_qualification_seconds": 180, "per_target_cleanup_seconds": 3,
        "context_wall_ms": 60000, "worker_wall_seconds": 120,
        "worker_memory_bytes": 1073741824, "parallel_MCP_lanes_per_target": 3}, "original producer limits changed")
    require(report.get("sources") == {name: {key: value[key] for key in ("commit", "tree")}
            for name, value in pair["sources"].items()}, "exporter source pair differs")
    require(report.get("subjects", {}).get("sha256") == manifest_sha
            and report["subjects"].get("objects") == 22 and report["subjects"].get("cases_per_target") == 868,
            "complete unchanged portable workload required")
    require([row.get("target") for row in report.get("targets", [])] == list(TARGETS)
            and all(row.get("status") == "PASS" and row.get("original_worker_inventory", {}).get(
                "all_original_worker_terminals_confirmed") is True for row in report["targets"]),
            "both original target owners and all Worker terminals required")
    scope = report.get("scope", {})
    require(scope.get("ordinary_Rust_MCP_and_configured_SSH") is True
            and scope.get("six_HIA_host_owners") is True and scope.get("target_native_calls") == 0
            and scope.get("machine_proof_selected") is False
            and scope.get("target_execution_qualified") is False
            and scope.get("native_worker_release_qualified") is False
            and scope.get("production_deployed") is False, "producer scope changed")


def producer_primary_originals(root, report):
    """Read four original files; summaries cannot replace either full terminal.

    The source directory also contains private controller and supervisor state.
    Select fixed names only, and retain the exact bytes outside the unchanged
    portable-subject manifest. Reading or transferring these observations does
    not execute a Worker or extend either producer's original deadline.
    """
    result = {}
    targets = report.get("targets")
    require(type(targets) is list and len(targets) == len(TARGETS),
            "both original producer records required")
    require(report.get("qualification_sources") == PINS["runtime"]
            and type(report.get("source_manifest_sha256")) is str
            and re.fullmatch("[0-9a-f]{64}", report["source_manifest_sha256"]) is not None,
            "original producer source and qualification pins required")
    for label, target, selected in zip(("macos", "android"), TARGETS, targets):
        require(type(selected) is dict and selected.get("target") == target
                and selected.get("status") == "PASS", "original producer target differs")
        capture_name, terminal_name = (label + "/" + name for name in PRODUCER_ORIGINAL_NAMES[:2])
        capture_raw = ordinary(root / capture_name)
        terminal_raw = ordinary(root / terminal_name)
        original = selected.get("original_worker_inventory")
        require(type(original) is dict and set(original) == {
                    "workers", "original_terminals_sha256", "all_original_worker_terminals_confirmed"}
                and type(original.get("workers")) is int and original["workers"] > 0
                and original.get("all_original_worker_terminals_confirmed") is True
                and digest(capture_raw) == selected.get("capture_sha256")
                and digest(terminal_raw) == original.get("original_terminals_sha256"),
                "complete producer capture or terminal bytes differ from original report")
        capture, terminals = document(capture_raw), document(terminal_raw)
        require(type(capture) is dict
                and capture.get("schema") == "hepta.runtime.arm64-six-owner-producer-capture.v1"
                and capture.get("status") == "CAPTURED" and capture.get("target") == target
                and capture.get("sources") == report["sources"]
                and capture.get("qualification_sources") == report.get("qualification_sources")
                and capture.get("source_manifest_sha256") == report.get("source_manifest_sha256")
                and capture.get("original_owner_inventory") == original
                and all(type(capture.get(key)) is int and capture[key] == value
                        for key, value in (("objects", 11), ("cases", 868), ("lanes", 3),
                                           ("target_native_calls", 0)))
                and capture.get("machine_proof_selected") is False
                and capture.get("subjects_published") is False,
                "complete producer capture is not bound to the original source and workload")
        require(type(terminals) is list and len(terminals) == original["workers"],
                "complete original Worker terminal count differs")
        owners, lanes = set(), set()
        for row in terminals:
            require(type(row) is dict and set(row) == {
                        "controller_lane", "owner_id", "owner_sha256", "status"}
                    and type(row.get("controller_lane")) is int and 0 <= row["controller_lane"] < 3
                    and type(row.get("owner_id")) is str and row["owner_id"]
                    and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", row["owner_id"]) is not None
                    and row["owner_id"] not in owners
                    and type(row.get("owner_sha256")) is str
                    and re.fullmatch("[0-9a-f]{64}", row["owner_sha256"]) is not None,
                    "original Worker terminal identity is missing, duplicated or rebound")
            status = row["status"]
            require(type(status) is dict and status.get("job_id") == row["owner_id"]
                    and status.get("state") == "succeeded" and type(status.get("exit_code")) is int
                    and status["exit_code"] == 0 and status.get("terminal_publication_confirmed") is True
                    and status.get("timed_out") is False and status.get("cancelled") is False
                    and status.get("output_complete") is True and status.get("output_durable") is True
                    and status.get("effect_outcome") != "unknown",
                    "original Worker has no confirmed successful terminal")
            owners.add(row["owner_id"])
            lanes.add(row["controller_lane"])
        require(lanes == {0, 1, 2}, "complete original controller lanes required")
        result[capture_name], result[terminal_name] = capture_raw, terminal_raw
    return result


def original_reference(root, reference, expected_name):
    """Read only a named already-published portable descriptor."""
    require(type(reference) is dict and set(reference) == {"path", "bytes", "sha256"}
            and reference.get("path") == expected_name
            and type(reference.get("bytes")) is int and 0 < reference["bytes"] <= MAX_FILE
            and type(reference.get("sha256")) is str
            and re.fullmatch("[0-9a-f]{64}", reference["sha256"]) is not None,
            "closed original portable descriptor required")
    raw = ordinary(root / expected_name)
    require(len(raw) == reference["bytes"] and digest(raw) == reference["sha256"],
            "original portable descriptor bytes differ")
    return raw


def original_owner_references(terminals):
    """Finite hash allowlist; never enumerate a controller or private directory."""
    require(type(terminals) is list and 0 < len(terminals) <= 512,
            "bounded original owner allowlist required")
    result = {}
    for row in terminals:
        require(type(row) is dict and type(row.get("owner_id")) is str
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", row["owner_id"]) is not None
                and row["owner_id"] not in result and type(row.get("owner_sha256")) is str
                and re.fullmatch("[0-9a-f]{64}", row["owner_sha256"]) is not None,
                "safe unique original owner filename and SHA256 required")
        result[row["owner_id"]] = row["owner_sha256"]
    return result


def original_call_owner_keys(calls, profile_sha256, catalog_sha256):
    """The exporter's expected_owner_keys algorithm; never retained request bytes."""
    require(type(calls) is list and calls, "complete original lane calls required")
    keys = set()
    for call in calls:
        require(type(call) is dict and type(call.get("tool")) is str
                and call["tool"].startswith("hia_") and type(call.get("arguments")) is dict
                and type(call.get("response")) is dict
                and call["response"].get("status") == "completed",
                "a dispatched original MCP call has no completed response")
        arguments = call["arguments"]
        if "request_key" in arguments:
            identity = {"tool": call["tool"], "key": arguments["request_key"]}
        else:
            body = {"schema": "hia-agent-worker-request-v1", "tool": call["tool"],
                "arguments": arguments, "profile_sha256": profile_sha256,
                "catalog_sha256": catalog_sha256}
            identity = {"tool": call["tool"], "readonly_request_sha256": digest(wire(body)[:-1])}
        keys.add("hia-agent-" + digest(wire(identity)[:-1]))
    return keys


def original_business_call(calls, binding, role, profile, catalog):
    """Select the actual completed lane call for one original business owner."""
    fields = {"owner_id", "idempotency_key", "request_sha256", "profile_sha256",
              "stdin_bytes", "stdin_sha256", "process_request_sha256", "worker_report_sha256"}
    require(type(binding) is dict and set(binding) == fields
            and type(binding.get("stdin_bytes")) is int and 0 < binding["stdin_bytes"] <= 512 << 10
            and all(type(binding.get(key)) is str and re.fullmatch("[0-9a-f]{64}", binding[key])
                    for key in ("request_sha256", "profile_sha256", "stdin_sha256",
                                "process_request_sha256", "worker_report_sha256"))
            and binding["profile_sha256"] == profile,
            "complete original business binding fields required")
    tool = {"import": "hia_candidate", "core_admission": "hia_verify", "emit": "hia_emit"}[role]
    selected = [call for call in calls
                if original_call_owner_keys([call], profile, catalog) == {binding["idempotency_key"]}]
    require(len(selected) == 1 and selected[0]["tool"] == tool
            and type(selected[0]["arguments"].get("request_key")) is str
            and selected[0]["arguments"]["request_key"],
            "business role differs from its exact original MCP call and tool")
    return selected[0]


def original_portable_worker(subjects, label, row, binding, call, role, profile, installation):
    """Check retained import/emit bytes; do not synthesize missing process inputs."""
    prefix = "targets/" + label + "/" + row["name"] + "/"
    keys = ("import_request", "import_report", "import-request.json", "import-report.json") \
        if role == "import" else ("worker_request", "worker_report", "emit-request.json", "emit-report.json")
    request_raw = original_reference(subjects, row.get(keys[0]), prefix + keys[2])
    report_raw = original_reference(subjects, row.get(keys[1]), prefix + keys[3])
    request, report = document(request_raw), document(report_raw)
    require(type(request) is dict and set(request) == {
                "schema", "tool", "arguments", "profile_sha256", "catalog_sha256", "request_sha256"}
            and request_raw == wire(request) and request["schema"] == "hia-agent-worker-request-v1"
            and request["tool"] == call["tool"] and request["arguments"] == call["arguments"]
            and request["profile_sha256"] == profile
            and request["catalog_sha256"] == installation["catalog_sha256"]
            and request["request_sha256"] == binding["request_sha256"]
            == digest(wire({key: value for key, value in request.items() if key != "request_sha256"})[:-1])
            and len(request_raw) == binding["stdin_bytes"]
            and digest(request_raw) == binding["stdin_sha256"],
            "business role differs from retained original worker request bytes")
    require(type(report) is dict and report_raw == wire(report)
            and report.get("schema") == "hia-agent-worker-report-v1" and report.get("complete") is True
            and all(report.get(key) == request[key] for key in
                    ("tool", "request_sha256", "profile_sha256", "catalog_sha256"))
            and all(report.get(key) == value for key, value in installation.items())
            and "native_helpers_sha256" not in report
            and report.get("response") == call["response"]
            and digest(report_raw) == binding["worker_report_sha256"],
            "business role differs from retained original worker report bytes")
    return request, report


def producer_originals(root, report, subjects, cold_raw):
    """Bind captures, original owner records and three actual lane ledgers.

    This retains and independently validates metadata. It cannot replace
    missing raw process requests/stdin or repeat a producer or target subject.
    """
    result = producer_primary_originals(root, report)
    manifest_raw = ordinary(subjects / "subjects.json")
    manifest = document(manifest_raw)
    require(digest(manifest_raw) == report["subjects"]["sha256"]
            and type(manifest) is dict and type(manifest.get("subjects")) is list
            and len(manifest["subjects"]) == 22
            and all(type(row) is dict for row in manifest["subjects"])
            and type(manifest.get("producer_anchors")) is list
            and len(manifest["producer_anchors"]) == len(TARGETS)
            and all(type(row) is dict for row in manifest["producer_anchors"])
            and [row.get("target") for row in manifest["producer_anchors"]] == list(TARGETS),
            "complete original subjects and producer anchors required")
    source = manifest.get("producer_source")
    require(type(source) is dict and source.get("commit") == report["sources"]["hepta"]["commit"]
            and source.get("tree") == report["sources"]["hepta"]["tree"],
            "producer subject source differs from original capture source")
    source_raw = original_reference(subjects, source.get("manifest"), "source-manifest.json")
    source_map = document(source_raw)
    require(type(source_map) is dict and source_map
            and digest(source_raw) == report["source_manifest_sha256"],
            "complete original portable source bytes required")
    cold = document(cold_raw)
    source_manifest = cold.get("source_manifest") if type(cold) is dict else None
    generations = cold.get("generation_sha256") if type(cold) is dict else None
    require(type(cold) is dict and cold.get("status") == "COLD_SELFHOST_REPLAY_PASS"
            and cold.get("qualification_wall_limit_seconds") == 180
            and cold.get("cleanup_wall_limit_seconds") == 3
            and type(source_manifest) is dict and source_manifest
            and type(cold.get("profile")) is str and cold["profile"]
            and type(generations) is list and len(generations) == 3
            and all(type(value) is str and re.fullmatch("[0-9a-f]{64}", value)
                    for value in generations + [cold.get("nested_report_sha256")])
            and len(set(generations)) == 1
            and "docs/HIA_SELFHOST_CORE_SUPPORT.json" in source_manifest
            and all(type(name) is str and type(pin) is str
                    and re.fullmatch("[0-9a-f]{64}", pin) is not None
                    and type(source_map.get(name)) is dict
                    and source_map[name].get("sha256") == pin
                    for name, pin in source_manifest.items()),
            "original cold source closure differs from the portable source")
    cold_binding = {"profile": cold["profile"],
        "source_manifest_sha256": digest(wire(source_manifest)[:-1]),
        "support_contract_sha256": source_manifest["docs/HIA_SELFHOST_CORE_SUPPORT.json"],
        "compiler_sha256": generations[0], "nested_report_sha256": cold["nested_report_sha256"]}
    require(report.get("cold_source_binding") == cold_binding
            and manifest.get("owner_binding", {}).get("compiler_sha256") == generations[0],
            "original report, six owners and cold source binding differ")
    for label, target, selected, anchor in zip(("macos", "android"), TARGETS,
                                               report["targets"], manifest["producer_anchors"]):
        require(type(anchor) is dict and set(anchor) == {
                    "target", "summary", "owner", "installation", "profile_sha256"},
                "closed original producer anchor required")
        capture_name = label + "/capture.json"
        capture = document(result[capture_name])
        terminals = document(result[label + "/original-owner-inventory/terminals.json"])
        expected_rows = [row for row in manifest["subjects"] if row.get("target") == target]
        require(len(expected_rows) == 11
                and all(type(row.get("name")) is str for row in expected_rows)
                and len({row["name"] for row in expected_rows}) == 11
                and capture.get("subjects") == expected_rows,
                "capture subjects differ from the exact portable target rows")
        installation, profile = anchor["installation"], anchor["profile_sha256"]
        require(type(installation) is dict and set(installation) == {
                    "worker_sha256", "backend_sha256", "catalog_sha256"}
                and all(type(pin) is str and re.fullmatch("[0-9a-f]{64}", pin)
                        for pin in [*installation.values(), profile])
                and capture.get("installation") == installation
                and capture.get("profile_sha256") == profile
                and capture.get("cold_source_binding") == cold_binding,
                "capture installation, profile or cold binding differs from original anchor")
        summary_raw = original_reference(subjects, anchor["summary"], "producers/" + label + "/summary.json")
        owned_raw = original_reference(subjects, anchor["owner"], "producers/" + label + "/owned-return.json")
        summary, owned = document(summary_raw), document(owned_raw)
        require(type(summary) is dict and type(owned) is dict
                and summary.get("schema") == "hepta.audit.six-owner-platform-producer.v1"
                and summary.get("status") == "PASS" and summary.get("target") == target
                and summary.get("source_tree") == report["sources"]["hepta"]["tree"]
                and summary.get("source_manifest_sha256") == report["source_manifest_sha256"]
                and summary.get("subject_records_sha256") == digest(wire(expected_rows))
                and summary.get("installation") == installation
                and summary.get("profile_sha256") == profile
                and summary.get("original_capture_sha256") == digest(result[capture_name])
                and summary.get("original_request_sha256") == capture.get("request_sha256")
                and type(capture.get("request_sha256")) is str
                and re.fullmatch("[0-9a-f]{64}", capture["request_sha256"]) is not None
                and summary.get("original_worker_inventory") == selected["original_worker_inventory"]
                and summary.get("owned_result_sha256") == selected.get("owned_return_sha256") == digest(owned_raw)
                and summary.get("original_owner_receipt_sha256") == selected.get("owner_receipt_sha256")
                == owned.get("receipt_sha256")
                and summary.get("original_supervisor_request_sha256") == owned.get("request_sha256")
                and summary.get("runtime_binary_sha256") == report.get("runtime_binary_sha256")
                and summary.get("runtime_source") == report["sources"]["runtime"]
                and summary.get("qualification_sources") == report["qualification_sources"]
                and type(summary.get("objects")) is int and summary["objects"] == 11
                and type(summary.get("target_native_calls")) is int and summary["target_native_calls"] == 0,
                "capture, summary and original owner byte bindings differ")
        require(owned.get("status") == "OWNED_PROCESS_COMPLETED"
                and type(owned.get("returncode")) is int and owned["returncode"] == 0
                and type(owned.get("supervisor_returncode")) is int and owned["supervisor_returncode"] == 0
                and owned.get("timed_out") is False and owned.get("exit_observed_before_deadline") is True
                and owned.get("qualification_seconds") == 180 and owned.get("cleanup_seconds") == 3
                and all(owned.get("cleanup", {}).get(key) is True
                        for key in ("complete", "leader_reaped", "observed_echild")),
                "original target owner is not a successful bounded terminal")
        references = original_owner_references(terminals)
        owners = {}
        required_owner = {"execution_mode", "system_jobctl", "id", "host", "ssh_target", "unit",
            "remote_job_dir", "executable", "args", "cwd", "env_keys", "created_unix_ms",
            "idempotency_key", "request_fingerprint", "request_digest", "launch_state", "launch_error"}
        optional_owner = {"manager_scope", "hia_worker_execution_protocol",
            "hia_worker_verity_execution_protocol", "hia_native_read_execution_protocol"}
        for owner_id, expected in references.items():
            name = label + "/original-owner-inventory/" + owner_id + ".json"
            raw = ordinary(root / name, limit=65536)
            require(digest(raw) == expected, "original owner metadata SHA differs from its terminal")
            owner = document(raw)
            require(type(owner) is dict and required_owner <= set(owner) <= required_owner | optional_owner
                    and owner.get("id") == owner_id and owner.get("host") == "loopback"
                    and owner.get("execution_mode") == "operator" and owner.get("system_jobctl") is False
                    and owner.get("launch_state") == "launched" and owner.get("launch_error") is None
                    and type(owner.get("idempotency_key")) is str
                    and re.fullmatch("hia-agent-[0-9a-f]{64}", owner["idempotency_key"]) is not None
                    and type(owner.get("request_digest")) is str
                    and re.fullmatch("[0-9a-f]{64}", owner["request_digest"]) is not None
                    and owner.get("env_keys") == ["HIA_TRANSPORT_ARGUMENTS_SHA256", "LC_ALL"]
                    and type(owner.get("args")) is list and all(type(arg) is str for arg in owner["args"]),
                    "closed original Worker owner metadata differs")
            owners[owner_id] = owner
            result[name] = raw
        captured_rows, captured_business, state_directories = [], [], set()
        for index in range(3):
            name = label + "/lane-%d/capture.json" % index
            raw = ordinary(root / name)
            lane = document(raw)
            require(type(lane) is dict and lane.get("status") == "CAPTURED"
                    and type(lane.get("lane")) is int and lane["lane"] == index
                    and lane.get("target") == target and type(lane.get("subjects")) is list
                    and type(lane.get("original_business_workers")) is list
                    and type(lane.get("transport")) is dict
                    and type(lane["transport"].get("returncode")) is int
                    and lane["transport"]["returncode"] == 0
                    and type(lane.get("controller_state_dir")) is str
                    and lane["controller_state_dir"].startswith("/")
                    and lane["controller_state_dir"] not in state_directories
                    and type(lane.get("runtime_config_path")) is str
                    and lane["runtime_config_path"].startswith("/")
                    and type(lane.get("runtime_config_sha256")) is str
                    and re.fullmatch("[0-9a-f]{64}", lane["runtime_config_sha256"]) is not None,
                    "complete original lane capture differs")
            state_directories.add(lane["controller_state_dir"])
            keys = original_call_owner_keys(lane.get("calls"), profile, installation["catalog_sha256"])
            lane_owners = [owners[row["owner_id"]] for row in terminals if row["controller_lane"] == index]
            require(len(lane_owners) == len(keys)
                    and {row["idempotency_key"] for row in lane_owners} == keys,
                    "original lane owner inventory differs from exact completed MCP calls")
            lane_ids = {row["id"] for row in lane_owners}
            require(len(lane["original_business_workers"]) == len(lane["subjects"]),
                    "original lane business subjects differ")
            for business in lane["original_business_workers"]:
                require(type(business) is dict and business.get("name") in {
                            row.get("name") for row in lane["subjects"] if type(row) is dict}
                        and type(business.get("target_native_calls")) is int
                        and business["target_native_calls"] == 0,
                        "original lane business record differs")
                calls = {}
                require(all(type(business.get(role)) is dict for role in ("import", "core_admission", "emit"))
                        and len({business.get(role, {}).get("owner_id")
                             for role in ("import", "core_admission", "emit")}) == 3,
                        "three distinct original business workers required")
                for role in ("import", "core_admission", "emit"):
                    binding = business.get(role)
                    require(type(binding) is dict and binding.get("owner_id") in lane_ids
                            and binding.get("idempotency_key")
                                == owners[binding["owner_id"]]["idempotency_key"]
                            and binding.get("profile_sha256") == profile,
                            "original business owner differs from the exact lane and profile")
                    calls[role] = original_business_call(lane["calls"], binding, role,
                                                        profile, installation["catalog_sha256"])
                source_row = next(row for row in expected_rows if row["name"] == business["name"])
                require(re.fullmatch("[A-Za-z0-9][A-Za-z0-9_.-]{0,191}", business["name"])
                        and all(type(business.get(key)) is dict for key in ("context", "source", "candidate"))
                        and all(call["arguments"].get("context") == business["context"]
                                and call["arguments"].get("catalog_sha256") == installation["catalog_sha256"]
                                for call in calls.values())
                        and calls["import"]["arguments"].get("change") == {
                            "kind": "import", "format": "core-json", "source": business["source"]}
                        and calls["import"]["response"].get("result", {}).get("candidate") == business["candidate"]
                        and calls["core_admission"]["arguments"].get("candidate") == business["candidate"]
                        and calls["core_admission"]["arguments"].get("claims") == ["core_admission"]
                        and calls["core_admission"]["arguments"].get("subject") == {"kind": "core"}
                        and calls["emit"]["arguments"].get("candidate") == business["candidate"]
                        and calls["emit"]["arguments"].get("output_kind") == "object"
                        and calls["emit"]["arguments"].get("codegen", {}).get("kind") == "canonical",
                        "business role call changed its original source, context or candidate")
                admitted = calls["core_admission"]["response"].get("result")
                require(type(admitted) is dict
                        and admitted.get("hosted_scalar_object_owner_profile")
                            == "hepta.hia.program.arm64-scalar-hia-lowering-object.v3"
                        and admitted.get("target_triple") == target
                        and admitted.get("object_format") == ("MACHO64" if label == "macos" else "ELF64")
                        and "hosted_scalar_object_proof_profile" not in admitted
                        and type(admitted.get("checks")) is list and len(admitted["checks"]) == 1
                        and type(admitted["checks"][0]) is dict
                        and admitted["checks"][0].get("claim") == "core_admission"
                        and admitted["checks"][0].get("status") == "proved"
                        and type(admitted.get("verification_receipt")) is dict
                        and admitted["verification_receipt"].get("sha256")
                            == business.get("verification_receipt_sha256")
                        and type(business.get("verification_receipt_sha256")) is str
                        and re.fullmatch("[0-9a-f]{64}", business["verification_receipt_sha256"])
                        and calls["emit"]["arguments"].get("verification_receipts")
                            == [admitted["verification_receipt"]],
                        "Core-admission call or its receipt differs from the original emit call")
                for role in ("import", "emit"):
                    original_portable_worker(subjects, label, source_row, business[role],
                                             calls[role], role, profile, installation)
            captured_rows.extend(lane["subjects"])
            captured_business.extend(lane["original_business_workers"])
            result[name] = raw
        require(len(captured_rows) == 11
                and all(type(row) is dict and row.get("target") == target
                        and type(row.get("name")) is str for row in captured_rows)
                and len({row["name"] for row in captured_rows}) == 11
                and {row["name"]: row for row in captured_rows}
                    == {row["name"]: row for row in expected_rows}
                and len(captured_business) == 11
                and len({row["name"] for row in captured_business}) == 11
                and captured_business == capture.get("original_business_workers"),
                "complete three-lane subjects or business records differ from capture")
        require(len(result) <= 1024 and sum(map(len, result.values())) <= 64 << 20,
                "bounded original producer evidence required")
    return result


def publish(args):
    identity = run_identity(os.environ)
    require(sys.platform == "linux" and platform.machine() == "x86_64", "actual Linux x86-64 producer required")
    pair, maps = source_pair(ROOT, args.hepta, identity["runtime_commit"])
    require(document(ordinary(args.source_before)) == pair, "source changed since original pre-build snapshot")
    export_raw = ordinary(args.export_output / "report.json")
    report = document(export_raw)
    subjects = args.export_output / "subjects"
    manifest_raw = ordinary(subjects / "subjects.json")
    manifest_sha = digest(manifest_raw)
    validate_export(report, pair, manifest_sha)
    require(report["subjects"]["manifest"] == str(subjects / "subjects.json"), "original final publication path differs")
    source_raw = ordinary(subjects / "source-manifest.json")
    require(document(source_raw) == maps["hepta"] and report.get("source_manifest_sha256") == digest(source_raw),
            "portable source map differs from complete current source")
    cold_raw = ordinary(args.cold_report)
    cold = document(cold_raw)
    require(cold.get("status") == "COLD_SELFHOST_REPLAY_PASS"
            and cold.get("qualification_wall_limit_seconds") == 180
            and cold.get("cleanup_wall_limit_seconds") == 3, "original current cold replay required")
    require(ordinary(args.export_output / "original-cold-report.json") == cold_raw, "exporter selected another cold report")
    originals = producer_originals(args.export_output / "targets", report, subjects, cold_raw)
    # Read only the qualified portable root. Private SSH/controller directories
    # and supervisor environment requests never enter the uploaded artifact.
    args.output.mkdir(mode=0o700)
    for name in sorted(inventory(subjects)):
        create(args.output / "subjects" / name, ordinary(subjects / name))
    for name, raw in originals.items():
        destination = args.output / "producer-originals" / name
        create(destination, raw)
        require(ordinary(destination) == raw, "retained producer original changed during publication")
    for name, raw in (("producer-report.json", export_raw), ("cold-report.json", cold_raw),
                      ("source-before.json", ordinary(args.source_before)), ("source-after.json", wire(pair))):
        create(args.output / name, raw)
    require(producer_originals(args.export_output / "targets", report, subjects, cold_raw) == originals,
            "original producer evidence changed during artifact publication")
    record = {"schema": "hepta.runtime.arm64-github-transfer.v1", "run": identity,
        "source_pair": pair, "subject_manifest_sha256": manifest_sha,
        "producer_report_sha256": digest(export_raw), "cold_report_sha256": digest(cold_raw),
        "runtime_binary_sha256": report["runtime_binary_sha256"], "files": file_map(args.output),
        "scope": dict(SCOPE, target_native_calls=0, target_execution_qualified=False)}
    transfer_raw = wire(record)
    create(args.output / "transfer.json", transfer_raw)
    require(source_pair(ROOT, args.hepta, identity["runtime_commit"])[0] == pair,
            "source changed during artifact publication")
    return {"status": "PASS", "transfer_sha256": digest(transfer_raw),
            "producer_run_attempt": identity["run_attempt"], "objects": 22, "cases_per_target": 868}


def admit_transfer(root, expected_sha, identity):
    require(type(expected_sha) is str and re.fullmatch("[0-9a-f]{64}", expected_sha), "explicit transport SHA256 required")
    raw = ordinary(root / "transfer.json")
    require(digest(raw) == expected_sha, "transport manifest differs from producing job output")
    transfer = document(raw)
    require(transfer.get("schema") == "hepta.runtime.arm64-github-transfer.v1"
            and transfer.get("run") == identity, "artifact belongs to another source/run/attempt")
    actual = file_map(root)
    del actual["transfer.json"]
    require(actual == transfer.get("files"), "artifact inventory or original bytes changed")
    report_raw = ordinary(root / "producer-report.json")
    require(digest(report_raw) == transfer.get("producer_report_sha256")
            and digest(ordinary(root / "cold-report.json")) == transfer.get("cold_report_sha256")
            and digest(ordinary(root / "subjects/subjects.json")) == transfer.get("subject_manifest_sha256"),
            "original producer, cold or subject manifest changed")
    report = document(report_raw)
    validate_export(report, transfer["source_pair"], transfer["subject_manifest_sha256"])
    originals = producer_originals(root / "producer-originals", report, root / "subjects",
                                   ordinary(root / "cold-report.json"))
    require(inventory(root / "producer-originals") == set(originals),
            "only the original producer observations and owner allowlist may be transferred")
    require(document(ordinary(root / "source-before.json")) == transfer["source_pair"]
            == document(ordinary(root / "source-after.json")), "producer source snapshots differ")
    return transfer


def validate_native(report):
    require(report.get("schema") == "hepta.hia.macos-arm64-scalar-native-qualification.v2"
            and report.get("status") == "PASS" and report.get("mode") == MODE,
            "original retained native consumer did not pass")
    require(report.get("whole_timeout_seconds") == WHOLE_SECONDS
            and report.get("target_object_reemitted") is False
            and report.get("native_owner_images_mapped_on_target") is False
            and report.get("source_files_stable") is True
            and report.get("source_before") == report.get("source_after")
            and report.get("retained_subjects_before") == report.get("retained_subjects_after")
            and report.get("artifact_before") == report.get("artifact_after")
            and report.get("whole_release_qualified") is False
            and report.get("proof_claim") is False, "native custody, limit or scope differs")
    observation = report.get("observation", {})
    require(observation.get("cases") == 868 and observation.get("programs") == 11
            and len(report.get("builds", [])) == 11 and observation.get("all_expected_results") is True
            and observation.get("mac_integer_abi_observed") is True
            and observation.get("mac_actual_loaded_bytes_equal_before_after") is True
            and observation.get("mac_loaded_mapping_permissions_observed") is True
            and report.get("mac_object_final_loaded_text_bound") is True,
            "complete native 11-object/868-case link/load/ABI evidence required")


def observe_platform():
    require(sys.platform == "darwin" and platform.machine() == "arm64"
            and os.environ.get("RUNNER_OS") == "macOS" and os.environ.get("RUNNER_ARCH") == "ARM64",
            "actual native GitHub macOS ARM64 runner required")
    facts = {}
    for name, command in (
        ("uname", ["/usr/bin/uname", "-a"]), ("machine", ["/usr/bin/uname", "-m"]),
        ("arm64_hardware", ["/usr/sbin/sysctl", "-n", "hw.optional.arm64"]),
        ("os", ["/usr/bin/sw_vers"]), ("sdk_path", ["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"]),
        ("sdk_version", ["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version"])):
        facts[name] = subprocess.check_output(command, text=True, timeout=10).strip()
    require(facts["machine"] == "arm64" and facts["arm64_hardware"] == "1", "actual ARM hardware differs")
    sdk = Path(facts["sdk_path"]).resolve(strict=True)
    require(sdk.is_dir(), "pre-existing Apple SDK required")
    facts.update(sdk_path=str(sdk), sdk_full_tree_hashed=False, python=sys.version,
                 python_executable=sys.executable, runner_label="macos-15")
    return facts


def capture_consumer(command, cwd, output, capture, report, save, *, clock=time.monotonic):
    """Launch once; accept only the real return within the original whole clock."""
    started = clock()
    report["external_started_monotonic"] = started
    save()
    stdout = stderr = b""
    try:
        result = capture(command, cwd=cwd, timeout=WHOLE_SECONDS,
            _deadline=started + WHOLE_SECONDS, stdout_limit=1 << 20, stderr_limit=1 << 20)
        stdout = result.raw_stdout if result.raw_stdout is not None else result.stdout.encode()
        stderr = result.raw_stderr if result.raw_stderr is not None else result.stderr.encode()
        report["returncode"] = result.returncode
        report["external_elapsed_seconds"] = clock() - started
        require(result.returncode == 0 and report["external_elapsed_seconds"] <= WHOLE_SECONDS,
                "original consumer terminal failed or exceeded its original 90-second bound")
        report["original_external_terminal_accepted"] = True
    except BaseException as error:
        failure = getattr(error, "capture", None)
        if failure is not None:
            stdout, stderr = failure.stdout, failure.stderr
            report["returncode"] = failure.returncode
        report.update(external_elapsed_seconds=clock() - started,
                      capture_error=getattr(error, "capture_error", None),
                      capture_code=getattr(error, "code", None), original_external_terminal_accepted=False)
        raise
    finally:
        create(output / "consumer.stdout", stdout)
        create(output / "consumer.stderr", stderr)
        report.update(stdout_sha256=digest(stdout), stderr_sha256=digest(stderr))
        save()


def consume(args):
    environment = dict(os.environ)
    identity = run_identity(environment)
    args.output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.arm64-github-native-terminal.v1", "status": "STARTED",
              "run": identity, "scope": dict(SCOPE), "external_timeout_seconds": WHOLE_SECONDS}

    def save():
        temporary = args.output / "terminal.json.tmp"
        temporary.write_bytes(wire(report))
        os.replace(temporary, args.output / "terminal.json")

    try:
        save()
        producer_identity = producer_run_identity(environment)
        report["producer_run"] = producer_identity
        report["producer_attempt_reused"] = producer_identity["run_attempt"] != identity["run_attempt"]
        report["platform"] = observe_platform()
        artifact_id = environment.get("PRODUCER_ARTIFACT_ID", "")
        artifact_digest = environment.get("PRODUCER_ARTIFACT_DIGEST", "")
        require(re.fullmatch("[1-9][0-9]*", artifact_id) is not None
                and re.fullmatch("[0-9a-f]{64}", artifact_digest) is not None,
                "exact producing-job artifact identity required")
        report["artifact"] = {"id": artifact_id, "upload_action_sha256": artifact_digest,
                              "transfer_files_independently_hashed": True}
        transfer = admit_transfer(args.transfer, args.transfer_sha256, producer_identity)
        pair, maps = source_pair(ROOT, args.hepta, identity["runtime_commit"])
        require(pair == transfer["source_pair"], "consumer source pair differs from producer")
        create(args.output / "source-before.json", wire(pair))
        source_manifest = args.output / "consumer-source-manifest.json"
        create(source_manifest, wire({name: row["sha256"] for name, row in maps["hepta"].items()}))
        # This is the original same-source Darwin guardian/capture mechanism.
        # No reconstructed owner receipt or successful earlier terminal is used.
        sys.path.insert(0, str(args.hepta))
        from hepta.clang_capture import run_bounded
        command = [sys.executable, "-I", "-B", str(args.hepta / CONSUMER), "--mode", MODE,
            "--fixtures", str(args.transfer / "subjects/fixtures"),
            "--output", str(args.output / "native"), "--source-root", str(args.hepta),
            "--source-manifest", str(source_manifest), "--source-tree", pair["sources"]["hepta"]["tree"],
            "--retained-subjects", str(args.transfer / "subjects/subjects.json"),
            "--retained-subjects-sha256", transfer["subject_manifest_sha256"],
            "--sdk-path", report["platform"]["sdk_path"]]
        report.update(command=command, capture_implementation_sha256=PINS["hepta"]["hepta/clang_capture.py"],
                      transfer_sha256=args.transfer_sha256)
        capture_consumer(command, args.hepta, args.output, run_bounded, report, save)
        native_raw = ordinary(args.output / "native/summary.json")
        native = document(native_raw)
        validate_native(native)
        require(admit_transfer(args.transfer, args.transfer_sha256, producer_identity) == transfer,
                "original transported inputs changed during native consumption")
        after = source_pair(ROOT, args.hepta, identity["runtime_commit"])[0]
        require(after == pair, "source changed during native consumption")
        create(args.output / "source-after.json", wire(after))
        report.update(status="PASS", native_summary_sha256=digest(native_raw),
                      target=TARGET, objects=11, cases=868, actual_native_ARM_calls=868,
                      artifact_transfer_files=len(transfer["files"]), source_files_stable=True)
        return {key: report[key] for key in ("status", "target", "objects", "cases", "actual_native_ARM_calls")}
    except BaseException as error:
        report.update(status="FAIL", error={"type": type(error).__name__, "message": str(error)})
        raise
    finally:
        save()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect")
    publish_parser = commands.add_parser("publish")
    consumer = commands.add_parser("consume")
    diagnostics = commands.add_parser("diagnose-producer")
    for name in ("source-before", "export-output", "output"):
        diagnostics.add_argument("--" + name, type=Path, required=True)
    for subparser in (inspect, publish_parser, consumer):
        subparser.add_argument("--hepta", type=Path, required=True)
        subparser.add_argument("--output", type=Path, required=True)
    inspect.add_argument("--compare", type=Path)
    for name in ("source-before", "export-output", "cold-report"):
        publish_parser.add_argument("--" + name, type=Path, required=True)
    consumer.add_argument("--transfer", type=Path, required=True)
    consumer.add_argument("--transfer-sha256", required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True, "Python -I -B required")
    os.umask(0o077)
    if args.command == "diagnose-producer":
        result = retain_producer_diagnostics(args.export_output, args.output,
            run_identity(os.environ), document(ordinary(args.source_before)))
        print(json.dumps({"status": result["status"], "retained_files": result["retained_files"],
            "producer_qualification_accepted": False}, sort_keys=True))
        return 0
    args.hepta = args.hepta.resolve(strict=True)
    args.output = args.output.resolve()
    for name in ("source_before", "export_output", "cold_report", "transfer", "compare"):
        if getattr(args, name, None) is not None:
            setattr(args, name, getattr(args, name).resolve(strict=True))
    if args.command == "inspect":
        identity = run_identity(os.environ)
        pair = source_pair(ROOT, args.hepta, identity["runtime_commit"])[0]
        if args.compare:
            require(pair == document(ordinary(args.compare)), "complete source pair changed")
        create(args.output, wire(pair))
        result = {"status": "PASS", "source_pair_sha256": digest(wire(pair))}
    elif args.command == "publish":
        result = publish(args)
    else:
        result = consume(args)
    print(json.dumps(result, sort_keys=True))
    if args.command == "publish" and os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as stream:
            stream.write("transfer_sha256=" + result["transfer_sha256"] + "\n")
            stream.write("producer_run_attempt=" + result["producer_run_attempt"] + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
