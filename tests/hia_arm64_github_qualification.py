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
HEPTA_SOURCE = "78dc7aff54ffa76d677ab5e316795b448fb1d78f"
LEGACY_SOURCE_PROFILE = "legacy-78dc"
CURRENT_SOURCE_PROFILE = "current-source-pair-v1"
SOURCE_PROFILES = (LEGACY_SOURCE_PROFILE, CURRENT_SOURCE_PROFILE)
CURRENT_HEPTA_SOURCE = "95f319c431d125973599443e6b5e6cedfd38ab95"
CURRENT_SOURCE_PAIR = "config/hia-source-pair.json"
CURRENT_SOURCE_PAIR_SHA256 = "439bbe80f43e841ad8069560441e7578f95ed298fcfd623da3ac9683e036d101"
CURRENT_MAC_CONSUMER_SHA256 = "c5339cabb61cc1363aeba131506489d3f7599ce5f0c5d8364846044aab8d12e4"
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
                 "installation.stdout", "installation.stderr", "progress.jsonl")
)
PROGRESS_EVENTS = 128
PROGRESS_BYTES = 64 << 10
PROGRESS_PHASES = {
    "target": frozenset({"target_started", "source_verified", "owners_verified",
        "terminal_inventory_started", "terminal_inventory_complete", "source_rechecked", "target_complete"}),
    "lane": frozenset({"lane_started", "discovery_complete", "lane_complete"}),
    "fixture": frozenset({"fixture_started", "context_created", "source_uploaded",
        "candidate_imported", "core_admitted", "object_emitted", "readback_complete",
        "business_workers_retained", "fixture_complete", "fixture_terminals_confirmed"}),
}
EXPORTER = "tests/hia_arm64_subject_export.py"
CONSUMER = "tools/qualify_hia_macos_arm64_scalar.py"
PINS = {
    "runtime": {
        EXPORTER: "4aaccdc31163f3165a1fb045de2597d1f8401a810bfd07d10a51fbc22ece735b",
        "tests/hia_native_helper_mcp_integration.py": "5f708dbaee73873ea7270a76bfc2e64df11b9af1ab6ca479c83a9b7f8e00941a",
        "tests/hia_ssh_observation_profile.py": "890a3cf89b62c1f121bc00391ebb874f0eaa0695f7f919ce339cba27ed0d2bd9",
        "tests/hia_complete_pipeline_mcp_integration.py": "2c5bbd9e76fabd36fb1066c175829266f07031279c518cda3672ba149ade24ad",
    },
    "hepta": {
        CONSUMER: "daaca1d113d83dbfda7aca57185154c948aac51f4bb75f643ae51dff8b74b3cc",
        "tools/hia_arm64_scalar_subjects.py": "c0ead5c6533389aa500800f06e547def0f2c6ddfc9a6237525bf1c7eb9d4c05d",
        "tools/replay_hia_selfhost_cold.py": "732e93ce69fc997e9d9cb11aed89d015045f0a2f06c1962ea1134cc9359da38b",
        "tools/hia_selfhost_process_owner.py": "1c507ab9a1b67f80aecba5690c4057d6b19100cfd0e83e1681cf4add63b673eb",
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


def selected_source_profile(name):
    """Select reviewed exact sources; neither selection inherits a qualification."""
    require(type(name) is str and name in SOURCE_PROFILES, "explicit reviewed ARM source profile required")
    current = name == CURRENT_SOURCE_PROFILE
    pins = dict(PINS["hepta"])
    if current:
        pins[CONSUMER] = CURRENT_MAC_CONSUMER_SHA256
    return {"name": name, "hepta_source": CURRENT_HEPTA_SOURCE if current else HEPTA_SOURCE,
            "hepta_pins": pins}


def current_pair_manifest(runtime, source_map, catalog_sha256):
    """Join the actual tracked release-pair bytes; do not discover a new HEAD."""
    raw = ordinary(runtime / CURRENT_SOURCE_PAIR, limit=16 << 10)
    require(digest(raw) == CURRENT_SOURCE_PAIR_SHA256, "reviewed tracked source-pair bytes changed")
    row = source_map.get(CURRENT_SOURCE_PAIR, {})
    require(row.get("mode") == "100644" and row.get("size") == len(raw)
            and row.get("sha256") == digest(raw)
            and row.get("git_blob") == sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "source-pair bytes are not the complete actual Git snapshot member")
    value = document(raw)
    require(value.get("schema") == "hepta.runtime.source-pair.v1"
            and value.get("hepta_repository") == "TrillionniumFoundation/Hepta"
            and value.get("hepta_source_sha") == CURRENT_HEPTA_SOURCE
            and value.get("catalog_sha256") == catalog_sha256
            and value.get("production_activated") is False,
            "current ARM profile differs from the tracked source pair")
    return {"path": CURRENT_SOURCE_PAIR, "bytes": len(raw), "sha256": digest(raw),
            "git_blob": row["git_blob"], "hepta_source_sha": value["hepta_source_sha"]}


def source_pair(runtime, hepta, expected_runtime, *, source_profile=LEGACY_SOURCE_PROFILE):
    selection = selected_source_profile(source_profile)
    result = {"schema": "hepta.runtime.arm64-github-source-pair.v1", "sources": {}}
    maps = {}
    for name, root, expected in (("runtime", runtime, expected_runtime), ("hepta", hepta, selection["hepta_source"])):
        result["sources"][name], maps[name] = source_snapshot(root, expected, runtime=name == "runtime")
        pins = PINS["runtime"] if name == "runtime" else selection["hepta_pins"]
        require(all(maps[name].get(path, {}).get("sha256") == pin for path, pin in pins.items()),
                "original producer/consumer contract source changed: " + name)
    left = ordinary(runtime / "src/mcp/hia_tool_catalog.json")
    require(left == ordinary(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"), "catalog pair differs")
    result["catalog_sha256"] = digest(left)
    if source_profile == CURRENT_SOURCE_PROFILE:
        result["qualification_source_profile"] = source_profile
        result["tracked_source_pair"] = current_pair_manifest(runtime, maps["runtime"], result["catalog_sha256"])
    return result, maps


def run_identity(environment, *, source_profile=LEGACY_SOURCE_PROFILE):
    selection = selected_source_profile(source_profile)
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
    result["hepta_commit"] = selection["hepta_source"]
    if source_profile == CURRENT_SOURCE_PROFILE:
        result["qualification_source_profile"] = source_profile
    return result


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
        "maximum_files": len(DIAGNOSTIC_FILES), "files": {}, "producer_progress": {},
        "producer_qualification_accepted": False, "subjects_published_by_diagnostics": False,
        "target_execution_qualified": False, "processes_started_or_signalled": False,
        "private_state_or_request_environments_read": False,
        "original_qualification_or_cleanup_limits_changed": False,
    }
    for name in DIAGNOSTIC_FILES:
        try:
            raw = ordinary(export_output / name, limit=DIAGNOSTIC_FILE_BYTES, empty=True)
        except FileNotFoundError:
            report["files"][name] = {"state": "missing"}
        except (OSError, RuntimeError) as error:
            report["files"][name] = {"state": "unavailable", "error_type": type(error).__name__}
        else:
            create(output / name, raw)
            report["files"][name] = {"state": "retained", "bytes": len(raw), "sha256": digest(raw)}
            if name.endswith("/progress.jsonl"):
                label = name.split("/")[1]
                target = TARGETS[("macos", "android").index(label)]
                report["producer_progress"][label] = dict(summarize_producer_progress(raw, target), source=name)
    for label in ("macos", "android"):
        name = "targets/" + label + "/progress.jsonl"
        if label not in report["producer_progress"]:
            report["producer_progress"][label] = dict(report["files"][name], source=name,
                                                       producer_qualification_accepted=False)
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


def publish(args):
    profile = getattr(args, "source_profile", LEGACY_SOURCE_PROFILE)
    identity = run_identity(os.environ, source_profile=profile)
    require(sys.platform == "linux" and platform.machine() == "x86_64", "actual Linux x86-64 producer required")
    pair, maps = source_pair(ROOT, args.hepta, identity["runtime_commit"], source_profile=profile)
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
    # Read only the qualified portable root. Private SSH/controller directories
    # and supervisor environment requests never enter the uploaded artifact.
    args.output.mkdir(mode=0o700)
    for name in sorted(inventory(subjects)):
        create(args.output / "subjects" / name, ordinary(subjects / name))
    for name, raw in (("producer-report.json", export_raw), ("cold-report.json", cold_raw),
                      ("source-before.json", ordinary(args.source_before)), ("source-after.json", wire(pair))):
        create(args.output / name, raw)
    record = {"schema": "hepta.runtime.arm64-github-transfer.v1", "run": identity,
        "source_pair": pair, "subject_manifest_sha256": manifest_sha,
        "producer_report_sha256": digest(export_raw), "cold_report_sha256": digest(cold_raw),
        "runtime_binary_sha256": report["runtime_binary_sha256"], "files": file_map(args.output),
        "scope": dict(SCOPE, target_native_calls=0, target_execution_qualified=False)}
    transfer_raw = wire(record)
    create(args.output / "transfer.json", transfer_raw)
    require(source_pair(ROOT, args.hepta, identity["runtime_commit"], source_profile=profile)[0] == pair,
            "source changed during artifact publication")
    return {"status": "PASS", "transfer_sha256": digest(transfer_raw), "objects": 22, "cases_per_target": 868}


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
    validate_export(document(report_raw), transfer["source_pair"], transfer["subject_manifest_sha256"])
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
    profile = getattr(args, "source_profile", LEGACY_SOURCE_PROFILE)
    selection = selected_source_profile(profile)
    identity = run_identity(os.environ, source_profile=profile)
    args.output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.arm64-github-native-terminal.v1", "status": "STARTED",
              "run": identity, "scope": dict(SCOPE), "external_timeout_seconds": WHOLE_SECONDS}

    def save():
        temporary = args.output / "terminal.json.tmp"
        temporary.write_bytes(wire(report))
        os.replace(temporary, args.output / "terminal.json")

    try:
        save()
        report["platform"] = observe_platform()
        artifact_id = os.environ.get("PRODUCER_ARTIFACT_ID", "")
        artifact_digest = os.environ.get("PRODUCER_ARTIFACT_DIGEST", "")
        require(re.fullmatch("[1-9][0-9]*", artifact_id) is not None
                and re.fullmatch("[0-9a-f]{64}", artifact_digest) is not None,
                "exact producing-job artifact identity required")
        report["artifact"] = {"id": artifact_id, "upload_action_sha256": artifact_digest,
                              "transfer_files_independently_hashed": True}
        transfer = admit_transfer(args.transfer, args.transfer_sha256, identity)
        pair, maps = source_pair(ROOT, args.hepta, identity["runtime_commit"], source_profile=profile)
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
        report.update(command=command, capture_implementation_sha256=selection["hepta_pins"]["hepta/clang_capture.py"],
                      transfer_sha256=args.transfer_sha256)
        capture_consumer(command, args.hepta, args.output, run_bounded, report, save)
        native_raw = ordinary(args.output / "native/summary.json")
        native = document(native_raw)
        validate_native(native)
        require(admit_transfer(args.transfer, args.transfer_sha256, identity) == transfer,
                "original transported inputs changed during native consumption")
        after = source_pair(ROOT, args.hepta, identity["runtime_commit"], source_profile=profile)[0]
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
    for subparser in (inspect, publish_parser, consumer, diagnostics):
        subparser.add_argument("--source-profile", choices=SOURCE_PROFILES, default=LEGACY_SOURCE_PROFILE)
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
            run_identity(os.environ, source_profile=args.source_profile), document(ordinary(args.source_before)))
        print(json.dumps({"status": result["status"], "retained_files": result["retained_files"],
            "producer_qualification_accepted": False}, sort_keys=True))
        return 0
    args.hepta = args.hepta.resolve(strict=True)
    args.output = args.output.resolve()
    for name in ("source_before", "export_output", "cold_report", "transfer", "compare"):
        if getattr(args, name, None) is not None:
            setattr(args, name, getattr(args, name).resolve(strict=True))
    if args.command == "inspect":
        identity = run_identity(os.environ, source_profile=args.source_profile)
        pair = source_pair(ROOT, args.hepta, identity["runtime_commit"], source_profile=args.source_profile)[0]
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
