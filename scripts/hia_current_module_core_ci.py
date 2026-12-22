#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Select actual CI inputs and retain outcomes; never compile or qualify by itself.

The workflow runs each original owner with its unchanged limits. These small
adapters only read its completed files, derive current artifact pins, and refuse
to summarize missing or failed stages as qualification.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

PROFILES = {
    "module": "module-built-classic-v9-object-development-v1",
    "core": "module-built-classic-v9-native-core-object-development-v1",
}
COMMON_STAGES = ("runtime_checkout", "pair", "hepta_checkout", "python", "identities", "dependencies",
                 "catalog", "contracts", "ci_controls", "source_controls", "rust", "build", "cold",
                 "module_build", "module_pin", "bridge", "admission", "module_worker")
PROFILE_STAGES = {
    "module": ("module_objects", "module_mcp"),
    "core": ("core_build", "core_pin", "core_controls", "core_worker", "core_objects", "core_mcp"),
}
STAGES = COMMON_STAGES + PROFILE_STAGES["core"] + PROFILE_STAGES["module"]
BUILD_STATUSES = {
    "module": ("CURRENT_V9_MODULE_WORKER_INSTALLATION_PASS",
               "hia.current-v9-module-compiler-linux-x86_64.v1"),
    "core": ("CURRENT_V9_NATIVE_CORE_COMPOSITION_PUBLISHED",
             "hia.current-v9-module-native-core-compiler-linux-x86_64.v1"),
}
WORKER_REPORTS = {
    "module": ("hepta.audit.current-v9-module-installed-worker-local.v1",
               "ACTUAL_INSTALLED_CURRENT_V9_MODULE_WORKER_TOOL_PATH_PASS"),
    "core": ("hepta.audit.current-v9-module-native-core-installed-worker-local.v1",
             "ACTUAL_INSTALLED_CURRENT_V9_MODULE_NATIVE_CORE_WORKER_TOOL_PATH_PASS"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def snapshot(path, limit=8 << 20):
    path = Path(path)
    require(not path.is_symlink(), "artifact must be an ordinary file")
    before = path.stat()
    require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= limit,
            "artifact must be a nonempty bounded ordinary file")
    raw = path.read_bytes()
    after = path.stat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(before, key) == getattr(after, key) for key in fields)
            and len(raw) == before.st_size, "artifact changed while selecting its bytes")
    return raw, {"path": str(path.absolute()), "sha256": sha256(raw).hexdigest(), "bytes": len(raw)}


def record(path, limit=8 << 20):
    raw, observation = snapshot(path, limit)
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate JSON field")
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=pairs)
    require(type(value) is dict, "JSON record must be an object")
    return value, observation


def select_source(path):
    pair, observation = record(path)
    pin = pair.get("hepta_source_sha")
    require(type(pin) is str and re.fullmatch(r"[0-9a-f]{40}", pin) is not None,
            "source pair requires one complete exact Hepta commit")
    return {"schema": "hepta.runtime.current-module-core-source-selection.v1",
            "pair": observation, "hepta_source_sha": pin, "qualification_inherited": False}


def select_manifest(kind, path, build_report):
    manifest, observation = record(path)
    build, report_observation = record(build_report, 64 << 20)
    status, profile = BUILD_STATUSES[kind]
    require(build.get("status") == status and build.get("source_unchanged") is True
            and manifest.get("profile") == profile and manifest.get("qualification") == "development",
            "manifest must come from the completed matching current build")
    if kind == "core":
        require(build.get("result", {}).get("manifest_sha256") == observation["sha256"],
                "composition build does not bind these exact manifest bytes")
    else:
        # The module builder publishes the complete original report as a pinned
        # installation member; unlike the composition report it has no result.
        bound_report = manifest.get("files", {}).get("build-observations.json", {})
        require(bound_report.get("sha256") == report_observation["sha256"]
                and bound_report.get("bytes") == report_observation["bytes"],
                "module manifest does not bind the original completed build report")
    return {"schema": "hepta.runtime.current-module-core-manifest-selection.v1", "kind": kind,
            "manifest": observation, "build_report": report_observation,
            "selection_only": True, "mcp_qualification_inherited": False}


def select_objects(kind, manifest_path, worker_root):
    manifest_value, manifest = record(manifest_path, 1 << 20)
    require(manifest_value.get("profile") == BUILD_STATUSES[kind][1]
            and manifest_value.get("qualification") == "development",
            "object selection requires the matching development installation")
    root = Path(worker_root)
    # Complete reports contain many independently bounded tool observations.
    # This read limit does not change any original input or process budget.
    worker, worker_observation = record(root / "report.json", 64 << 20)
    schema, status = WORKER_REPORTS[kind]
    require(worker.get("schema") == schema and worker.get("status") == status
            and worker.get("manifest_sha256") == manifest["sha256"]
            and worker.get("checks") and all(value is True for value in worker["checks"].values())
            and worker.get("scope", {}).get("object_only") is True
            and worker["scope"].get("generated_object_invocations") == 0
            and worker["scope"].get("rust_mcp_exercised") is False,
            "object selection needs the completed matching local worker gate")
    objects = {}
    for name, filename, receipt in (("word", "candidate.o", "build-receipt.json"),
                                   ("complete", "complete-compiler.o", "complete-compiler-build.json")):
        _, observation = snapshot(root / filename, 1 << 20)
        build, build_observation = record(root / receipt)
        produced = build["native_build"]["producer_receipt"]
        installation = "native_core_installation" if kind == "core" else "module_installation"
        require(build.get("output_kind") == "object"
                and build.get("native_artifact", {}).get("sha256") == observation["sha256"]
                and produced.get("artifact_sha256") == observation["sha256"]
                and produced.get("artifact_bytes") == observation["bytes"]
                and produced.get(installation, {}).get("manifest_sha256") == manifest["sha256"],
                "actual object bytes differ from their original producer receipt")
        objects[name] = {**observation, "build_receipt": build_observation}
    return {"schema": "hepta.runtime.current-module-core-object-selection.v2", "kind": kind,
            "selected_profile": PROFILES[kind],
            "manifest": manifest, "worker_report": worker_observation, "objects": objects,
            "object_only": True, "generated_object_invocations": 0,
            "object_pins_are_not_mcp_qualification": True}


def mcp_outcome(kind, path, outcomes, runtime_sha, hepta_sha):
    required = {name: outcomes[name] for name in COMMON_STAGES + PROFILE_STAGES[kind]}
    observation, error, mcp_passed = None, None, False
    try:
        mcp, observation = record(path, 64 << 20)
        scope = mcp.get("scope", {})
        mcp_passed = (mcp.get("schema") == "hepta.runtime.current-v9-module-mcp.v1"
            and mcp.get("status") == "PASS" and bool(mcp.get("checks"))
            and all(value is True for value in mcp["checks"].values())
            and mcp.get("cleanup_errors") == [] and scope.get("selected_profile") == PROFILES[kind]
            and scope.get("object_only") is True and scope.get("generated_object_invocations") == 0
            and scope.get("production_deployed") is False
            and mcp.get("sources", {}).get("runtime", {}).get("commit") == runtime_sha
            and mcp.get("sources", {}).get("hepta", {}).get("commit") == hepta_sha)
    except Exception as exc:
        error = {"type": type(exc).__name__, "message": str(exc)}
    passed = (all(value == "success" for value in required.values()) and mcp_passed
        and all(type(pin) is str and re.fullmatch(r"[0-9a-f]{40}", pin)
                for pin in (runtime_sha, hepta_sha)))
    return {"status": "PASS" if passed else "HOLD", "required_stage_outcomes": required,
            "selected_profile": PROFILES[kind], "mcp_report": observation,
            "mcp_report_read_error": error, "mcp_report_passed": mcp_passed,
            "runtime_mcp_qualified": bool(passed)}


def stage_outcomes(steps, module_mcp_path, core_mcp_path, runtime_sha, hepta_sha):
    outcomes = {name: steps.get(name, {}).get("outcome", "missing") for name in STAGES}
    profiles = {kind: mcp_outcome(kind, path, outcomes, runtime_sha, hepta_sha)
                for kind, path in (("module", module_mcp_path), ("core", core_mcp_path))}
    passed = all(row["runtime_mcp_qualified"] for row in profiles.values())
    return {"schema": "hepta.runtime.current-module-core-ci-stages.v2",
        "status": "PASS" if passed else "HOLD", "required_stage_outcomes": outcomes,
        "runtime_source": runtime_sha, "hepta_source": hepta_sha, "profile_outcomes": profiles,
        "object_only": True, "generated_object_invocations": 0,
        "runtime_mcp_qualified": bool(passed), "production_deployed": False,
        "whole_language_soundness_proved": False, "historical_qualification_inherited": False,
        "job_timeout_minutes": 60, "cold_wall_seconds": 180, "cold_cleanup_seconds": 3}


def write_result(path, value, outputs):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            for key, value in outputs.items():
                stream.write(f"{key}={value}\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    source = sub.add_parser("source")
    source.add_argument("--pair", type=Path, required=True)
    manifest = sub.add_parser("manifest")
    manifest.add_argument("--kind", choices=tuple(BUILD_STATUSES), required=True)
    manifest.add_argument("--path", type=Path, required=True)
    manifest.add_argument("--build-report", type=Path, required=True)
    objects = sub.add_parser("objects")
    objects.add_argument("--kind", choices=tuple(PROFILES), required=True)
    objects.add_argument("--manifest", type=Path, required=True)
    objects.add_argument("--worker-root", type=Path, required=True)
    outcomes = sub.add_parser("outcomes")
    outcomes.add_argument("--module-mcp-report", type=Path, required=True)
    outcomes.add_argument("--core-mcp-report", type=Path, required=True)
    outcomes.add_argument("--runtime-sha", required=True)
    outcomes.add_argument("--hepta-sha", required=True)
    for command in (source, manifest, objects, outcomes):
        command.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.command == "source":
        value = select_source(args.pair)
        outputs = {"hepta_source_sha": value["hepta_source_sha"]}
    elif args.command == "manifest":
        value = select_manifest(args.kind, args.path, args.build_report)
        outputs = {"manifest_sha256": value["manifest"]["sha256"]}
    elif args.command == "objects":
        value = select_objects(args.kind, args.manifest, args.worker_root)
        outputs = {f"{name}_object_{field}": row[field]
                   for name, row in value["objects"].items() for field in ("sha256", "bytes")}
    else:
        steps_error = None
        try:
            steps = json.loads(os.environ["HIA_CI_STEPS_JSON"])
            require(type(steps) is dict, "stage outcomes must be an object")
        except (KeyError, ValueError) as exc:
            steps, steps_error = {}, {"type": type(exc).__name__, "message": str(exc)}
        value = stage_outcomes(steps, args.module_mcp_report, args.core_mcp_report,
                               args.runtime_sha, args.hepta_sha)
        value["stage_input_error"] = steps_error
        outputs = {}
    write_result(args.output, value, outputs)
    print(json.dumps(value, sort_keys=True))
    return 1 if value.get("status") == "HOLD" else 0


if __name__ == "__main__":
    raise SystemExit(main())
