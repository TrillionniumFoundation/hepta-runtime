#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run current-source installation and lifecycle consumers on one owned SSH endpoint.

The two original consumers keep their source checks, inputs and deadlines. This
owner keeps their common endpoint alive until both have reconciled their jobs;
the older add-only source/distribution qualification remains independent.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import traceback


CONTRACT = ".github/hia-current-native-source.json"
CATALOG = "src/mcp/hia_tool_catalog.json"
# Existing Agent/loaded observers use these names; they select this same
# current-source contract rather than a second independently mutable tuple.
PIN_PATH = CONTRACT
HIA_TOOLS = frozenset(("hia_describe", "hia_artifact", "hia_read", "hia_context",
    "hia_inspect", "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate",
    "hia_adopt", "hia_rollback"))
LIFECYCLE_CHECKS = (
    "same_source_parent_package_compiler_cold_and_installation_read_back",
    "rpc_cancellation_preserves_published_job_then_exact_artifact_completion",
    "installed_native_cancel_requires_original_terminal_and_witness",
    "crash_restart_reuses_original_live_job_and_completed_response",
    "final_original_jobs_sources_and_installed_bytes_read_back",
)


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def strict_json(raw):
    def members(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON member: " + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError("nonfinite JSON value: " + value)
    def finite_float(value):
        number = float(value)
        require(math.isfinite(number), "nonfinite JSON value: " + value)
        return number
    return json.loads(raw, object_pairs_hook=members, parse_constant=constant,
                      parse_float=finite_float)


def exact_hex(value, length):
    return (type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None
            and value != "0" * length)


def contract(raw):
    value = strict_json(raw)
    require(type(value) is dict and set(value) == {"schema", "target", "hepta_source"}
            and value["schema"] == "hepta.runtime.current-native-source.v1"
            and value["target"] == "linux-x86_64", "invalid current native source contract")
    source = value["hepta_source"]
    require(type(source) is dict and set(source) == {"commit", "tree", "catalog_sha256"}
            and exact_hex(source["commit"], 40) and exact_hex(source["tree"], 40)
            and exact_hex(source["catalog_sha256"], 64), "complete reviewed source identities required")
    return value


def git(root, *arguments):
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *arguments],
                                   stderr=subprocess.PIPE, timeout=30)


def tracked_bytes(root, commit, path):
    candidate = root / path
    require(not candidate.is_symlink() and candidate.is_file(), "linked or missing source: " + path)
    raw = candidate.read_bytes()
    require(raw == git(root, "show", commit + ":" + path), "source differs from selected commit: " + path)
    return raw


def source_identity(root, expected):
    require(exact_hex(expected, 40), "complete Runtime commit required")
    require(git(root, "rev-parse", "HEAD").decode().strip() == expected, "selected Runtime commit differs")
    require(not git(root, "status", "--porcelain", "--untracked-files=no").strip(), "tracked source changed")
    return {"commit": expected, "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip()}


def select_source(runtime, expected):
    identity = source_identity(runtime, expected)
    raw = tracked_bytes(runtime, expected, CONTRACT)
    selected = contract(raw)
    catalog = tracked_bytes(runtime, expected, CATALOG)
    require(digest(catalog) == selected["hepta_source"]["catalog_sha256"],
            "current native source and Runtime catalog bytes differ")
    return {"schema": "hepta.runtime.current-native-source-admission.v1", "status": "ADMITTED",
            "runtime_source": identity, "hepta_source": selected["hepta_source"],
            "contract": pin(raw), "catalog": pin(catalog), "qualification_executed": False}


def load_observer(runtime, expected, name):
    raw = tracked_bytes(runtime, expected, "tests/" + name)
    specification = importlib.util.spec_from_file_location(name.removesuffix(".py"), runtime / "tests" / name)
    module = importlib.util.module_from_spec(specification)
    # Execute the compared bytes directly; -B alone does not disable reading
    # a pre-existing timestamp-valid bytecode cache beside the selected source.
    exec(compile(raw, str(runtime / "tests" / name), "exec", dont_inherit=True), module.__dict__)
    return module


def validate_lifecycle(parent, child, raw_parent, parent_path):
    require(type(child) is dict and child.get("schema") == "hepta.runtime.current-native-published-job-lifecycle.v1"
            and child.get("status") == "PASS" and child.get("cleanup_errors") == [],
            "complete installed lifecycle did not pass")
    require(child.get("sources") == parent["sources"]
            and child.get("parent") == {"path": str(parent_path), **pin(raw_parent)}
            and child.get("installed_binding") == parent["installed_binding"]
            and child.get("distribution") == parent["distribution_inputs"][0],
            "lifecycle changed its parent, source, package or installed role identities")
    checks = child.get("checks", {})
    require(all(checks.get(name) is True for name in LIFECYCLE_CHECKS)
            and checks.get("original_full_launch_producer_with_installed_images") == {
                "pairs": 114, "rows": 228,
                "oracle_sha256": "6f0836c7877dca4b0b9466375c52674b15524b226ee2fef8cfed1ce9241f2626"}
            and checks.get("original_full_cancel_producer_with_installed_images") == {
                "cases": 79, "invalid_native_frames": 8},
            "lifecycle omitted an original installation or job control")
    require(all(child.get("claims", {}).get(name) is True for name in (
                "actual_public_rpc_cancellation_after_publication",
                "actual_installed_native_durable_cancellation", "actual_public_same_key_crash_recovery"))
            and child.get("claims", {}).get("production_activated") is False
            and child.get("claims", {}).get("whole_worker_qualified") is False,
            "lifecycle report changed its public execution scope")


def validate_listing(listing, catalog_raw):
    """Bind actual discovery schemas to the same frozen installed catalog."""
    catalog = strict_json(catalog_raw)
    require(type(catalog) is dict
            and catalog.get("schema") == "hepta.hia.agent-native-tool-catalog.v1"
            and type(catalog.get("tools")) is list and len(catalog["tools"]) == 11,
            "complete current source tool catalog required")
    declared = catalog["tools"]
    require(all(type(row) is dict and type(row.get("name")) is str for row in declared),
            "source catalog omitted named tool rows")
    expected_names = {row["name"] for row in declared}
    require(len(expected_names) == 11, "source catalog repeated a tool name")
    require(type(listing) is list
            and all(type(row) is dict and type(row.get("name")) is str for row in listing),
            "actual MCP listing omitted complete named tool rows")
    names = [row["name"] for row in listing]
    require(len(names) == len(set(names))
            and {name for name in names if name.startswith("hia_")} == expected_names,
            "actual MCP listing changed or repeated the complete HIA tool domain")
    expected = [{"title": row["name"].replace("_", " ").upper(), **row} for row in declared]
    actual = [row for row in listing if row["name"] in expected_names]
    def canonical(value):
        return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                          separators=(",", ":")).encode("utf-8")
    raw_actual = canonical(actual)
    require(raw_actual == canonical(expected),
            "actual MCP listing changed a frozen schema, annotation, description, title or order")
    return {"source_catalog": pin(catalog_raw), "canonical_published_hia_rows": pin(raw_actual),
            "tool_count": 11, "all_published_names_unique": True}


def candidate(document):
    """Admit the sole current-source contract for the original Agent readers."""
    raw = json.dumps(document, ensure_ascii=False, sort_keys=True,
                     separators=(",", ":"), allow_nan=False).encode("utf-8")
    return contract(raw)["hepta_source"]


def catalogs(selected, native_raw, runtime_raw, deploy_raw):
    """Retain the R4 complete native/Runtime/deployment catalog comparison."""
    require(native_raw == runtime_raw and pin(native_raw)["sha256"] == selected["catalog_sha256"],
            "current Runtime and Hepta catalog bytes must match the frozen digest")
    catalog, deploy = strict_json(native_raw), strict_json(deploy_raw)
    tools = catalog.get("tools")
    require(catalog.get("schema") == "hepta.hia.agent-native-tool-catalog.v1"
            and type(tools) is list and len(tools) == 11
            and {row.get("name") for row in tools if type(row) is dict} == HIA_TOOLS,
            "current catalog must contain exactly the eleven HIA tools")
    deployed = deploy.get("tools")
    require(type(deployed) is list and len(deployed) == 11
            and all(type(row) is dict and row.get("name") in HIA_TOOLS
                    and row.get("title") == row["name"].replace("_", " ").upper() for row in deployed)
            and len({row["name"] for row in deployed}) == 11,
            "deployment catalog must contain each named tool and its fixed title once")
    native_by_name = {row["name"]: row for row in tools}
    deployed_by_name = {row["name"]: {key: value for key, value in row.items() if key != "title"}
                        for row in deployed}
    require(deploy.get("schema") == "hepta-native-tool-contract-v1"
            and type(deploy.get("tool_count")) is int and deploy["tool_count"] == 11
            and deploy.get("catalog_sha256") == selected["catalog_sha256"]
            and json.dumps(deployed_by_name, sort_keys=True, allow_nan=False)
                == json.dumps(native_by_name, sort_keys=True, allow_nan=False),
            "deployment contract differs from the complete catalog")
    return {"native": pin(native_raw), "runtime": pin(runtime_raw), "deployment": pin(deploy_raw),
            "tools": sorted(HIA_TOOLS)}


def acceptance_parent(parent, sources, catalog_sha256):
    require(parent.get("schema") == "hepta.runtime.current-native-installed-consumer.v1"
            and parent.get("status") == "PASS" and parent.get("cleanup_errors") == []
            and "error" not in parent,
            "installed acceptance did not pass with confirmed cleanup")
    require(parent.get("sources") == sources
            and parent.get("legacy_runtime_catalog_identical") is True
            and parent.get("native_catalog_sha256") == catalog_sha256
            and parent.get("legacy_runtime_catalog_sha256") == catalog_sha256,
            "installed acceptance changed the common source or catalog")


def run_profiles(runtime, source, output, expected_runtime, expected_hepta, environment,
                 target, consumer, lifecycle, record, catalog_raw):
    parent_path = output / "acceptance/report.json"
    child_path = output / "lifecycle/report.json"
    shared = ["--runtime-source", runtime, "--hepta", source,
              "--expected-runtime-source", expected_runtime, "--expected-hepta-source", expected_hepta]
    command = [sys.executable, "-I", "-B", runtime / "tests/hia_current_native_acceptance.py",
               *shared, "--output", parent_path.parent, "--ssh-target", target]
    try:
        consumer.capture_owned(command, output, "acceptance", cwd=runtime, env=environment, timeout=None)
    finally:
        record()
    raw_parent = parent_path.read_bytes()
    parent = lifecycle.validate_parent(strict_json(raw_parent), expected_runtime, expected_hepta)
    published_catalog = validate_listing(parent.get("tools_list"), catalog_raw)
    require(parent.get("native_catalog_sha256") == digest(catalog_raw)
            and parent.get("legacy_runtime_catalog_sha256") == digest(catalog_raw)
            and parent.get("legacy_runtime_catalog_identical") is True,
            "actual installed and Runtime catalog identities differ")
    command = [sys.executable, "-I", "-B", runtime / "tests/hia_current_native_lifecycle.py",
               *shared, "--parent-report", parent_path, "--parent-report-sha256", digest(raw_parent),
               "--output", child_path.parent]
    try:
        consumer.capture_owned(command, output, "lifecycle", cwd=runtime, env=environment, timeout=None)
    finally:
        record()
    require(parent_path.read_bytes() == raw_parent, "acceptance receipt changed during lifecycle execution")
    raw_child = child_path.read_bytes()
    validate_lifecycle(parent, strict_json(raw_child), raw_parent, parent_path)
    return {"acceptance": {"path": str(parent_path), **pin(raw_parent)},
            "lifecycle": {"path": str(child_path), **pin(raw_child)},
            "installed_binding": parent["installed_binding"],
            "distribution": parent["distribution_inputs"][0]}


def campaign(args):
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "campaign requires Python -I -B with assertions enabled")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "campaign requires a non-root Linux x86-64 operator")
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "disposable SSH campaign requires the selected GitHub-hosted runner")
    runtime, source, output = (value.absolute() for value in (args.runtime_source, args.hepta, args.output))
    require(runtime.resolve(strict=True) == runtime and source.resolve(strict=True) == source,
            "source paths must be canonical")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(runtime)
            and not output.is_relative_to(source), "campaign requires a fresh independent output")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    began = time.monotonic_ns()
    report = {"schema": "hepta.runtime.current-native-campaign.v1", "status": "HOLD", "commands": {},
              "cleanup_errors": [], "historical_add_only_profile_qualified": False,
              "production_activated": False, "whole_worker_qualified": False}
    ssh = None

    def save():
        report["elapsed_ns"] = time.monotonic_ns() - began
        for name in ("acceptance", "lifecycle"):
            path = output / (name + ".command.json")
            if path.exists():
                report["commands"][name] = strict_json(path.read_bytes())
        (output / "campaign.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    try:
        save()
        admission = select_source(runtime, args.expected_runtime_source)
        expected_hepta = admission["hepta_source"]["commit"]
        require(Path(__file__).absolute() == runtime / "tests/hia_current_native_campaign.py",
                "campaign observer is not from the selected Runtime")
        tracked_bytes(runtime, args.expected_runtime_source, "tests/hia_current_native_campaign.py")
        common = load_observer(runtime, args.expected_runtime_source, "hia_native_helper_mcp_integration.py")
        consumer = load_observer(runtime, args.expected_runtime_source, "hia_current_native_acceptance.py")
        lifecycle = load_observer(runtime, args.expected_runtime_source, "hia_current_native_lifecycle.py")
        observed = common.source_identity(source, expected_hepta)
        require(observed["tree"] == admission["hepta_source"]["tree"], "reviewed Hepta tree differs")
        catalog = tracked_bytes(source, expected_hepta, "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
        require(pin(catalog) == admission["catalog"], "complete shared catalog differs")
        require(len(strict_json(catalog)["tools"]) == 11, "the complete eleven-tool catalog is required")
        report["source_admission"] = admission
        report["sources"] = {"runtime": admission["runtime_source"], "hepta": observed}
        environment = {key: value for key, value in common.clean_environment().items()
                       if not key.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        ssh_output = output / "ssh"
        ssh_output.mkdir(mode=0o700)
        private = ssh_output / "private"
        private.mkdir(mode=0o700)
        ssh = common.DisposableSSH(private, ssh_output, environment)
        ssh.start()
        report["ssh_target"] = ssh.target
        report["result"] = run_profiles(runtime, source, output, args.expected_runtime_source,
            expected_hepta, ssh.env, ssh.target, consumer, lifecycle, save, catalog)
        require(common.source_identity(runtime, args.expected_runtime_source) == admission["runtime_source"]
                and common.source_identity(source, expected_hepta) == observed
                and select_source(runtime, args.expected_runtime_source) == admission,
                "source identity changed across the complete installed campaign")
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        if ssh is not None:
            try:
                report["cleanup_errors"].extend(ssh.close())
            except BaseException as exc:
                report["cleanup_errors"].append(str(exc))
        if report["cleanup_errors"]:
            report["status"] = "HOLD"
        save()
    print(json.dumps({"status": report["status"], "report": str(output / "campaign.json")}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    select = commands.add_parser("select")
    run = commands.add_parser("run")
    for command in (select, run):
        command.add_argument("--runtime-source", type=Path, required=True)
        command.add_argument("--expected-runtime-source", required=True)
        command.add_argument("--output", type=Path, required=True)
    select.add_argument("--github-env", type=Path, required=True)
    run.add_argument("--hepta", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.operation == "run":
        return campaign(args)
    try:
        admission = select_source(args.runtime_source.resolve(strict=True), args.expected_runtime_source)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        admission = {"schema": "hepta.runtime.current-native-source-admission.v1", "status": "HOLD",
                     "error": {"type": type(exc).__name__, "message": str(exc)},
                     "qualification_executed": False}
    with args.output.open("x", encoding="utf-8") as stream:
        stream.write(json.dumps(admission, sort_keys=True, indent=2) + "\n")
    if admission["status"] != "ADMITTED":
        return 1
    with args.github_env.open("a", encoding="utf-8") as stream:
        stream.write("HEPTA_CURRENT_SOURCE_SHA=" + admission["hepta_source"]["commit"] + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
