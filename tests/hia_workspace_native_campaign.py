#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Run original installed acceptance/lifecycle before the workspace composition.

All three consumers share one owned SSH endpoint and the original distribution.
A complete unsupported proof path exits 2 and remains HOLD, never PASS.
"""
from __future__ import annotations

import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback


RECIPE = "examples/hia_bootstrap/release_member_sources.tsv"
ROLE = ["hia-workspace-json", "core_workspace_json_packer.hepta",
        "hia-workspace-json.hepta=core_workspace_json.hepta"]
MEMBER_ROLES = ("hia-workspace-compile", "hia-source-capture", "hia-worker-port",
                "hia-release-owner", "hia-worker-install-owner")
SOURCES = ("examples/hia_bootstrap/core_workspace_json.hepta",
           "examples/hia_bootstrap/core_workspace_json_packer.hepta",
           "examples/hia_bootstrap/source_filter_member.hepta")
PATH_CHECKS = (
    "same_package_compiler_cold_complete_inventory_and_nineteen_roles",
    "native_workspace_linking_bodies_names_privacy_and_duplicate_refusals",
    "actual_native_Core_direct_emission_retained_objects_loaded_bytes_and_u8_ABI",
    "all_eleven_real_tools_with_scope_preserved",
    "restart_old_workspace_and_rollback_requests_without_new_jobs",
    "final_complete_source_package_and_installed_bytes_unchanged",
)


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def load_coordinator(runtime, expected):
    name = "tests/hia_current_native_campaign.py"
    path = runtime / name
    require(path.is_file() and not path.is_symlink(), "original source coordinator is missing or linked")
    raw = path.read_bytes()
    exact = subprocess.check_output(["git", "--no-replace-objects", "-C", str(runtime),
                                     "show", expected + ":" + name], stderr=subprocess.PIPE, timeout=30)
    require(raw == exact, "original coordinator differs from the selected source")
    specification = importlib.util.spec_from_file_location("workspace_parent_coordinator", path)
    result = importlib.util.module_from_spec(specification)
    exec(compile(raw, str(path), "exec", dont_inherit=True), result.__dict__)
    return result


def recipe_admission(raw):
    rows = raw.decode("utf-8", errors="strict").splitlines()
    require(rows and rows[0].startswith("members\t"), "native release recipe omitted its count")
    header = rows[0].split("\t")
    require(len(header) == 2 and header[1].isdigit(), "invalid native release recipe header")
    declared = int(header[1])
    require(1 <= declared <= 256 and len(rows) == declared + 1,
            "native release recipe count or original bound differs")
    members = [row.split("\t") for row in rows[1:]]
    names = [row[0] for row in members]
    require(len(names) == len(set(names)), "native release recipe repeats a role")
    selected = [row for row in members if row[0] == ROLE[0]]
    require(selected == [ROLE],
            "same-package workspace bridge is absent or has another source/policy recipe")
    # This table lists generated release members. Source-bootstrap and installed
    # MCP entrypoints are bound by the unchanged original acceptance/lifecycle;
    # their names are not members of this table.
    require(all(name in names for name in MEMBER_ROLES),
            "original workspace/source/release/worker member roles are missing")
    return {"members_excluding_header": declared, "lines_including_header": len(rows),
            "workspace_recipe": selected[0], "recipe": pin(raw), "qualification_executed": False}


def validate_composition(parent, child, parent_raw, parent_path):
    require(type(child) is dict
            and child.get("schema") == "hepta.runtime.current-native-workspace-composition.v1"
            and child.get("status") in {"PASS", "HOLD"}
            and child.get("path_controls_complete") is True
            and child.get("cleanup_errors") == [] and "error" not in child,
            "workspace composition did not complete its original path and cleanup")
    require(child.get("sources") == parent["sources"]
            and child.get("parent") == {"path": str(parent_path), **pin(parent_raw)}
            and child.get("installed_binding") == parent["installed_binding"]
            and child.get("distribution") == parent["distribution_inputs"][0],
            "workspace composition selected another source, parent, installation or package")
    checks = child.get("checks", {})
    require(all(checks.get(name) is True for name in PATH_CHECKS),
            "workspace composition omitted a required same-package path")
    require(child.get("production_activated") is False and child.get("whole_worker_qualified") is False
            and child.get("whole_backend_selfhosted") is False,
            "bounded workspace composition changed its execution scope")
    boundary = child.get("host_boundary", {})
    require(boundary.get("all_host_responsibilities_replaced") is False
            and boundary.get("observer_JSON_and_file_custody_hosted") is True
            and boundary.get("independent_dynamic_loader_hosted") is True,
            "workspace report omitted remaining hosted responsibilities")
    blockers = child.get("blockers")
    require(type(blockers) is list, "complete workspace proof outcomes are required")
    if child["status"] == "PASS":
        require(blockers == [] and child.get("adopted_workspace") is True
                and child.get("independent_multi_function_machine_semantics_proved") is True
                and checks.get("independent_machine_proof_and_conditional_workspace_adoption_rollback") is True,
                "workspace PASS has no actual independent proof or conditional adoption")
    else:
        require(blockers and all(row.get("status") in {"refuted", "unknown", "unsupported", "not_run"}
                                for row in blockers)
                and child.get("adopted_workspace") is False
                and child.get("independent_multi_function_machine_semantics_proved") is False
                and child.get("workspace_adoption_not_authorized") is True
                and checks.get("missing_required_proof_refused_and_previous_generation_retained") is True
                and child.get("evaluation_refusal", {}).get("error", {}).get("code") == "E_HIA_CLAIM_REQUIRED",
                "workspace HOLD lost the required-proof refusal or previous-version retention")
    return child["status"]


def run(args):
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "workspace owner requires -I -B with assertions enabled")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "workspace owner requires a non-root actual Linux x86-64 operator")
    require(os.environ.get("GITHUB_ACTIONS") == "true"
            and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted",
            "the original disposable endpoint requires its selected GitHub-hosted runner")
    runtime, source, output = (value.absolute() for value in (args.runtime_source, args.hepta, args.output))
    require(runtime.resolve(strict=True) == runtime and source.resolve(strict=True) == source,
            "canonical source directories are required")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(runtime)
            and not output.is_relative_to(source), "fresh independent campaign output required")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    began = time.monotonic_ns()
    report = {"schema": "hepta.runtime.workspace-native-campaign.v1", "status": "HOLD",
              "commands": {}, "cleanup_errors": [], "qualification_executed": False,
              "original_profiles_completed": False,
              "workspace_path_completed": False, "production_activated": False,
              "whole_worker_qualified": False, "whole_backend_selfhosted": False}
    ssh = None
    coordinator = None

    def save():
        report["elapsed_ns"] = time.monotonic_ns() - began
        if coordinator is not None:
            for name in ("acceptance", "lifecycle", "workspace"):
                path = output / (name + ".command.json")
                if path.exists():
                    report["commands"][name] = coordinator.strict_json(path.read_bytes())
        (output / "campaign.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")

    try:
        save()
        coordinator = load_coordinator(runtime, args.expected_runtime_source)
        admission = coordinator.select_source(runtime, args.expected_runtime_source)
        expected_hepta = admission["hepta_source"]["commit"]
        require(Path(__file__).absolute() == runtime / "tests/hia_workspace_native_campaign.py",
                "workspace owner is not the selected source")
        coordinator.tracked_bytes(runtime, args.expected_runtime_source, "tests/hia_workspace_native_campaign.py")
        for name in ("hia_workspace_native_composition.py", "hia_workspace_native_loaded.py"):
            coordinator.tracked_bytes(runtime, args.expected_runtime_source, "tests/" + name)
        common = coordinator.load_observer(runtime, args.expected_runtime_source, "hia_native_helper_mcp_integration.py")
        consumer = coordinator.load_observer(runtime, args.expected_runtime_source, "hia_current_native_acceptance.py")
        lifecycle = coordinator.load_observer(runtime, args.expected_runtime_source, "hia_current_native_lifecycle.py")
        observed = common.source_identity(source, expected_hepta)
        require(observed["tree"] == admission["hepta_source"]["tree"], "reviewed Hepta tree differs")
        catalog = coordinator.tracked_bytes(source, expected_hepta, "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
        require(pin(catalog) == admission["catalog"], "same complete shared catalog required")
        report["source_admission"] = admission
        report["sources"] = {"runtime": admission["runtime_source"], "hepta": observed}
        recipe = coordinator.tracked_bytes(source, expected_hepta, RECIPE)
        report["source_recipe_before_qualification"] = {"path": RECIPE, **pin(recipe)}
        save()
        report["workspace_member_admission"] = recipe_admission(recipe)
        authority_raw = coordinator.tracked_bytes(source, expected_hepta, "docs/HIA_NATIVE_SOURCE_AUTHORITY.json")
        authority = coordinator.strict_json(authority_raw)
        require(authority.get("schema") == "hepta.hia.native-source-authority.v1"
                and all(name in authority.get("paths", []) for name in (*SOURCES, RECIPE)),
                "workspace roles are outside the original native source authority")
        report["workspace_source_custody"] = {
            name: pin(coordinator.tracked_bytes(source, expected_hepta, name)) for name in SOURCES}
        report["workspace_source_authority"] = pin(authority_raw)
        if args.preflight:
            report["admission_only"] = True
            report["qualification_executed"] = False
            report["status"] = "ADMITTED"
            return 0
        environment = {key: value for key, value in common.clean_environment().items()
            if not key.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        ssh_output = output / "ssh"
        ssh_output.mkdir(mode=0o700)
        private = ssh_output / "private"
        private.mkdir(mode=0o700)
        report["qualification_executed"] = True
        ssh = common.DisposableSSH(private, ssh_output, environment)
        ssh.start()
        report["ssh_target"] = ssh.target
        # Run the complete original pair first. The workspace consumer cannot
        # alter their input sets, deadlines, scripted_loop, or 114/79 controls.
        report["original"] = coordinator.run_profiles(runtime, source, output, args.expected_runtime_source,
            expected_hepta, ssh.env, ssh.target, consumer, lifecycle, save, catalog)
        report["original_profiles_completed"] = True
        parent_path = output / "acceptance/report.json"
        parent_raw = parent_path.read_bytes()
        parent = lifecycle.validate_parent(coordinator.strict_json(parent_raw),
                                           args.expected_runtime_source, expected_hepta)
        command = [sys.executable, "-I", "-B", runtime / "tests/hia_workspace_native_composition.py",
            "--runtime-source", runtime, "--hepta", source,
            "--expected-runtime-source", args.expected_runtime_source,
            "--expected-hepta-source", expected_hepta, "--parent-report", parent_path,
            "--parent-report-sha256", pin(parent_raw)["sha256"], "--output", output / "workspace"]
        try:
            consumer.capture_owned(command, output, "workspace", cwd=runtime, env=ssh.env, timeout=None)
        except ValueError:
            outcome = coordinator.strict_json((output / "workspace.command.json").read_bytes())
            require(outcome.get("exit_code") == 2 and outcome.get("timed_out") is False
                    and "error" not in outcome,
                    "workspace consumer failed before its complete retained HOLD")
        finally:
            save()
        child_path = output / "workspace/report.json"
        child_raw = child_path.read_bytes()
        child = coordinator.strict_json(child_raw)
        status = validate_composition(parent, child, parent_raw, parent_path)
        require(parent_path.read_bytes() == parent_raw, "original parent receipt changed")
        require(report["commands"]["workspace"]["exit_code"] == (0 if status == "PASS" else 2),
                "workspace process exit and complete proof outcome disagree")
        report["workspace"] = {"path": str(child_path), **pin(child_raw)}
        report["blockers"] = child["blockers"]
        report["workspace_path_completed"] = True
        require(common.source_identity(runtime, args.expected_runtime_source) == admission["runtime_source"]
                and common.source_identity(source, expected_hepta) == observed
                and coordinator.select_source(runtime, args.expected_runtime_source) == admission,
                "source identity changed across the complete three-consumer campaign")
        report["status"] = status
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
    print(json.dumps({"status": report["status"], "report": str(output / "campaign.json"),
                      "original_profiles_completed": report["original_profiles_completed"],
                      "workspace_path_completed": report["workspace_path_completed"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 2 if report["workspace_path_completed"] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--preflight", action="store_true",
                        help="admit source members only; this never qualifies execution")
    return run(parser.parse_args(argv))


if __name__ == "__main__":
    raise SystemExit(main())
