#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Qualify the retained Runtime binary against an actual wheel-only Worker.

The fixed source checkout remains an independent controller-side oracle. Worker
and lease consumer execute only installed Hepta modules, with original stdin and
original native bundle bytes. No build, installer or public service is replaced.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_private_release as base
import package_hia_release_pair as pair
import hia_installed_worker_entry as entry

SCHEMA = "hepta.runtime.installed-mcp-integration.v1"
GITHUB_ENVIRONMENT = "github-disposable-ssh-v1"
PRIVATE_LOCAL_ENVIRONMENT = "private-local-ssh-v1"
EXTRA_CHECKS = frozenset({"installed_payload_matches_wheel_before_and_after",
    "actual_isolated_installed_worker_and_consumer_origins", "all_original_worker_stdin_stdout_and_owners_bound",
    "same_retained_runtime_binary_before_and_after", "package_native_paths_and_bytes_preserved"})


def qualification_workspace(args, environment, helper):
    """Select one explicit original fixture without granting public arguments authority."""
    profile = getattr(args, "environment_profile", GITHUB_ENVIRONMENT)
    base.require(profile in (GITHUB_ENVIRONMENT, PRIVATE_LOCAL_ENVIRONMENT),
                 "installed qualification requires an explicit reviewed environment")
    base.require(getattr(args, "existing_dev_root", None) is None
        and getattr(args, "existing_dev_ssh_target", None) is None,
        "installed qualification cannot mix an existing-dev selection")
    if profile == PRIVATE_LOCAL_ENVIRONMENT:
        base.require(not any(key in environment for key in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT")),
                     "private operator qualification cannot claim GitHub provenance")
    selected = SimpleNamespace(**vars(args))
    selected.environment_profile = profile
    selected.existing_dev_root = selected.existing_dev_ssh_target = None
    selected.allow_private_local_sshd = getattr(args, "allow_private_local_sshd", False)
    selected.private_local_root = getattr(args, "private_local_root", None)
    return helper.environment_workspace(selected, environment), selected


def controller_inventory():
    """Bind the independently selected controller; it is not the Runtime build."""
    roots = {"qualifier": Path(__file__).resolve(strict=True),
        "release_base": Path(base.__file__).resolve(strict=True),
        "pair_contract": Path(pair.__file__).resolve(strict=True),
        "installed_entry": Path(entry.__file__).resolve(strict=True)}
    base.require(len({path.parent for path in roots.values()}) == 1,
                 "operator controller modules must share their selected source directory")
    directory = next(iter(roots.values())).parent
    base.require(not (directory / "__pycache__").exists()
        and not any(directory.glob("*.pyc")) and not any(directory.glob("*.pyo")),
        "operator controller refuses cached or bytecode-only source imports")
    return {name: {"path": str(path), **base.capture(path)[1]} for name, path in roots.items()}


def admit_private_source_mcp(report, *, fixture_sha256, **identities):
    """Separate operator admission; the Actions packager remains GitHub-only."""
    pair.admit_mcp_payload(report, **identities)
    base.require(report.get("environment_profile") == PRIVATE_LOCAL_ENVIRONMENT
        and report.get("environment_observation") == {"GITHUB_ACTIONS": None, "RUNNER_ENVIRONMENT": None}
        and type(fixture_sha256) is str and len(fixture_sha256) == 64
        and all(character in "0123456789abcdef" for character in fixture_sha256)
        and report.get("private_local_ssh_fixture_sha256") == fixture_sha256
        and report.get("checks", {}).get("private_same_user_host_and_resource_properties_observed") is True,
        "operator source MCP lacks its original private fixture and actual local environment")


def make_launcher(path, configuration, python):
    python = Path(python).resolve(strict=True)
    base.require(" " not in str(python) and "\n" not in str(python), "interpreter path cannot form a safe shebang")
    raw = base.capture(Path(__file__).with_name("hia_installed_worker_entry.py"))[0]
    configuration = copy.deepcopy(configuration)
    configuration["python"] = {"path": str(python), "identity": base.capture(python)[1]}
    shebang = ("#!" + str(python) + " -ISB\n").encode()
    base.require(len(shebang) < 256, "interpreter shebang exceeds the Linux entry bound")
    body = shebang + raw.split(b"\n", 1)[1] + (
        "\nif __name__ == '__main__':\n    raise SystemExit(bound_entry(" + repr(configuration) + "))\n").encode()
    base.write_new(path, body, 0o700)
    return {"path": str(path), "identity": base.capture(path)[1], "configuration": configuration,
            "template_sha256": base.sha256(raw), "configuration_sha256": base.sha256(base.canonical(configuration))}


def relocated_components(native, source_report, wheel):
    """Rebind paths only; the original builder's produced_image stays untouched."""
    bundle = native / "native-helpers.json"
    raw = base.capture(bundle)[0]
    value = base.document(raw)
    base.require(base.sha256(raw) == wheel["discovery"]["installation"]["native_helpers_sha256"]
        and value.get("schema") == "hepta.hia.native-helpers.v1"
        and value.get("target") == "linux-x86_64-lp64" and value.get("abi") == "hia-byte-six-argument-v1"
        and type(value.get("helpers")) is list and len(value["helpers"]) == 3,
        "installed helper bundle differs from actual wheel discovery")
    components = {}
    for (role, _, selector, kind, _), row in zip(pair.COMPONENTS, value["helpers"]):
        name = role + "/manifest.json"
        manifest_path = native / name
        manifest_raw = base.capture(manifest_path)[0]
        manifest = base.document(manifest_raw)
        base.require(row == {"selector": selector, "manifest_path": name,
                            "manifest_sha256": base.sha256(manifest_raw)}, "relative package helper selection changed")
        image_name = base.relative(manifest["image_path"])
        base.require("/" not in image_name and manifest["schema"] == "hepta.hia." + kind + "-native.v1",
                     "component image escaped its original package directory")
        image = manifest_path.parent / image_name
        base.require(base.capture(image)[1]["sha256"] == manifest["image_sha256"], "packaged native image changed")
        if role == "identity":
            base.require(base.canonical(manifest) == base.canonical(source_report["native_build"]["manifest"]),
                         "installed identity component is not the source-qualified image")
            continue
        field = "native_assembly_component" if role == "assembly-core" else "native_assembly_renderer_component"
        original = source_report[field]
        base.require(original["manifest_sha256"] == base.sha256(manifest_raw)
            and all(original[key] == manifest[key] for key in ("image_sha256", "source_sha256", "compiler_sha256"))
            and original["build_sha256"] == base.capture(manifest_path.parent / "build.json")[1]["sha256"],
            "installed component differs from original source MCP provenance")
        components[role] = {**original, "manifest_path": str(manifest_path), "image_path": str(image),
                            "build_path": str(manifest_path.parent / "build.json")}
    return bundle, components


def absolute_refusal_bundle(bundle, output):
    """The legacy wrong-image helper takes an absolute control selection.

    Positive calls still use the package's original relative bundle. Only this
    separately retained negative-control input expands the admitted paths.
    """
    value = base.document(base.capture(bundle)[0])
    for row in value["helpers"]:
        path = bundle.parent / base.relative(row["manifest_path"])
        base.require(base.capture(path)[1]["sha256"] == row["manifest_sha256"], "refusal input lost its original manifest")
        row["manifest_path"] = str(path)
    path = output / "absolute-refusal-control-bundle.json"
    base.write_json(path, value)
    return path


def verify_entry_observation(path, launchers):
    raw = base.capture(path)[0]
    row = base.document(raw)
    mode = row.get("mode")
    base.require(mode in launchers, "unknown installed entry observation")
    launcher = launchers[mode]
    config = launcher["configuration"]
    base.require(row.get("schema") == "hepta.runtime.installed-entry-observation.v1"
        and row.get("entry") == {key: launcher[key] for key in ("path", "identity")}
        and row.get("configuration_sha256") == launcher["configuration_sha256"]
        and base.canonical(row.get("python")) == base.canonical(config["python"])
        and base.canonical(row.get("python_flags")) == base.canonical({"isolated": 1, "no_site": 1, "dont_write_bytecode": True})
        and row.get("cwd") == config["cwd"] and type(row.get("pid")) is int and row["pid"] > 0
        and type(row.get("returncode")) is int and row["returncode"] in {0, 2}
        and row.get("error") is None and row.get("installed_scope_preserved") is True
        and type(row.get("source_checkout_imports")) is int and row["source_checkout_imports"] == 0
        and row.get("whole_worker_native") is False and row.get("production_activated") is False,
        "installed entry lacks its original execution, isolation or source observation")
    base.require(row.get("inventory_before") == {"installed": base.sha256(base.canonical(config["installed_files"])),
        "native": base.sha256(base.canonical(config["native_files"]))}, "installed entry used a different payload")
    origins = row.get("hepta_origins")
    base.require(type(origins) is dict and bool(origins), "installed entry did not retain Hepta module origins")
    for name, origin in origins.items():
        base.require(name == "hepta" or name.startswith("hepta."), "foreign module in installed Hepta inventory")
        location = Path(origin["path"])
        root = Path(config["installed_root"])
        base.require(location.is_relative_to(root), "entry imported a module outside the installed package")
        identity = config["installed_files"].get(location.relative_to(root).as_posix())
        base.require(identity is not None and base.canonical({key: origin[key] for key in ("bytes", "sha256")})
            == base.canonical({key: identity[key] for key in ("bytes", "sha256")}), "installed origin differs from wheel bytes")
    streams = {}
    for name in ("stdin", "stdout"):
        info = row["streams"][name]
        contents, identity = base.capture(path.parent / base.relative(info["path"]))
        base.require(info.get("complete") is True and type(info.get("retained_bytes")) is int
            and info["retained_bytes"] == len(contents)
            and base.canonical({key: info[key] for key in ("bytes", "sha256")})
                == base.canonical({key: identity[key] for key in ("bytes", "sha256")}),
            "installed entry lost original passed-through bytes")
        streams[name] = contents
    if mode == "worker":
        product, after = row.get("stdin_product_bytes"), row.get("stdin_after_product_bytes")
        base.require(type(product) is int and type(after) is int and product >= 0 and after >= 0
            and product + after == len(streams["stdin"]), "installed stdin consumption observation is incomplete")
    return row, streams


def worker_argv(profile):
    """The existing ordinary helper profile, without a second authority domain."""
    fields = {"host", "python_executable", "working_directory", "state_root", "artifact_roots",
        "worker_sha256", "backend_sha256", "catalog_sha256", "native_helpers_manifest",
        "native_helpers_sha256", "timeout_seconds", "memory_max_bytes"}
    base.require(set(profile) == fields and profile["host"] == "loopback"
        and type(profile["timeout_seconds"]) is int and profile["timeout_seconds"] == 120
        and type(profile["memory_max_bytes"]) is int and profile["memory_max_bytes"] == 1073741824,
        "installed qualification changed the original ordinary Worker profile or bounds")
    args = [profile["python_executable"], *entry.WORKER_PREFIX,
        "--state-root", profile["state_root"], "--expected-worker-sha256", profile["worker_sha256"],
        "--expected-backend-sha256", profile["backend_sha256"], "--expected-catalog-sha256", profile["catalog_sha256"]]
    for root in profile["artifact_roots"]:
        args.extend(("--artifact-root", root))
    return [*args, "--native-helpers-manifest", profile["native_helpers_manifest"],
        "--expected-native-helpers-sha256", profile["native_helpers_sha256"], "--request-json-stdin"]


def admit_report(report, *, sources, binary, client_sha256, wheel, wheel_raw,
                 source_mcp_raw, cold_raw, native_files,
                 environment_profile=GITHUB_ENVIRONMENT, private_fixture_sha256=None,
                 operator_controller=None):
    """No source-only/discovery/fixture result can authorize this new scope."""
    expected_scope = {"controller": "fixed_source_oracle_and_original_public_qualification_helpers",
        "worker_and_lease_consumer": "actual_wheel_installed_public_entries",
        "transport": "same_retained_Rust_binary_stdio_MCP_existing_loopback_owner",
        "worker_json_and_journal": "hosted_python", "native_helpers": [row[2] for row in pair.COMPONENTS],
        "installed_MCP_verified": True, "installed_cold_rebuild_verified": False,
        "complete_pipeline_or_Typed_combined_profile_verified": False, "whole_worker_native": False,
        "fresh_model_learning_test": False, "net_optimization_benefit_proved": False, "production_activated": False}
    expected_sources = {name: {key: value[key] for key in ("commit", "tree")} for name, value in sources.items()}
    base.require(report.get("schema") == SCHEMA and report.get("status") == "PASS"
        and report.get("cleanup_errors") == [] and report.get("sources") == expected_sources
        and report.get("sources_after") == expected_sources
        and base.canonical(report.get("runtime_binary")) == base.canonical(binary)
        and report.get("runtime_binary_sha256") == binary["sha256"]
        and report.get("client_sha256") == client_sha256
        and report.get("wheel_installation_report_sha256") == base.sha256(wheel_raw)
        and report.get("source_mcp_report_sha256") == base.sha256(source_mcp_raw)
        and report.get("cold_report_sha256") == base.sha256(cold_raw)
        and base.canonical(report.get("installation")) == base.canonical(wheel["discovery"]["installation"])
        and report.get("native_bundle_sha256") == wheel["discovery"]["installation"]["native_helpers_sha256"]
        and report.get("installed_inventory_sha256") == base.sha256(base.canonical(wheel["installed_files"]))
        and report.get("native_inventory_sha256") == base.sha256(base.canonical(native_files)),
        "installed MCP report is incomplete or belongs to different source, binary or installed payload bytes")
    checks = report.get("checks")
    base.require(type(checks) is dict and set(checks) == pair.REQUIRED_CHECKS | EXTRA_CHECKS
        and all(value is True for value in checks.values())
        and base.canonical(report.get("scope")) == base.canonical(expected_scope)
        and base.canonical(report.get("budgets")) == base.canonical(
            {"worker_seconds": 120, "transport_seconds": 180, "consumer_response_seconds": 30}),
        "installed MCP omitted a control, changed a budget or escalated its scope")
    if environment_profile == GITHUB_ENVIRONMENT:
        base.require(private_fixture_sha256 is None and operator_controller is None
            and report.get("environment_profile") == GITHUB_ENVIRONMENT
            and report.get("environment_observation") == {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted"},
            "installed MCP lost its original actual runner provenance")
    else:
        base.require(environment_profile == PRIVATE_LOCAL_ENVIRONMENT
            and type(private_fixture_sha256) is str and len(private_fixture_sha256) == 64
            and all(character in "0123456789abcdef" for character in private_fixture_sha256)
            and report.get("environment_profile") == PRIVATE_LOCAL_ENVIRONMENT
            and report.get("environment_observation") == {"GITHUB_ACTIONS": None, "RUNNER_ENVIRONMENT": None}
            and report.get("private_local_ssh_fixture_sha256") == private_fixture_sha256
            and type(operator_controller) is dict and set(operator_controller) == {
                "qualifier", "release_base", "pair_contract", "installed_entry"}
            and base.canonical(report.get("operator_controller")) == base.canonical(operator_controller)
            and base.canonical(report.get("operator_controller_after")) == base.canonical(operator_controller)
            and operator_controller["qualifier"]["sha256"] == client_sha256,
            "installed operator report lost its distinct local fixture or controller source binding")
    origins = report.get("installed_execution_origins", {})
    base.require(type(origins.get("worker_count")) is int and origins["worker_count"] > 0
        and type(origins.get("workers")) is list and len(origins["workers"]) == origins["worker_count"]
        and type(origins.get("discovery_processes")) is int and origins["discovery_processes"] == 1
        and type(origins.get("consumer_processes")) is int and origins["consumer_processes"] == 1
        and type(origins.get("consumer_protocol_messages")) is int and origins["consumer_protocol_messages"] > 0
        and type(origins.get("source_checkout_imports")) is int and origins["source_checkout_imports"] == 0
        and origins.get("original_stdin_preserved_without_reencoding") is True
        and origins.get("all_loaded_hepta_origins_inside_installation") is True,
        "installed MCP lacks complete original Worker and lease-consumer provenance")
    return {"report_schema": SCHEMA, "worker_count": origins["worker_count"],
            "all_original_positive_and_refusal_controls": len(checks), "installed_MCP_verified": True}


def bind_support_processes(observations, launchers, output, helper):
    consumers = [(row, streams) for _, row, streams in observations if row["mode"] == "consumer"]
    discoveries = [(row, streams) for _, row, streams in observations
                   if row["mode"] == "worker" and "--installation-manifest" in row["argv"]]
    base.require(len(consumers) == 1 and consumers[0][0]["returncode"] == 0
        and len(discoveries) == 1 and discoveries[0][0]["returncode"] == 0,
        "installed discovery and lease consumer must each have one original complete process")
    discovery, discovery_streams = discoveries[0]
    config = launchers["worker"]["configuration"]
    base.require(discovery["argv"] == [launchers["worker"]["path"], *entry.WORKER_PREFIX,
        "--installation-manifest", "--native-helpers-manifest", config["bundle"],
        "--expected-native-helpers-sha256", config["bundle_sha256"]]
        and discovery_streams["stdin"] == b""
        and discovery_streams["stdout"] == base.capture(output / "installation.stdout.json")[0],
        "installed discovery observation differs from its original argv and stdout")
    consumer, consumer_streams = consumers[0]
    base.require(consumer["argv"] == [launchers["consumer"]["path"]]
        and consumer.get("consumer_authority") == "original installed service lease only",
        "installed consumer changed its public entry or execution authority")
    events = [base.document(line) for line in base.capture(output / "calls.jsonl", maximum=64 << 20)[0].splitlines()]
    intents = [event["request"] for event in events if event.get("phase") == "consumer_intent"]
    responses = [event for event in events if event.get("phase") == "consumer_response"]
    base.require(bool(intents) and intents == [event["request"] for event in responses]
        and consumer_streams["stdin"] == b"".join(helper.encoded(request) + b"\n" for request in [*intents, {"action": "exit"}])
        and consumer_streams["stdout"] == b"".join(helper.encoded(event["response"]) + b"\n" for event in responses),
        "installed consumer raw protocol differs from original lease-controller observations")
    return {"discovery_processes": 1, "consumer_processes": 1, "consumer_protocol_messages": len(intents)}


def bind_all_worker_origins(helper, transport, config, output, journal, launchers, calls,
                            *, worker_arguments=None, support_validator=None, custody=None):
    custody_budget = None if custody is None else {"remaining_bytes": custody.INSTALLED_OWNER_BYTE_BUDGET}
    observations = []
    for path in sorted((output / "entry-observations").glob("*.json")):
        row, streams = verify_entry_observation(path, launchers)
        observations.append((path, row, streams))
    support = (support_validator or bind_support_processes)(observations, launchers, output, helper)
    owners = {}
    for path in (Path(config["state_dir"]) / "jobs").glob("*.json"):
        row = base.document(base.capture(path)[0])
        if row.get("idempotency_key", "").startswith("hia-agent-"):
            base.require(row["idempotency_key"] not in owners, "duplicate original Worker owner")
            owners[row["idempotency_key"]] = row
    joined, seen = [], set()
    for path, row, streams in observations:
        if row["mode"] != "worker" or "--installation-manifest" in row["argv"]:
            continue
        base.require(row["argv"][0] == launchers["worker"]["path"]
            and tuple(row["argv"][1:6]) == entry.WORKER_PREFIX and "--request-json-stdin" in row["argv"],
            "original Runtime worker argv was replaced")
        request = base.document(streams["stdin"])
        base.require(set(request) == {"schema", "tool", "arguments", "request_sha256", "profile_sha256", "catalog_sha256"}
            and request["schema"] == "hia-agent-worker-request-v1", "original installed stdin lost its Worker request")
        body = {key: value for key, value in request.items() if key != "request_sha256"}
        base.require(base.sha256(helper.encoded(body)) == request["request_sha256"], "original installed request digest differs")
        key = request["arguments"].get("request_key")
        identity = {"tool": request["tool"], "key": key} if key is not None else {
            "tool": request["tool"], "readonly_request_sha256": request["request_sha256"]}
        owner_key = "hia-agent-" + base.sha256(helper.encoded(identity))
        base.require(owner_key in owners and owner_key not in seen, "installed origin is not one original durable Worker")
        seen.add(owner_key)
        matching = [call for call in calls if call["tool"] == request["tool"]
            and call["profile_sha256"] == request["profile_sha256"]
            and base.sha256(helper.encoded(call["arguments"])) == row["transport_arguments_sha256"]]
        base.require(bool(matching), "installed raw request is not bound to an original MCP call")
        base.require(all(row["argv"] == (worker_arguments or worker_argv)(call["profile"]) for call in matching),
                     "installed Worker argv differs from its original selected profile")
        owner = owners[owner_key]
        status = helper.generic_call(transport, "process_status", {"host": "loopback", "job_id": owner["id"]}, journal)
        base.require(status.get("job_id") == owner["id"] and status.get("terminal_publication_confirmed") is True
            and type(status.get("exit_code")) is int and status["exit_code"] == row["returncode"]
            and status.get("state") == ("succeeded" if row["returncode"] == 0 else "failed"),
            "installed origin lacks its original authoritative terminal owner")
        directory = "installed-owner-" + str(len(joined))
        captured = helper.retain_failed_worker_output(transport, owner["id"], output, journal, directory_name=directory)
        actual_stdout = base.capture(output / directory / captured["streams"]["stdout"]["path"])[0]
        base.require(captured.get("status") == "COMPLETE" and actual_stdout == streams["stdout"],
            "installed stdout witness differs from the original retained Runtime owner")
        if row["returncode"] == 0:
            worker = base.document(actual_stdout)
            base.require(worker.get("schema") == "hia-agent-worker-report-v1" and worker.get("complete") is True
                and worker.get("request_sha256") == request["request_sha256"]
                and worker.get("profile_sha256") == request["profile_sha256"] and worker.get("tool") == request["tool"]
                and any(worker.get("response") == call["response"] for call in matching),
                "installed origin lost the complete original Worker response")
        joined.append({"entry_observation": path.name, "owner": owner, "terminal": status,
            "request_sha256": request["request_sha256"], "profile_sha256": request["profile_sha256"],
            "stdin_sha256": base.sha256(streams["stdin"]), "capture": captured})
        if custody is not None:
            originals = [call for call in matching if
                (base.canonical(call["response"]) == base.canonical(worker["response"]) if row["returncode"] == 0
                 else call["response"].get("operation", {}).get("job_id") == owner["id"])]
            base.require(bool(originals), "installed raw owner lacks its original response or refusal")
            joined[-1]["raw_owner_custody"] = custody.retain_installed_worker(
                config, originals[0], row, owner, status, captured, output / directory,
                request_raw=streams["stdin"], stdout_raw=streams["stdout"], budget=custody_budget)
    base.require(seen == set(owners) and bool(joined), "not every original Worker has installed execution provenance")
    return {"workers": joined, "worker_count": len(joined), **support,
        "original_stdin_preserved_without_reencoding": True,
        "all_loaded_hepta_origins_inside_installation": True, "source_checkout_imports": 0}


def qualify(args):
    base.require(sys.flags.isolated == 1 and sys.dont_write_bytecode is True,
                 "installed MCP controller requires Python -I -B")
    base.require(sys.platform == "linux" and os.uname().machine == "x86_64",
                 "installed MCP qualification is Linux x86_64 LP64")
    runtime, runtime_source, hepta, installed_root, native_root, common, cold_path = (
        path.resolve(strict=True) for path in (args.runtime, args.runtime_source, args.hepta,
            args.installed_root, args.native_root, args.common, args.cold_report))
    helper = pair.load_module("release_installed_original_common_gate",
                              runtime_source / "tests/hia_native_helper_mcp_integration.py")
    workspace, args = qualification_workspace(args, os.environ, helper)
    output = args.output.absolute()
    base.require(output.is_relative_to(workspace) and output.resolve() == output,
                 "installed MCP evidence must use a fresh canonical selected workspace")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    private = output.with_name(output.name + ".private")
    private.mkdir(mode=0o700)
    cwd, observations, inputs = private / "empty-cwd", output / "entry-observations", output / "inputs"
    for directory in (cwd, observations, inputs):
        directory.mkdir(mode=0o700)
    report = {"schema": SCHEMA, "status": "STARTED", "checks": {}, "transport_sessions": [],
        "environment_profile": args.environment_profile,
        "environment_observation": {key: os.environ.get(key) for key in ("GITHUB_ACTIONS", "RUNNER_ENVIRONMENT")},
        "scope": {"controller": "fixed_source_oracle_and_original_public_qualification_helpers",
            "worker_and_lease_consumer": "actual_wheel_installed_public_entries",
            "transport": "same_retained_Rust_binary_stdio_MCP_existing_loopback_owner",
            "worker_json_and_journal": "hosted_python", "native_helpers": [row[2] for row in pair.COMPONENTS],
            "installed_MCP_verified": False, "installed_cold_rebuild_verified": False,
            "complete_pipeline_or_Typed_combined_profile_verified": False, "whole_worker_native": False,
            "fresh_model_learning_test": False, "net_optimization_benefit_proved": False,
            "production_activated": False},
        "budgets": {"worker_seconds": 120, "transport_seconds": 180, "consumer_response_seconds": 30}}
    journal = (output / "calls.jsonl").open("xb")
    ssh = transport = consumer = client = None
    active_profile = None
    calls, cleanup_errors = [], []
    started, scenario_complete = time.monotonic_ns(), False
    environment = helper.clean_environment()
    environment["PYTHONDONTWRITEBYTECODE"] = "1"

    def save():
        report["elapsed_ns"] = str(time.monotonic_ns() - started)
        report["calls"] = calls
        if client is not None:
            report["original_tool_client_records"] = client.records
        helper.write_json(output / "report.json", report)

    def check_import_sources():
        base.require([helper.source_import_inventory(root) for root in (hepta, runtime_source)]
            == report["controller_source_imports"], "controller source oracle changed")

    def close_transport():
        nonlocal transport
        if transport is not None:
            report["transport_sessions"].append({"initialize": transport.initialized,
                "protocol": transport.protocol_records, "stderr": transport.stderr()})
            transport.close()
            transport = None
            save()

    def open_transport(path):
        nonlocal active_profile
        check_import_sources()
        from tools.hia_agent_native_transport import MCPStdio
        active_profile = base.document(base.capture(path)[0])["hia_worker"]
        worker_argv(active_profile)
        return MCPStdio([str(runtime), "mcp", "--path", str(output), "--runtime-config", str(path)],
                        cwd=cwd, env=ssh.env, timeout=180)

    def checked_call(tool, arguments):
        check_import_sources()
        frozen = copy.deepcopy(arguments)
        response = transport.call(tool, arguments)
        check_import_sources()
        calls.append({"tool": tool, "arguments": frozen, "response": copy.deepcopy(response),
            "profile": copy.deepcopy(active_profile), "profile_sha256": base.sha256(helper.encoded(active_profile))})
        save()
        return response

    try:
        save()
        source_before = {"runtime": base.source_snapshot(runtime_source, args.expected_runtime_source),
                         "hepta": base.source_snapshot(hepta, pair.HEPTA_SOURCE)}
        base.require(source_before["hepta"]["tree"] == pair.HEPTA_TREE, "installed source pair tree changed")
        report["sources"] = {name: {key: value[key] for key in ("commit", "tree")}
                             for name, value in source_before.items()}
        base.write_json(output / "sources-before.json", source_before)
        report["runtime_binary"] = base.capture(runtime)[1]
        report["runtime_binary_sha256"] = report["runtime_binary"]["sha256"]
        report["client_sha256"] = base.capture(Path(__file__))[1]["sha256"]
        if args.environment_profile == PRIVATE_LOCAL_ENVIRONMENT:
            report["operator_controller"] = controller_inventory()
        report["python"] = {"path": str(Path(sys.executable).resolve(strict=True)), "version": sys.version}
        report["controller_source_imports"] = helper.prepare_source_imports(
            [hepta, runtime_source], private / "controller-import-cache")
        sys.path.insert(0, str(hepta))
        _, cold_raw, cold_binding = helper.admit_cold_compiler(hepta, cold_path)
        source_report_raw = base.capture(common / "report.json", maximum=64 << 20)[0]
        source_report = base.document(source_report_raw)
        admission = pair.admit_mcp if args.environment_profile == GITHUB_ENVIRONMENT else admit_private_source_mcp
        environment_binding = {} if args.environment_profile == GITHUB_ENVIRONMENT else {
            "fixture_sha256": source_before["runtime"]["files"][helper.PRIVATE_LOCAL_FIXTURE]["sha256"]}
        admission(source_report, **environment_binding, runtime_identity=source_before["runtime"],
            hepta_identity=source_before["hepta"], binary_sha256=report["runtime_binary_sha256"],
            client_sha256=source_before["runtime"]["files"]["tests/hia_native_helper_mcp_integration.py"]["sha256"],
            cold_sha256=base.sha256(cold_raw), catalog_sha256=pair.CATALOG_SHA256)
        base.require(base.canonical(source_report["cold_source_binding"]) == base.canonical(cold_binding),
                     "original source MCP cold binding changed")
        report["source_mcp_report_sha256"] = base.sha256(source_report_raw)
        report["cold_report_sha256"] = base.sha256(cold_raw)
        report["cold_source_binding"] = cold_binding
        wheel_raw = base.capture(args.installation_report, maximum=16 << 20)[0]
        wheel = base.document(wheel_raw)
        base.require(wheel.get("schema") == "hepta.runtime.private-wheel-installation.v1"
            and wheel.get("status") == "PASS" and wheel.get("source_commit") == pair.HEPTA_SOURCE
            and wheel.get("source_tree") == pair.HEPTA_TREE and wheel.get("installed_payload_preserved") is True
            and wheel.get("source_owned_installed_files_equal_wheel") is True
            and wheel.get("installed_MCP_verified") is False and wheel.get("installed_cold_rebuild_verified") is False,
            "original installation report is incomplete or claims an unperformed qualification")
        installed_files = entry.inventory(installed_root)
        base.require(base.canonical(installed_files) == base.canonical(wheel["installed_files"]),
                     "actual installed payload differs from the original wheel observation")
        pair.verify_installed_files(wheel["wheel"], installed_files)
        native_files = entry.inventory(native_root)
        bundle, components = relocated_components(native_root, source_report, wheel)
        bundle_sha = base.capture(bundle)[1]["sha256"]
        state_root = private / "worker-state"
        forbidden = [str(hepta), str(runtime_source),
            str(args.installation_report.parent / "source-export"), str(args.installation_report.parent / "sdist-export")]
        configuration = {"schema": entry.SCHEMA, "installed_root": str(installed_root),
            "native_root": str(native_root), "cwd": str(cwd), "observation_root": str(observations),
            "installed_files": installed_files, "native_files": native_files, "forbidden_source_roots": forbidden,
            "bundle": str(bundle), "bundle_sha256": bundle_sha,
            "state_root": str(state_root), "artifact_root": str(inputs)}
        launchers = {mode: make_launcher(private / ("installed-" + mode),
            {**configuration, "mode": mode}, sys.executable) for mode in ("worker", "consumer")}
        report["launchers"] = launchers
        report["wheel_installation_report_sha256"] = base.sha256(wheel_raw)
        report["installed_inventory_sha256"] = base.sha256(base.canonical(installed_files))
        report["native_inventory_sha256"] = base.sha256(base.canonical(native_files))
        report["native_bundle_sha256"] = bundle_sha
        command = [launchers["worker"]["path"], *entry.WORKER_PREFIX, "--installation-manifest",
            "--native-helpers-manifest", str(bundle), "--expected-native-helpers-sha256", bundle_sha]
        discovery = subprocess.run(command, cwd=cwd, env=environment, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=30)
        base.write_new(output / "installation.stdout.json", discovery.stdout)
        base.write_new(output / "installation.stderr.log", discovery.stderr)
        base.require(discovery.returncode == 0 and not discovery.stderr, "actual installed entry discovery failed")
        pins = base.document(discovery.stdout)
        base.require(base.canonical(pins) == base.canonical(wheel["discovery"]["installation"])
            and pins["native_helpers_sha256"] == bundle_sha and pins["catalog_sha256"] == pair.CATALOG_SHA256,
            "actual installed entry does not preserve original discovery identities")
        report["installation"] = pins
        report["checks"]["common_catalog_and_native_installation"] = True
        ssh = helper.environment_ssh(args, runtime_source=runtime_source,
                                     private=private, output=output, environment=environment)
        if args.environment_profile == PRIVATE_LOCAL_ENVIRONMENT:
            base.require(ssh.source_sha256 == environment_binding["fixture_sha256"],
                         "installed operator fixture differs from its selected source")
            report["private_local_ssh_fixture_sha256"] = ssh.source_sha256
        ssh.start()
        config = {"state_dir": str(private / "controller-state"), "controller_workspace_roots": [str(output)],
            "hosts": {"loopback": {"execution_mode": "operator", "ssh_target": ssh.target, "platform": "linux",
                "remote_state_dir": str(private / "owner-state"), "allow_execute": True, "allow_write": True,
                "allow_job_network": True, "allow_detached_fallback": False,
                "allowed_read_path_prefixes": [str(installed_root), str(native_root), str(output), str(private),
                    str(Path(sys.executable).resolve(strict=True).parent), "/usr/bin"],
                "allowed_write_path_prefixes": [str(private), str(output)]}},
            "hia_worker": {"host": "loopback", "python_executable": launchers["worker"]["path"],
                "working_directory": str(cwd), "state_root": str(state_root), "artifact_roots": [str(inputs)],
                **pins, "native_helpers_manifest": str(bundle), "timeout_seconds": 120, "memory_max_bytes": 1073741824}}
        if args.environment_profile == PRIVATE_LOCAL_ENVIRONMENT:
            config["hosts"]["loopback"]["ssh_config_file"] = str(ssh.ssh_config_file)
        worker_argv(config["hia_worker"])
        config_path = output / "runtime-config.json"
        base.write_json(config_path, config)
        consumer = helper.Consumer([launchers["consumer"]["path"]], cwd=cwd, env=ssh.env, output=output, journal=journal)
        probe = consumer.result("probe")
        base.require(probe == {"u64_max": 18446744073709551615, "u64_overflow": None,
            "lowercase_digest": True, "uppercase_digest": False, "installation": pins},
            "installed consumer did not execute original native identity guards")
        report["native_identity_probe"] = probe
        report["checks"]["actual_identity_image_accept_and_reject"] = True
        transport = open_transport(config_path)
        listing = transport.list_tools()
        report["tools_list"] = listing
        catalog = pair.load_module("release_installed_current_catalog", runtime_source / "deploy/hia_mcp_catalog.py")
        catalog.verify_native(listing)
        base.require(base.document(base.capture(runtime_source / "deploy/contracts/hepta-hia-agent-native-v1.json")[0])
            == catalog.freeze() and len(catalog.TOOL_NAMES) == 12, "original twelve-tool family contract differs")
        report["checks"]["actual_tools_list_and_frozen_family_contract_match"] = True
        catalog_path = hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
        report["runtime_catalog_crosscheck"] = helper.runtime_catalog_crosscheck(runtime_source, base.capture(catalog_path)[0])
        report["checks"]["reviewed_and_current_runtime_catalog_original_controls"] = True
        expected_tools = {tool["name"] for tool in base.document(base.capture(catalog_path)[0])["tools"]}
        base.require(expected_tools <= {tool["name"] for tool in listing}, "installed MCP omitted registered tools")
        from tools.hia_agent_native_qualification import ToolClient, Session, scripted_loop, campaign_binding
        lease_evidence = {}

        def qualified_call(tool, arguments):
            if tool != "hia_rollback":
                return checked_call(tool, arguments)
            lease = consumer.result("acquire", slot=arguments["target_slot"])
            base.require(lease["generation"] == arguments["expected_current"]["generation"],
                         "installed consumer did not acquire the adopted original generation")
            before = consumer.result("invoke", lease=lease)
            helper.invocation_matches(before, lease)
            response = checked_call(tool, arguments)
            base.require(response["status"] == "completed", "original MCP rollback did not complete")
            retained = consumer.result("invoke", lease=lease)
            helper.invocation_matches(retained, lease)
            following = consumer.result("acquire", slot=arguments["target_slot"])
            base.require(following["generation"] == arguments["retained_generation"]
                and following["artifact"] != lease["artifact"], "new installed lease did not observe the retained baseline")
            after = consumer.result("invoke", lease=following)
            helper.invocation_matches(after, following)
            released = consumer.result("release", lease=lease)
            following_released = consumer.result("release", lease=following)
            base.require(released["released"] is True and following_released["released"] is True,
                         "installed consumer lease release was not durable")
            refused = consumer.call("invoke", lease=lease)
            base.require(refused.get("ok") is False and refused.get("error", {}).get("code") == "E_HIA_LEASE",
                         "installed consumer executed a released lease")
            lease_evidence.update(before=before, retained_after_rollback=retained, following_generation=after,
                released=released, following_released=following_released, released_lease_refusal=refused)
            report["lease_consumption"] = lease_evidence
            save()
            return response

        client = ToolClient(qualified_call, catalog_path=catalog_path, journal=lambda event: helper.record(journal, event))
        campaign = campaign_binding("installed-helper-" + args.expected_runtime_source[:12] + "-" + pair.HEPTA_SOURCE[:12])
        report["campaign"] = campaign
        session = Session(client, prefix=campaign["request_prefix"])
        report["scenario"] = scripted_loop(session, target_slot=campaign["target_slot"])
        base.require(bool(lease_evidence), "original scripted loop did not exercise an installed lease")
        report["checks"]["eleven_tool_scripted_loop"] = True
        report["checks"]["native_lease_survives_rollback_and_release_refuses"] = True
        assembly = helper.native_assembly_mcp_scene(Session(client, prefix=campaign["request_prefix"] + "-assembly-core"),
            components["assembly-core"], components["assembly-renderer"])
        assembly["original_workers"] = []
        for index, case in enumerate(assembly["cases"] + assembly["refusals"]):
            selected = [row for row in client.records if row["tool"] == "hia_candidate" and row["arguments"] == case["arguments"]]
            base.require(len(selected) == 1, "installed native assembly case lacks its one original request")
            assembly["original_workers"].append(helper.retain_selected_worker_report(transport, config,
                selected[0], pins, output, journal, directory_name="native-assembly-worker-" + str(index)))
        assembly["renderer_example"]["original_worker"] = helper.retain_selected_worker_report(transport, config,
            assembly["renderer_example"]["describe_record"], pins, output, journal,
            directory_name="native-assembly-renderer-discovery-worker")
        report["native_assembly_scene"] = assembly
        report["checks"]["ordinary_mcp_native_assembly_renderer_discovery_roundtrip"] = True
        report["checks"]["ordinary_mcp_native_v1_v2_core_positions_and_refusals"] = True
        save()

        original = next(row for row in client.records if row["tool"] == "hia_artifact"
                        and row.get("response", {}).get("status") == "completed")
        retained = helper.retain_selected_worker_report(transport, config, original, pins, output, journal,
                                                        directory_name="original-worker")
        report["original_operation"] = retained["owner"]
        report["retained_original_worker_report"] = retained["worker"]
        report["checks"]["actual_request_profile_and_helper_bound_report_retained"] = True
        before_ids = helper.job_ids(transport, journal)
        close_transport()
        transport = open_transport(config_path)
        replay = checked_call(original["tool"], original["arguments"])
        base.require(replay == original["response"] and helper.job_ids(transport, journal) == before_ids,
                     "installed restart replay changed its original result or launched another Worker")
        status = helper.generic_call(transport, "process_status", {"host": "loopback",
            "job_id": retained["owner"]["id"]}, journal)
        base.require(status.get("job_id") == retained["owner"]["id"] and status.get("state") == "succeeded"
            and type(status.get("exit_code")) is int and status["exit_code"] == 0
            and status.get("terminal_publication_confirmed") is True,
            "original installed Worker lacks a confirmed terminal observation after restart")
        report["old_operation_observation"], report["replayed_response"] = status, replay
        report["checks"]["restart_exact_replay_without_new_job"] = True
        report["checks"]["old_operation_observed_through_native_owner"] = True
        close_transport()
        wrong = copy.deepcopy(config)
        wrong["hia_worker"]["native_helpers_sha256"] = "0" * 64 if bundle_sha != "0" * 64 else "1" * 64
        wrong_path = output / "wrong-native-pin-config.json"
        base.write_json(wrong_path, wrong)
        transport = open_transport(wrong_path)
        wrong_arguments = {"section": "manifest"}
        unknown = checked_call("hia_describe", wrong_arguments)
        base.require(unknown.get("status") == "unknown"
            and unknown.get("error", {}).get("retry_action") == "observe_original"
            and type(unknown.get("operation", {}).get("job_id")) is str,
            "wrong installed helper pin did not retain its UNKNOWN original operation")
        unknown_ids = helper.job_ids(transport, journal)
        repeated = checked_call("hia_describe", wrong_arguments)
        base.require(repeated.get("operation") == unknown["operation"] and repeated.get("status") == "unknown"
            and helper.job_ids(transport, journal) == unknown_ids, "wrong-pin retry replaced its original owner")
        close_transport()
        transport = open_transport(wrong_path)
        restarted = checked_call("hia_describe", wrong_arguments)
        base.require(restarted.get("operation") == unknown["operation"] and restarted.get("status") == "unknown"
            and helper.job_ids(transport, journal) == unknown_ids, "wrong-pin restart replaced its original owner")
        status = helper.generic_call(transport, "process_status",
            {"host": "loopback", "job_id": unknown["operation"]["job_id"]}, journal)
        base.require(status.get("job_id") == unknown["operation"]["job_id"] and status.get("state") == "failed"
            and type(status.get("exit_code")) is int and status["exit_code"] == 2
            and status.get("terminal_publication_confirmed") is True,
            "wrong installed pin lacks its original failed terminal Worker")
        captured = helper.retain_failed_worker_output(transport, unknown["operation"]["job_id"], output, journal,
                                                      directory_name="wrong-pin-original-worker")
        report["wrong_pin_original_failure"] = {"response": unknown, "repeat": repeated, "after_restart": restarted,
                                               "owner_status": status, "capture": captured}
        report["checks"]["wrong_pin_unknown_keeps_original_job_across_restart"] = True
        refusal_bundle = absolute_refusal_bundle(bundle, output)
        report["negative_only_absolute_bundle"] = {"path": refusal_bundle.name, **base.capture(refusal_bundle)[1],
                                                  "used_for_positive_calls": False}
        for role, label in (("assembly-core", "native_assembly"), ("assembly-renderer", "native_assembly_renderer")):
            close_transport()
            refusal_path = helper.native_assembly_invalid_image_selection(config, refusal_bundle, components[role], output)
            transport = open_transport(refusal_path)
            refused = checked_call("hia_describe", {"section": "manifest"})
            base.require(refused.get("status") == "unknown" and refused.get("error", {}).get("retry_action") == "observe_original"
                and type(refused.get("operation", {}).get("job_id")) is str,
                "invalid installed image did not refuse before the hosted service")
            refusal_ids = helper.job_ids(transport, journal)
            job_id = refused["operation"]["job_id"]
            status = helper.generic_call(transport, "process_status", {"host": "loopback", "job_id": job_id}, journal)
            directory_name = label.replace("_", "-") + "-invalid-image"
            captured = helper.retain_failed_worker_output(transport, job_id, output, journal, directory_name=directory_name)
            diagnostic = base.capture(output / directory_name / captured["streams"]["stderr"]["path"])[0]
            helper.validate_native_assembly_image_refusal(refused, status, captured, diagnostic)
            close_transport()
            transport = open_transport(refusal_path)
            replay = checked_call("hia_describe", {"section": "manifest"})
            base.require(replay.get("status") == "unknown" and replay.get("operation") == refused["operation"]
                and helper.job_ids(transport, journal) == refusal_ids,
                "invalid installed image replay launched a replacement Worker")
            report[label + "_invalid_image"] = {"response": refused, "replay": replay, "owner_status": status,
                "capture": captured, "no_hosted_fallback_on_invalid_pinned_image": True,
                "all_input_refinement_proved": False}
            report["checks"][label + "_invalid_image_refuses_without_hosted_fallback"] = True
            save()
        consumer.close()
        base.require(consumer.process.returncode == 0, "installed lease consumer did not complete normally")
        consumer = None
        close_transport()
        transport = open_transport(config_path)
        report["installed_execution_origins"] = bind_all_worker_origins(
            helper, transport, config, output, journal, launchers, calls,
            custody=helper.load_reviewed_worker_custody(runtime_source))
        report["checks"]["actual_isolated_installed_worker_and_consumer_origins"] = True
        report["checks"]["all_original_worker_stdin_stdout_and_owners_bound"] = True
        base.require(entry.check_inventory(installed_root, installed_files) == report["installed_inventory_sha256"],
                     "installed payload changed during actual MCP")
        base.require(entry.check_inventory(native_root, native_files) == report["native_inventory_sha256"]
            and base.capture(bundle)[1]["sha256"] == bundle_sha, "native package paths or bytes changed during actual MCP")
        for launcher in launchers.values():
            base.require(base.canonical(base.capture(Path(launcher["path"]))[1]) == base.canonical(launcher["identity"]),
                         "installed entry executable changed")
        report["checks"]["installed_payload_matches_wheel_before_and_after"] = True
        report["checks"]["package_native_paths_and_bytes_preserved"] = True
        base.require(base.canonical(base.capture(runtime)[1]) == base.canonical(report["runtime_binary"]),
                     "installed qualification did not preserve the retained Runtime executable")
        report["checks"]["same_retained_runtime_binary_before_and_after"] = True
        after = {"runtime": base.source_snapshot(runtime_source, args.expected_runtime_source),
                 "hepta": base.source_snapshot(hepta, pair.HEPTA_SOURCE)}
        base.require(base.canonical(after) == base.canonical(source_before), "fixed source pair changed during installed MCP")
        base.write_json(output / "sources-after.json", after)
        report["sources_after"] = {name: {key: value[key] for key in ("commit", "tree")} for name, value in after.items()}
        base.require(base.capture(args.installation_report, maximum=16 << 20)[0] == wheel_raw
            and base.capture(common / "report.json", maximum=64 << 20)[0] == source_report_raw
            and base.capture(cold_path, maximum=4 << 20)[0] == cold_raw,
            "an original qualification receipt changed")
        report["checks"]["fixed_candidate_source_preserved"] = True
        if args.environment_profile == PRIVATE_LOCAL_ENVIRONMENT:
            report["operator_controller_after"] = controller_inventory()
            base.require(base.canonical(report["operator_controller_after"])
                == base.canonical(report["operator_controller"]), "operator controller source changed during qualification")
        base.require(set(report["checks"]) == pair.REQUIRED_CHECKS | EXTRA_CHECKS
            and all(value is True for value in report["checks"].values()),
            "installed MCP did not run every original positive, refusal and source control")
        scenario_complete = True
    except BaseException as exc:
        report["status"] = "HOLD"
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        if not scenario_complete and transport is not None:
            try:
                jobs = helper.job_ids(transport, journal)
                for job_id in jobs:
                    status = helper.generic_call(transport, "process_status", {"host": "loopback", "job_id": job_id}, journal)
                    if status.get("terminal_publication_confirmed") is not True:
                        helper.generic_call(transport, "process_cancel", {"host": "loopback", "job_id": job_id}, journal)
                        terminal = helper.generic_call(transport, "process_wait",
                            {"host": "loopback", "job_id": job_id, "timeout_seconds": 30}, journal)
                        if terminal.get("terminal_publication_confirmed") is not True:
                            cleanup_errors.append("original job termination unconfirmed: " + job_id)
                report["cleanup_original_job_ids"] = jobs
                failed = {call["response"]["operation"]["job_id"] for call in calls
                    if call.get("response", {}).get("status") == "unknown"
                    and call["response"].get("operation", {}).get("host") == "loopback"
                    and type(call["response"]["operation"].get("job_id")) is str}
                report["failed_worker_outputs"] = []
                for job_id in sorted(failed):
                    base.require(job_id in jobs, "failed response named a foreign owner")
                    report["failed_worker_outputs"].append(helper.retain_failed_worker_output(
                        transport, job_id, output, journal, directory_name="hold-original-" + job_id))
            except Exception as exc:
                cleanup_errors.append("original job reconciliation: " + str(exc))
        if consumer is not None:
            try:
                consumer.close()
            except Exception as exc:
                cleanup_errors.append("consumer: " + str(exc))
        try:
            close_transport()
        except Exception as exc:
            cleanup_errors.append("MCP: " + str(exc))
        if ssh is not None:
            try:
                cleanup_errors.extend(ssh.close())
            except Exception as exc:
                cleanup_errors.append("SSH: " + str(exc))
        report["cleanup_errors"] = cleanup_errors
        report["status"] = "PASS" if scenario_complete and not cleanup_errors else "HOLD"
        report["scope"]["installed_MCP_verified"] = report["status"] == "PASS"
        if report["status"] == "PASS" and args.environment_profile == PRIVATE_LOCAL_ENVIRONMENT:
            try:
                report["operator_admission"] = admit_report(report, sources=source_before,
                    binary=report["runtime_binary"], client_sha256=report["client_sha256"],
                    wheel=wheel, wheel_raw=wheel_raw, source_mcp_raw=source_report_raw,
                    cold_raw=cold_raw, native_files=native_files, environment_profile=PRIVATE_LOCAL_ENVIRONMENT,
                    private_fixture_sha256=environment_binding["fixture_sha256"],
                    operator_controller=report["operator_controller"])
            except BaseException as exc:
                report["status"] = "HOLD"
                report["scope"]["installed_MCP_verified"] = False
                report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
        save()
        journal.close()
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "runtime-source", "hepta", "installed-root", "native-root", "common",
                 "cold-report", "installation-report", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--expected-runtime-source", required=True)
    parser.add_argument("--allow-disposable-sshd", action="store_true")
    parser.add_argument("--environment-profile", choices=(GITHUB_ENVIRONMENT, PRIVATE_LOCAL_ENVIRONMENT),
                        default=GITHUB_ENVIRONMENT)
    parser.add_argument("--allow-private-local-sshd", action="store_true")
    parser.add_argument("--private-local-root", type=Path)
    args = parser.parse_args(argv)
    report = qualify(args)
    print(json.dumps({"schema": report["schema"], "status": report["status"],
        "checks": report["checks"], "output": str(args.output / "report.json")}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
