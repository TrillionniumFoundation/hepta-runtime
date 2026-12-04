#!/usr/bin/env python3
"""Capture the original derived Codex/MCP input without admitting a model call.

This is an independent observer. Its private campaign, complete original input,
CLI logs and per-cell invocation remain outside every model-visible directory.
It neither creates credentials nor treats an inspection as a maintenance trial.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import time

COHORT = "181da0936f568f1d4868bedd98b56c71d2b1ec650e53e6253e51e0d981f54077"
MCP = "2fcd640f9c33b1cab52063b89e3c21235aecee3e3d3a7d4231462ef99169bca1"
UPSTREAM = "44918ea10c0f99151c6710411b4322c2f5c96bea"
UPSTREAM_TREE = "6c4d9c247f20ef879c8572eec76798edf9e96425"
# The independently materialized import has the exact original 5389-file Git tree.
SOURCE_IMPORT = "65ff1dc04ebdfba864f46cd9c520d48fc9359753"
NATIVE = "7dbe3f18f329be0124ba1af55bad4358654262e1b0503a7745b56b9f3b76057e"
COMPONENTS = {"hia_maintenance_adapter.py", "hia_maintenance_isolation.py",
    "hia_maintenance_oracle_worker.py", "hia_maintenance_oracles.py",
    "hia_maintenance_materialize.py", "hia_maintenance_register.py"}
FEATURES = ("shell_tool", "apps", "plugins", "memories", "multi_agent",
    "browser_use", "browser_use_external", "in_app_browser", "computer_use",
    "image_generation", "code_mode", "code_mode_host")
TOOLS = ("maintenance_describe", "maintenance_read", "maintenance_plan",
    "maintenance_candidate", "maintenance_probe", "maintenance_check",
    "maintenance_finish", "maintenance_status")
PERSISTENCE = {"sqlite": "per-cell-persistent", "logs": "per-cell-persistent",
    "authentication_home": "unchanged", "output_cap_bytes": 16 << 20}
WIRE_PROFILE = "frozen-native-maintenance-namespace-eight-v1"
CATALOG_SHA256 = "63dfce5dd077dda88a6b4cc2e47bf7719c5df9a9218d55cde913ccf1c8fa243f"
REASONING_REQUEST_OVERRIDE = {"model_supports_reasoning_summaries": True,
    "reasoning_effort": "high", "provider_support_proven": False}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "duplicate object key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
        parse_constant=lambda _: require(False, "non-finite JSON value"))


def regular(path, maximum):
    path = Path(path)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(descriptor)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_size <= maximum, "source must be one bounded regular file")
        raw = bytearray()
        while len(raw) <= maximum:
            part = os.read(descriptor, min(65536, maximum + 1 - len(raw)))
            if not part:
                break
            raw.extend(part)
        after = os.fstat(descriptor)
        observed = path.stat(follow_symlinks=False)
        def identity(value):
            return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
                value.st_size, value.st_mtime_ns, value.st_ctime_ns)
        require(identity(before) == identity(after) == identity(observed)
            and len(raw) == before.st_size, "source changed while reading")
        return bytes(raw)
    finally:
        os.close(descriptor)


def save_new(path, value):
    raw = encoded(value) + b"\n"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o400)
    try:
        view = memoryview(raw)
        while view:
            view = view[os.write(descriptor, view):]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    parent = os.open(Path(path).parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    return digest(raw)


def registered_mcp(tools, registration):
    tools, registration = Path(tools).resolve(strict=True), Path(registration).resolve(strict=True)
    raw = regular(registration, 4 << 20)
    require(digest(raw) == COHORT, "the original eight-task registration changed")
    value = strict_json(raw)
    require(set(value["components"]) == COMPONENTS, "component inventory changed")
    for name, expected in value["components"].items():
        require(digest(regular(tools / name, 4 << 20)) == expected, "registered component changed")
    require(digest(regular(tools / "hia_maintenance_mcp.py", 4 << 20)) == MCP,
        "the frozen source-bound MCP changed")
    spec = importlib.util.spec_from_file_location("hia_maintenance_inspected_mcp",
        tools / "hia_maintenance_mcp.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    admitted = module.reg.load_registration(registration, COHORT)
    require(tuple(module.TOOLS) == TOOLS, "maintenance catalog changed")
    return module, admitted


def public_prompt(task):
    public = {"task_id": task["task_id"],
        "parent_commit": task["requirement"]["parent_commit"],
        "requirement": task["requirement"]["public"],
        "allowed_existing_symbols": task["requirement"]["allowed_existing_symbols"]}
    return ("Maintain the frozen historical repository project using only its maintenance MCP. "
        "Call maintenance_describe, inspect the original source, and use up to four maintenance_plan "
        "decision rounds to adapt your work to public checks and observed results. Each plan must "
        "include your own preferred continuation and the same explicit forecasts. Read and verify "
        "as needed within a round. Propose a scoped semantic repair when warranted, or retain v0. "
        "Preserve unrelated original code. Finish by calling maintenance_finish with your decision. "
        "The terminal independent assessment is withheld and cannot be used as feedback. "
        "The model is gpt-6.1-sol with high reasoning. The complete conservative model-token "
        "budget is 125000 and the original cell deadline is 1800 seconds.\n"
        + encoded(public).decode())


def cli_state_paths(config):
    config = Path(config)
    require(config.is_absolute() and ".." not in config.parts, "absolute frozen cell config required")
    return {"sqlite_home": config.parent / "cli-state", "log_dir": config.parent / "cli-logs"}


def prepare_cli_state(config):
    paths = cli_state_paths(config)
    for path in paths.values():
        path.mkdir(mode=0o700)
    return paths


def arguments(python, mcp, config, config_sha256, neutral, prompt, native):
    # This official override fixes the requested wire effort only. It is not
    # evidence that an account or provider serves the frozen model.
    overrides = ['model_reasoning_effort="high"', 'model_supports_reasoning_summaries=true',
        'approval_policy="never"']
    overrides.extend(name + "=" + json.dumps(str(path))
        for name, path in cli_state_paths(config).items())
    overrides.extend("features." + name + "=false" for name in FEATURES)
    server = "mcp_servers.hia_maintenance."
    mcp_args = ["-I", "-B", str(mcp), "--cell-config", str(config),
        "--expected-config-sha256", config_sha256,
        "--native-evaluator", str(native["binary"]), "--native-build-receipt",
        str(native["receipt"]), "--native-source", str(native["source"])]
    overrides.extend([
        server + "command=" + json.dumps(str(python)),
        server + "args=" + json.dumps(mcp_args),
        server + "required=true",
        server + "enabled_tools=" + json.dumps(list(TOOLS)),
        server + "startup_timeout_sec=30",
        server + "tool_timeout_sec=180"])
    result = ["--json", "--ephemeral", "--ignore-user-config", "--strict-config",
        "--sandbox", "read-only", "--skip-git-repo-check", "--cd", str(neutral),
        "--model", "gpt-6.1-sol"]
    for override in overrides:
        result.extend(["-c", override])
    result.append(prompt)
    return result


def captured_tools(request, catalog):
    require(type(catalog) is list and all(type(item) is dict for item in catalog),
        "complete original MCP catalog is required")
    canonical = sorted(catalog, key=lambda item: item["name"])
    require(digest(encoded(canonical)) == CATALOG_SHA256, "frozen original MCP catalog changed")
    tools = request.get("tools")
    require(type(tools) is list and len(tools) == 1, "one complete maintenance namespace is required")
    namespace = tools[0]
    require(type(namespace) is dict and set(namespace) == {"type", "name", "description", "tools"}
        and namespace["type"] == "namespace" and namespace["name"] == "mcp__hia_maintenance"
        and namespace["description"] == "Tools in the mcp__hia_maintenance namespace.",
        "original namespace contract changed")
    members = namespace["tools"]
    require(type(members) is list and len(members) == len(TOOLS), "complete eight-tool namespace is required")
    expected = {item["name"]: item for item in catalog}
    require(set(expected) == set(TOOLS) and len(expected) == len(catalog) == 8,
        "frozen tool identities changed")
    observed = {}
    for item in members:
        require(type(item) is dict and set(item) == {"type", "name", "description", "parameters", "strict"}
            and item["type"] == "function" and item["strict"] is False,
            "unregistered function metadata or tool kind")
        name = item["name"]
        require(type(name) is str and name in expected and name not in observed,
            "foreign or duplicate model tool")
        require(encoded(item["parameters"]) == encoded(expected[name]["inputSchema"]),
            "model-visible MCP schema changed")
        require(item["description"] == expected[name]["description"],
            "model-visible MCP description changed")
        observed[name] = item
    require(set(observed) == set(expected), "model-visible MCP catalog is incomplete")
    return {"count": len(observed), "sha256": digest(encoded(tools)),
        "parameters_equal_registered_catalog": True, "wire_profile": WIRE_PROFILE,
        "frozen_catalog_sha256": CATALOG_SHA256, "original_request_reencoded": False}


def schema_differences(expected, observed, pointer=""):
    """Report every exact difference without deleting or normalizing constraints."""
    if type(expected) is not type(observed):
        return [{"pointer": pointer, "expected": expected, "observed": observed}]
    if type(expected) is dict:
        result = []
        for name in sorted(set(expected) | set(observed)):
            path = pointer + "/" + name.replace("~", "~0").replace("/", "~1")
            if name not in expected:
                result.append({"pointer": path, "expected_absent": True, "observed": observed[name]})
            elif name not in observed:
                result.append({"pointer": path, "expected": expected[name], "observed_absent": True})
            else:
                result.extend(schema_differences(expected[name], observed[name], path))
        return result
    if expected != observed:
        return [{"pointer": pointer, "expected": expected, "observed": observed}]
    return []


def audit_original_request(request, catalog, count_request_admissible):
    """Inspect the untouched original request; observations never grant admission."""
    require(type(request) is dict, "original request must be an object")
    require(type(catalog) is list and all(type(item) is dict for item in catalog),
        "registered MCP catalog must be complete")
    expected = {item["name"]: item for item in catalog}
    require(len(expected) == len(catalog) == len(TOOLS) and set(expected) == set(TOOLS),
        "registered MCP catalog changed")
    reasoning = request.get("reasoning")
    effort = reasoning.get("effort") if type(reasoning) is dict else None
    failures = []
    if request.get("model") != "gpt-6.1-sol":
        failures.append("frozen_model_not_present_in_original_wire")
    if effort != "high":
        failures.append("frozen_high_effort_not_present_in_original_wire")
    tools = request.get("tools")
    visible, candidates, malformed = [], [], []
    if type(tools) is not list:
        malformed.append("tools_is_not_array")
        tools = []
    for index, item in enumerate(tools):
        if type(item) is not dict:
            malformed.append("tool_%d_is_not_object" % index)
            continue
        kind, name = item.get("type"), item.get("name")
        visible.append({"index": index, "type": kind, "name": name,
            "sha256": digest(encoded(item))})
        if kind == "namespace" and name == "mcp__hia_maintenance":
            children = item.get("tools")
            if type(children) is not list:
                malformed.append("maintenance_namespace_tools_is_not_array")
                continue
            for child in children:
                if type(child) is dict and child.get("type") == "function":
                    candidates.append((child.get("name"), child, "namespace"))
                else:
                    malformed.append("maintenance_namespace_child_is_not_function")
        elif kind == "function" and type(name) is str and name.startswith("mcp__hia_maintenance__"):
            candidates.append((name.removeprefix("mcp__hia_maintenance__"), item, "flat"))
    observed, duplicate, foreign = {}, [], []
    for name, item, shape in candidates:
        if type(name) is not str or name not in expected:
            foreign.append(name)
        elif name in observed:
            duplicate.append(name)
        else:
            observed[name] = (item, shape)
    members = []
    for name, item in expected.items():
        actual, shape = observed.get(name, ({}, None))
        differences = schema_differences(item["inputSchema"], actual.get("parameters"))
        members.append({"name": name, "shape": shape, "present": name in observed,
            "description_equal": actual.get("description") == item["description"],
            "schema_exactly_equal": not differences, "schema_differences": differences})
    catalog_complete = (set(observed) == set(expected) and not duplicate
        and not foreign and not malformed)
    schema_exact = catalog_complete and all(item["schema_exactly_equal"] for item in members)
    if not catalog_complete:
        failures.append("registered_mcp_members_missing_duplicate_foreign_or_malformed")
    if not schema_exact:
        failures.append("registered_mcp_parameters_changed_in_original_wire")
    if not all(item["description_equal"] for item in members):
        failures.append("registered_mcp_descriptions_changed_in_original_wire")
    strict_catalog = None
    try:
        strict_catalog = captured_tools(request, catalog)
    except (ValueError, KeyError, TypeError) as error:
        failures.append("original_strict_tool_profile_refused")
        strict_error = {"type": type(error).__name__, "message": str(error)}
    else:
        strict_error = None
    if count_request_admissible is not True:
        failures.append("public_count_request_contract_refused")
    return {"schema": "hepta.runtime.codex-maintenance-original-request-audit.v1",
        "model_observed": request.get("model"), "reasoning_observed": reasoning,
        "visible_tool_entries": visible, "registered_mcp_members": members,
        "registered_mcp_members_complete": catalog_complete,
        "registered_mcp_parameters_exact": schema_exact,
        "duplicate_members": duplicate, "foreign_members": foreign,
        "malformed": malformed, "strict_catalog": strict_catalog,
        "strict_catalog_error": strict_error, "blockers": failures,
        "original_request_mutated": False, "provider_admitted": False,
        "inspection_qualified": not failures}


def freeze(args):
    module, registered = registered_mcp(args.tools, args.registration)
    require(re.fullmatch(r"[0-9a-f]{40}", args.runtime_commit), "explicit observer runtime commit required")
    image = regular(args.cli, 4 << 30)
    require(image.startswith(b"\x7fELF") and digest(image) == args.expected_cli_sha256,
        "the independently built CLI image changed")
    source_raw = regular(args.source_receipt, 4 << 20)
    source = strict_json(source_raw)
    require(digest(source_raw) == args.expected_source_receipt_sha256
        and source["status"] == "APPLIED_VERIFIED"
        and source["upstream_commit_observed"] in (UPSTREAM, SOURCE_IMPORT)
        and source["upstream_tree"] == UPSTREAM_TREE
        and source["verified_upstream_files"] == 5389
        and source["model_requests"] == 0 and source["provider_admitted"] is False,
        "complete original Codex source closure is missing")
    native = {"binary": str(args.native_evaluator.resolve(strict=True)),
        "receipt": str(args.native_build_receipt.resolve(strict=True)),
        "source": str(args.native_source.resolve(strict=True))}
    module.a.NativeNDU(native["binary"], native["receipt"], native["source"]).admit()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False, mode=0o700)
    for name in ("journals", "neutral-cwd", "cells"):
        (root / name).mkdir(mode=0o700)
    campaign = {"schema": "hepta.runtime.codex-maintenance-cli-campaign.v1",
        "upstream_commit": UPSTREAM, "registration": str(args.registration.resolve(strict=True)),
        "registration_sha256": COHORT, "journal_directory": str(root / "journals"),
        "derived_cli_sha256": args.expected_cli_sha256, "runtime_commit": args.runtime_commit,
        "native_evaluator_sha256": NATIVE}
    campaign_sha = save_new(root / "campaign.json", campaign)
    frozen = {"schema": "hepta.runtime.codex-maintenance-inspection-authority.v2",
        "campaign": str(root / "campaign.json"), "campaign_sha256": campaign_sha,
        "source_receipt": str(args.source_receipt.resolve(strict=True)),
        "source_receipt_sha256": args.expected_source_receipt_sha256,
        "source_origin_commit_observed": source["upstream_commit_observed"],
        "cli": str(args.cli.resolve(strict=True)), "cli_sha256": args.expected_cli_sha256,
        "tools": str(args.tools.resolve(strict=True)), "mcp_sha256": MCP,
        "registration": campaign["registration"], "registration_sha256": COHORT,
        "python": registered["python"], "python_sha256": module.reg.PYTHON_SHA256,
        "runtime_commit": args.runtime_commit, "native": native, "cli_persistence": PERSISTENCE,
        "wire_profile": WIRE_PROFILE, "frozen_catalog_sha256": CATALOG_SHA256,
        "reasoning_request_override": REASONING_REQUEST_OVERRIDE,
        "slots": [{"task_index": index, "task_id": task["task_id"], "arm": arm}
            for index, task in enumerate(registered["tasks"]) for arm in ("ordinary", "ndu")],
        "provider_admitted": False, "real_model_comparison_qualified": False}
    frozen_sha = save_new(root / "inspection-authority.json", frozen)
    return {"authority": str(root / "inspection-authority.json"), "authority_sha256": frozen_sha,
        "status": "FROZEN_FOR_INSPECTION_ONLY", "model_requests": 0, "provider_admitted": False}


def inspect(args):
    authority_raw = regular(args.authority, 4 << 20)
    require(digest(authority_raw) == args.expected_authority_sha256, "inspection authority changed")
    authority = strict_json(authority_raw)
    require(authority["schema"] == "hepta.runtime.codex-maintenance-inspection-authority.v2"
        and authority["provider_admitted"] is False and authority["cli_persistence"] == PERSISTENCE
        and authority["wire_profile"] == WIRE_PROFILE
        and authority["frozen_catalog_sha256"] == CATALOG_SHA256
        and authority["reasoning_request_override"] == REASONING_REQUEST_OVERRIDE,
        "only the no-model inspection and persistent-state profile is admitted")
    require(0 <= args.task_index < 8 and args.arm in ("ordinary", "ndu"), "unregistered cell")
    module, registered = registered_mcp(authority["tools"], authority["registration"])
    campaign_raw = regular(authority["campaign"], 1 << 20)
    require(digest(campaign_raw) == authority["campaign_sha256"], "campaign changed")
    campaign = strict_json(campaign_raw)
    require(digest(regular(authority["cli"], 4 << 30)) == authority["cli_sha256"]
        == campaign["derived_cli_sha256"], "derived CLI image changed")
    require(digest(regular(authority["source_receipt"], 4 << 20))
        == authority["source_receipt_sha256"], "derived CLI source receipt changed")
    require(digest(regular(authority["python"], 100 << 20)) == authority["python_sha256"],
        "registered Python image changed")
    task = registered["tasks"][args.task_index]
    require({"task_index": args.task_index, "task_id": task["task_id"], "arm": args.arm}
        in authority["slots"], "cell absent from frozen campaign")
    root = Path(authority["campaign"]).parent
    cell = root / "cells" / ("task-%02d-%s" % (args.task_index, args.arm))
    prepared = module.prepare_cell(authority["registration"], COHORT, task["task_id"],
        args.arm, cell, origin="control")
    config = strict_json(regular(prepared["config"], 1 << 20))
    require(Path(prepared["config"]).parent == cell, "cell storage authority changed")
    state_paths = prepare_cli_state(prepared["config"])
    prompt = public_prompt(task)
    original = arguments(authority["python"], Path(authority["tools"]) / "hia_maintenance_mcp.py",
        prepared["config"], prepared["config_sha256"], root / "neutral-cwd", prompt, authority["native"])
    invocation = {"schema": "hepta.runtime.codex-maintenance-cli-invocation.v1",
        "mode": "inspect-only", "campaign": authority["campaign"],
        "campaign_sha256": authority["campaign_sha256"], "task_index": args.task_index,
        "arm": args.arm, "cell_config": prepared["config"],
        "cell_config_sha256": prepared["config_sha256"],
        "original_arguments_sha256": digest(encoded(original)),
        "public_prompt_sha256": digest(prompt.encode())}
    invocation_path = cell / "invocation.json"
    invocation_sha = save_new(invocation_path, invocation)
    deadline = config["started_monotonic_ns"] + 1800 * 1_000_000_000
    remaining = (deadline - time.monotonic_ns()) / 1e9
    require(0 < remaining <= 1800, "original cell deadline exhausted during preparation")
    argv = [authority["cli"], "--maintenance-authority", str(invocation_path),
        "--maintenance-authority-sha256", invocation_sha, *original]
    call, stdout, stderr = module.a.run_owned(argv, cwd=root / "neutral-cwd", stdin=b"",
        output=cell / "original-cli", timeout_s=remaining, cleanup_s=3,
        memory_bytes=64 << 30, maximum_output=16 << 20)
    receipt_sha = module.a.digest(module.a.ordinary(cell / "original-cli" / "receipt.json"))
    ledger = module.a.Ledger(cell / "ledger")
    ledger.add("controller", "PASS" if call["status"] == "RETURNED" else "HOLD",
        start=call["start_monotonic_ns"], end=call["work_end_monotonic_ns"], receipt=receipt_sha)
    ledger.add("cleanup", "PASS" if call["termination_confirmed"] else "HOLD",
        start=call["work_end_monotonic_ns"], end=call["end_monotonic_ns"], receipt=receipt_sha)
    report = {"schema": "hepta.runtime.codex-maintenance-original-cli-inspection.v1",
        "status": "HOLD", "invocation_sha256": invocation_sha,
        "campaign_sha256": authority["campaign_sha256"], "task_index": args.task_index,
        "arm": args.arm, "original_cli_call_receipt_sha256": receipt_sha,
        "cli_persistence": PERSISTENCE, "wire_profile": WIRE_PROFILE,
        "reasoning_request_override": REASONING_REQUEST_OVERRIDE,
        "state_directories": {name: {"path": str(path),
            "entries": [{"name": item.name, "bytes": item.stat().st_size}
                for item in sorted(path.iterdir()) if item.is_file()]}
            for name, path in state_paths.items()},
        "real_model_comparison_qualified": False, "provider_admitted": False,
        "model_tokens": None, "money": None, "ledger": ledger.assessment()}
    try:
        require(call["status"] == "RETURNED" and call["termination_confirmed"]
            and call["returncode"] != 0, "original inspection did not return its guarded refusal")
        stem = "task-%02d-%s" % (args.task_index, args.arm)
        ingress_raw = regular(root / "journals" / (stem + ".ingress-receipt.json"), 16 << 20)
        ingress = strict_json(ingress_raw)
        original_raw = regular(root / "journals" / (stem + ".original-request.json"), 8 << 20)
        request = strict_json(original_raw)
        require(ingress["status"] == "CAPTURED_NO_PROVIDER_ADMISSION"
            and ingress["invocation_sha256"] == invocation_sha
            and ingress["campaign_sha256"] == authority["campaign_sha256"]
            and ingress["original_request_sha256"] == digest(original_raw)
            and ingress["input_count_requests"] == ingress["generation_requests"] == 0
            and ingress["provider_admitted"] is False
            and ingress["complete_usage"] is None
            and ingress["frozen_tool_scope_admissible"] is True,
            "original ingress evidence or independently enforced tool scope changed")
        audit = audit_original_request(request, module.catalog(), ingress["count_request_admissible"])
        report.update(ingress_receipt_sha256=digest(ingress_raw),
            original_request_sha256=digest(original_raw), capture_integrity_verified=True,
            original_request_audit=audit, count_request_admissible=ingress["count_request_admissible"],
            frozen_tool_scope_admissible=ingress["frozen_tool_scope_admissible"],
            typed_auth_kind=ingress["typed_auth_kind"], input_count_requests=0, generation_requests=0)
        require(audit["inspection_qualified"], "original request failed frozen profile: "
            + ", ".join(audit["blockers"]))
        report.update(status="CAPTURED_NO_MODEL", complete_tools=audit["strict_catalog"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
    save_new(cell / "inspection-report.json", report)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    frozen = commands.add_parser("freeze")
    for name in ("tools", "registration", "cli", "source-receipt", "native-evaluator",
                 "native-build-receipt", "native-source", "output"):
        frozen.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-cli-sha256", "expected-source-receipt-sha256", "runtime-commit"):
        frozen.add_argument("--" + name, required=True)
    capture = commands.add_parser("inspect")
    capture.add_argument("--authority", type=Path, required=True)
    capture.add_argument("--expected-authority-sha256", required=True)
    capture.add_argument("--task-index", type=int, required=True)
    capture.add_argument("--arm", choices=("ordinary", "ndu"), required=True)
    args = parser.parse_args()
    report = freeze(args) if args.command == "freeze" else inspect(args)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["status"] != "HOLD" else 1


if __name__ == "__main__":
    raise SystemExit(main())
