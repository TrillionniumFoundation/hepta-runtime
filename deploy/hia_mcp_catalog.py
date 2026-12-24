#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Freeze the registered HIA contract and verify an actual native tools/list.

The HIA-only contract uses an exact build-profile allowlist: twelve current tools
or the unchanged eleven-tool C703 family. It does not replace the full-operator facade's whole-catalog pin or
publish additional tools through the separate public gateway policy.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path

from mcp_tool_contract import ANNOTATIONS, ToolContract, canonical, make_contract

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "src/mcp/hia_tool_catalog.json"
BUILD_CONTRACTS = {
    "default": CATALOG_PATH,
    "c703-native-v1": ROOT / "src/mcp/hia_tool_catalog_c703_native_v1.json",
}


def catalog_path(build_contract_profile):
    try:
        return BUILD_CONTRACTS[build_contract_profile]
    except KeyError:
        raise ValueError("Unknown reviewed HIA build contract profile") from None
LEGACY_TOOL_NAMES = frozenset({
    "hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
    "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback",
})
TOOL_NAMES = LEGACY_TOOL_NAMES | {"hia_slot_status"}
BUILD_TOOL_NAMES = {"default": TOOL_NAMES, "c703-native-v1": LEGACY_TOOL_NAMES}

# Declaration locations, not another copy of the profile values. These are the
# finite selectors used by the shipped current configuration examples. The
# source-pair workflow checks the complete Git bytes before reading these files.
WORKER_PROFILE_SOURCES = {
    "selfhost_delivery_profile": ("hia_emit", (
        ("hepta/hia_compiler_producer.py", "SELFHOST_SCALAR_SHARED_DELIVERY"),
        ("hepta/hia_compiler_producer.py", "SELFHOST_SCALAR_LEAF_DELIVERY"))),
    "selfhost_execution_profile": ("hia_evaluate", (
        ("hepta/hia_compiler_producer.py", "SELFHOST_SCALAR_SHARED_EXECUTION"),
        ("hepta/hia_compiler_producer.py", "SELFHOST_SCALAR_LEAF_EXECUTION"))),
    "hosted_scalar_object_profile": ("hia_emit", (
        ("hepta/hia_arm64_scalar.py", "PROFILE"),
        ("hepta/hia_android_arm64_scalar.py", "PROFILE"))),
    "hosted_x64_scalar_leaf_module_plan_profile": ("hia_emit", (
        ("hepta/hia_x64_scalar_leaf_module_plan.py", "PROFILE"),)),
    "hosted_scalar_module_object_profile": ("hia_emit", (
        ("hepta/hia_arm64_scalar_module.py", "MACOS_MODULE_PROFILE"),
        ("hepta/hia_arm64_scalar_module.py", "ANDROID_MODULE_PROFILE"))),
    "complete_pipeline_source_profile": ("hia_emit", (
        ("hepta/hia_complete_pipeline_producer.py", "PROFILE"),)),
    "scalar_call_execution_profile": ("hia_evaluate", (
        ("hepta/hia_scalar_call_execution_scope.py", "PROFILE"),)),
}


def tool_names(build_contract_profile):
    catalog_path(build_contract_profile)
    return BUILD_TOOL_NAMES[build_contract_profile]


def registered_tools(build_contract_profile="default"):
    catalog = json.loads(catalog_path(build_contract_profile).read_bytes())
    return registered_tools_from_catalog(catalog, build_contract_profile)


def registered_tools_from_catalog(catalog, build_contract_profile="default"):
    """Apply the same closed registration rules to an explicit source catalog."""
    tools = catalog["tools"]
    expected_names = tool_names(build_contract_profile)
    if len(tools) != len(expected_names) or {tool["name"] for tool in tools} != expected_names:
        raise ValueError("HIA registry and exact reviewed allowlist differ")
    result = []
    for tool in tools:
        definition = dict(tool)
        definition["title"] = tool["name"].replace("_", " ").upper()
        result.append(definition)
    return result


def native_tools(value):
    if isinstance(value, dict) and "result" in value:
        value = value["result"]
    if isinstance(value, dict):
        # An exact family comparison needs the complete observation. A page
        # can contain all known tools while later pages add HIA routes.
        # MCP only signals the final page by omitting this opaque cursor.
        if "nextCursor" in value:
            raise ValueError("Complete tools/list required; collect every page before verification")
        value = value.get("tools")
    if not isinstance(value, list):
        raise ValueError("An actual tools/list result is required")
    return value


def verify_native(value, build_contract_profile="default"):
    listing = native_tools(value)
    if any(not isinstance(tool, dict) or not isinstance(tool.get("name"), str)
           for tool in listing):
        raise ValueError("Actual tools/list contains an invalid tool definition")
    actual = [tool for tool in listing if tool["name"].startswith("hia_")]
    expected_names = tool_names(build_contract_profile)
    if len(actual) != len(expected_names) or {tool.get("name") for tool in actual} != expected_names:
        raise ValueError("Actual native HIA registration differs from the exact allowlist")
    expected = {tool["name"]: tool for tool in registered_tools(build_contract_profile)}
    for tool in actual:
        required = expected[tool["name"]]
        for key in ("name", "title", "description", "inputSchema", "outputSchema"):
            # Python equality collapses JSON false/0 and true/1, including
            # nested schema members. Compare the same typed canonical bytes
            # used by the contract digest before accepting a live definition.
            if canonical(tool.get(key)) != canonical(required[key]):
                raise ValueError(f"Actual HIA {tool['name']} {key} differs from its reviewed definition")
        annotations = tool.get("annotations")
        if (not isinstance(annotations, dict)
                or any(type(annotations.get(key)) is not bool
                       or annotations[key] is not required["annotations"][key]
                       for key in ANNOTATIONS)):
            raise ValueError(f"Actual HIA {tool['name']} operation annotations differ")
    return actual


def verify_worker_profiles(configurations, core_source=None):
    """Check current example catalog/profile declarations without launching Core.

    This is an early consistency check, not installation or execution
    qualification. The caller must separately bind ``core_source`` to its exact
    selected commit and check all source bytes. Runtime still validates complete
    operator selections and actual Worker replies through its existing paths.
    """
    raw = catalog_path("default").read_bytes()
    catalog_digest = hashlib.sha256(raw).hexdigest()
    tools = {tool["name"]: tool for tool in registered_tools()}
    if core_source is not None:
        core_source = Path(core_source)
        if (core_source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").read_bytes() != raw:
            raise ValueError("Selected Core and Runtime catalog bytes differ")
    accepted = {}
    parsed = {}
    for field, (tool, sources) in WORKER_PROFILE_SOURCES.items():
        schema = tools[tool]["outputSchema"]["properties"]["result"]["properties"][field]
        values = schema.get("enum", [schema.get("const")])
        if (not isinstance(values, list) or not values
                or any(type(value) is not str or not value for value in values)
                or len(set(values)) != len(values)):
            raise ValueError("Finite string profile declaration required: " + field)
        accepted[field] = set(values)
        if core_source is not None:
            declared = []
            for relative, name in sources:
                if relative not in parsed:
                    parsed[relative] = ast.parse((core_source / relative).read_bytes(), filename=relative)
                assignments = [node.value for node in parsed[relative].body
                    if isinstance(node, ast.Assign) and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name]
                if (len(assignments) != 1 or not isinstance(assignments[0], ast.Constant)
                        or type(assignments[0].value) is not str):
                    raise ValueError("One literal Core profile declaration required: " + relative + ":" + name)
                declared.append(assignments[0].value)
            if len(set(declared)) != len(declared) or set(declared) != accepted[field]:
                raise ValueError("Selected Core profile differs from Runtime catalog: " + field)
    for configuration in configurations:
        worker = configuration.get("hia_worker") if isinstance(configuration, dict) else None
        if not isinstance(worker, dict) or worker.get("catalog_sha256") != catalog_digest:
            raise ValueError("Worker configuration differs from the current catalog binding")
        for field, value in worker.items():
            if field.endswith("_profile"):
                if field not in accepted or type(value) is not str or value not in accepted[field]:
                    raise ValueError("Worker profile differs from the current catalog declaration: " + field)


def freeze(build_contract_profile="default"):
    catalog = json.loads(catalog_path(build_contract_profile).read_bytes())
    return freeze_catalog(catalog, build_contract_profile)


def freeze_catalog(catalog, build_contract_profile="default"):
    result = make_contract(registered_tools_from_catalog(catalog, build_contract_profile))
    result["name"] = "Hepta HIA Agent Native Tools"
    if build_contract_profile != "default":
        result["name"] += " — " + build_contract_profile
    result["execution_backend"] = "Pinned HIA worker through the existing native durable process owner"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-tools", type=Path, help="Actual tools/list JSON to verify before freezing")
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--build-contract-profile", choices=tuple(BUILD_CONTRACTS), default="default")
    parser.add_argument("--worker-config", type=Path, nargs="+", default=[],
                        help="Check current worker configuration catalog/profile declarations before freezing")
    parser.add_argument("--profile-core-source", type=Path,
                        help="Compare profile declarations with an independently source-checked Core checkout")
    args = parser.parse_args()
    if args.profile_core_source is not None and not args.worker_config:
        parser.error("--profile-core-source requires --worker-config")
    if args.worker_config:
        if args.build_contract_profile != "default":
            parser.error("current worker configuration checks require the default build contract")
        verify_worker_profiles([json.loads(path.read_bytes()) for path in args.worker_config],
                               args.profile_core_source)
    if args.native_tools:
        verify_native(json.loads(args.native_tools.read_bytes()), args.build_contract_profile)
    contract = freeze(args.build_contract_profile)
    ToolContract(contract).verify_integrity()
    payload = json.dumps(contract, ensure_ascii=False, indent=2, sort_keys=True).encode() + b"\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(payload)
    print(json.dumps({"contract_file_sha256": hashlib.sha256(payload).hexdigest(),
                      "contract_catalog_sha256": contract["catalog_sha256"],
                      "hia_catalog_file_sha256": hashlib.sha256(catalog_path(args.build_contract_profile).read_bytes()).hexdigest(),
                      "tool_count": len(tool_names(args.build_contract_profile)),
                      "worker_profile_configurations_checked": len(args.worker_config),
                      "core_profile_declarations_checked": args.profile_core_source is not None,
                      "actual_native_catalog_verified": args.native_tools is not None}, sort_keys=True))


if __name__ == "__main__":
    main()
