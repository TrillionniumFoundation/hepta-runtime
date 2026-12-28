#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Freeze the registered HIA contract and verify an actual native tools/list.

The HIA-only contract uses an exact build-profile allowlist: twelve current tools
or one of two separate eleven-tool native families. It does not replace the
full-operator facade's whole-catalog pin or publish additional tools through
the separate public gateway policy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from mcp_tool_contract import ANNOTATIONS, ToolContract, canonical, make_contract

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "src/mcp/hia_tool_catalog.json"
BUILD_CONTRACTS = {
    "default": CATALOG_PATH,
    "c703-native-v1": ROOT / "src/mcp/hia_tool_catalog_c703_native_v1.json",
    "native-collection-v1": ROOT / "src/mcp/hia_tool_catalog_native_collection_v1.json",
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
BUILD_TOOL_NAMES = {"default": TOOL_NAMES, "c703-native-v1": LEGACY_TOOL_NAMES,
                    "native-collection-v1": LEGACY_TOOL_NAMES}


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
    args = parser.parse_args()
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
                      "actual_native_catalog_verified": args.native_tools is not None}, sort_keys=True))


if __name__ == "__main__":
    main()
