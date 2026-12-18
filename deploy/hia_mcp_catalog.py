#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Freeze the registered HIA contract and verify an actual native tools/list.

The Worker contract uses an exact build-profile allowlist: twelve current tools
or the unchanged eleven-tool C703 family. An advertised controller-only
hia_observe route must separately match its complete reviewed definition. It is
not part of the frozen Worker contract. This verifier does not replace the
full-operator facade's whole-catalog pin or the public gateway policy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from mcp_tool_contract import ANNOTATIONS, ToolContract, canonical, make_contract

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "src/mcp/hia_tool_catalog.json"
OBSERVER_PATH = ROOT / "deploy/contracts/hepta-hia-observe-controller-v1.json"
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


def tool_names(build_contract_profile):
    catalog_path(build_contract_profile)
    return BUILD_TOOL_NAMES[build_contract_profile]


def registered_tools(build_contract_profile="default"):
    catalog = json.loads(catalog_path(build_contract_profile).read_bytes())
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
    # Older Worker-only listings remain valid. If the controller observer is
    # advertised, validate its complete typed definition before excluding it
    # from the Worker family. No other hia_* extension is permitted.
    observers = [tool for tool in listing if tool["name"] == "hia_observe"]
    if len(observers) > 1:
        raise ValueError("Actual native HIA registration has a duplicate controller observer")
    if observers:
        reviewed_observer = json.loads(OBSERVER_PATH.read_bytes())
        if canonical(observers[0]) != canonical(reviewed_observer):
            raise ValueError("Actual HIA hia_observe differs from its reviewed controller definition")
    actual = [tool for tool in listing
              if tool["name"].startswith("hia_") and tool["name"] != "hia_observe"]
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
    result = make_contract(registered_tools(build_contract_profile))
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
