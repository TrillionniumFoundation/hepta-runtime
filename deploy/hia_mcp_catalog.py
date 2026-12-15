#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Freeze the registered HIA contract and verify an actual native tools/list.

The HIA-only contract is an explicit 12-tool allowlist for consumers that select
this family. It does not replace the full-operator facade's whole-catalog pin or
publish additional tools through the separate public gateway policy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from mcp_tool_contract import ANNOTATIONS, ToolContract, canonical, make_contract

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "src/mcp/hia_tool_catalog.json"
TOOL_NAMES = frozenset({
    "hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
    "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback", "hia_slot_status",
})


def registered_tools():
    catalog = json.loads(CATALOG_PATH.read_bytes())
    tools = catalog["tools"]
    if len(tools) != len(TOOL_NAMES) or {tool["name"] for tool in tools} != TOOL_NAMES:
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
        # can contain all twelve known tools while later pages add HIA routes.
        # MCP only signals the final page by omitting this opaque cursor.
        if "nextCursor" in value:
            raise ValueError("Complete tools/list required; collect every page before verification")
        value = value.get("tools")
    if not isinstance(value, list):
        raise ValueError("An actual tools/list result is required")
    return value


def verify_native(value):
    listing = native_tools(value)
    if any(not isinstance(tool, dict) or not isinstance(tool.get("name"), str)
           for tool in listing):
        raise ValueError("Actual tools/list contains an invalid tool definition")
    actual = [tool for tool in listing if tool["name"].startswith("hia_")]
    if len(actual) != len(TOOL_NAMES) or {tool.get("name") for tool in actual} != TOOL_NAMES:
        raise ValueError("Actual native HIA registration differs from the exact allowlist")
    expected = {tool["name"]: tool for tool in registered_tools()}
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


def verify_standalone(value):
    """The dedicated stdio server emits the original untitled HIA definitions."""
    actual = native_tools(value)
    expected = json.loads(CATALOG_PATH.read_bytes())["tools"]
    if canonical(actual) != canonical(expected):
        raise ValueError("Standalone HIA tools/list differs from the reviewed catalog")
    return actual


def freeze():
    result = make_contract(registered_tools())
    result["name"] = "Hepta HIA Agent Native Tools"
    result["execution_backend"] = "Pinned HIA worker through the existing native durable process owner"
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-tools", type=Path, help="Actual tools/list JSON to verify before freezing")
    parser.add_argument("--standalone-tools", type=Path,
                        help="Complete dedicated hepta-hia tools/list response")
    parser.add_argument("--check", action="store_true", help="Compare output without writing it")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.native_tools:
        verify_native(json.loads(args.native_tools.read_bytes()))
    if args.standalone_tools:
        verify_standalone(json.loads(args.standalone_tools.read_bytes()))
    contract = freeze()
    ToolContract(contract).verify_integrity()
    payload = json.dumps(contract, ensure_ascii=False, indent=2, sort_keys=True).encode() + b"\n"
    if args.check:
        if args.output.read_bytes() != payload:
            raise ValueError("Frozen HIA deployment contract differs")
    else:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(payload)
    print(json.dumps({"contract_file_sha256": hashlib.sha256(payload).hexdigest(),
                      "contract_catalog_sha256": contract["catalog_sha256"],
                      "hia_catalog_file_sha256": hashlib.sha256(CATALOG_PATH.read_bytes()).hexdigest(),
                      "tool_count": len(TOOL_NAMES),
                      "actual_standalone_catalog_verified": args.standalone_tools is not None,
                      "actual_native_catalog_verified": args.native_tools is not None}, sort_keys=True))


if __name__ == "__main__":
    main()
