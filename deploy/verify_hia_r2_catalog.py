#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Verify an unpaginated tools/list from the dedicated R2 stdio server."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from hia_mcp_catalog import TOOL_NAMES, native_tools
from mcp_tool_contract import canonical

CATALOG = Path(__file__).resolve().parents[1] / "src/mcp/hia_tool_catalog_local_r2_v1.json"
PIN = "1c6b0533ec7e9487c82efb79f500ccf7030ac83be9456314dd8bc66255a7362d"


def verify_standalone(value):
    catalog = CATALOG.read_bytes()
    if hashlib.sha256(catalog).hexdigest() != PIN:
        raise ValueError("Unexpected local R2 catalog digest")
    if isinstance(value, dict) and ("error" in value or "nextCursor" in value):
        raise ValueError("Expected a complete successful tools/list result")
    actual = native_tools(value)
    expected = json.loads(catalog)["tools"]
    if (len(expected) != 12 or {t["name"] for t in expected} != TOOL_NAMES | {"hia_slot_status"}
            or canonical(actual) != canonical(expected)):
        raise ValueError("Standalone HIA tools/list differs from the reviewed R2 catalog")
    return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("listing", type=Path, help="Complete tools/list response")
    args = parser.parse_args()
    tools = verify_standalone(json.loads(args.listing.read_bytes()))
    print(json.dumps({"catalog_sha256": PIN, "tools": [t["name"] for t in tools],
                      "scope": "local-r2-stdio"}, sort_keys=True))


if __name__ == "__main__":
    main()
