#!/usr/bin/env python3
# Copyright 2026 Trillionnium Foundation
# SPDX-License-Identifier: Apache-2.0
"""Keep active HIA selectors and documentation in sync with one source choice.

This is a source consistency check, not a qualification or an upstream fetch.
The existing native gates still compare both exact checkouts, catalog bytes,
cold replay, original owners, consumers and actual execution outcomes. Earlier
catalogs, recorded outcomes and historical source pins are never regenerated.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SELECTION = "config/hia-source-pair.json"
CATALOG = "src/mcp/hia_tool_catalog.json"
BEGIN = "<!-- BEGIN GENERATED HIA SOURCE PAIR -->"
END = "<!-- END GENERATED HIA SOURCE PAIR -->"
DOCS = ("docs/HIA_SOURCE_PAIR_INTEGRATION.md", "docs/HIA_AGENT_NATIVE_MCP.md")
SELECTORS = (
    (".github/workflows/hia-audited-candidate-integration.yml",
     r"^(  HEPTA_SOURCE_SHA: \$\{\{ inputs\.hepta_source_sha \|\| ')[0-9a-f]{40}(' \}\})$"),
    (".github/workflows/hia-explicit-product-integration.yml",
     r"^(  HEPTA_SOURCE_SHA: ')[0-9a-f]{40}(')$"),
    (".github/workflows/hia-source-pair-integration.yml",
     r"^(      hepta_source_sha: ')[0-9a-f]{40}(')$"),
    (".github/workflows/hia-common-native-integration.yml",
     r"^(  HEPTA_SOURCE_SHA: ')[0-9a-f]{40}(')$"),
    (".github/workflows/hia-scalar-leaf-reuse-integration.yml",
     r"^(  HEPTA_SOURCE_SHA: ')[0-9a-f]{40}(')$"),
    ("tests/hia_scalar_call_mcp_integration.py",
     r'^(HEPTA_SOURCE = ")[0-9a-f]{40}(")$'),
)
CATALOG_DRIVERS = (
    "tests/hia_scalar_call_mcp_integration.py",
    "tests/hia_native_leaf_reuse_mcp_integration.py",
)


class SourcePairError(ValueError):
    """The selected source or an owned generated surface is not well formed."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise SourcePairError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _json(data: bytes) -> object:
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object)


def selection(root: Path) -> dict:
    value = _json((root / SELECTION).read_bytes())
    required = {"schema", "hepta_repository", "hepta_source_sha", "runtime_source", "catalog"}
    if not isinstance(value, dict) or set(value) != required:
        raise SourcePairError("source selection must contain exactly the documented fields")
    constants = {
        "schema": "hepta.runtime.source-pair-selection.v1",
        "hepta_repository": "TrillionniumFoundation/Hepta",
        "runtime_source": "exact-event-head",
        "catalog": CATALOG,
    }
    for key, expected in constants.items():
        if value[key] != expected:
            raise SourcePairError(f"unsupported source selection {key}")
    if not isinstance(value["hepta_source_sha"], str) or not re.fullmatch(
            r"[0-9a-f]{40}", value["hepta_source_sha"]):
        raise SourcePairError("hepta_source_sha must be an exact lowercase 40-character commit ID")
    data = (root / CATALOG).read_bytes()
    catalog = _json(data)
    if not isinstance(catalog, dict) or catalog.get("schema") != "hepta.hia.agent-native-tool-catalog.v1":
        raise SourcePairError("unsupported embedded HIA catalog schema")
    tools = catalog.get("tools")
    if not isinstance(tools, list) or not tools:
        raise SourcePairError("embedded HIA catalog has no tools")
    names = [item.get("name") if isinstance(item, dict) else None for item in tools]
    if any(not isinstance(name, str) or not name for name in names) or len(set(names)) != len(names):
        raise SourcePairError("embedded HIA catalog tool names must be nonempty and unique")
    return {**value, "catalog_sha256": hashlib.sha256(data).hexdigest(),
            "catalog_bytes": len(data), "tool_count": len(tools)}


def _replace_one(text: str, pattern: str, value: str, path: str) -> str:
    replaced, count = re.subn(pattern, lambda match: match[1] + value + match[2],
                              text, flags=re.MULTILINE)
    if count != 1:
        raise SourcePairError(f"expected exactly one owned selector in {path}; found {count}")
    return replaced


def documentation(pair: dict) -> str:
    source = pair["hepta_source_sha"]
    return (
        BEGIN + "\n"
        f"The active default selects Hepta\n"
        f"[`{source}`](https://github.com/{pair['hepta_repository']}/commit/{source}).\n"
        "Runtime is the exact event head selected by the workflow. A reusable audited\n"
        "workflow caller may explicitly select another exact Hepta commit; the run's\n"
        "recorded source pair then identifies that selection.\n\n"
        f"The embedded `{CATALOG}` contains {pair['tool_count']} tools and\n"
        f"{pair['catalog_bytes']:,} bytes, with SHA-256\n"
        f"`{pair['catalog_sha256']}`. This is the Runtime catalog byte identity;\n"
        "the existing qualification gates must compare it with the selected Hepta\n"
        "checkout and record their own outcomes. No historical pass or installed\n"
        "Worker identity is inferred from this selection.\n\n"
        "The common, audited, explicit product and native leaf-reuse workflows,\n"
        "their source-pair wrapper and the scalar-call driver use this active\n"
        "default. The original\n"
        "Worker terminal and slot transport fixtures retain their own source pins\n"
        "and do not qualify this pair.\n\n"
        f"This block, these workflow defaults and the scalar-call and native\n"
        f"leaf-reuse driver catalog identities\n"
        f"are generated from [`{SELECTION}`](../{SELECTION}) and the embedded catalog\n"
        "by `python3 -I -B scripts/generate_hia_source_pair.py --write`. CI runs\n"
        "`--check` to detect drift. This check establishes source consistency only.\n"
        + END
    )


def _generated_files(root: Path, pair: dict) -> dict[str, str]:
    rendered = {}
    for path, pattern in SELECTORS:
        rendered[path] = _replace_one((root / path).read_bytes().decode("utf-8"),
                                      pattern, pair["hepta_source_sha"], path)
    for driver in CATALOG_DRIVERS:
        text = rendered.get(driver)
        if text is None:
            text = (root / driver).read_bytes().decode("utf-8")
        rendered[driver] = _replace_one(
            text, r'^(CATALOG_SHA256 = ")[0-9a-f]{64}(")$',
            pair["catalog_sha256"], driver)
    block = documentation(pair)
    for path in DOCS:
        text = (root / path).read_bytes().decode("utf-8")
        if text.count(BEGIN) != 1 or text.count(END) != 1:
            raise SourcePairError(f"expected one generated source-pair block in {path}")
        start, finish = text.index(BEGIN), text.index(END)
        if finish < start:
            raise SourcePairError(f"reversed generated source-pair markers in {path}")
        rendered[path] = text[:start] + block + text[finish + len(END):]
    return rendered


def generated_files(root: Path) -> dict[str, str]:
    """Render the complete edit set from one input snapshot without writing."""
    return _generated_files(root, selection(root))


def synchronize(root: Path, *, write: bool = False) -> dict:
    pair = selection(root)
    expected = _generated_files(root, pair)
    changed = [path for path, text in expected.items()
               if (root / path).read_bytes() != text.encode("utf-8")]
    if selection(root) != pair:
        raise SourcePairError("source selection or embedded catalog changed during rendering")
    if write:
        for path in changed:
            (root / path).write_bytes(expected[path].encode("utf-8"))
    return {"schema": "hepta.runtime.source-pair-consistency.v1",
            "mode": "write" if write else "check",
            "status": "UPDATED" if changed and write else "DRIFT" if changed else "PASS",
            "selection": pair, "changed_files": changed,
            "qualification_performed": False}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="report drift without changing files")
    mode.add_argument("--write", action="store_true", help="update only owned current selections and blocks")
    args = parser.parse_args(argv)
    try:
        result = synchronize(ROOT, write=args.write)
    except (OSError, ValueError) as error:
        print(json.dumps({"status": "ERROR", "error": str(error),
                          "qualification_performed": False}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["status"] == "DRIFT" else 0


if __name__ == "__main__":
    raise SystemExit(main())
