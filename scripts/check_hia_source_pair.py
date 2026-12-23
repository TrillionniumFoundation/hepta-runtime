#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check the selected source pair and, explicitly, its default Worker identity.

This reads the actual installed source bytes. It does not install a service,
select an optional producer, or transfer old qualification to a new source.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sync_hia_catalog import synchronize, _unique_object, _invalid_constant

ROOT = Path(__file__).resolve().parents[1]
PAIR = Path("config/hia-source-pair.json")
PIN_FIELDS = {"worker_sha256", "backend_sha256", "catalog_sha256"}
RELEASE_PINS = {"HEPTA_SOURCE", "HEPTA_TREE"}
RELEASE = Path("deploy/package_hia_release_pair.py")


def read_release_selection(path):
    """Read the selected packager literals without importing or executing it."""
    try:
        tree = ast.parse(Path(path).read_bytes(), filename=str(path))
    except SyntaxError as error:
        raise ValueError("invalid release source pin declarations") from error
    selected, targets = {}, set()
    for statement in tree.body:
        if not isinstance(statement, ast.Assign):
            continue
        named = [target for target in statement.targets
                 if isinstance(target, ast.Name) and target.id in RELEASE_PINS]
        if not named:
            continue
        if (len(statement.targets) != 1 or len(named) != 1
                or not isinstance(statement.value, ast.Constant)
                or type(statement.value.value) is not str
                or re.fullmatch(r"[0-9a-f]{40}", statement.value.value) is None
                or named[0].id in selected):
            raise ValueError("release pins must be unique exact module literals")
        selected[named[0].id] = statement.value.value
        targets.add(named[0])
    for node in ast.walk(tree):
        shadow = (isinstance(node, ast.Name) and node.id in RELEASE_PINS
                  and isinstance(node.ctx, (ast.Store, ast.Del)) and node not in targets)
        shadow |= (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                   and node.name in RELEASE_PINS)
        shadow |= isinstance(node, ast.arg) and node.arg in RELEASE_PINS
        shadow |= (isinstance(node, ast.alias)
                   and (node.name == "*" or (node.asname or node.name.split(".")[0]) in RELEASE_PINS))
        shadow |= isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name in RELEASE_PINS
        shadow |= isinstance(node, ast.MatchMapping) and node.rest in RELEASE_PINS
        if shadow:
            raise ValueError("release pins have a shadowed or nonliteral definition")
    if set(selected) != RELEASE_PINS:
        raise ValueError("release requires both exact source and tree literals")
    return {"commit": selected["HEPTA_SOURCE"], "tree": selected["HEPTA_TREE"]}


def read_pair(path):
    value = json.loads(Path(path).read_bytes(), object_pairs_hook=_unique_object,
                       parse_constant=_invalid_constant)
    if (not isinstance(value, dict) or value.get("schema") != "hepta.runtime.source-pair.v1"
            or value.get("hepta_repository") != "TrillionniumFoundation/Hepta"
            or not isinstance(value.get("hepta_source_sha"), str)
            or re.fullmatch(r"[0-9a-f]{40}", value["hepta_source_sha"]) is None
            or type(value.get("tool_count")) is not int or value["tool_count"] != 12
            or type(value.get("catalog_bytes")) is not int or value["catalog_bytes"] <= 0
            or value.get("production_activated") is not False):
        raise ValueError("invalid current HIA source-pair identity or scope")
    for field in ("catalog_sha256", "selfhost_support_sha256", "language_registry_sha256"):
        if not isinstance(value.get(field), str) or re.fullmatch(r"[0-9a-f]{64}", value[field]) is None:
            raise ValueError("invalid source-pair digest: " + field)
    identities = value.get("default_worker_installation")
    if (not isinstance(identities, dict) or set(identities) != PIN_FIELDS
            or any(not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None
                   for pin in identities.values())
            or identities["catalog_sha256"] != value["catalog_sha256"]):
        raise ValueError("default Worker identity is not bound to the selected catalog")
    return value


def validate_worker_identity(raw, pair):
    observed = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    if observed != pair["default_worker_installation"]:
        raise ValueError("actual default Worker/backend/catalog identity differs from the selected source pair")
    return observed


def check_pair(hepta_root, *, runtime_root=ROOT, observe_default_worker=False):
    runtime_root, hepta_root = Path(runtime_root).resolve(), Path(hepta_root).resolve()
    pair = read_pair(runtime_root / PAIR)
    release = read_release_selection(runtime_root / RELEASE)
    if release["commit"] != pair["hepta_source_sha"]:
        raise ValueError("release source commit differs from the selected source pair")
    result = synchronize(runtime_root, hepta_root=hepta_root,
                         expected_hepta_sha=pair["hepta_source_sha"],
                         expected_hepta_tree=release["tree"])
    if result["catalog_sha256"] != pair["catalog_sha256"]:
        raise ValueError("selected source-pair catalog differs from the exact cross-repository catalog")
    if (hepta_root / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").stat().st_size != pair["catalog_bytes"]:
        raise ValueError("selected source-pair catalog length differs")
    for field, name in (("selfhost_support_sha256", "HIA_SELFHOST_CORE_SUPPORT.json"),
                        ("language_registry_sha256", "HIA_LANGUAGE_REGISTRY.json")):
        if hashlib.sha256((hepta_root / "docs" / name).read_bytes()).hexdigest() != pair[field]:
            raise ValueError("selected source-pair document differs: " + name)
    observed = None
    if observe_default_worker:
        if any(key.startswith("HEPTA_HIA_") for key in os.environ):
            raise ValueError("default Worker observation refuses inherited HIA selections")
        command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                   "--installation-manifest"]
        worker = subprocess.run(command, cwd=hepta_root, capture_output=True,
                                check=False, timeout=45)
        if worker.returncode != 0:
            raise ValueError("actual default Worker discovery failed: " + worker.stderr.decode("utf-8", "replace"))
        observed = validate_worker_identity(worker.stdout, pair)
    return {"schema": "hepta.runtime.source-pair-check.v1", "status": "SOURCE_PAIR_CHECKED",
            **result, "default_worker_observed": observe_default_worker,
            "release_source_selection": release, "release_source_tree_checked": True,
            "default_worker_installation": observed, "native_or_mcp_qualified": False,
            "production_activated": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--observe-default-worker", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = check_pair(args.hepta_root, observe_default_worker=args.observe_default_worker)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        print("HIA source pair refused: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
