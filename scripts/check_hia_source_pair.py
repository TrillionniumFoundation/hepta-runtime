#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check the selected source pair and, explicitly, its default Worker identity.

This reads the actual installed source bytes. It does not install a service,
select an optional producer, or transfer old qualification to a new source.
"""
from __future__ import annotations

import argparse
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
CAPACITY_V97_PAIR = Path("config/hia-capacity-v97-source-pair.json")
CAPACITY_V97_SOURCE = "13e44015971731d0e0e2efe6ef74fc8e868eb507"
CAPACITY_V97_M3_PAIR = Path("config/hia-capacity-v97-m3-source-pair.json")
CAPACITY_V97_M3_SOURCE = "0785eef9cebb818efdf88cfb31617acaeb839466"
PIN_FIELDS = {"worker_sha256", "backend_sha256", "catalog_sha256"}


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


def selected_pair(runtime_root, capacity_v97, *, capacity_v97_m3=False):
    """No automatic fallback, path override or inheritance of the default pair."""
    if type(capacity_v97) is not bool or type(capacity_v97_m3) is not bool:
        raise ValueError("capacity selection must be explicit")
    if capacity_v97_m3:
        if capacity_v97:
            raise ValueError("M0 and M3 source selections are mutually exclusive")
        pair = read_pair(runtime_root / CAPACITY_V97_M3_PAIR)
        if pair["hepta_source_sha"] != CAPACITY_V97_M3_SOURCE:
            raise ValueError("capacity-v97-m3 requires its own exact source revision")
        return pair
    pair = read_pair(runtime_root / (CAPACITY_V97_PAIR if capacity_v97 else PAIR))
    if capacity_v97 and pair["hepta_source_sha"] != CAPACITY_V97_SOURCE:
        raise ValueError("capacity-v97 requires its own exact source revision")
    return pair


def check_pair(hepta_root, *, runtime_root=ROOT, observe_default_worker=False,
               capacity_v97=False, capacity_v97_m3=False):
    runtime_root, hepta_root = Path(runtime_root).resolve(), Path(hepta_root).resolve()
    pair = selected_pair(runtime_root, capacity_v97, capacity_v97_m3=capacity_v97_m3)
    result = synchronize(runtime_root, hepta_root=hepta_root,
                         expected_hepta_sha=pair["hepta_source_sha"],
                         m3_support_sha256=pair["selfhost_support_sha256"] if capacity_v97_m3 else None)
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
            "default_worker_installation": observed, "native_or_mcp_qualified": False,
            "production_activated": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--observe-default-worker", action="store_true")
    profiles = parser.add_mutually_exclusive_group()
    profiles.add_argument("--capacity-v97-m3", action="store_true",
                          help="check the separately pinned v97 M3 tree without selecting a producer")
    profiles.add_argument("--capacity-v97", action="store_true",
                          help="check the independent v97 source pin only, without selecting a producer")
    args = parser.parse_args(argv)
    try:
        result = check_pair(args.hepta_root, observe_default_worker=args.observe_default_worker,
                            capacity_v97=args.capacity_v97, capacity_v97_m3=args.capacity_v97_m3)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        print("HIA source pair refused: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
