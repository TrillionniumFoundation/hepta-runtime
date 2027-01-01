#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Refresh only source identities under the original frozen REA mapping.

The historical discovery and ledger remain byte-identical. The unchanged
mapping implementation produces and checks a separate current source ledger.
No provider, probe, raw reference, native execution or parity is refreshed.
"""
from __future__ import annotations

import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import sys
import types

AUTHOR = "scripts/refresh_rea_local_source_projection.py"
ORIGINAL = "docs/qualification/rea-original-discovery-20261225/"
BASELINE = ORIGINAL + "LEDGER.json"
ENVIRONMENT = ORIGINAL + "ENVIRONMENT.json"
CHECKER = "scripts/rea_compatibility_ledger.py"
CAPTURE = ORIGINAL + "check_capture.py"
OUTPUT = "docs/rea-native/compatibility/REA_6_8_0_CURRENT_SOURCE_LEDGER.json"
RELATION = "docs/rea-native/compatibility/REA_6_8_0_CURRENT_SOURCE_RELATION.json"
INDEX = "docs/rea-native/compatibility/REA_6_8_0_QUALIFICATIONS.json"
FROZEN = {
    CHECKER: (37735, "c69503f5c4356c8bc85a6020fb3b53549d215d9589e447742b50f0f81cc52f9f"),
    CAPTURE: (5318, "ca2ea57d5a3231e3655d99013c7402ba969c318e40adef1f90b9b26a3d119f4a"),
    BASELINE: (776022, "5b735a068f6a1ebd1d128838d53b211ebdb9cdf64bdbc7bf7d6685afc2df73c7"),
    ENVIRONMENT: (17863, "fccbbb72e639632444900fb5ddb349ec90193dc45e6ee3d7152e4924927c8e4c"),
    "docs/rea-native/compatibility/REA_6_8_0_CAPABILITY_MAP.json":
        (157520, "006c0628a29760d8d2a5423902199cfedbf2c0ee25e0cd7197f17f3128b0800f"),
    "docs/rea-native/compatibility/REA_6_8_0_INPUTS.json":
        (20897, "31b9fc41fd9e4a626072de0ea10446c25660eb347949270e40d6ce02b1abd119"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def canonical(value):
    # Type-sensitive comparison: JSON false and numeric zero are not equal.
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode()


def load(name, path, raw):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def frozen_inputs(root):
    captured = {}
    for name, (size, digest) in FROZEN.items():
        path = root / name
        require(path.resolve(strict=True) == path and path.is_file(),
                "canonical frozen mapping path without symlink aliases required: " + name)
        raw = path.read_bytes()
        require(len(raw) == size and hashlib.sha256(raw).hexdigest() == digest,
                "frozen mapping input differs: " + name)
        captured[name] = raw
    return captured


def source_only(previous, current):
    before, after = deepcopy(previous), deepcopy(current)
    old_runtime, new_runtime = before["runtime"], after["runtime"]
    old_sources = old_runtime.pop("source_files")
    new_sources = new_runtime.pop("source_files")
    old_digest = old_runtime.pop("source_manifest_sha256")
    new_digest = new_runtime.pop("source_manifest_sha256")
    require(old_digest == hashlib.sha256(canonical(old_sources)).hexdigest()
            and new_digest == hashlib.sha256(canonical(new_sources)).hexdigest(),
            "source manifest digest differs from its complete rows")
    require(canonical(before) == canonical(after),
            "source-only projection changed a non-source field")
    require(type(old_sources) is list and type(new_sources) is list
            and [row["path"] for row in old_sources] == [row["path"] for row in new_sources],
            "source-only projection changed the complete ordered source domain")
    changes = []
    for old, new in zip(old_sources, new_sources, strict=True):
        require(set(old) == set(new) == {"path", "bytes", "sha256"}
                and type(new["bytes"]) is int and new["bytes"] >= 0
                and type(new["sha256"]) is str
                and re.fullmatch("[0-9a-f]{64}", new["sha256"]) is not None,
                "source identity row shape differs")
        if canonical(old) != canonical(new):
            changes.append({"path": old["path"],
                            "before": {key: old[key] for key in ("bytes", "sha256")},
                            "after": {key: new[key] for key in ("bytes", "sha256")}})
    return changes


def require_absent_index(root):
    require(not (root / INDEX).exists() and not (root / INDEX).is_symlink(),
            "operation qualification index is outside this source-only projection")


def capture_input_pins(root, capture):
    # Bind complete retained bytes, including receipt fields that the original
    # semantic capture check deliberately does not interpret.
    names = (capture.PROBE, ORIGINAL + "original-probe.stdout",
             ORIGINAL + "original-probe.stderr", ORIGINAL + "original-probe.process.json")
    return [{"path": name, **pin(capture.read(root, name))} for name in names]


def recheck_projection_boundary(root, checker, inputs, mapping, environment, current, relation):
    """Recheck this limited source projection's premises at the return boundary.

    This is a complete-byte and original-validator check. It does not assert
    inode custody, hardlink exclusion, or an atomic filesystem snapshot.
    """
    require_absent_index(root)
    producer_raw = Path(__file__).read_bytes()
    require((root / AUTHOR).read_bytes() == producer_raw
            and {"path": AUTHOR, **pin(producer_raw)} == relation["producer"],
            "source-projection producer changed during projection")
    captured = frozen_inputs(root)
    require_absent_index(root)
    expected = checker.check_mapping(root, inputs, mapping, environment, current)
    require(canonical(expected) == canonical(current),
            "complete mapping changed during projection")
    capture = load("_frozen_rea_original_capture_boundary", root / CAPTURE, captured[CAPTURE])
    require(canonical(capture.check(root)) == canonical(relation["original_capture_check"]),
            "original capture check changed during projection")
    require(canonical(capture_input_pins(root, capture))
            == canonical(relation["original_capture_inputs"]),
            "original retained capture input bytes changed during projection")
    require(frozen_inputs(root) == captured, "frozen inputs changed during projection")
    require((root / AUTHOR).read_bytes() == producer_raw,
            "source-projection producer changed during projection")
    require_absent_index(root)


def project(root):
    root = Path(root).resolve(strict=True)
    producer_raw = Path(__file__).read_bytes()
    require((root / AUTHOR).read_bytes() == producer_raw,
            "selected source-projection producer differs from the executing source")
    captured = frozen_inputs(root)
    require_absent_index(root)
    checker = load("_frozen_rea_mapping_projection", root / CHECKER, captured[CHECKER])
    capture = load("_frozen_rea_original_capture", root / CAPTURE, captured[CAPTURE])
    capture_inputs = capture_input_pins(root, capture)
    capture_result = capture.check(root)
    previous = checker.parse_json(captured[BASELINE])
    environment = checker.parse_json(captured[ENVIRONMENT])
    inputs = checker.read_json(root / checker.INPUTS_PATH)
    mapping = checker.read_json(root / checker.MAP_PATH)
    snapshots = checker.snapshot_rows(previous["tools"])
    require(checker.digest_json(snapshots) == inputs["catalog_snapshot_sha256"],
            "original immutable catalog snapshot differs")
    require_absent_index(root)
    current = checker.assemble_ledger(
        root, checker.published_pin(root, inputs), inputs, mapping, environment, snapshots)
    changes = source_only(previous, current)
    require(current["summary"]["published_tools"] == 229
            and current["summary"]["families"] == 18
            and current["summary"]["native_interfaces"] == 37
            and current["summary"]["open_tools"] == 229
            and current["summary"]["qualified_tools"] == 0,
            "frozen inventory or qualification scope differs")
    relation = {
        "schema": "hepta.rea.current-source-projection.v1",
        "scope": "current source identities under unchanged original discovery and mapping",
        "producer": {"path": AUTHOR, **pin(producer_raw)},
        "original_ledger": {"path": BASELINE, **pin(captured[BASELINE])},
        "original_environment": {"path": ENVIRONMENT, **pin(captured[ENVIRONMENT])},
        "original_checker": {"path": CHECKER, **pin(captured[CHECKER])},
        "original_capture_check": capture_result,
        "original_capture_inputs": capture_inputs,
        "source_count": len(current["runtime"]["source_files"]),
        "source_identity_changes": changes,
        "source_manifest_sha256": current["runtime"]["source_manifest_sha256"],
        "all_non_source_fields_unchanged": True,
        "all_229_tool_rows_unchanged": True,
        "original_discovery_reexecuted": False,
        "raw_reference_authenticity": "NOT_REVERIFIED",
        "native_execution_qualified": False,
        "provider_parity_established": False,
        "qualified_tools": 0,
        "open_tools": 229,
    }
    recheck_projection_boundary(
        root, checker, inputs, mapping, environment, current, relation)
    return checker, inputs, mapping, environment, current, relation


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--write", action="store_true",
                        help="write the two separate current-source outputs; never the original capture")
    args = parser.parse_args(argv)
    root = args.root.resolve(strict=True)
    checker, inputs, mapping, environment, current, relation = project(root)
    if args.write:
        checker.write_json(root / OUTPUT, current)
        checker.write_json(root / RELATION, relation)
    stored = checker.read_json(root / OUTPUT)
    stored_relation = checker.read_json(root / RELATION)
    require(canonical(stored) == canonical(current)
            and canonical(stored_relation) == canonical(relation),
            "current source projection is stale; rerun this producer with --write")
    recheck_projection_boundary(
        root, checker, inputs, mapping, environment, stored, stored_relation)
    print(json.dumps({
        "source_projection_check": "PASS",
        "mode": "write" if args.write else "check",
        "changed_source_files": len(relation["source_identity_changes"]),
        "complete_source_files": relation["source_count"],
        "published_tools": 229, "open_tools": 229, "qualified_tools": 0,
        "raw_reference_authenticity": "NOT_REVERIFIED",
        "original_discovery_reexecuted": False,
        "provider_parity_established": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({"source_projection_check": "FAIL", "error": str(error)}),
              file=sys.stderr)
        raise SystemExit(2)
