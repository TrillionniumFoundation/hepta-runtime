"""Verify an explicit current target alongside the unchanged frozen target gate.

Both targets and the historical comparison are independently supplied exact Git
checkouts. This reader reports source coverage only. No source profile grants
native handler replacement, behavior qualification or production activation.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys


ROOT = Path(__file__).resolve().parents[2]
PROFILE = ".github/hia-current-migration-target.json"
PROFILE_PIN = {'bytes': 87109, 'sha256': 'c788a3c67076a17f2cdf853832d08c758b0ec056a040de02e2d59a856f9857d6', 'git_blob': '63a13c9fddc16bf62bf951e3ea75db5a220ddb39'}
FLAGS = ("target_behavior_qualified", "whole_runtime_replaced",
         "old_stack_removal_qualified", "production_activated")
AUTHORITY_NAMES = {
    "native/migration_target.json",
    "scripts/check_hia_native_target.py",
    "tests/hia_native/test_migration_target.py",
}
spec = importlib.util.spec_from_file_location(
    "hia_frozen_migration_target", ROOT / "scripts/check_hia_native_target.py")
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": legacy.git_blob(raw)}


def read_profile(root):
    raw, mode = legacy._regular(root, PROFILE)
    require(mode == "100644" and pin(raw) == PROFILE_PIN,
            "current migration target profile differs from its fixed identity")
    value = legacy._json(raw)
    require(value.get("schema") == "hepta.runtime.current-migration-target-profile.v1"
            and value.get("repository") == "TrillionniumFoundation/hepta-runtime"
            and value.get("target_ref") == "main",
            "current migration target profile scope changed")
    for key in ("target_commit", "target_tree", "target_src_tree", "historical_comparison_base"):
        require(isinstance(value.get(key), str) and legacy.GIT_ID.fullmatch(value[key]),
                "current migration target identity is incomplete: " + key)
    require(all(value.get(key) is False for key in FLAGS)
            and type(value.get("native_production_handler_count")) is int
            and value["native_production_handler_count"] == 0,
            "current source profile cannot qualify native behavior")
    authorities = value.get("historical_authorities")
    require(isinstance(authorities, dict) and set(authorities) == AUTHORITY_NAMES,
            "current profile must retain all original historical authorities")
    for name, expected in authorities.items():
        data, actual_mode = legacy._regular(root, name)
        require({"mode": actual_mode, **pin(data)} == expected,
                "original historical authority changed: " + name)
    inventory = legacy._json(legacy._regular(root, "native/migration.json")[0])
    frozen, _ = legacy.read_snapshot(root, inventory)
    require(value["historical_comparison_base"] == inventory.get("runtime_base_commit")
            and value.get("frozen_target") == {
                "commit": frozen["target_commit"], "tree": frozen["target_tree"],
                "src_tree": frozen["target_src_tree"]},
            "current profile changed the frozen comparison identities")
    rows = value.get("source_files")
    require(isinstance(rows, list) and rows, "missing complete current target source tree")
    files = {}
    for row in rows:
        require(isinstance(row, dict) and set(row) == {"path", "mode", "git_blob", "bytes"},
                "invalid current target source entry")
        name = row["path"]
        require(isinstance(name, str) and "\0" not in name and "\\" not in name,
                "invalid current target source path")
        path = PurePosixPath(name)
        require(not path.is_absolute() and name == path.as_posix() and ".." not in path.parts
                and name not in files
                and (name.startswith("src/") or name in ("Cargo.lock", "Cargo.toml")),
                "invalid or duplicate current target source path")
        require(row["mode"] in ("100644", "100755")
                and isinstance(row["git_blob"], str) and legacy.GIT_ID.fullmatch(row["git_blob"])
                and type(row["bytes"]) is int and row["bytes"] >= 0,
                "invalid current target source identity: " + name)
        files[name] = row
    require({"src/mcp/server.rs", "Cargo.lock", "Cargo.toml"} <= files.keys()
            and legacy.source_tree(files) == value["target_src_tree"],
            "current source entries do not reconstruct the complete target tree")
    names = value.get("tools")
    require(isinstance(names, list) and names and len(set(names)) == len(names)
            and all(isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9_]*", name)
                    for name in names), "invalid or duplicate current target handler")
    return value, files, inventory


def exact_checkout(root, commit, tree, label):
    try:
        return legacy.historical_sources(root, {
            "runtime_base_commit": commit, "runtime_base_tree": tree})
    except (OSError, ValueError, KeyError, TypeError, UnicodeError) as error:
        raise ValueError(label + " checkout: " + str(error)) from error


def drift(expected, baseline, baseline_name):
    return {
        "target_only": sorted(expected.keys() - baseline.keys()),
        baseline_name + "_only": sorted(baseline.keys() - expected.keys()),
        "changed": sorted(name for name in expected.keys() & baseline.keys()
                          if expected[name] != baseline[name]),
    }


def inspect_current(root, target_root, frozen_target_root, historical_root):
    supplied = (root, target_root, frozen_target_root, historical_root)
    require(all(path is not None for path in supplied),
            "current, frozen target and historical checkouts are all required")
    supplied_roots = tuple(Path(path).absolute() for path in supplied)
    roots = tuple(Path(os.path.abspath(path)) for path in supplied_roots)
    require(all(supplied_path.resolve(strict=True) == root and root.is_dir()
                for supplied_path, root in zip(supplied_roots, roots)),
            "ordinary independent checkout directories are required")
    require(all(a != b and not a.is_relative_to(b) and not b.is_relative_to(a)
                for i, a in enumerate(roots) for b in roots[i + 1:]),
            "candidate, current, frozen target and historical checkouts must be independent")
    root, target_root, frozen_target_root, historical_root = roots
    value, expected, inventory = read_profile(root)
    profile_capture = legacy._regular(root, PROFILE)
    authority_capture = {name: legacy._regular(root, name) for name in AUTHORITY_NAMES}
    inventory_capture = legacy._regular(root, "native/migration.json")
    candidate = legacy.actual_sources(root)
    historical = exact_checkout(historical_root, inventory["runtime_base_commit"],
                                inventory["runtime_base_tree"], "historical")
    frozen = value["frozen_target"]
    frozen_files = exact_checkout(frozen_target_root, frozen["commit"], frozen["tree"],
                                  "frozen target")
    # The original gate still reads the complete original target and baseline.
    frozen_report = legacy.inspect_target(root, target_root=frozen_target_root,
                                          historical_root=historical_root)
    require(frozen_report["target_checkout_verified"]
            and frozen_report["historical_checkout_verified"],
            "original frozen target gate did not verify both independent checkouts")
    current = exact_checkout(target_root, value["target_commit"], value["target_tree"],
                             "current target")
    require(current == expected,
            "current migration target checkout differs from the complete pinned source")
    names = legacy.TOOL.findall(legacy._regular(target_root, "src/mcp/server.rs")[0].decode())
    require(names == value["tools"] and len(set(names)) == len(names),
            "current target handler list differs from independently read server")
    old_names = [row["name"] for row in inventory["legacy_tool_handlers"]]
    old_set, target_set = set(old_names), set(names)
    families = {row["name"]: row["family"] for row in inventory["legacy_tool_handlers"]}
    for name in target_set - old_set:
        families[name] = ("weights" if name.startswith("weight_") else
                          "reverse_engineering" if name.startswith("rea_") else "unclassified")
    # Re-read every complete source closure and every authority before reporting.
    require(exact_checkout(target_root, value["target_commit"], value["target_tree"],
                           "current target terminal") == current
            and exact_checkout(frozen_target_root, frozen["commit"], frozen["tree"],
                               "frozen target terminal") == frozen_files
            and exact_checkout(historical_root, inventory["runtime_base_commit"],
                               inventory["runtime_base_tree"], "historical terminal") == historical
            and legacy.actual_sources(root) == candidate,
            "complete source closure changed at terminal readback")
    require(legacy._regular(root, PROFILE) == profile_capture
            and legacy._regular(root, "native/migration.json") == inventory_capture
            and all(legacy._regular(root, name) == data
                    for name, data in authority_capture.items()),
            "current or historical authority changed at terminal readback")
    require(read_profile(root) == (value, expected, inventory),
            "current target profile changed at terminal validation")
    return {
        "schema": "hepta.runtime.current-target-coverage.v1",
        "profile": {"path": PROFILE, **PROFILE_PIN},
        "target_commit": value["target_commit"],
        "target_tree": value["target_tree"],
        "target_src_tree": value["target_src_tree"],
        "historical_comparison_base": value["historical_comparison_base"],
        "target_checkout_verified": True,
        "target_git_identity_verified": True,
        "historical_checkout_verified": True,
        "frozen_target_checkout_verified": True,
        "complete_terminal_readback": True,
        "frozen_target_coverage": frozen_report,
        "historical_handler_count": len(old_names),
        "target_handler_count": len(names),
        "native_production_handler_count": 0,
        "target_handlers_missing_from_historical_inventory": sorted(target_set - old_set),
        "historical_handlers_absent_from_target": sorted(old_set - target_set),
        "remaining_target_families": dict(sorted(Counter(families[name] for name in names).items())),
        "source_drift": drift(expected, historical, "historical"),
        "frozen_target_source_drift": drift(expected, frozen_files, "frozen_target"),
        "candidate_source_drift": drift(expected, candidate, "candidate"),
        "target_source_file_count": len(expected),
        "historical_source_file_count": len(historical),
        "candidate_source_file_count": len(candidate),
        **{key: False for key in FLAGS},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--target-root", type=Path, required=True)
    parser.add_argument("--frozen-target-root", type=Path, required=True)
    parser.add_argument("--historical-root", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--require-complete", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = inspect_current(args.root, args.target_root, args.frozen_target_root,
                                 args.historical_root)
        if args.require_complete:
            result["completion_check"] = "INCOMPLETE"
        raw = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.write_text(raw)
        print(raw, end="")
        return 2 if args.require_complete else 0
    except (OSError, ValueError, KeyError, TypeError, UnicodeError) as error:
        print(json.dumps({"current_target_inventory_valid": False, "error": str(error)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
