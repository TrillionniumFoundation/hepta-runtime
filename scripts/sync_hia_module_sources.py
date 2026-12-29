#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Copy the selected Core's complete source registry without executing Core.

The original full-source inspector verifies the immutable checkout. Declarations
never grant installed identity, target observations or execution qualification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from source_byte_boundary import read_indexed_file
from sync_hia_catalog import (
    _git, _git_bytes, _invalid_constant, _replace_if_different,
    _unique_object, check_source_revision,
)

ROOT = Path(__file__).resolve().parents[1]
SOURCE_REGISTRY = Path("docs/HIA_LANGUAGE_REGISTRY.json")
RUNTIME_REGISTRY = Path("src/mcp/hia_core_language_registry.json")
PAIR = Path("config/hia-source-pair.json")
RELEASE_PAIR = Path("deploy/contracts/hia-release-pair.json")
PROVIDER = Path("src/mcp/hia_provider.rs")
FALSE_ROWS = frozenset((
    "default_selected", "execution_authority", "general_refinement_proved",
    "installed_identity_verified", "target_probe_performed", "release_qualified",
    "whole_worker_self_hosted",
))
TABLE_KEYS = frozenset((
    "schema", "declaration_source", "worker_selector", "legacy_worker_profiles",
    "ordinary_build_core_profiles", "registry_grants_admission",
    "registry_grants_execution", "source_support_implies_installation_or_qualification",
    "profiles",
))
# Ordinary build declarations describe an explicit source route, not authority.
# Accept the complete reviewed extension or the retained legacy table shape.
REVIEWED_ORDINARY_BUILD_DECLARATION = {
    "ordinary_build_core_profiles": True,
    "ordinary_build_backend": "current-module",
    "ordinary_build_profile_option": "module_profile",
    "ordinary_cli_profile_option": "--module-profile",
    "ordinary_cli_owner": "hosted-python",
    "native_cli_supported": False,
}
CURRENT_TABLE_KEYS = TABLE_KEYS | frozenset(REVIEWED_ORDINARY_BUILD_DECLARATION)

ROW_KEYS = FALSE_ROWS | frozenset((
    "profile", "key", "producer_module", "producer_class", "scope_function",
    "worker_dispatch", "core_schemas", "target", "kinds", "codegen_kinds",
    "available_in_current_source", "native_core_admission", "native_json_intake",
    "requires_operator_manifest",
))

COUNT_PROFILE = "module-built-classic-v9-native-core-object-development-v1"
COUNT_ROW_KEYS = frozenset((
    "native_core_source_count_contracts",
    "current_native_core_build_source_count_contract",
    "current_native_core_build_arguments",
))
# This is the reviewed v1/v2/v3 declaration vocabulary, not installation evidence.
# The complete original Core registry remains independently source-pinned.
REVIEWED_COUNT_DECLARATIONS = json.loads(r'''{
  "native_core_source_count_contracts": [
    {
      "cold_maximum_files": 2048,
      "complete_cold_capture_required": true,
      "generated_contract_files": 1,
      "generated_contract_outside_cold_member_count": true,
      "generated_contract_path": "docs/HIA_SELFHOST_CORE_SUPPORT.json",
      "maximum_manifest_bytes": 65536,
      "maximum_source_file_bytes": 4194304,
      "maximum_source_map_bytes": 1048576,
      "module_maximum_files": 2048,
      "schema": "hepta.audit.native-core-source-count.v1",
      "selection": "cold-source-members-v1",
      "source_declaration_is_qualification": false
    },
    {
      "cold_bound": "complete_single_source_map_bytes",
      "cold_membership": "same_validated_selfhost_source_identity",
      "complete_cold_capture_required": true,
      "generated_contract_files": 1,
      "generated_contract_outside_cold_member_set": true,
      "generated_contract_path": "docs/HIA_SELFHOST_CORE_SUPPORT.json",
      "maximum_manifest_bytes": 65536,
      "maximum_source_file_bytes": 4194304,
      "maximum_source_map_bytes": 1048576,
      "module_and_cold_overlap": "exact_current_module_members_in_complete_capture",
      "module_maximum_files": 2048,
      "module_membership": "current_module_source_paths",
      "schema": "hepta.audit.native-core-source-count.v2",
      "selection": "module-and-cold-source-domains-v2",
      "source_declaration_is_qualification": false
    },
    {
      "cold_bound": "complete_capture_files_and_single_source_map_bytes",
      "cold_membership": "same_validated_selfhost_source_identity",
      "complete_capture_maximum_files": 4096,
      "complete_cold_capture_required": true,
      "generated_contract_files": 1,
      "generated_contract_included_in_complete_capture_count": true,
      "generated_contract_outside_cold_member_set": true,
      "generated_contract_path": "docs/HIA_SELFHOST_CORE_SUPPORT.json",
      "maximum_manifest_bytes": 65536,
      "maximum_source_file_bytes": 4194304,
      "maximum_source_map_bytes": 1048576,
      "module_and_cold_overlap": "exact_current_module_members_in_complete_capture",
      "module_maximum_files": 2048,
      "module_membership": "current_module_source_paths",
      "schema": "hepta.audit.native-core-source-count.v3",
      "selection": "module-and-cold-source-domains-v3",
      "source_declaration_is_qualification": false
    }
  ],
  "current_native_core_build_source_count_contract": "module-and-cold-source-domains-v3",
  "current_native_core_build_arguments": [
    "--source-count-contract",
    "module-and-cold-source-domains-v3"
  ]
}''')


def exact_json(value, expected):
    if type(value) is not type(expected):
        return False
    if type(expected) is dict:
        return set(value) == set(expected) and all(
            exact_json(value[name], item) for name, item in expected.items())
    if type(expected) is list:
        return len(value) == len(expected) and all(
            exact_json(item, selected) for item, selected in zip(value, expected))
    return value == expected


def validate_count_declarations(row, wire):
    if wire == COUNT_PROFILE:
        require(all(name in row for name in COUNT_ROW_KEYS)
                and exact_json({name: row[name] for name in COUNT_ROW_KEYS},
                               REVIEWED_COUNT_DECLARATIONS),
                "native Core source-count declaration or explicit build selection differs")
    else:
        require(not (set(row) & COUNT_ROW_KEYS),
                "native Core source-count declarations are not part of this selector")



def value(raw):
    return json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def hex_value(text, length):
    return type(text) is str and re.fullmatch("[0-9a-f]{" + str(length) + "}", text) is not None


def read_source(root, name):
    return read_indexed_file(Path(root), str(name).encode("utf-8"))[0]


def runtime_profiles(provider_raw):
    text = provider_raw.decode("utf-8")
    match = re.search(r"pub enum SelfhostModuleProfile \{(.*?)\n\}", text, re.S)
    require(match is not None, "missing original Runtime module selector enum")
    declarations = re.findall(
        r'#\[serde\(\s*rename\s*=\s*"([^"]+)"\s*\)\]\s*([A-Za-z][A-Za-z0-9_]*)',
        match.group(1))
    require(declarations and len({wire for wire, _ in declarations}) == len(declarations)
            and len({variant for _, variant in declarations}) == len(declarations),
            "Runtime module selector declarations are not unique")
    all_match = re.search(r"const ALL: \[Self; ([0-9]+)\] = \[(.*?)\];", text, re.S)
    require(all_match is not None, "missing original Runtime module selector enumeration")
    members = re.findall(r"Self::([A-Za-z][A-Za-z0-9_]*)", all_match.group(2))
    require(members == [variant for _, variant in declarations]
            and int(all_match.group(1)) == len(declarations),
            "Runtime module selector enum and ALL differ")
    return [wire for wire, _ in declarations]

def validate_registry(raw, pair, release, profiles):
    require(type(pair) is dict and pair.get("schema") == "hepta.runtime.source-pair.v1"
            and pair.get("hepta_repository") == "TrillionniumFoundation/Hepta"
            and hex_value(pair.get("hepta_source_sha"), 40)
            and hex_value(pair.get("language_registry_sha256"), 64)
            and pair.get("production_activated") is False,
            "invalid module source-pair identity or scope")
    core = release.get("core") if type(release) is dict else None
    require(type(release) is dict and release.get("schema") == "hepta.runtime.release-pair.v1"
            and release.get("profile") == "linux-x86_64-core-runtime.v1"
            and type(core) is dict and set(core) == {"repository", "commit", "tree"}
            and core["repository"] == pair["hepta_repository"]
            and core["commit"] == pair["hepta_source_sha"]
            and hex_value(core["tree"], 40)
            and release.get("runtime") == {
                "repository": "TrillionniumFoundation/hepta-runtime", "revision": "workflow-source"},
            "module declaration and release select different sources")
    require(hashlib.sha256(raw).hexdigest() == pair["language_registry_sha256"],
            "original Core registry bytes differ from the selected source pair")
    registry = value(raw)
    require(type(registry) is dict and registry.get("schema") == "hepta.hia.language-registry.v1",
            "invalid complete Core language registry")
    table = registry.get("module_build_profiles")
    require(type(table) is dict
            and ((set(table) == TABLE_KEYS
                  and table["ordinary_build_core_profiles"] is False)
                 or (set(table) == CURRENT_TABLE_KEYS
                     and exact_json({name: table[name] for name in REVIEWED_ORDINARY_BUILD_DECLARATION},
                                    REVIEWED_ORDINARY_BUILD_DECLARATION)))
            and table["schema"] == "hepta.hia.module-build-profiles.v1"
            and table["declaration_source"] == "hepta.hia_current_module_sources"
            and table["worker_selector"] == "--selfhost-module-profile"
            and table["legacy_worker_profiles"] == ["module-built-classic-object-development-v1"]
            and all(table[name] is False for name in (
                "registry_grants_admission",
                "registry_grants_execution", "source_support_implies_installation_or_qualification")),
            "module declaration schema or authority differs")
    rows = table["profiles"]
    require(type(rows) is list and len(rows) == len(profiles),
            "module source and Runtime selector domains differ")
    producers = [set(), set(), set()]
    result = []
    for wire, row in zip(profiles, rows):
        core = "-native-core-" in wire or "-native-json-core-" in wire
        native_json = "-native-json-core-" in wire
        require(type(row) is dict and set(row) == (ROW_KEYS | (COUNT_ROW_KEYS if wire == COUNT_PROFILE else frozenset()))
                and row["profile"] == wire
                and "module-built-" + str(row["key"]) + "-object-development-v1" == wire
                and row["native_core_admission"] is core
                and row["native_json_intake"] is native_json
                and row["worker_dispatch"] == ("paired-native-core" if core else "ordinary")
                and row["core_schemas"] == ["hepta.hia.program.v8", "hepta.hia.program.v9"]
                and row["target"] == "x86_64-unknown-linux-gnu"
                and row["kinds"] == ["object"] and row["codegen_kinds"] == ["canonical"]
                and row["requires_operator_manifest"] is True
                and type(row["available_in_current_source"]) is bool,
                "module selector does not match its original declaration")
        validate_count_declarations(row, wire)
        require(all(row[name] is False for name in FALSE_ROWS),
                "source declaration cannot grant installation or execution qualification")
        for name, seen in zip(("producer_module", "producer_class", "scope_function"), producers):
            member = row[name]
            require(type(member) is str
                    and re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", member) is not None
                    and member not in seen, "invalid or duplicate module producer declaration")
            seen.add(member)
        result.append({"profile": wire, "available_in_current_source_pair":
                       row["available_in_current_source"], "installed_identity_verified": False,
                       "target_probe_performed": False})
    return result

def projection_inputs(runtime_root):
    root = Path(runtime_root)
    raw = {name: read_source(root, name) for name in (PAIR, RELEASE_PAIR, PROVIDER)}
    pair, release = value(raw[PAIR]), value(raw[RELEASE_PAIR])
    return raw, pair, release, runtime_profiles(raw[PROVIDER])


def check_projection(runtime_root=ROOT, *, expected_registry=None):
    root = Path(runtime_root)
    original, pair, release, profiles = projection_inputs(root)
    raw = read_source(root, RUNTIME_REGISTRY)
    if expected_registry is not None:
        require(raw == expected_registry, "Runtime projection differs from the complete Core registry")
    available = validate_registry(raw, pair, release, profiles)
    require(all(read_source(root, name) == data for name, data in original.items())
            and read_source(root, RUNTIME_REGISTRY) == raw,
            "module source projection changed during observation")
    return {"schema": "hepta.runtime.module-source-projection.v1",
            "registry_sha256": hashlib.sha256(raw).hexdigest(),
            "registry_bytes": len(raw), "core": release["core"], "profiles": available,
            "source_support_only": True, "native_or_mcp_qualified": False,
            "production_activated": False}


def synchronize(runtime_root=ROOT, *, hepta_root=None, expected_hepta_sha=None, write=False):
    root = Path(runtime_root)
    if hepta_root is None:
        require(not write and expected_hepta_sha is None,
                "--hepta-root is required for --write or --expected-hepta-sha")
        return {**check_projection(root), "mode": "check", "cross_repository_checked": False,
                "source_bytes_checked": False, "changed": []}
    core_root = Path(hepta_root)
    original, pair, release, profiles = projection_inputs(root)
    selected = pair.get("hepta_source_sha") if type(pair) is dict else None
    require(expected_hepta_sha is None or expected_hepta_sha == selected,
            "explicit Core revision differs from the selected source pair")
    check_source_revision(core_root, selected)
    raw, mode = read_indexed_file(core_root, SOURCE_REGISTRY.as_posix().encode("utf-8"))
    require(not mode & 0o111, "Core language registry has an executable mode")
    require(raw == _git_bytes(core_root, "show", selected + ":" + SOURCE_REGISTRY.as_posix()),
            "Core registry differs from its immutable Git source")
    validate_registry(raw, pair, release, profiles)
    require(_git(core_root, "rev-parse", "HEAD^{tree}") == release["core"]["tree"],
            "Core source tree differs from release pairing")
    changed = []
    if write and _replace_if_different(root / RUNTIME_REGISTRY, raw):
        changed.append(RUNTIME_REGISTRY.as_posix())
    result = check_projection(root, expected_registry=raw)
    require(all(read_source(root, name) == data for name, data in original.items())
            and read_indexed_file(core_root, SOURCE_REGISTRY.as_posix().encode("utf-8")) == (raw, mode),
            "source registry or pairing changed during projection")
    check_source_revision(core_root, selected)
    return {**result, "mode": "write" if write else "check",
            "cross_repository_checked": True, "source_bytes_checked": True, "changed": changed}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true")
    action.add_argument("--check", action="store_true")
    parser.add_argument("--hepta-root", type=Path)
    parser.add_argument("--expected-hepta-sha")
    args = parser.parse_args(argv)
    try:
        result = synchronize(hepta_root=args.hepta_root, expected_hepta_sha=args.expected_hepta_sha,
                             write=args.write)
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
        print("HIA module source projection refused: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
