#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind reviewed protocol source bytes with complete physical predecessor inverses.

This source author grants no native, cold, installed, or production qualification.
The published 3296-source predecessor and the current Runtime Git base are
distinct identities. Every replaced predecessor byte and mode remains retained.
"""
from __future__ import annotations
import argparse
import copy
import hashlib
import json
from pathlib import Path
import stat
import types

HERE = "authoring/current_protocol_source_v1/"
SELF = HERE + "integrate_source.py"
RELATION = HERE + "SOURCE_RELATION.json"
BASELINE = HERE + "BASELINE.json"
INPUTS = HERE + "INPUTS.json"
BASELINE_PIN = {'bytes': 34536, 'sha256': '5fa295869085dde652906480de04a4f00883c7edff805c259ddfd8088b18305b'}
INPUTS_PIN = {'bytes': 11554, 'sha256': 'd75aeb7b8e90e22804fcdc9eff5d8dc2187384b3ace82199491397c8e503808a'}
BASE_API = "authoring/postfork_process_wait_v1/source_domain.py"
BASE_API_PIN = {"bytes": 20546, "sha256": "863b3e2cb3ce8a78bd35b354f1fe0bdc352a5da12bf8500db1b864c3d306ab31"}
BINDING = "native/runtime_mcp_sources.json"
MAP = ".github/scripts/hia_runtime_public_source_relation.json"
OWNER = "scripts/hia_native_public_source.py"
PREPARE = ".github/scripts/hia_native_prepare.py"
README = "native/README.md"
MIGRATION = "native/migration.json"
TARGET = "native/migration_target.json"
REGISTRY = "scripts/hia_native_compact_dispatch_registry.py"
PRIOR_AUTHOR = "authoring/current_service_source_a205_v3/integrate_source.py"
PRIOR_CONTROLS = "authoring/current_service_source_a205_v3/source_controls.py"
PRIOR_COMMIT = "3f3103233d59da0cd7ee08e6ff25175b70590175"
PRIOR_TREE = "133c3f9c69e61b3302c8f478c76849020dcf914a"
PRIOR_COUNT = 3296
NATIVE_PHYSICAL_EXTRAS_COUNT = 111
RUNTIME_COMMIT = "93577071a0279905d1dcc4f5250443741ce4cda2"
RUNTIME_TREE = "1cc1f39651cbd7ebd9e3b9f41e53762127811dd3"
PROTOCOL = (
    "authoring/public_hia_slot_status_v1/README.md",
    "authoring/public_hia_slot_status_v1/qualify_current_protocol.py",
    "authoring/public_hia_slot_status_v1/test_current_protocol_custody.py",
)
NEW_PROTOCOL = tuple(sorted((
    "authoring/public_hia_slot_status_v2/README.md",
    "authoring/public_hia_slot_status_v2/current_catalog_binding.py",
    "authoring/public_hia_slot_status_v2/current_protocol_executor.py",
    "authoring/public_hia_slot_status_v2/current_result_oracle.py",
    "authoring/public_hia_slot_status_v2/qualify_current_protocol.py",
    "authoring/public_hia_slot_status_v2/test_current_catalog_binding.py",
)))
PUBLISHED_DRIFT = (
    "authoring/worker_terminal_failure_v1/README.md",
    "authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py",
    "authoring/worker_terminal_failure_v1/qualify_ci.py",
    "authoring/worker_terminal_failure_v1/qualify_ci_tests.py",
    "authoring/worker_terminal_failure_v1/qualify_worker.py",
)
CHANGED = tuple(sorted((*PROTOCOL, *PUBLISHED_DRIFT)))
SERVICE_SOURCE = {'commit': 'a2bc7dd6d479ca667098b83bc4c9fcce87e92580', 'tree': '483bd62aa58ceab2330a82b7c8ecf1a1ebfb511c'}
SERVICE_PREFIX = 'authoring/public_hia_service_current'
SERVICE_MANIFEST = 'native/public_hia_service_a2bc_current_sources.json'
SERVICE_COMPILER_PROFILE = 'native/public_hia_service_a2bc_current_compiler.json'
SERVICE_REPLACED = tuple(sorted((
    'authoring/public_hia_service_current/docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json',
    'authoring/public_hia_service_current/docs/HIA_MCP_CURRENT_AUTHOR_SOURCES_V1.json',
    'authoring/public_hia_service_current/docs/HIA_MCP_SEALED_CONFIG_BOOTSTRAP_V1.json',
    'authoring/public_hia_service_current/examples/hia_bootstrap/agent_response_schema.hepta',
    'authoring/public_hia_service_current/examples/hia_bootstrap/mcp_input_diagnostic.hepta',
    'authoring/public_hia_service_current/examples/hia_bootstrap/mcp_service_bootstrap.hepta',
    'authoring/public_hia_service_current/examples/hia_bootstrap/mcp_service_sealed_config_bootstrap_v1.hepta',
    'authoring/public_hia_service_current/hepta/hia_agent_contract.py',
    'authoring/public_hia_service_current/hepta/hia_program.py',
    'authoring/public_hia_service_current/tools/generate_hia_mcp_service_sealed_config.py',
    'authoring/public_hia_service_current/tools/hia_selfhost_keywords.py',
    'authoring/public_hia_service_current/tools/hia_selfhost_names.py',
)))
SERVICE_ADDED = tuple(sorted((SERVICE_MANIFEST, SERVICE_COMPILER_PROFILE)))
REPLACED = tuple(sorted((*CHANGED, *SERVICE_REPLACED)))
RETAINED = (BINDING, MAP, OWNER, PREPARE, README, *REPLACED)
UNCHANGED_METADATA = (MIGRATION, TARGET, PRIOR_AUTHOR, PRIOR_CONTROLS)
FRAMEWORK = tuple(sorted((SELF, RELATION, BASELINE, INPUTS, *NEW_PROTOCOL, *SERVICE_ADDED,
    HERE + "replay_service_sources.py",
    HERE + "source_controls.py", HERE + "README.md",
    *(HERE + "retained/" + name for name in RETAINED))))
CURRENT_COUNT = PRIOR_COUNT + len(FRAMEWORK)
PROFILE = "public-current-protocol-source-v1"
POINTER = "current_protocol_source_successor"
FALSE_FLAGS = ("native_qualified", "complete_cold_qualified", "installed_qualified",
    "current_product_qualified", "production_activated",
    "historical_qualification_transferred", "whole_runtime_replaced",
    "old_stack_removal_qualified", "old_pins_changed")

def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def api_at(root):
    path = Path(root) / BASE_API
    require(path.resolve(strict=True) == path and path.is_file()
            and path.stat().st_nlink == 1, "canonical retained source API required")
    raw = path.read_bytes()
    require(pin(raw) == BASE_API_PIN, "complete retained source API differs")
    value = types.ModuleType("current_service_retained_source_api")
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), value.__dict__)
    require(value.__file__ == str(path), "retained source API changed its origin")
    require(value.read(root, BASE_API) == raw, "retained source API changed during execution")
    return value


class Capture:
    def __init__(self, root, api):
        self.root, self.api = root, api
        self.rows = {}

    def take(self, name):
        body, identity = self.api.physical(self.api.source_path(self.root, name))
        if name in self.rows:
            require(self.rows[name] == (body, identity),
                    "captured source changed before reuse: " + name)
        self.rows[name] = (body, identity)
        return body

    def record(self, name):
        body = self.take(name)
        mode = stat.S_IMODE(self.rows[name][1]["st_mode"])
        return self.api.record(body, mode)

    def recheck(self):
        for name, expected in self.rows.items():
            actual = self.api.physical(self.api.source_path(self.root, name))
            require(actual == expected, "captured source changed after admission: " + name)



def baseline(api, capture):
    raw = capture.take(BASELINE)
    require(pin(raw) == BASELINE_PIN, "complete predecessor manifest differs")
    value = api.decode(raw)
    require(value == {
        "schema": "hepta.runtime.current-protocol-retained-source.v1",
        "source_commit": PRIOR_COMMIT, "source_tree": PRIOR_TREE,
        "source_root": "hia", "source_count": PRIOR_COUNT,
        "files": value["files"], "bound_mode_exceptions": value["bound_mode_exceptions"],
        "unchanged_metadata": value["unchanged_metadata"],
        "predecessor_native_extras": value["predecessor_native_extras"],
        "historical_qualification_transferred": False},
        "complete predecessor identity differs")
    require(set(value["files"]) == set(RETAINED)
        and set(value["unchanged_metadata"]) == set(UNCHANGED_METADATA)
        and all(type(name) is str and mode == 0o755
                for name, mode in value["bound_mode_exceptions"].items()),
        "complete predecessor source or mode domain differs")
    extras = value["predecessor_native_extras"]
    require(len(extras) == NATIVE_PHYSICAL_EXTRAS_COUNT
        and all(name.startswith("native/")
                and Path(name).suffix not in {".json", ".md", ".txt", ".pseudo"}
                and row["mode"] == 0o644 for name, row in extras.items()),
        "complete predecessor native physical domain differs")
    return value


def retained(root, api, capture):
    value = baseline(api, capture)
    result = {}
    for name, expected in value["files"].items():
        selected = HERE + "retained/" + name
        result[name] = capture.take(selected)
        require(capture.record(selected) == expected,
                "complete retained source differs: " + name)
    prior = api.decode(result[BINDING])["sources"]
    additions = api.decode(result[MAP])["additions"]
    require(len(prior) == PRIOR_COUNT
        and set(value["bound_mode_exceptions"]).issubset(prior),
        "complete predecessor source count or modes differ")
    for name in REPLACED:
        require(pin(result[name]) == prior[name]
            and value["files"][name] == additions[name],
            "retained changed source is not originally bound: " + name)
    for name, expected in value["unchanged_metadata"].items():
        require(capture.record(name) == expected,
                "unchanged migration or predecessor author differs: " + name)
    extras = value["predecessor_native_extras"]
    require(set(extras).isdisjoint(prior),
            "predecessor physical remainder replaced a bound source")
    for name, expected in extras.items():
        require(capture.record(name) == expected,
                "complete predecessor native physical source differs: " + name)
    return result


def inputs(root, api, capture, old):
    raw = capture.take(INPUTS)
    require(pin(raw) == INPUTS_PIN, "complete reviewed input manifest differs")
    value = api.decode(raw)
    require(value == {
        "schema": "hepta.runtime.current-protocol-reviewed-source-inputs.v1",
        "retained_baseline": BASELINE_PIN,
        "runtime_source": {"commit": RUNTIME_COMMIT, "tree": RUNTIME_TREE},
        "files": value["files"], "source_file_count": len(CHANGED),
        "added_protocol_files": value["added_protocol_files"],
        "added_protocol_paths": sorted(NEW_PROTOCOL),
        "added_protocol_source_count": len(NEW_PROTOCOL),
        "service_source_identity": SERVICE_SOURCE,
        "service_source_files": value["service_source_files"],
        "service_profile_files": value["service_profile_files"],
        "service_changed_paths": sorted(SERVICE_REPLACED),
        "service_added_paths": sorted(SERVICE_ADDED),
        "service_source_file_count": len(SERVICE_REPLACED),
        "service_profile_file_count": len(SERVICE_ADDED),
        "service_replay_entry": HERE + "replay_service_sources.py",
        "reviewed_protocol_paths": sorted(PROTOCOL),
        "published_runtime_drift_paths": sorted(PUBLISHED_DRIFT),
        "changed_bound_paths": sorted(CHANGED),
        "added_source_count": len(FRAMEWORK), "current_source_count": CURRENT_COUNT,
        "original_modes_retained": True, **dict.fromkeys(FALSE_FLAGS, False)}
        and set(value["files"]) == set(CHANGED)
        and set(value["added_protocol_files"]) == set(NEW_PROTOCOL)
        and set(value["service_source_files"]) == set(SERVICE_REPLACED)
        and set(value["service_profile_files"]) == set(SERVICE_ADDED),
        "reviewed source domain or qualification scope differs")
    prior = api.decode(old[BINDING])["sources"]
    require(set(value["files"]).issubset(prior)
        and set(value["files"]).isdisjoint(FRAMEWORK),
        "reviewed source replaced an undeclared predecessor input")
    require(set(value["added_protocol_files"]).isdisjoint(prior)
        and set(value["added_protocol_files"]).issubset(FRAMEWORK),
        "reviewed added source has a predecessor or is outside the declared domain")
    require(set(SERVICE_REPLACED).issubset(prior)
        and set(SERVICE_REPLACED).isdisjoint((*CHANGED, *FRAMEWORK))
        and set(SERVICE_ADDED).isdisjoint(prior)
        and set(SERVICE_ADDED).issubset(FRAMEWORK),
        "current service source replacement or addition domain differs")
    for domain in ("files", "added_protocol_files", "service_source_files", "service_profile_files"):
        for name, expected in value[domain].items():
            require(capture.record(name) == expected,
                    "complete reviewed source differs: " + name)
    return value


def capture_unchanged(api, capture, old):
    prior = api.decode(old[BINDING])["sources"]
    modes = baseline(api, capture)["bound_mode_exceptions"]
    for name, expected in prior.items():
        if name in (*REPLACED, OWNER, MAP):
            continue
        observed = capture.record(name)
        require(pin(capture.take(name)) == expected
            and observed["mode"] == modes.get(name, 0o644),
            "complete unchanged predecessor source differs: " + name)


def replace(raw, pairs):
    current = raw.decode("utf-8")
    for before, after in pairs:
        require(type(before) is str and type(after) is str and before and after
                and before != after and current.count(before) == 1,
                "complete source transform anchor differs")
        current = current.replace(before, after, 1)
    inverse = current
    for before, after in reversed(pairs):
        require(inverse.count(after) == 1, "complete source inverse anchor differs")
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == raw, "whole predecessor source inverse differs")
    result = current.encode()
    return result, {"prior": pin(raw), "current": pin(result), "changes": pairs,
                    "whole_original_source_inverse_exact": True}



def service_domain(root, api, capture, old, reviewed):
    manifest_raw = capture.take(SERVICE_MANIFEST)
    manifest = api.decode(manifest_raw)
    require(manifest.get("schema") == "hepta.runtime.public-hia-service-external-sources.v2"
        and manifest.get("profile") == "current-core-twelve-tool-v1"
        and manifest.get("repository") == "TrillionniumFoundation/Hepta"
        and manifest.get("reviewed_source") == SERVICE_SOURCE["commit"]
        and manifest.get("reviewed_source_tree") == SERVICE_SOURCE["tree"]
        and manifest.get("retained_prefix") == SERVICE_PREFIX
        and manifest.get("source_file_count") == len(manifest["files"]) == 221
        and len(manifest["runtime_files"]) == 7,
        "complete selected service source manifest differs")
    require(api.inventory(root / SERVICE_PREFIX) == set(manifest["files"]),
            "complete current service author file inventory differs")
    prior = api.decode(old[BINDING])["sources"]
    changed, checked = set(), {}
    for prefix, rows in ((SERVICE_PREFIX + "/", manifest["files"]), ("", manifest["runtime_files"])):
        for relative, expected in rows.items():
            name = prefix + relative
            require(name in prior, "current service author replaced an undeclared source")
            actual = capture.record(name)
            require({key: actual[key] for key in ("bytes", "sha256", "mode")} == expected,
                    "complete current service author source differs: " + name)
            if pin(capture.take(name)) != prior[name]:
                changed.add(name)
            checked[name] = actual
    require(changed == set(SERVICE_REPLACED), "complete current service source delta differs")
    compiler_raw = capture.take(SERVICE_COMPILER_PROFILE)
    compiler = api.decode(compiler_raw)
    require(compiler.get("schema") == "hepta.runtime.public-hia-service-compiler.v2"
        and {"commit": compiler.get("source_commit"), "tree": compiler.get("source_tree")} == SERVICE_SOURCE
        and compiler.get("mode") == "cold-b3-and-recursive-bool-g3.v1"
        and [compiler.get(key) for key in ("source_capacity", "output_capacity", "workspace_capacity")]
            == [1 << 20] * 3,
        "selected current service compiler source profile differs")
    restored = {}
    for name in SERVICE_REPLACED:
        retained_path = HERE + "retained/" + name
        require(pin(old[name]) == prior[name], "whole old service author source is not bound")
        restored[name] = {"retained_path": retained_path, "prior": capture.record(retained_path),
            "current": capture.record(name), "whole_original_source_retained": True}
    return {"source_identity": SERVICE_SOURCE, "manifest": {"path": SERVICE_MANIFEST, **pin(manifest_raw)},
        "compiler_profile": {"path": SERVICE_COMPILER_PROFILE, **pin(compiler_raw)},
        "original_preparer": {"path": "scripts/prepare_current_service_sources.py",
            **capture.record("scripts/prepare_current_service_sources.py")},
        "replay_entry": HERE + "replay_service_sources.py", "source_file_count": 221,
        "runtime_adapter_source_count": 7, "checked_sources": checked, "replacements": restored,
        "named_profiles_have_no_predecessor": True, "compiler_producer_admission_performed": False,
        "source_reproduction_requires_explicit_full_hepta_tree": True,
        "native_execution_qualified": False, "ordinary_dispatch_qualified": False,
        "installed_qualified": False, "production_activated": False}


def programs(api, capture, old):
    prior = api.decode(old[BINDING])["sources"]
    result = {}
    for name in CHANGED:
        require(pin(old[name]) == prior[name], "retained changed input is not originally bound")
        current = capture.take(name)
        rebuilt, proof = replace(old[name], [[old[name].decode(), current.decode()]])
        require(rebuilt == current, "whole current source replay differs")
        proof["prior_mode"] = capture.record(HERE + "retained/" + name)["mode"]
        proof["current_mode"] = capture.record(name)["mode"]
        proof["current_origin"] = ("reviewed_protocol" if name in PROTOCOL
                                   else "published_runtime_935_source")
        result[name] = proof
    return result


def expected_relation(root, api, capture, old, reviewed):
    return {
        "schema": "hepta.runtime.current-protocol-source-successor.v1",
        "predecessor_commit": PRIOR_COMMIT, "predecessor_tree": PRIOR_TREE,
        "predecessor_source_count": PRIOR_COUNT, "current_source_count": CURRENT_COUNT,
        "predecessor_native_extra_count": NATIVE_PHYSICAL_EXTRAS_COUNT,
        "runtime_source": reviewed["runtime_source"],
        "predecessor_source_successor": api.decode(old[MAP])["current_service_source_successor"],
        "retained_manifest": BASELINE_PIN, "reviewed_inputs": INPUTS_PIN,
        "reviewed_protocol_paths": sorted(PROTOCOL),
        "published_runtime_drift_paths": sorted(PUBLISHED_DRIFT),
        "new_source_paths": list(FRAMEWORK),
        "reviewed_added_protocol_paths": sorted(NEW_PROTOCOL),
        "reviewed_added_protocol_inputs": reviewed["added_protocol_files"],
        "added_protocol_sources_have_no_predecessor": True,
        "programs": programs(api, capture, old),
        "current_service_sources": service_domain(root, api, capture, old, reviewed),
        "source_inputs": {name: capture.record(name) for name in FRAMEWORK if name != RELATION},
        "whole_predecessor_binding_inverse_exact": True,
        "whole_predecessor_map_inverse_exact": True,
        "original_public_source_count": 1554, "original_inode_source_count": 1539,
        "original_native_source_count": 296, "original_source_registration_unchanged": True,
        **dict.fromkeys(FALSE_FLAGS, False)}


def mapping_from(api, capture, old, relation, relation_raw):
    value = api.decode(old[MAP])
    require(POINTER not in value, "source successor pointer already exists in predecessor")
    for name in REPLACED:
        require(value["additions"].get(name) == capture.record(HERE + "retained/" + name),
                "retained addition is not originally bound: " + name)
        value["additions"][name] = capture.record(name)
    for name in relation["new_source_paths"]:
        require(name not in value["additions"], "new source replaced an old member")
        value["additions"][name] = api.record(relation_raw) if name == RELATION else capture.record(name)
    native = sorted(name for name in value["additions"]
        if name.startswith("native/") and Path(name).suffix not in {".json", ".md", ".txt", ".pseudo"})
    require(native == value["native_implementation_additions"],
            "source closure changed native implementation membership")
    value[POINTER] = {"path": RELATION, **pin(relation_raw)}
    return value


def inverse_mapping(api, old, current, relation):
    value = copy.deepcopy(current)
    prior = api.decode(old[MAP])
    require(value.pop(POINTER) == {"path": RELATION, **pin(api.encode(relation))},
            "source successor map identity differs")
    for name in relation["new_source_paths"]:
        del value["additions"][name]
    for name in REPLACED:
        value["additions"][name] = prior["additions"][name]
    require(api.encode(value) == old[MAP], "whole predecessor map inverse differs")
    return api.encode(value)


def inverse_binding(api, old, current, relation):
    value = copy.deepcopy(current)
    prior = api.decode(old[BINDING])
    require(set(value["sources"]) == set(prior["sources"]) | set(relation["new_source_paths"]),
            "complete source successor domain differs")
    for name in relation["new_source_paths"]:
        del value["sources"][name]
    for name in (*REPLACED, OWNER, MAP):
        value["sources"][name] = pin(old[name])
    value["public_hia_service_extension"] = prior["public_hia_service_extension"]
    require(api.encode(value) == old[BINDING], "whole 3296-source binding inverse differs")
    return api.encode(value)


def preparation(api, old, binding, mapping, owner):
    full = lambda raw: {key: value for key, value in api.record(raw).items() if key != "mode"}
    profile = {"binding": full(binding), "map": full(mapping), "helper": full(owner)}
    anchor = "NATIVE_PUBLIC_PROFILES = {\n"
    added = '    "' + PROFILE + '": ' + json.dumps(profile, indent=4).replace("\n", "\n    ") + ",\n"
    return replace(old[PREPARE], [[anchor, anchor + added]])[0]



def generate(root, write=False):
    root = Path(root).resolve(strict=True)
    api = api_at(root)
    capture = Capture(root, api)
    capture.take(BASE_API)
    old = retained(root, api, capture)
    reviewed = inputs(root, api, capture, old)
    capture_unchanged(api, capture, old)

    def publish(name, raw):
        path = api.source_path(root, name)
        if write:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                api.physical(path)
            path.write_bytes(raw)
            path.chmod(0o644)
        require(api.read(root, name) == raw, "complete source replay differs: " + name)
        require(capture.record(name) == api.record(raw),
                "generated source bytes or mode differ: " + name)

    relation = expected_relation(root, api, capture, old, reviewed)
    relation_raw = api.encode(relation)
    publish(RELATION, relation_raw)
    mapping = mapping_from(api, capture, old, relation, relation_raw)
    inverse_mapping(api, old, mapping, relation)
    mapping_raw = api.encode(mapping)
    publish(MAP, mapping_raw)
    owner, _ = replace(old[OWNER], [["MAP_PIN = " + repr(pin(old[MAP])) + "\n",
                                    "MAP_PIN = " + repr(pin(mapping_raw)) + "\n"]])
    publish(OWNER, owner)
    owner_module = api.module(root, OWNER, owner)
    binding_raw = owner_module.bind_sources(root)
    publish(BINDING, binding_raw)
    current, previous = api.decode(binding_raw), api.decode(old[BINDING])
    require(len(current["sources"]) == CURRENT_COUNT, "current source count differs")
    for name in ("source_registration", "current_layout", "current_catalog_validator"):
        require(current[name] == previous[name], "retained registration or current layout changed")
    inverse_binding(api, old, current, relation)
    registry = api.module(root, REGISTRY)
    documentation = old[README].decode()
    start, end = documentation.index(registry.BEGIN), documentation.index(registry.END) + len(registry.END)
    section = registry.readme_registration(current["source_registration"], current["current_layout"],
                                            CURRENT_COUNT)
    publish(README, (documentation[:start] + section + documentation[end:]).encode())
    prepare_raw = preparation(api, old, binding_raw, mapping_raw, owner)
    publish(PREPARE, prepare_raw)
    require(owner_module.verify_current(root)["current_binding"] == pin(binding_raw),
            "actual original public source owner differs")
    require(registry.verify_registry_documents(root) == current["source_registration"],
            "actual registry documents differ")
    for name, raw in ((RELATION, relation_raw), (MAP, mapping_raw), (OWNER, owner),
                      (BINDING, binding_raw), (PREPARE, prepare_raw)):
        require(api.read(root, name) == raw, "generated source changed after admission: " + name)
    capture.recheck()
    return {"status": "SOURCE_SUCCESSOR_REPLAY_PASS", "profile": PROFILE,
        "predecessor_commit": PRIOR_COMMIT, "predecessor_tree": PRIOR_TREE,
        "runtime_source": reviewed["runtime_source"],
        "predecessor_source_count": PRIOR_COUNT, "current_source_count": len(current["sources"]),
        "reviewed_source_inputs": len(reviewed["files"]), "new_framework_sources": len(FRAMEWORK),
        "reviewed_added_source_inputs": len(reviewed["added_protocol_files"]),
        "reviewed_service_source_inputs": len(reviewed["service_source_files"]),
        "reviewed_service_profile_inputs": len(reviewed["service_profile_files"]),
        "whole_predecessor_binding_inverse_exact": True,
        "whole_predecessor_map_inverse_exact": True, "complete_physical_custody_rechecked": True,
        "original_registration_unchanged": True, "current_binding": pin(binding_raw),
        "source_map": pin(mapping_raw), "source_owner": pin(owner),
        "source_relation": pin(relation_raw), **dict.fromkeys(FALSE_FLAGS, False)}


def materialize_predecessor(root, output):
    root = Path(root).resolve(strict=True)
    output = Path(output).absolute()
    require(output.parent.resolve(strict=True) == output.parent
        and not output.exists() and not output.is_relative_to(root),
        "fresh independent physical predecessor required")
    api = api_at(root)
    capture = Capture(root, api)
    capture.take(BASE_API)
    old = retained(root, api, capture)
    value = baseline(api, capture)
    prior = api.decode(old[BINDING])["sources"]
    names = set(prior) | set(RETAINED) | set(UNCHANGED_METADATA) | set(value["predecessor_native_extras"])
    output.mkdir(mode=0o700)
    for name in sorted(names):
        if name in old:
            raw = old[name]
            mode = value["files"][name]["mode"]
        else:
            raw = capture.take(name)
            mode = capture.record(name)["mode"]
        if name in prior:
            require(pin(raw) == prior[name]
                and mode == value["bound_mode_exceptions"].get(name, 0o644),
                "complete physical predecessor differs: " + name)
        api.put(output, name, raw, mode)
    require(api.inventory(output) == names, "complete physical predecessor inventory differs")
    capture.recheck()
    return {"source_count": PRIOR_COUNT, "materialized_files": len(names),
        "native_physical_extra_count": NATIVE_PHYSICAL_EXTRAS_COUNT,
        "source_commit": PRIOR_COMMIT, "source_tree": PRIOR_TREE,
        "whole_predecessor_binding_inverse_exact": True,
        "whole_predecessor_map_inverse_exact": True, **dict.fromkeys(FALSE_FLAGS, False)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--write", action="store_true")
    choice.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(json.dumps(generate(args.source, args.write), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
