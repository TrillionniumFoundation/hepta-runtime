#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind an explicit current service source domain with complete predecessor inverses.

The retained public and inode readers keep their original physical domains.
This author admits reviewed source bytes; it does not transfer native results.
"""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
from pathlib import Path
import stat
import types

HERE = "authoring/current_registry_source_v2/"
FROZEN_HERE = "authoring/current_service_source_a205_v1/"
SELF = HERE + "integrate_source.py"
RELATION = HERE + "SOURCE_RELATION.json"
INPUTS = HERE + "INPUTS.json"
BASELINE = HERE + "BASELINE.json"
FROZEN_RELATION = FROZEN_HERE + "FROZEN_B8_SOURCE_SUCCESSOR.json"
FROZEN_RELATION_PIN = {"bytes": 445693, "sha256": "1abef4be8b0e6ea2fe44f263712e1603a61cb2bed3b733079067bb2e1cd7376f"}
FROZEN_RETAINED = (
    "CURRENT_ADAPTER_SOURCE_RELATION.json",
    "authoring/public_hia_service_current/docs/HIA_MCP_CURRENT_AUTHOR_SOURCES_V1.json",
    "authoring/public_hia_service_current/docs/HIA_MCP_SEALED_CONFIG_BOOTSTRAP_V1.json",
    "authoring/public_hia_service_current/hepta/hia_native_helpers.py",
    "authoring/public_hia_service_current/tools/generate_hia_mcp_service_sealed_config.py",
    "native/public_hia_service_current_sources.json",
)
BASELINE_PIN = {'bytes': 4514, 'sha256': '2fa4c4947d1a79658654f70ab512f09e00087f771c27df7d21dbf45f353fb82d'}
INPUTS_PIN = {'bytes': 130757, 'sha256': '81f54709f5cef3a715f1f5edaf102999a857443b47da00922ff168578b249475'}
BASE_API = "authoring/postfork_process_wait_v1/source_domain.py"
BASE_API_PIN = {"bytes": 20546, "sha256": "863b3e2cb3ce8a78bd35b354f1fe0bdc352a5da12bf8500db1b864c3d306ab31"}
BINDING = "native/runtime_mcp_sources.json"
MAP = ".github/scripts/hia_runtime_public_source_relation.json"
OWNER = "scripts/hia_native_public_source.py"
PREPARE = ".github/scripts/hia_native_prepare.py"
README = "native/README.md"
MIGRATION = "native/migration.json"
BUILDER = "scripts/public_nine_build.py"
ENTRY = "scripts/hia_native_runtime_mcp_build.py"
REGISTRY = "scripts/hia_native_compact_dispatch_registry.py"
CHANGED = ('authoring/current_component_custody/run_source_controls.py', 'authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'scripts/public_hia_service_external.py', 'tests/test_hia_current_public_build_entry.py', 'tests/test_hia_current_service_helper_g3.py', 'tests/test_hia_current_service_helper_graph.py')
PRIMARY_RETAINED = ('native/runtime_mcp_sources.json', '.github/scripts/hia_runtime_public_source_relation.json', 'scripts/hia_native_public_source.py', '.github/scripts/hia_native_prepare.py', 'native/README.md', 'native/migration.json', 'authoring/current_service_helper_g3/SOURCE_INVERSE.json', 'authoring/current_service_helper_g3/qualify_service_helper_images_g3.py', 'authoring/current_service_helper_g3/run_source_controls.py', 'authoring/worker_terminal_failure_v1/HOSTED_CI.md', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py', 'authoring/worker_terminal_failure_v1/support.py', 'scripts/public_current_service_helper_g3.py', 'scripts/public_hia_service_build.py', 'tests/test_hia_current_service_helper_g3.py')
EXTRA_RETAINED = ('authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'tests/test_hia_current_public_build_entry.py', 'tests/test_hia_current_service_helper_graph.py', 'scripts/public_hia_service_external.py', 'authoring/current_component_custody/run_source_controls.py')
RETAINED = PRIMARY_RETAINED + EXTRA_RETAINED
FRAMEWORK = tuple(sorted((SELF, RELATION, INPUTS, BASELINE, HERE + "source_controls.py",
                         HERE + "README.md",
                         *(HERE + "retained/" + name for name in RETAINED))))
PRIOR_COMMIT = "8e967256058165e388d79595d3e76fa8c9833fa4"
PRIOR_TREE = "111b43fc5f689d7039b4b7b090b186fd35cdf072"
PRIOR_COUNT = 3321
PROFILE = "public-current-registry-source-v2"
# Exact independently retained main 58276 source tuple. This grants no execution.
RETAINED_SOURCE_PROFILES = {'public-current-source-closure-v1': {'binding': {'bytes': 690561, 'sha256': '3399f570e61ad80d33a62a271d2c4770d7b02ba8198bed0490acb07b8dded1cc', 'git_blob': '8952270adbf4e9765d9ac652f550ac35681b9215'}, 'map': {'bytes': 973986, 'sha256': 'e22d4ebd6a874ef9423207dd599430da4e9fd964d4f15e92244a0ccd23aeb464', 'git_blob': '76ec431008de201ccbf597478d430b797c55f445'}, 'helper': {'bytes': 21519, 'sha256': '81ecea236b7450ebb33763812d059f290fe4ebaed087b0c94d3b03f64382a284', 'git_blob': 'fe6426315abfdda90fc22547450916b845de9fbe'}}}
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


def retained(root, api, capture):
    raw = capture.take(BASELINE)
    require(pin(raw) == BASELINE_PIN, "complete predecessor manifest differs")
    value = api.decode(raw)
    require(value == {"schema": "hepta.runtime.current-registry-retained-source.v2",
                      "source_commit": PRIOR_COMMIT, "source_tree": PRIOR_TREE,
                      "source_root": "hia", "source_count": PRIOR_COUNT,
                      "files": value["files"], "historical_qualification_transferred": False}
            and set(value["files"]) == set(PRIMARY_RETAINED), "complete predecessor identity differs")
    result = {}
    for name, expected in value["files"].items():
        selected = HERE + "retained/" + name
        body = capture.take(selected)
        require(capture.record(selected) == expected, "complete retained source differs: " + name)
        result[name] = body
    require(len(api.decode(result[BINDING])["sources"]) == PRIOR_COUNT,
            "complete predecessor source count differs")
    prior_sources = api.decode(result[BINDING])["sources"]
    prior_additions = api.decode(result[MAP])["additions"]
    for name in EXTRA_RETAINED:
        selected = HERE + "retained/" + name
        body = capture.take(selected)
        require(pin(body) == prior_sources[name]
                and capture.record(selected) == prior_additions[name],
                "complete additional predecessor source differs: " + name)
        result[name] = body
    return result


def inputs(root, api, capture, old):
    raw = capture.take(INPUTS)
    require(pin(raw) == INPUTS_PIN, "complete reviewed input manifest differs")
    value = api.decode(raw)
    require(value.get("schema") == "hepta.runtime.current-registry-reviewed-source-inputs.v2"
            and value.get("retained_baseline") == BASELINE_PIN
            and type(value.get("files")) is dict and value["files"]
            and value.get("source_file_count") == len(value["files"])
            and value.get("changed_bound_paths") == sorted(CHANGED)
            and all(value.get(name) is False for name in FALSE_FLAGS),
            "reviewed source domain or qualification scope differs")
    prior = api.decode(old[BINDING])["sources"]
    require(set(value["files"]) & set(prior) == set(CHANGED)
            and set(value["files"]).isdisjoint(FRAMEWORK),
            "reviewed source domain replaced an undeclared predecessor input")
    for name, expected in value["files"].items():
        require(capture.record(name) == expected, "complete reviewed source differs: " + name)
    new = set(value["files"]) - set(prior)
    require(value.get("added_source_count") == len(new), "reviewed added source count differs")
    require(value.get("current_source_count") == PRIOR_COUNT + len(new) + len(FRAMEWORK),
            "reviewed complete source count differs")
    return value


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


def programs(api, capture, old):
    prior = api.decode(old[BINDING])["sources"]
    result = {}
    for name in CHANGED:
        require(pin(old[name]) == prior[name], "retained changed input is not originally bound")
        current = capture.take(name)
        rebuilt, proof = replace(old[name], [[old[name].decode(), current.decode()]])
        require(rebuilt == current, "whole current source replay differs")
        result[name] = proof
    return result


def source_paths(reviewed, old, api):
    return tuple(sorted(set(FRAMEWORK) | (set(reviewed["files"]) - set(api.decode(old[BINDING])["sources"]))))


def frozen_source_relation(api, capture, reviewed):
    raw = capture.take(FROZEN_RELATION)
    require(pin(raw) == FROZEN_RELATION_PIN, "complete frozen current-source relation differs")
    value = api.decode(raw)
    require(value.get("schema") == "hepta.runtime.frozen-current-service-source-successor.v1"
            and value.get("predecessor_source") == {
                "commit": "b8fa324d4d10c3b9baa4daba6db27daba1842e60",
                "tree": "54a601df95b719fc1aa5aa89f2d484961c791718"}
            and value.get("current_source") == reviewed["hepta_source"]
            and value.get("prepared_file_count") == 232
            and value.get("whole_original_source_inverse_exact") is True
            and value.get("native_qualification_transferred") is False
            and value.get("production_activated") is False
            and len(value["changed"]) == 6 and len(value["unchanged"]) == 226,
            "frozen source domain or qualification scope differs")
    require({row["retained_path"] for row in value["changed"].values()} ==
            {FROZEN_HERE + "frozen_b8/" + name for name in FROZEN_RETAINED},
            "complete retained frozen-source domain differs")
    prepared = []
    for name, row in value["changed"].items():
        before, after = capture.take(row["retained_path"]), capture.take(name)
        require(capture.record(row["retained_path"]) == row["prior"]
                and capture.record(name) == row["current"]
                and row["changes"] == [[before.decode(), after.decode()]]
                and row["whole_original_source_inverse_exact"] is True,
                "complete frozen-source inverse differs: " + name)
        require(replace(before, row["changes"])[0] == after,
                "complete current frozen-source derivation differs")
        prepared.append(row["prepared_path"])
    for name, row in value["unchanged"].items():
        require(capture.record(name) == {key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")},
                "unchanged frozen source differs: " + name)
        prepared.append(row["prepared_path"])
    require(len(prepared) == len(set(prepared)) == 232
            and not any(name.endswith(".hepta") for name in value["changed"])
            and sum(name.endswith(".hepta") for name in value["unchanged"]) ==
                value["hia_programs_unchanged"] == 66,
            "complete frozen HIA source domain differs")
    return {"relation": pin(raw), "predecessor": value["predecessor_source"],
            "current": value["current_source"], "whole_original_source_inverse_exact": True,
            "unchanged_prepared_files": 226, "unchanged_hia_programs": 66,
            "native_qualification_transferred": False}


def expected_relation(root, api, capture, old, reviewed):
    names = source_paths(reviewed, old, api)
    relation = {"schema": "hepta.runtime.current-registry-source-successor.v2",
                "predecessor_commit": PRIOR_COMMIT, "predecessor_tree": PRIOR_TREE,
                "predecessor_source_count": PRIOR_COUNT,
                "predecessor_source_successor": api.decode(old[MAP])["current_service_source_successor"],
                "current_source_count": reviewed["current_source_count"],
                "retained_manifest": BASELINE_PIN, "reviewed_inputs": INPUTS_PIN,
                "integration_base": reviewed["integration_base"],
                "hepta_source": reviewed["hepta_source"],
                "frozen_source_successor": frozen_source_relation(api, capture, reviewed),
                "new_source_paths": list(names), "programs": programs(api, capture, old),
                "source_inputs": {name: capture.record(name) for name in names if name != RELATION},
                "whole_predecessor_binding_inverse_exact": True,
                "whole_predecessor_map_inverse_exact": True,
                "original_public_source_count": 1554, "original_inode_source_count": 1539,
                "original_native_source_count": 296,
                "original_source_registration_unchanged": True,
                **dict.fromkeys(FALSE_FLAGS, False)}
    return relation


def mapping_from(api, capture, old, relation, relation_raw):
    value = api.decode(old[MAP])
    if BUILDER in CHANGED:
        value["builder_changes"].extend(relation["programs"][BUILDER]["changes"])
        value["current_builder"] = relation["programs"][BUILDER]["current"]
    if ENTRY in CHANGED:
        entry = value["replacement_files"][ENTRY]
        entry["changes"].extend(relation["programs"][ENTRY]["changes"])
        entry["current"] = relation["programs"][ENTRY]["current"]
    for name in CHANGED:
        if name in (BUILDER, ENTRY):
            continue
        require(name in value["additions"] and value["additions"][name] == capture.record(HERE + "retained/" + name),
                "retained addition is not originally bound: " + name)
        value["additions"][name] = capture.record(name)
    for name in relation["new_source_paths"]:
        require(name not in value["additions"], "new attachment replaced an old source")
        value["additions"][name] = api.record(relation_raw) if name == RELATION else capture.record(name)
    value["native_implementation_additions"] = sorted(name for name in value["additions"]
        if name.startswith("native/") and Path(name).suffix not in {".json", ".md", ".txt", ".pseudo"})
    value["current_service_source_successor"] = {"path": RELATION, **pin(relation_raw)}
    return value


def inverse_mapping(api, old, current, relation):
    value = copy.deepcopy(current)
    prior = api.decode(old[MAP])
    require(value.pop("current_service_source_successor") == {"path": RELATION,
                **pin(api.encode(relation))}, "source successor map identity differs")
    value["current_service_source_successor"] = prior["current_service_source_successor"]
    for name in relation["new_source_paths"]:
        del value["additions"][name]
    for name in CHANGED:
        if name not in (BUILDER, ENTRY):
            value["additions"][name] = prior["additions"][name]
    if BUILDER in CHANGED:
        changes = relation["programs"][BUILDER]["changes"]
        require(value["builder_changes"][-len(changes):] == changes, "complete builder successor differs")
        del value["builder_changes"][-len(changes):]
        value["current_builder"] = prior["current_builder"]
    if ENTRY in CHANGED:
        replacement = value["replacement_files"][ENTRY]
        changes = relation["programs"][ENTRY]["changes"]
        require(replacement["changes"][-len(changes):] == changes, "complete entry successor differs")
        del replacement["changes"][-len(changes):]
        replacement["current"] = prior["replacement_files"][ENTRY]["current"]
    value["native_implementation_additions"] = prior["native_implementation_additions"]
    require(api.encode(value) == old[MAP], "whole predecessor map inverse differs")
    return api.encode(value)


def inverse_binding(api, old, current, relation):
    value = copy.deepcopy(current)
    prior = api.decode(old[BINDING])
    require(set(value["sources"]) == set(prior["sources"]) | set(relation["new_source_paths"]),
            "complete source successor domain differs")
    for name in relation["new_source_paths"]:
        del value["sources"][name]
    for name in (*CHANGED, OWNER, MAP):
        value["sources"][name] = pin(old[name])
    value["public_hia_service_extension"] = prior["public_hia_service_extension"]
    require(api.encode(value) == old[BINDING], "whole 3321-source binding inverse differs")
    return api.encode(value)


def preparation(api, old, binding, mapping, owner):
    full = lambda raw: {key: value for key, value in api.record(raw).items() if key != "mode"}
    profile = {"binding": full(binding), "map": full(mapping), "helper": full(owner)}
    anchor = "NATIVE_PUBLIC_PROFILES = {\n"
    profiles = {PROFILE: profile, **RETAINED_SOURCE_PROFILES}
    require(PROFILE not in RETAINED_SOURCE_PROFILES,
            "current and historical preparation domains overlap")
    added = "".join('    "' + name + '": ' +
                    json.dumps(value, indent=4).replace("\n", "\n    ") + ",\n"
                    for name, value in profiles.items())
    return replace(old[PREPARE], [[anchor, anchor + added]])[0]


def generate(root, write=False):
    root = Path(root).resolve(strict=True)
    api = api_at(root)
    capture = Capture(root, api)
    capture.take(BASE_API)
    old = retained(root, api, capture)
    reviewed = inputs(root, api, capture, old)

    def publish(name, raw, mode=0o644):
        path = api.source_path(root, name)
        if write:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                api.physical(path)
            path.write_bytes(raw)
            path.chmod(mode)
        require(api.read(root, name) == raw, "complete source replay differs: " + name)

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
    require(len(current["sources"]) == reviewed["current_source_count"], "current source count differs")
    for name in ("source_registration", "current_layout", "current_catalog_validator"):
        require(current[name] == previous[name], "retained registration or current layout changed")
    inverse_binding(api, old, current, relation)
    require(api.read(root, MIGRATION) == old[MIGRATION], "source author changed migration qualification")
    registry = api.module(root, REGISTRY)
    documentation = old[README].decode()
    start, end = documentation.index(registry.BEGIN), documentation.index(registry.END) + len(registry.END)
    section = registry.readme_registration(current["source_registration"], current["current_layout"],
                                            reviewed["current_source_count"])
    publish(README, (documentation[:start] + section + documentation[end:]).encode())
    publish(PREPARE, preparation(api, old, binding_raw, mapping_raw, owner))
    require(owner_module.verify_current(root)["current_binding"] == pin(binding_raw),
            "actual original public source owner differs")
    require(registry.verify_registry_documents(root) == current["source_registration"],
            "actual registry documents differ")
    require(api.read(root, RELATION) == relation_raw and api.read(root, MAP) == mapping_raw
            and api.read(root, OWNER) == owner and api.read(root, BINDING) == binding_raw
            and api.read(root, PREPARE) == preparation(api, old, binding_raw, mapping_raw, owner),
            "generated complete source changed after admission")
    capture.recheck()
    return {"status": "SOURCE_SUCCESSOR_REPLAY_PASS", "profile": PROFILE,
            "predecessor_source_count": PRIOR_COUNT, "current_source_count": len(current["sources"]),
            "reviewed_source_inputs": len(reviewed["files"]),
            "whole_predecessor_binding_inverse_exact": True,
            "whole_predecessor_map_inverse_exact": True,
            "original_registration_unchanged": True, "current_binding": pin(binding_raw),
            "source_map": pin(mapping_raw), "source_owner": pin(owner),
            "source_relation": pin(relation_raw), **dict.fromkeys(FALSE_FLAGS, False)}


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
