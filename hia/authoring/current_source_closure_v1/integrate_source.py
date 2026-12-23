#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit the reviewed current source closure and retain its complete predecessor.

The existing public source owner and preparation readers remain unchanged
apart from their explicit source tuple declarations. No execution result is
transferred from a retained source domain to the admitted current one.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import stat
import types

HERE = "authoring/current_source_closure_v1/"
SELF = HERE + "integrate_source.py"
RELATION = HERE + "SOURCE_RELATION.json"
INPUTS = HERE + "INPUTS.json"
BASELINE = HERE + "BASELINE.json"
NATIVE_MANIFEST = HERE + "PREDECESSOR_NATIVE.json"
NATIVE_PIN = {'bytes': 147551, 'sha256': 'b555c0a839ba0ffad583beefda7db60cda927e9dc29aee3fb0d10fd05c5955c6'}
NATIVE_TREE = 'd39d2d0c8ab7b08b174e80bfb67161ef233d9f3c'
NATIVE_COUNT = 612
BASELINE_PIN = {'bytes': 4239, 'sha256': '0f9556e13fdeaac50d16ba573b3029835f8edacf36b2793c348b80a558f8d3a0'}
INPUTS_PIN = {'bytes': 12274, 'sha256': 'bf25508e691377e09848b0dc5d15041fc01750e600f56a35029c7dba1ecdecaf'}
BASE_API = "authoring/postfork_process_wait_v1/source_domain.py"
BASE_API_PIN = {"bytes": 20546, "sha256": "863b3e2cb3ce8a78bd35b354f1fe0bdc352a5da12bf8500db1b864c3d306ab31"}
PREDECESSOR_AUTHOR = "authoring/current_service_source_a205_v3/integrate_source.py"
PREDECESSOR_AUTHOR_PIN = {"bytes": 21568, "sha256": "135344c822aa4751bf2ef67fd97ff5afe21e186d2517e065be19bdec819e6533"}
INTEGRATION_BASE = {"commit": "7ecbf56d169ca540301dce9fa6e031901cc162c0",
                    "tree": "195fc8eacc3ca90f7ae8f1e022a374341f6eec9d"}
PREDECESSOR_SOURCE = {"commit": "ddeea2b47ac5abe5759375b972cc977b0654f69e",
                      "tree": "4e102f42739693634732565756edc83f1875571a"}
BINDING = "native/runtime_mcp_sources.json"
MAP = ".github/scripts/hia_runtime_public_source_relation.json"
OWNER = "scripts/hia_native_public_source.py"
PREPARE = ".github/scripts/hia_native_prepare.py"
README = "native/README.md"
MIGRATION = "native/migration.json"
REGISTRY = "scripts/hia_native_compact_dispatch_registry.py"
CHANGED = ('authoring/public_hia_slot_status_v1/current_protocol_executor.py', 'authoring/public_hia_slot_status_v1/qualify_current_protocol.py', 'authoring/public_hia_slot_status_v1/qualify_protocol_transactions.py', 'authoring/public_hia_slot_status_v1/test_current_protocol_custody.py', 'authoring/worker_terminal_failure_v1/README.md', 'authoring/worker_terminal_failure_v1/exec_diagnostic_tests.py', 'authoring/worker_terminal_failure_v1/qualify_ci.py', 'authoring/worker_terminal_failure_v1/qualify_ci_tests.py', 'authoring/worker_terminal_failure_v1/qualify_worker.py')
ADDED = ('authoring/public_process_list_page_render_v1/README.md', 'authoring/public_process_list_page_render_v1/author.py', 'authoring/public_process_list_page_render_v1/cases.py', 'authoring/public_process_list_page_render_v1/qualify.py', 'authoring/public_process_list_page_render_v1/reference.py', 'authoring/public_process_list_page_render_v1/reference.rs.in', 'authoring/public_process_list_page_render_v1/render.pseudo', 'authoring/public_process_list_page_v1/README.md', 'authoring/public_process_list_page_v1/author.py', 'authoring/public_process_list_page_v1/author_wire.py', 'authoring/public_process_list_page_v1/cursor.pseudo', 'authoring/public_process_list_page_v1/custody.py', 'authoring/public_process_list_page_v1/qualify.py', 'authoring/public_process_list_page_v1/qualify_wire.py', 'authoring/public_process_list_page_v1/wire.pseudo', 'authoring/public_process_list_page_v1/wire_reference/Cargo.lock', 'authoring/public_process_list_page_v1/wire_reference/Cargo.toml', 'authoring/public_process_list_page_v1/wire_reference/src/main.rs', 'authoring/worker_terminal_failure_v1/failure_evidence.py', 'authoring/worker_terminal_failure_v1/kernel_audit_tests.py', 'authoring/worker_terminal_failure_v1/observe_kernel_audit.py', 'native/process_list_page_cursor_v1.hepta', 'native/process_list_page_cursor_v1_composition.json', 'native/process_list_page_render_v1.hepta', 'native/process_list_page_render_v1_composition.json', 'native/process_list_page_wire_v1.hepta', 'native/process_list_page_wire_v1_composition.json')
RETAINED = (BINDING, MAP, OWNER, PREPARE, README, MIGRATION, *CHANGED)
FRAMEWORK = tuple(sorted((SELF, RELATION, INPUTS, BASELINE, NATIVE_MANIFEST,
                         HERE + "source_controls.py", HERE + "README.md",
                         *(HERE + "retained/" + name for name in RETAINED))))
PRIOR_COUNT = 3296
CURRENT_COUNT = PRIOR_COUNT + len(ADDED) + len(FRAMEWORK)
PROFILE = "public-current-source-closure-v1"
MAP_SUCCESSOR = "current_source_closure_successor"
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
    value = types.ModuleType("current_closure_retained_source_api")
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


def retained(root, api, capture):
    raw = capture.take(BASELINE)
    require(pin(raw) == BASELINE_PIN, "complete predecessor manifest differs")
    value = api.decode(raw)
    require(value == {"schema": "hepta.runtime.current-closure-retained-source.v1",
                      "integration_base": INTEGRATION_BASE, "predecessor_source": PREDECESSOR_SOURCE,
                      "source_root": "hia",
                      "source_count": PRIOR_COUNT, "files": value["files"],
                      "historical_qualification_transferred": False}
            and set(value["files"]) == set(RETAINED),
            "complete retained source domain differs")
    result = {}
    for name, expected in value["files"].items():
        selected = HERE + "retained/" + name
        body = capture.take(selected)
        require(capture.record(selected) == expected,
                "complete retained source differs: " + name)
        result[name] = body
    prior = api.decode(result[BINDING])["sources"]
    additions = api.decode(result[MAP])["additions"]
    require(len(prior) == PRIOR_COUNT and MAP_SUCCESSOR not in api.decode(result[MAP]),
            "complete predecessor source identity differs")
    for name in CHANGED:
        require(pin(result[name]) == prior[name]
                and capture.record(HERE + "retained/" + name) == additions[name],
                "changed input is not its complete bound predecessor: " + name)
    return result


def inputs(root, api, capture, old):
    raw = capture.take(INPUTS)
    require(pin(raw) == INPUTS_PIN, "complete reviewed input manifest differs")
    value = api.decode(raw)
    require(value.get("schema") == "hepta.runtime.current-closure-reviewed-inputs.v1"
            and value.get("integration_base") == INTEGRATION_BASE
            and value.get("retained_baseline") == BASELINE_PIN
            and type(value.get("files")) is dict
            and set(value["files"]) == set(CHANGED) | set(ADDED)
            and value.get("changed_bound_paths") == sorted(CHANGED)
            and value.get("added_source_paths") == sorted(ADDED)
            and value.get("current_source_count") == CURRENT_COUNT
            and value.get("source_file_count") == len(CHANGED) + len(ADDED)
            and all(value.get(name) is False for name in FALSE_FLAGS),
            "reviewed source domain or qualification scope differs")
    prior = api.decode(old[BINDING])["sources"]
    require(set(value["files"]) & set(prior) == set(CHANGED)
            and (set(ADDED) | set(FRAMEWORK)).isdisjoint(prior)
            and set(value["files"]).isdisjoint(FRAMEWORK),
            "reviewed source domain replaced an undeclared predecessor input")
    for name, expected in value["files"].items():
        require(capture.record(name) == expected, "complete reviewed source differs: " + name)
    return value


def native_tree_identity(files):
    """Rebuild the complete committed directory tree from exact blob/mode rows."""
    tree = {}
    for name, row in files.items():
        relative = Path(name)
        require(relative.as_posix() == name and name.startswith("native/")
                and not relative.is_absolute() and ".." not in relative.parts,
                "predecessor native member escaped its directory")
        parts = relative.parts[1:]
        require(parts and all(part and part not in (".", "..") for part in parts)
                and type(row) is dict
                and set(row) == {"bytes", "sha256", "git_blob", "mode"}
                and type(row["mode"]) is int and row["mode"] in (0o644, 0o755)
                and type(row["git_blob"]) is str and len(row["git_blob"]) == 40
                and all(char in "0123456789abcdef" for char in row["git_blob"]),
                "complete predecessor native record differs")
        current = tree
        for part in parts[:-1]:
            current = current.setdefault(part, {})
            require(type(current) is dict, "predecessor native path collision")
        require(parts[-1] not in current, "duplicate predecessor native tree member")
        current[parts[-1]] = (row["mode"], row["git_blob"])

    def digest(directory):
        entries = []
        for name, value in directory.items():
            if type(value) is dict:
                order = (name + "/").encode()
                mode, blob = b"40000", digest(value)
            else:
                order = name.encode()
                mode = format(stat.S_IFREG | value[0], "o").encode()
                blob = bytes.fromhex(value[1])
            entries.append((order, mode + b" " + name.encode() + b"\0" + blob))
        raw = b"".join(body for _, body in sorted(entries))
        return hashlib.sha1(b"tree " + str(len(raw)).encode() + b"\0" + raw).digest()

    return digest(tree).hex()


def require_native_namespace(root, api, names):
    actual = {"native/" + name for name in api.inventory(Path(root) / "native")}
    require(actual == set(names), "complete native physical namespace differs")


def predecessor_native(root, api, capture, old):
    raw = capture.take(NATIVE_MANIFEST)
    require(pin(raw) == NATIVE_PIN, "complete predecessor native manifest differs")
    value = api.decode(raw)
    require(value == {"schema": "hepta.runtime.complete-predecessor-native.v1",
                      "predecessor_source": PREDECESSOR_SOURCE,
                      "directory_prefix": "native/", "directory_tree": NATIVE_TREE,
                      "file_count": NATIVE_COUNT, "files": value["files"],
                      "historical_qualification_transferred": False}
            and type(value["files"]) is dict and len(value["files"]) == NATIVE_COUNT,
            "complete predecessor native domain differs")
    require(native_tree_identity(value["files"]) == NATIVE_TREE,
            "complete predecessor native Git tree differs")
    current_names = set(value["files"]) | {name for name in ADDED if name.startswith("native/")}
    require_native_namespace(root, api, current_names)
    for name, expected in value["files"].items():
        # Generated current metadata has a separate exact output comparison.
        # Only its preserved predecessor bytes belong in the historical tree.
        selected = HERE + "retained/" + name if name in old else name
        require(capture.record(selected) == expected,
                "complete predecessor native bytes or mode differ: " + name)
    require_native_namespace(root, api, current_names)
    return value


def programs(api, capture, old):
    result = {}
    for name in CHANGED:
        current = capture.take(name)
        rebuilt, proof = replace(old[name], [[old[name].decode(), current.decode()]])
        require(rebuilt == current, "whole current source replay differs")
        result[name] = {**proof,
                        "prior": capture.record(HERE + "retained/" + name),
                        "current": capture.record(name)}
    return result


def expected_relation(api, capture, old, reviewed, native):
    names = tuple(sorted(set(ADDED) | set(FRAMEWORK)))
    require(pin(capture.take(PREDECESSOR_AUTHOR)) == PREDECESSOR_AUTHOR_PIN,
            "complete original v3 author differs")
    return {"schema": "hepta.runtime.current-closure-source-successor.v1",
            "integration_base": INTEGRATION_BASE, "predecessor_source": PREDECESSOR_SOURCE,
            "predecessor_source_count": PRIOR_COUNT,
            "current_source_count": CURRENT_COUNT,
            "retained_manifest": BASELINE_PIN, "reviewed_inputs": INPUTS_PIN,
            "predecessor_native_domain": {"manifest": NATIVE_PIN, "directory_tree": NATIVE_TREE,
                                          "file_count": len(native["files"])},
            "predecessor_binding": pin(old[BINDING]),
            "predecessor_map": pin(old[MAP]),
            "predecessor_author": {"path": PREDECESSOR_AUTHOR, **PREDECESSOR_AUTHOR_PIN},
            "predecessor_service_source_successor":
                api.decode(old[MAP])["current_service_source_successor"],
            "new_source_paths": list(names), "programs": programs(api, capture, old),
            "source_inputs": {name: capture.record(name) for name in names if name != RELATION},
            "whole_predecessor_binding_inverse_exact": True,
            "whole_predecessor_map_inverse_exact": True,
            "original_public_source_count": 1554, "original_inode_source_count": 1539,
            "original_native_source_count": 296,
            "original_source_registration_unchanged": True,
            **dict.fromkeys(FALSE_FLAGS, False)}


def mapping_from(api, capture, old, relation, relation_raw):
    value = api.decode(old[MAP])
    for name in CHANGED:
        require(value["additions"][name] == capture.record(HERE + "retained/" + name),
                "retained addition is not originally bound: " + name)
        value["additions"][name] = capture.record(name)
    for name in relation["new_source_paths"]:
        require(name not in value["additions"], "new attachment replaced an old source")
        value["additions"][name] = api.record(relation_raw) if name == RELATION else capture.record(name)
    native = sorted(name for name in value["additions"]
                    if name.startswith("native/")
                    and Path(name).suffix not in {".json", ".md", ".txt", ".pseudo"})
    expected_native = set(value["native_implementation_additions"]) | {
        name for name in ADDED if name.startswith("native/")
        and Path(name).suffix not in {".json", ".md", ".txt", ".pseudo"}}
    require(native == sorted(expected_native), "current native addition domain differs")
    value["native_implementation_additions"] = native
    value[MAP_SUCCESSOR] = {"path": RELATION, **pin(relation_raw)}
    return value


def inverse_mapping(api, old, current, relation):
    value = copy.deepcopy(current)
    prior = api.decode(old[MAP])
    require(value.pop(MAP_SUCCESSOR) == {"path": RELATION, **pin(api.encode(relation))},
            "source successor map identity differs")
    for name in relation["new_source_paths"]:
        del value["additions"][name]
    for name in CHANGED:
        value["additions"][name] = prior["additions"][name]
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
    native = predecessor_native(root, api, capture, old)

    def publish(name, raw, mode=0o644):
        path = api.source_path(root, name)
        if write:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                api.physical(path)
            path.write_bytes(raw)
            path.chmod(mode)
        require(api.read(root, name) == raw, "complete source replay differs: " + name)

    relation = expected_relation(api, capture, old, reviewed, native)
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
    require(api.read(root, MIGRATION) == old[MIGRATION], "source author changed migration qualification")
    registry = api.module(root, REGISTRY)
    documentation = old[README].decode()
    start, end = documentation.index(registry.BEGIN), documentation.index(registry.END) + len(registry.END)
    section = registry.readme_registration(current["source_registration"], current["current_layout"],
                                            CURRENT_COUNT)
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
    require_native_namespace(root, api, set(native["files"]) | {
        name for name in ADDED if name.startswith("native/")})
    return {"status": "SOURCE_SUCCESSOR_REPLAY_PASS", "profile": PROFILE,
            "predecessor_source_count": PRIOR_COUNT, "current_source_count": CURRENT_COUNT,
            "reviewed_source_inputs": len(reviewed["files"]),
            "whole_predecessor_binding_inverse_exact": True,
            "whole_predecessor_map_inverse_exact": True,
            "original_registration_unchanged": True, "current_binding": pin(binding_raw),
            "source_map": pin(mapping_raw), "source_owner": pin(owner),
            "source_relation": pin(relation_raw), **dict.fromkeys(FALSE_FLAGS, False)}


def materialize_predecessor(root, destination):
    """Restore a complete physical 3296-file domain; run its unmodified author."""
    root = Path(root).resolve(strict=True)
    destination = Path(destination)
    require(destination.is_absolute() and not destination.exists()
            and destination.parent.resolve(strict=True) == destination.parent
            and not destination.is_relative_to(root), "fresh independent predecessor view required")
    api = api_at(root)
    capture = Capture(root, api)
    old = retained(root, api, capture)
    binding = api.decode(old[BINDING])
    mapping = api.decode(old[MAP])
    native = predecessor_native(root, api, capture, old)
    destination.mkdir(mode=0o700)
    names = set(binding["sources"]) | set(RETAINED) | set(native["files"])
    for name in sorted(names):
        selected = HERE + "retained/" + name if name in old else name
        raw = capture.take(selected)
        mode = stat.S_IMODE(capture.rows[selected][1]["st_mode"])
        if name in binding["sources"]:
            require(pin(raw) == binding["sources"][name],
                    "complete predecessor source differs: " + name)
        if name in mapping["additions"]:
            require(api.record(raw, mode) == mapping["additions"][name],
                    "complete predecessor source mode differs: " + name)
        api.put(destination, name, raw, mode)
    require(pin(api.read(destination, PREDECESSOR_AUTHOR)) == PREDECESSOR_AUTHOR_PIN,
            "complete original predecessor author differs")
    prior = api.module(destination, PREDECESSOR_AUTHOR)
    replay = prior.generate(destination)
    require(replay["current_source_count"] == PRIOR_COUNT
            and all(replay[name] is False for name in FALSE_FLAGS),
            "original predecessor author scope differs")
    for name in RETAINED:
        require(api.read(destination, name) == old[name], "predecessor replay rewrote retained source")
    require_native_namespace(destination, api, native["files"])
    for name, expected in native["files"].items():
        raw, identity = api.physical(api.source_path(destination, name))
        require(api.record(raw, stat.S_IMODE(identity["st_mode"])) == expected,
                "materialized native predecessor changed: " + name)
    capture.recheck()
    require_native_namespace(root, api, set(native["files"]) | {
        name for name in ADDED if name.startswith("native/")})
    require_native_namespace(destination, api, native["files"])
    return {"status": "COMPLETE_PREDECESSOR_SOURCE_REPLAY_PASS",
            "source": str(destination), "source_count": PRIOR_COUNT,
            "predecessor_source": PREDECESSOR_SOURCE,
            "native_directory_tree": NATIVE_TREE, "native_file_count": NATIVE_COUNT,
            "physical_file_count": len(names),
            "original_author": PREDECESSOR_AUTHOR_PIN, "original_replay": replay,
            "historical_qualification_transferred": False, "native_qualified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--write", action="store_true")
    choice.add_argument("--check", action="store_true")
    choice.add_argument("--materialize-predecessor", type=Path)
    args = parser.parse_args()
    result = (materialize_predecessor(args.source, args.materialize_predecessor)
              if args.materialize_predecessor else generate(args.source, args.write))
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
