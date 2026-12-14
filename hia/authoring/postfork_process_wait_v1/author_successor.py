#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive a physical postfork provider without changing retained source gates."""
from __future__ import annotations
import argparse
import ast
import json
from pathlib import Path
import types

HERE = "authoring/postfork_process_wait_v1/"


def api_at(root):
    path = Path(root) / HERE / "source_domain.py"
    value = types.ModuleType("postfork_wait_source_author_api")
    value.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), value.__dict__)
    return value


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def replace(raw, changes):
    import hashlib
    text = raw.decode()
    for before, after in changes:
        require(before != after and text.count(before) == 1, "source derivation anchor differs")
        text = text.replace(before, after, 1)
    current, inverse = text.encode(), text
    for before, after in reversed(changes):
        require(inverse.count(after) == 1, "source derivation inverse anchor differs")
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == raw, "whole original source inverse differs")
    pin = lambda body: {"bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
    return current, {"prior": pin(raw), "current": pin(current), "changes": changes,
                     "whole_original_source_inverse_exact": True}


def guards(raw):
    return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(raw))
            if isinstance(node, (ast.Assert, ast.Raise))
            or isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "require"]


def programs(root):
    api = api_at(root)
    old = api.retained(root)
    binding = api.decode(old[api.BINDING])
    original = api.read(root, api.OLD_PROVIDER)
    require(api.pin(original) == binding["sources"][api.OLD_PROVIDER],
            "complete retained provider source differs")
    text = original.decode()
    start = text.index("        self.binding_relation = {")
    end = text.index("        binding = json.loads(binding_raw", start)
    block = text[start:end]
    retained = block.replace("self.binding_relation =", "retained_relation =", 1)
    retained = retained.replace("pin(binding_predecessor(binding_raw))",
                                "pin(self.source_domain.original_binding)", 1)
    retained = retained.replace("'after': pin(binding_raw)",
                                "'after': pin(self.source_domain.exact25_binding)", 1)
    current = ("        self.source_domain = current_source_admission(self, binding_raw)\n"
        + retained + "        self.binding_relation = {\n"
        "            'schema': 'hepta.runtime.process-wait-postfork-binding-successor.v1',\n"
        "            'current_binding': pin(binding_raw),\n"
        "            'source_domain': self.source_domain.report(),\n"
        "            'retained_2623_provider_relation': retained_relation,\n"
        "            'source_registration_changed_from_retained_2623': True,\n"
        "            'historical_qualification_transferred': False}\n")
    execution = "and _EXECUTED_PATH == self.root / SELF"
    selected = "and _EXECUTED_PATH == self.root / " + repr(api.PROVIDER)
    changes = [(execution, selected), (block, current),
        ("        self.check_git()\n        for path, raw in tuple(self.captured.items()):\n",
         "        self.check_git()\n        self.source_domain.recheck()\n"
         "        for path, raw in tuple(self.captured.items()):\n")]
    derived, relation = replace(original, changes)
    require(guards(derived.decode().replace(selected, execution, 1)) == guards(original),
            "a retained provider guard changed outside its physical source selection")
    tail = '''\n\ndef current_source_admission(provider, binding_raw):
    name = 'authoring/postfork_process_wait_v1/source_domain.py'
    path = provider.root / name
    raw = provider.capture(path)
    binding = json.loads(binding_raw, object_pairs_hook=unique)
    require(pin(raw) == binding['sources'].get(name),
            'current source admission is not bound')
    provider.git_file(name, raw)
    value = types.ModuleType('physical_process_wait_postfork_source_admission')
    value.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), value.__dict__)
    require(value.__file__ == str(path), 'source admission changed its physical origin')
    return value.admit_provider(provider, binding_raw)
'''
    provider = derived + tail.encode()
    relation.update(current=api.pin(provider), appended_source=tail,
        original_provider_guards_preserved=True, old_pin_assignments_changed=False,
        original_aggregate_seconds=300, native_qualification_transferred=False)
    entry_original = api.read(root, api.OLD_ENTRY)
    require(api.pin(entry_original) == binding["sources"][api.OLD_ENTRY],
            "complete retained fc5e qualifier source differs")
    entry, entry_relation = replace(entry_original, [
        ("SELF = HERE + '/qualify_postfork_fc5e.py'", "SELF = " + repr(api.ENTRY)),
        ("args.output.name + '-fc5e-provider'", "args.output.name + '-process-wait-fc5e-provider'"),
        ("args.runtime / HERE / 'current_compiler_provider.py'", "args.runtime / " + repr(api.PROVIDER)),
        ("'hepta.runtime.fc5e-postfork-qualification.v1'",
         "'hepta.runtime.process-wait-fc5e-postfork-qualification.v1'"),
        ("'CURRENT_FC5E_ORIGINAL_53_AND_POSTFORK_9_NATIVE_PASS'",
         "'CURRENT_PROCESS_WAIT_FC5E_ORIGINAL_53_AND_POSTFORK_9_NATIVE_PASS'"),
    ])
    require(guards(entry) == guards(entry_original), "an original qualifier guard changed")
    entry_relation.update(original_qualifier_guards_preserved=True,
        original_aggregate_seconds=300, native_qualification_transferred=False)
    return {api.PROVIDER: provider, api.ENTRY: entry}, {
        api.PROVIDER: relation, api.ENTRY: entry_relation}


def expected_relation(root):
    api = api_at(root)
    generated, relations = programs(root)
    for name, body in generated.items():
        require(api.read(root, name) == body, "physical successor program derivation differs: " + name)
    return {"schema": "hepta.runtime.postfork-process-wait-source-successor.v1",
        "predecessor_local_commit": api.LOCAL_COMMIT,
        "predecessor_published_commit": api.PUBLISHED_COMMIT,
        "predecessor_tree": api.PREDECESSOR_TREE,
        "predecessor_source_count": 2684, "retained_reader_source_count": 2623,
        "current_source_count": api.CURRENT_COUNT, "new_source_paths": list(api.SOURCES),
        "retained_manifest": api.MANIFEST_PIN, "programs": relations,
        "source_inputs": {name: api.pin(api.read(root, name)) for name in api.SOURCES
                          if name != api.RELATION},
        "original_aggregate_seconds": 300, "original_cold_wall_seconds": 180,
        "original_case_domains": [12, 32, 9, 9], **dict.fromkeys(api.FALSE_FLAGS, False)}


def preparation(old, binding, mapping, owner):
    api = api_at(Path(__file__).absolute().parents[2])
    profile = {"binding": {key: value for key, value in api.record(binding).items() if key != "mode"},
               "map": {key: value for key, value in api.record(mapping).items() if key != "mode"},
               "helper": {key: value for key, value in api.record(owner).items() if key != "mode"}}
    anchor = "NATIVE_PUBLIC_PROFILES = {\n"
    added = '    "' + api.PROFILE + '": ' + json.dumps(profile, indent=4).replace("\n", "\n    ") + ",\n"
    result, _ = replace(old[api.PREPARE], [(anchor, anchor + added)])
    functions = lambda raw: [ast.dump(node, include_attributes=False) for node in ast.parse(raw).body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    require(functions(result) == functions(old[api.PREPARE]), "preparation function body changed")
    return result


def generate(root, write=False):
    api = api_at(root)
    root = Path(root).resolve(strict=True)
    old = api.retained(root)

    def publish(name, raw):
        path = api.source_path(root, name)
        if write:
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.exists():
                api.physical(path)
            path.write_bytes(raw)
            path.chmod(0o644)
        require(api.read(root, name) == raw, "complete source replay differs: " + name)

    generated, _ = programs(root)
    for name, raw in generated.items():
        publish(name, raw)
    publish(api.RELATION, api.encode(expected_relation(root)))
    mapping = api.decode(old[api.MAP])
    for name in api.SOURCES:
        require(name not in mapping["additions"], "new attachment replaced a predecessor member")
        mapping["additions"][name] = api.record(api.read(root, name))
    mapping_raw = api.encode(mapping)
    publish(api.MAP, mapping_raw)
    owner, _ = replace(old[api.OWNER], [(
        "MAP_PIN = " + repr(api.pin(old[api.MAP])) + "\n",
        "MAP_PIN = " + repr(api.pin(mapping_raw)) + "\n")])
    publish(api.OWNER, owner)
    owner_module = api.module(root, api.OWNER)
    binding = owner_module.bind_sources(root)
    publish(api.BINDING, binding)
    require(len(api.decode(binding)["sources"]) == api.CURRENT_COUNT, "current source count differs")
    publish(api.PREPARE, preparation(old, binding, mapping_raw, owner))
    documentation, _ = replace(old[api.README], [(
        "The complete current source binding contains 2684 inputs.",
        "The complete current source binding contains " + str(api.CURRENT_COUNT) + " inputs.")])
    publish(api.README, documentation)
    require(owner_module.verify_current(root)["current_binding"] == api.pin(binding),
            "current source owner replay differs")
    registry = api.module(root, "scripts/hia_native_process_wait_registry.py")
    registration = registry.verify_registry_documents(root)
    require(registration["source_registered_route_count"] == 39
            and registration["source_unregistered_route_count"] == 97,
            "source admission changed public route ownership")
    return {"status": "SOURCE_SUCCESSOR_REPLAY_PASS", "source_count": api.CURRENT_COUNT,
        "current_binding": api.pin(binding), "source_map": api.pin(mapping_raw),
        "source_owner": api.pin(owner), "source_relation": api.pin(api.read(root, api.RELATION)),
        **dict.fromkeys(api.FALSE_FLAGS, False)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).absolute().parents[2])
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true")
    action.add_argument("--check", action="store_true")
    args = parser.parse_args()
    print(json.dumps(generate(args.source, write=args.write), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
