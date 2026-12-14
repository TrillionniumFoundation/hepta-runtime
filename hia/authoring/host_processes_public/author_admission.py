#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admit one exact host-process source tuple without changing prior profiles.

This is an authoring operation. It replays the complete preceding source
relation and appends explicit new transformations and complete source pins.
It cannot confer native, cold, installation or production qualification.
"""
from pathlib import Path
import argparse
import ast
import copy
import hashlib
import json
import re
import types


HERE = "authoring/host_processes_public"
RETAINED = HERE + "/retained_admission/"
MAP = ".github/scripts/hia_runtime_public_source_relation.json"
HELPER = "scripts/hia_native_public_source.py"
PREPARE = ".github/scripts/hia_native_prepare.py"
BINDING = "native/runtime_mcp_sources.json"
PINS = {
    MAP: {"bytes": 170229, "sha256": "eaa619e14dd46da2ba1c7cbc9da41f4d64cb68bc569b63252e21a85a07b7618e"},
    HELPER: {"bytes": 19123, "sha256": "f1910ce00f6020d4a428cba842eb5df804816ea3f1af23a8dba0251a98a447ad"},
    PREPARE: {"bytes": 96916, "sha256": "8298fb6dd9195e1f118a48f6ab0d3bdedc631cb1ab13bece6d330d67f55db229"},
    BINDING: {"bytes": 428242, "sha256": "8d7e6529993db91dc4da3bcbbf227feabe163d0895beaa2d26e93dc0166e9bae"},
    "native/migration.json": {"bytes": 131213, "sha256": "825a397bd15076a9eefbf3982753415775f8955f0eb5b1fc2e648df10f359a68"},
    "native/README.md": {"bytes": 18011, "sha256": "2183e9613201d8c68ba01a5f946175e32f698f67219863a46c054d04ba8270bd"},
}


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def pin(raw, mode=None):
    value = {**identity(raw), "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
    if mode is not None:
        value["mode"] = mode
    return value


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def module_at(path):
    module = types.ModuleType("host_processes_admission_" + path.stem)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def append_changes(original, changes):
    """Expand repeated line substitutions to distinct full-context relations."""
    current, pairs = original.decode(), []
    for row in changes:
        old, new, count = row["before"], row["after"], row["count"]
        assert current.count(old) == count
        if count == 1:
            pairs.append([old, new])
            current = current.replace(old, new, 1)
        else:
            assert "\n" not in old and "\n" not in new
            for _ in range(count):
                at = current.index(old)
                begin, end = current.rfind("\n", 0, at) + 1, current.index("\n", at) + 1
                prior = current[begin:end]
                after = prior.replace(old, new, 1)
                assert current.count(prior) == 1
                pairs.append([prior, after])
                current = current.replace(prior, after, 1)
    inverse = current
    for old, new in reversed(pairs):
        assert inverse.count(new) == 1
        inverse = inverse.replace(new, old, 1)
    assert inverse.encode() == original
    return current.encode(), pairs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    baseline = {name: (root / RETAINED / name).read_bytes() for name in PINS}
    assert all(identity(baseline[name]) == expected for name, expected in PINS.items())
    mapping = json.loads(baseline[MAP])
    old_binding = json.loads(baseline[BINDING])
    controls = module_at(root / HERE / "author_tests.py")
    controls_raw, controls_relation = controls.derive(root)
    assert controls_raw == (root / controls.NAME).read_bytes()
    assert encoded(controls_relation) == (root / HERE / "test_composition.json").read_bytes()
    changes = json.loads((root / HERE / "build_composition.json").read_bytes())
    for name, relation in changes["files"].items():
        prior = (root / HERE / "retained_build" / name).read_bytes()
        assert identity(prior) == relation["prior"]
        current, pairs = append_changes(prior, relation["changes"])
        assert current == (root / name).read_bytes() and identity(current) == relation["current"]
        if name == "scripts/public_nine_build.py":
            mapping["builder_changes"].extend(pairs)
            mapping["current_builder"] = identity(current)
        elif name == "scripts/hia_native_runtime_mcp_build.py":
            mapping["replacement_files"][name]["changes"].extend(pairs)
            mapping["replacement_files"][name]["current"] = identity(current)
        else:
            assert name in mapping["additions"]
            mapping["additions"][name] = pin(current, 0o644)

    extra = {controls.NAME, "scripts/public_host_processes_build.py", "asm/public_host_processes_ssh.S",
             "asm/public_host_processes_ssh_composition.json",
             "native/public_host_processes_frontend.hepta",
             "native/public_host_processes_frontend_composition.json",
             "native/public_host_processes_config_v1.hepta",
             "native/public_host_processes_config_v1_composition.json"}
    for folder in (HERE, "authoring/host_processes_linux"):
        for path in sorted((root / folder).rglob("*")):
            if path.is_dir():
                continue
            assert not path.is_symlink() and path.suffix in {".py", ".json", ".md", ".pseudo", ".S"}, path
            extra.add(path.relative_to(root).as_posix())
    for name in sorted(extra):
        assert name not in {MAP, HELPER, PREPARE, BINDING, "scripts/public_nine_build.py"}
        path = root / name
        assert path.stat().st_mode & 0o777 == 0o644, name
        raw = path.read_bytes()
        if name in old_binding["sources"] and name not in mapping["additions"]:
            assert identity(raw) == old_binding["sources"][name], name
            continue
        mapping["additions"][name] = pin(raw, 0o644)
    mapping["native_implementation_additions"] = sorted(
        name for name in mapping["additions"]
        if name.startswith("native/") and Path(name).suffix not in {".json", ".md", ".txt", ".pseudo"})
    map_raw = encoded(mapping)
    (root / MAP).write_bytes(map_raw)
    helper = baseline[HELPER].decode()
    pattern = r"^MAP_PIN = .*?$"
    found = re.findall(pattern, helper, re.M)
    assert len(found) == 1
    replacement = "MAP_PIN = " + repr(identity(map_raw))
    helper = helper.replace(found[0], replacement, 1)
    assert helper.replace(replacement, found[0], 1).encode() == baseline[HELPER]
    (root / HELPER).write_text(helper)
    owner = module_at(root / HELPER)
    bound = owner.bind_sources(root)
    (root / BINDING).write_bytes(bound)
    manifest = json.loads(bound)
    registry = module_at(root / "scripts/hia_native_route_registry.py")
    registration = manifest["source_registration"]
    assert registration["source_registered_route_count"] == 36
    assert registration["source_unregistered_route_count"] == 100
    migration = registry.migration_registration(json.loads(baseline["native/migration.json"]), registration)
    (root / "native/migration.json").write_bytes(encoded(migration))
    readme = baseline["native/README.md"].decode()
    begin = readme.index(registry.BEGIN)
    end = readme.index(registry.END, begin) + len(registry.END)
    section = registry.readme_registration(registration, manifest["current_layout"], len(manifest["sources"]))
    (root / "native/README.md").write_text(readme[:begin] + section + readme[end:])
    profile = {"binding": pin(bound), "helper": pin(helper.encode()), "map": pin(map_raw)}
    prepare = baseline[PREPARE].decode()
    anchor = "NATIVE_PUBLIC_PROFILES = {\n"
    added = '    "public-host-processes-v1": ' + json.dumps(profile, indent=4).replace("\n", "\n    ") + ",\n"
    assert prepare.count(anchor) == 1
    prepare = prepare.replace(anchor, anchor + added, 1)
    assert prepare.replace(anchor + added, anchor, 1).encode() == baseline[PREPARE]
    prepare_changes = [[anchor, anchor + added]]

    def prepare_replace(old, new):
        nonlocal prepare
        assert prepare.count(old) == 1, old
        prepare = prepare.replace(old, new, 1)
        prepare_changes.append([old, new])

    # The historical migration reader admits only exact named two-file
    # tuples. Preserve its old profiles and add the new source annotations
    # with the entire original production-obligation inverse intact.
    assignments = {node.targets[0].id: node.value for node in ast.parse(baseline[PREPARE]).body
                   if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    target_pin = ast.literal_eval(assignments["MIGRATION_CURRENT_PINS"])["native/migration_target.json"]
    assert pin((root / "native/migration_target.json").read_bytes()) == target_pin
    migration_pins = {"native/migration_target.json": target_pin,
                      "native/migration.json": pin(encoded(migration))}
    new_constants = ("MIGRATION_HOST_PROCESSES_PINS = " + repr(migration_pins) + "\n"
                     "HOST_PROCESSES_SOURCE_REGISTRATION = " + repr(migration["current_source_registration"]) + "\n")
    prepare_replace('RUNTIME_REFERENCE_PROFILE = "tests/hia_native/historical_public58/REFERENCE_PROFILE.json"',
                    new_constants + 'RUNTIME_REFERENCE_PROFILE = "tests/hia_native/historical_public58/REFERENCE_PROFILE.json"')
    old = ("    retained = all(actual[name] == {**expected, \"mode\": 0o644}\n"
           "                   for name, expected in MIGRATION_PRIOR_PINS.items())\n")
    prepare_replace(old, old +
                    '    host_processes = all(actual[name] == {**expected, "mode": 0o644}\n'
                    '                         for name, expected in MIGRATION_HOST_PROCESSES_PINS.items())\n')
    prepare_replace("sum((successor, closure, retained)) == 1",
                    "sum((successor, closure, retained, host_processes)) == 1")
    prepare_replace("    if successor or closure:\n", "    if successor or closure or host_processes:\n")
    prepare_replace("        if closure:\n", "        if closure or host_processes:\n")
    prepare_replace('            require(registration == {\n                "current_product_qualified": False, "declaration_count": 136,\n',
                    '            require(registration == ({\n                "current_product_qualified": False, "declaration_count": 136,\n')
    prepare_replace('                "whole_runtime_replaced": False},\n                "source registration annotation changed its exact unqualified scope")',
                    '                "whole_runtime_replaced": False} if closure else HOST_PROCESSES_SOURCE_REGISTRATION),\n'
                    '                "source registration annotation changed its exact unqualified scope")')
    prepare_replace('        "source_profile": ("runtime-closure-1bd43bd" if closure else\n',
                    '        "source_profile": ("public-host-processes-v1" if host_processes else\n'
                    '                           "runtime-closure-1bd43bd" if closure else\n')
    inverse = prepare
    for old, new in reversed(prepare_changes):
        assert inverse.count(new) == 1
        inverse = inverse.replace(new, old, 1)
    assert inverse.encode() == baseline[PREPARE]
    ast.parse(prepare)
    (root / PREPARE).write_text(prepare)
    # Read the newly admitted relation again; every source and every previous
    # builder/entrypoint inverse must still reproduce its exact pinned bytes.
    assert owner.verify_current(root)["current_binding"] == identity(bound)
    assert registry.verify_registry_documents(root) == registration
    report = {"schema": "hepta.runtime.public-host-processes.current-admission.v1",
              "status": "SOURCE_ADMISSION_PASS", "baseline": PINS,
              "binding": pin(bound), "map": pin(map_raw), "helper": pin(helper.encode()),
              "prepare": pin(prepare.encode()), "profile": "public-host-processes-v1",
              "prepare_changes": prepare_changes,
              "bound_inputs": len(manifest["sources"]),
              "newly_bound_paths": sorted(set(manifest["sources"]) - set(old_binding["sources"])),
              "source_registration": registration,
              "all_prior_prepare_profiles_unchanged": True,
              "preparation_controls": {"prior_count": controls_relation["prior_control_count"],
                                       "current_count": controls_relation["current_control_count"],
                                       "whole_original_source_inverse_exact": True},
              "whole_prior_helper_inverse_exact": True,
              "whole_runtime_replaced": False, "production_activated": False,
              "old_stack_removal_qualified": False, "current_product_qualified": False}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("xb") as stream:
        stream.write(encoded(report))
    print(json.dumps({"status": report["status"], "bound_inputs": report["bound_inputs"],
                      "binding": report["binding"], "source_registered": 36, "unregistered": 100}))


if __name__ == "__main__":
    main()
