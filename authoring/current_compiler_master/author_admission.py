#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind the explicit current compiler and SSH components as a distinct tuple."""
from pathlib import Path
import argparse
import ast
import hashlib
import json
import re
import stat
import types


HERE = "authoring/current_compiler_master"
BASELINE_PIN = {"bytes": 2178,
                "sha256": "cebf4ba7b81d9370805d523dc29d5d54907e7dc2903dd121ee9a028c8b7e9829"}
MAP = ".github/scripts/hia_runtime_public_source_relation.json"
HELPER = "scripts/hia_native_public_source.py"
PREPARE = ".github/scripts/hia_native_prepare.py"
CONTROLS = ".github/scripts/test_hia_native_prepare.py"
BINDING = "native/runtime_mcp_sources.json"
CI = ".github/workflows/ci.yml"
PROFILE = "public-host-processes-current-v1"
COMPILER_PROFILE = "native/current_hia_compiler_d5e29598.json"
HELPER_RELATION = "authoring/current_public_compiler/service_helper_build_composition.json"
HELPER_RELATION_PIN = {"bytes": 844,
    "sha256": "c743b4580a68d138ee64aae4987bd172a04a562fa6f6801c914f0672b79b3039"}
COMPONENTS = {
    "ssh_master_control": {
        "source": {"bytes": 88222,
                   "sha256": "f8cf967dbe2415c86632f059af0df63b20ed948d0979cb28ff14dc95466f4ea7"}},
    "ssh_original_group": {
        "source": {"bytes": 40433,
                   "sha256": "bccd50475b549c292b3df8b64933c0094a6d727cc3813937b3faa40c1f20809a"}},
    "ssh_master_root": {
        "source": {"bytes": 60871,
                   "sha256": "c971bb08ef8525e04fa1d93f6ab2fb2b55d8549d6cb61364947e43287e10b501"}},
    "ssh_master_wire": {
        "source": {"bytes": 45957,
                   "sha256": "9ed1fb5330a46cfa43c09c3eecbb599831b37042416103c3f6c2616ee2f966fa"}},
}


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def pin(raw, mode=None):
    value = {**identity(raw), "git_blob": hashlib.sha1(
        b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}
    if mode is not None:
        value["mode"] = mode
    return value


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def source(root, name):
    relative = Path(name)
    assert not relative.is_absolute() and ".." not in relative.parts and relative.as_posix() == name
    path = root / name
    assert not path.is_symlink() and all(not p.is_symlink() for p in path.parents)
    before = path.stat()
    assert stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o644, name
    raw = path.read_bytes()
    after = path.stat()
    stamp = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_size,
                           value.st_mtime_ns, value.st_ctime_ns)
    assert stamp(before) == stamp(after), name
    return raw


def module_at(path):
    module = types.ModuleType("current_compiler_admission_" + path.stem)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def exact_changes(original, changes):
    current, pairs = original.decode(), []
    for row in changes:
        old, new, count = row["before"], row["after"], row["count"]
        assert current.count(old) == count and count > 0
        if count == 1:
            pairs.append([old, new])
            current = current.replace(old, new, 1)
        else:
            # The original relation accepts one unique context per change.
            # Expand a repeated one-line change into its full adjacent context.
            search_from = 0
            for _ in range(count):
                at = current.index(old, search_from)
                begin, end = current.rfind("\n", 0, at) + 1, at + len(old)
                while current.count(current[begin:end]) != 1:
                    if end < len(current):
                        next_line = current.find("\n", end)
                        end = len(current) if next_line == -1 else next_line + 1
                    elif begin:
                        begin = current.rfind("\n", 0, begin - 1) + 1
                    else:
                        raise ValueError("repeated change has no unique source context")
                prior = current[begin:end]
                assert prior.count(old) == 1
                after = prior.replace(old, new, 1)
                current = current.replace(prior, after, 1)
                pairs.append([prior, after])
                search_from = begin + len(after)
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
    baseline_raw = source(root, HERE + "/BASELINE.json")
    assert identity(baseline_raw) == BASELINE_PIN
    baseline = json.loads(baseline_raw)
    retained = {name: source(root, HERE + "/retained/" + name) for name in baseline["files"]}
    assert all(identity(raw) == baseline["files"][name] for name, raw in retained.items())
    mapping = json.loads(retained[MAP])
    old_binding = json.loads(retained[BINDING])

    # Keep all preceding test bodies and exact source profiles; extend only
    # PublicHiaServiceInputControls' explicit set of admitted complete tuples.
    controls = retained[CONTROLS].decode()
    start = controls.index("class PublicHiaServiceInputControls(")
    end = controls.index("class MigrationTargetInputControls(", start)
    old = controls[start:end]
    extended = old.replace('"public-host-processes-v1"}',
                           '"public-host-processes-v1", "' + PROFILE + '"}')
    assert old.count('"public-host-processes-v1"}') == 6
    equality = 'if self.public_profile == "public-host-processes-v1":'
    membership = 'if self.public_profile in {"public-host-processes-v1", "' + PROFILE + '"}:'
    assert extended.count(equality) == 1
    extended = extended.replace(equality, membership, 1)
    assert extended.replace(membership, equality, 1).replace(
        '"public-host-processes-v1", "' + PROFILE + '"}', '"public-host-processes-v1"}') == old
    controls = controls[:start] + extended + controls[end:]
    assert controls.replace(extended, old, 1).encode() == retained[CONTROLS]
    ast.parse(controls)
    (root / CONTROLS).write_text(controls)

    relation_path = HERE + "/current_build_relation.json"
    relation = json.loads(source(root, relation_path))
    helper_relation_raw = source(root, HELPER_RELATION)
    assert identity(helper_relation_raw) == HELPER_RELATION_PIN
    helper_relation = json.loads(helper_relation_raw)
    assert helper_relation["files"] == {} and helper_relation["native_component_qualified"] is False
    assert helper_relation["whole_public_graph_current"] is False
    assert helper_relation["original_stage_timeout_seconds"] == 600
    assert all(helper_relation[key] is True for key in (
        "whole_original_source_inverse_exact", "all_original_assert_nodes_exact",
        "all_original_raise_nodes_exact"))
    for name, row in relation["files"].items():
        assert identity(source(root, name)) == row["current"], name
        if name in ("scripts/public_nine_build.py", "scripts/hia_native_runtime_mcp_build.py"):
            assert identity(retained[name]) == row["prior"], name
            current, pairs = exact_changes(retained[name], row["changes"])
            assert current == source(root, name), name
            if name == "scripts/public_nine_build.py":
                mapping["builder_changes"].extend(pairs)
                mapping["current_builder"] = identity(current)
            else:
                mapping["replacement_files"][name]["changes"].extend(pairs)
                mapping["replacement_files"][name]["current"] = identity(current)
        else:
            assert name in mapping["additions"], name
            mapping["additions"][name] = pin(source(root, name), 0o644)

    # The named profile and both adapters are bound even when not selected by
    # the historical default constructor. The old profile itself is unchanged.
    extra = {CONTROLS, CI, COMPILER_PROFILE, "tests/test_hia_current_compiler_profiles.py",
             "scripts/public_current_member_compiler.py", "scripts/public_hia_service_compiler.py"}
    extra.update(relation.get("new_source_paths", []))
    extra.update(helper_relation["new_source_paths"])
    for component, expected in COMPONENTS.items():
        native, composition = "native/" + component + ".hepta", "native/" + component + "_composition.json"
        actual = identity(source(root, native))
        value = json.loads(source(root, composition))
        assert actual == expected["source"] == value["source"], component
        assert value["production_activated"] is False and value["public_route_qualified"] is False
        extra.update((native, composition))
    for folder in (HERE, "authoring/current_public_compiler", "authoring/ssh_master_control",
                   "authoring/ssh_original_group", "authoring/ssh_master_lifecycle"):
        for path in sorted((root / folder).rglob("*")):
            if path.is_dir():
                continue
            assert path.suffix in {".py", ".json", ".md", ".pseudo", ".S", ".yml", ".hepta"}, path
            extra.add(path.relative_to(root).as_posix())

    ci = retained[CI].decode()
    anchor = "          /usr/bin/python3 -B -m unittest discover -s scripts -p 'test_hia_native_route_registry.py' -v\n"
    commands = ["tests/test_hia_current_compiler_profiles.py", *relation.get("control_entrypoints", []),
                *helper_relation["control_entrypoints"]]
    assert len(commands) == len(set(commands))
    added = "".join("          /usr/bin/python3 -I -B " + name + " -v\n" for name in commands)
    assert ci.count(anchor) == 2
    ci = ci.replace(anchor, anchor + added)
    assert ci.replace(anchor + added, anchor) == retained[CI].decode()
    (root / CI).write_text(ci)

    for name in sorted(extra):
        assert name not in {MAP, HELPER, PREPARE, BINDING, "scripts/public_nine_build.py"}
        raw = source(root, name)
        if name in old_binding["sources"] and name not in mapping["additions"]:
            assert identity(raw) == old_binding["sources"][name], name
        else:
            mapping["additions"][name] = pin(raw, 0o644)
    mapping["native_implementation_additions"] = sorted(
        name for name in mapping["additions"]
        if name.startswith("native/") and Path(name).suffix not in {".json", ".md", ".txt", ".pseudo"})
    map_raw = encoded(mapping)
    (root / MAP).write_bytes(map_raw)
    helper = retained[HELPER].decode()
    old_pin = re.findall(r"^MAP_PIN = .*?$", helper, re.M)
    assert len(old_pin) == 1
    new_pin = "MAP_PIN = " + repr(identity(map_raw))
    helper = helper.replace(old_pin[0], new_pin, 1)
    assert helper.replace(new_pin, old_pin[0], 1).encode() == retained[HELPER]
    (root / HELPER).write_text(helper)
    owner = module_at(root / HELPER)
    bound = owner.bind_sources(root)
    (root / BINDING).write_bytes(bound)
    manifest = json.loads(bound)
    registration = manifest["source_registration"]
    assert registration == old_binding["source_registration"]
    assert manifest["current_layout"] == old_binding["current_layout"]
    registry = module_at(root / "scripts/hia_native_route_registry.py")
    migration = registry.migration_registration(json.loads(retained["native/migration.json"]), registration)
    assert encoded(migration) == retained["native/migration.json"]
    assert source(root, "native/migration.json") == retained["native/migration.json"]
    readme = retained["native/README.md"].decode()
    begin, end = readme.index(registry.BEGIN), readme.index(registry.END) + len(registry.END)
    section = registry.readme_registration(registration, manifest["current_layout"], len(manifest["sources"]))
    (root / "native/README.md").write_text(readme[:begin] + section + readme[end:])
    profile = {"binding": pin(bound), "helper": pin(helper.encode()), "map": pin(map_raw)}
    prepare = retained[PREPARE].decode()
    anchor = "NATIVE_PUBLIC_PROFILES = {\n"
    inserted = '    "' + PROFILE + '": ' + json.dumps(profile, indent=4).replace("\n", "\n    ") + ",\n"
    assert prepare.count(anchor) == 1
    prepare = prepare.replace(anchor, anchor + inserted, 1)
    assert prepare.replace(anchor + inserted, anchor, 1).encode() == retained[PREPARE]
    ast.parse(prepare)
    (root / PREPARE).write_text(prepare)
    assert owner.verify_current(root)["current_binding"] == identity(bound)
    assert registry.verify_registry_documents(root) == registration
    report = {"schema": "hepta.runtime.current-compiler-master.source-admission.v1",
              "status": "SOURCE_ADMISSION_PASS", "profile": PROFILE,
              "baseline": BASELINE_PIN, "binding": pin(bound), "map": pin(map_raw),
              "helper": pin(helper.encode()), "prepare": pin(prepare.encode()),
              "bound_inputs": len(manifest["sources"]),
              "newly_bound_paths": sorted(set(manifest["sources"]) - set(old_binding["sources"])),
              "source_registration_unchanged": True, "current_layout_unchanged": True,
              "original_production_obligations_unchanged": True,
              "all_prior_prepare_profiles_unchanged": True,
              "whole_prior_helper_inverse_exact": True,
              "explicit_current_compiler_reference": COMPILER_PROFILE,
              "current_service_helper_author_relation": HELPER_RELATION_PIN,
              "current_service_helper_native_qualified": False,
              "independent_ssh_native_owners": COMPONENTS,
              "ci_control_entrypoints": commands, "ci_lanes": 2,
              "whole_runtime_replaced": False, "current_product_qualified": False,
              "production_activated": False, "old_stack_removal_qualified": False}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("xb") as stream:
        stream.write(encoded(report))
    print(json.dumps({"status": report["status"], "bound_inputs": report["bound_inputs"],
                      "binding": report["binding"], "profile": PROFILE}, sort_keys=True))


if __name__ == "__main__":
    main()
