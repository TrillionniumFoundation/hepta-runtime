#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bind complete actual authority qualification and explicit normal dispatch."""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
from pathlib import Path
import subprocess
import sys

BASE = "88ab7d07ab2aaa43d7085731bb0e1d47ce03f99a"
HERE = "authoring/current_authority_profile"
PINS = {
    "scripts/public_nine_build.py": {"bytes": 72114, "sha256": "d2a1370eea3c62e162dc6815172be10911e0251430ef23351a60ddc9d047a98b"},
    "scripts/hia_native_runtime_mcp_build.py": {"bytes": 14355, "sha256": "d237556f95533bf84706b04b679244803622f53b62f94097bf72255979fe0dbb"},
    "authoring/public_observation_composition/read_composition.py": {"bytes": 11672, "sha256": "37c003a28cf68865c2ff233ca4c917259f81fe98fae126941a64a3943e92d4cf"},
}


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def derive(original, changes):
    current = original.decode()
    for row in changes:
        assert row["count"] == current.count(row["before"]) == 1, row["before"]
        current = current.replace(row["before"], row["after"], 1)
    inverse = current
    for row in reversed(changes):
        assert inverse.count(row["after"]) == 1
        inverse = inverse.replace(row["after"], row["before"], 1)
    assert inverse.encode() == original
    ast.parse(current)
    return current.encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(root / "scripts"))
    import public_current_authority_images as images
    profile = images.qualified_profile(root)
    (root / images.PROFILE).write_bytes(encode(profile))
    original = {name: subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(root), "show", BASE + ":" + name], timeout=30)
        for name in PINS}
    assert all(pin(raw) == PINS[name] for name, raw in original.items())
    changes = {name: [] for name in PINS}
    def change(name, before, after):
        changes[name].append({"before": before, "after": after, "count": 1})
    builder, wrapper, reader = PINS
    change(builder,
        "    for name in ('runtime-commit', 'runtime-tree', 'hepta-commit', 'hepta-tree'):\n",
        "    parser.add_argument('--authority-image-profile',\n"
        "                        help='use the separately qualified current nine-image authority profile')\n"
        "    for name in ('runtime-commit', 'runtime-tree', 'hepta-commit', 'hepta-tree'):\n")
    change(builder,
        "    if not args.current_public_compiler:\n",
        "    if not args.current_public_compiler:\n"
        "        if getattr(args, 'authority_image_profile', None) is not None:\n"
        "            raise ValueError('a current authority image profile requires --current-public-compiler')\n")
    change(builder,
        "                      service_helper_image_profile=None) -> Path:\n",
        "                      service_helper_image_profile=None, authority_image_profile=None) -> Path:\n")
    change(builder,
        "                or service_helper_image_profile is not None):\n",
        "                or service_helper_image_profile is not None or authority_image_profile is not None):\n")
    change(builder,
        "    if service_helper_image_profile is not None and current_compiler is None:\n",
        "    if authority_image_profile is not None and current_compiler is None:\n"
        "        raise ValueError('a current authority image profile requires the current public compiler')\n"
        "    if service_helper_image_profile is not None and current_compiler is None:\n")
    change(builder,
        "    build.bootstrap()\n    if service_helper_image_profile is not None:\n",
        "    build.bootstrap()\n"
        "    if authority_image_profile is not None:\n"
        "        from public_current_authority_images import load_profile as load_authority_profile\n"
        "        load_authority_profile(root, build, authority_image_profile)\n"
        "    if service_helper_image_profile is not None:\n")
    authority_guard = '''    authority_profile = json.loads((root / 'native/caller_owner_export_profile.json').read_bytes())
    authority_names = ['authority','authority_record','authority_kdf','rf_sha','authority_aead','authority_nonce','authority_scope','authority_entropy','authority_loader']
    if len(authority_profile['members']) != 9:
        raise ValueError('fixed authority profile member count differs')
    for expected, authority_name in zip(authority_profile['members'], authority_names, strict=True):
        actual = next(row for row in members if row['name'] == authority_name)
        if any(actual[key] != expected[key] for key in ('source_sha256','image_sha256','image_bytes')):
            raise ValueError('fixed authority source/image identity differs: ' + authority_name)
'''
    current_guard = ("    authority_admission = None\n    if authority_image_profile is None:\n"
        + "".join("    " + line for line in authority_guard.splitlines(keepends=True))
        + "    else:\n"
          "        from public_current_authority_images import admit_members as admit_authority_members\n"
          "        authority_admission = admit_authority_members(root, build, authority_image_profile, members, images)\n")
    change(builder, authority_guard, current_guard)
    change(builder,
        "    selected_pack = pack_observation\n",
        "    if authority_image_profile is not None:\n"
        "        if admit_authority_members(root, build, authority_image_profile, members, images) != authority_admission:\n"
        "            raise ValueError('current authority physical products changed before public packing')\n"
        "    selected_pack = pack_observation\n")
    change(builder,
        "    processes.extend(steps)\n    if verify_paired_native_build(root, build, images, members, public_build,\n",
        "    processes.extend(steps)\n"
        "    if authority_image_profile is not None:\n"
        "        if admit_authority_members(root, build, authority_image_profile, members, images) != authority_admission:\n"
        "            raise ValueError('current authority physical products changed during public packing')\n"
        "    if verify_paired_native_build(root, build, images, members, public_build,\n")
    change(builder,
        "    write_new(manifest, json_bytes(result))\n    return manifest\n",
        "    if authority_image_profile is not None:\n"
        "        result['current_authority_image_profile'] = authority_image_profile\n"
        "        result['current_authority_images'] = authority_admission\n"
        "        result['compiler_owners']['authority'] = build.identity\n"
        "    write_new(manifest, json_bytes(result))\n    return manifest\n")
    change(builder,
        "                            service_helper_image_profile=args.service_helper_image_profile))\n",
        "                            service_helper_image_profile=args.service_helper_image_profile,\n"
        "                            authority_image_profile=args.authority_image_profile))\n")
    wrapper_text = original[wrapper].decode()
    first = wrapper_text.index("        require(len(MEMBERS) == 165 and len(EXTRA) == 142,")
    last = wrapper_text.index("        package = source /", first)
    original_preflight = wrapper_text[first:last]
    preflight = original_preflight.replace(
        "len(MEMBERS) == 165 and len(EXTRA) == 142",
        "len(MEMBERS) == 166 and len({row[0] for row in MEMBERS}) == 166 and len(EXTRA) == 144", 1)
    tail = "'host_processes_result', 'host_processes_error', 'host_processes_pretty', 'host_processes_helpers'],\n"
    assert preflight.count(tail) == 1
    preflight = preflight.replace(tail, tail.removesuffix(",\n") + "\n"
        "                and EXTRA[142:144] == ['observation_gateway', None],\n", 1)
    preflight = "".join(line[4:] if line.startswith("    ") else line
                        for line in preflight.splitlines(keepends=True))
    preflight += '''    observation = {
        "mcp": ("public_process_observation_host_frontend", "history.v1"),
        "validation": ("public_observation_config_validation", "history.v1"),
        "observation_gateway": ("public_process_observation_gateway_v1", "history.v1"),
    }
    require({name: (source, profile) for name, source, profile in MEMBERS if name in observation}
            == observation, "Fixed observation direct source bindings changed.")
'''
    change(wrapper, "def main():\n",
        'def check_fixed_public_graph():\n    """Check the complete selected descriptor domains before construction."""\n'
        + preflight + "\n\ndef main():\n")
    change(wrapper, original_preflight, "        check_fixed_public_graph()\n")
    change(wrapper, "The default build includes 165 direct HIA members,",
        "The default build includes 166 direct HIA members,")
    change(wrapper,
        "            service_helper_image_profile=args.service_helper_image_profile)\n",
        "            service_helper_image_profile=args.service_helper_image_profile,\n"
        "            authority_image_profile=args.authority_image_profile)\n")
    change(wrapper,
        "        if current is not None:\n            report.update(current_compiler_profile=args.service_compiler_profile,\n",
        "        if args.authority_image_profile is not None:\n"
        "            report['current_authority_image_profile'] = args.authority_image_profile\n"
        "            report['current_authority_images'] = md['current_authority_images']\n"
        "        if current is not None:\n            report.update(current_compiler_profile=args.service_compiler_profile,\n")
    change(reader,
        '        raw = read(root, name)\n        require(pin(raw) == row["current"], "complete current entry differs: " + name)\n',
        '''        raw = read(root, name)
        if pin(raw) != row["current"]:
            # First verify and undo the complete explicit authority successor.
            # The original observation reader below then executes unchanged.
            successor = json.loads(read(root, "authoring/current_authority_profile/graph_composition.json"))
            require(successor["schema"] == "hepta.runtime.current-authority-graph-relation.v1"
                    and successor["complete_original_source_inverse_exact"] is True
                    and successor["original_default_authority_guard_retained"] is True
                    and successor["original_process_budgets_unchanged"] is True
                    and successor["public_route_qualified"] is False,
                    "complete authority successor relation differs")
            selected = successor["files"].get(name)
            require(selected is not None and selected["prior"] == row["current"]
                    and selected["current"] == pin(raw), "complete authority successor entry differs")
            previous = raw.decode()
            for change in reversed(selected["changes"]):
                require(change["count"] == previous.count(change["after"]) == 1,
                        "authority successor inverse is ambiguous")
                previous = previous.replace(change["after"], change["before"], 1)
            require(pin(previous.encode()) == row["current"], "complete observation preimage differs")
            replay = previous
            for change in selected["changes"]:
                require(change["count"] == replay.count(change["before"]) == 1,
                        "authority successor replay is ambiguous")
                replay = replay.replace(change["before"], change["after"], 1)
            require(replay.encode() == raw, "complete authority successor replay differs")
            raw = previous.encode()
        require(pin(raw) == row["current"], "complete current entry differs: " + name)
''')
    files = {}
    for name in PINS:
        raw = derive(original[name], changes[name])
        (root / name).write_bytes(raw)
        files[name] = {"prior": pin(original[name]), "current": pin(raw), "changes": changes[name],
                       "whole_original_source_inverse_exact": True}
    relation = {"schema": "hepta.runtime.current-authority-graph-relation.v1", "files": files,
        "new_source_paths": [images.SELF, images.PROFILE, images.CANDIDATE, images.EVIDENCE,
            HERE + "/author_profile.py", HERE + "/README.md", HERE + "/graph_composition.json",
            "tests/test_hia_current_authority_images.py"],
        "control_entrypoints": ["tests/test_hia_current_authority_images.py"],
        "complete_original_source_inverse_exact": True, "original_default_authority_guard_retained": True,
        "original_process_budgets_unchanged": True, "actual_qualified_authority_images": 9,
        "normal_entry_observation_preflight": {"direct_members": 166, "descriptor_slots": 144,
            "new_slots": [142, 143], "new_bindings": ["observation_gateway", None],
            "all_previous_descriptor_checks_retained": True,
            "three_direct_observation_source_profiles_checked": True},
        "qualification_evidence": images.EVIDENCE_PIN, "public_route_qualified": False,
        "whole_public_graph_current": False, "production_activated": False, "old_stack_removal_qualified": False}
    main_relation = root / "authoring/main_runtime_composition/compose.py"
    if main_relation.exists():
        namespace = {"__file__": str(main_relation), "__name__": "main_runtime_authority_composition"}
        exec(compile(main_relation.read_bytes(), str(main_relation), "exec", dont_inherit=True), namespace)
        relation = namespace["extend_authority_relation"](root, relation)
    (root / HERE / "graph_composition.json").write_bytes(encode(relation))
    report = {"schema": "hepta.runtime.current-authority-profile-author.v1", "status": "SOURCE_PROFILE_PASS",
        "profile": {"path": images.PROFILE, **pin((root / images.PROFILE).read_bytes())},
        "graph_relation": pin(encode(relation)), "qualification_evidence": images.EVIDENCE_PIN,
        "actual_qualified_image_count": 9, "new_public_construction_executed": False}
    with args.report.open("xb") as stream:
        stream.write(encode(report))
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
