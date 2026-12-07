#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive one complete public source tuple for the runtime-session catalog.

This author runs on a fresh private copy of the exact preceding public tuple.
Every old source is captured first; only the independently frozen catalog is
different. Retained full profiles keep the old admission controls executable.
No native code is built and no historical pass qualifies the current graph.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import types


MAP = ".github/scripts/hia_runtime_public_source_relation.json"
HELPER = "scripts/hia_native_public_source.py"
BINDING = "native/runtime_mcp_sources.json"
CATALOG = "src/mcp/hia_tool_catalog.json"
CATALOG_RELATION = ".github/scripts/hia_runtime_catalog_source_relation.json"
CATALOG_FIXTURE = "authoring/public_hia_worker_v1/public_base/" + CATALOG
PREVIOUS_ROOT = "authoring/runtime_session_catalog_v1/public_base/"
INODE_PROFILE = "tests/hia_native/historical_public58/INODE_PROJECTION.json"
PRIOR = {
    BINDING: {"bytes": 384536, "sha256": "93cf4315053801539cc4d2567c3223e289a2284ec6652c22103e3a08f26d2b51"},
    HELPER: {"bytes": 17598, "sha256": "f5f99e22dbe41e791c55daae4bdae9ca0bedb8cdf350506786061e093240b937"},
    MAP: {"bytes": 115283, "sha256": "f18c07d183c7a47c88548041acf66aa6a567e004b14e391f5cc0ce2d73747994"},
    CATALOG: {"bytes": 233965, "sha256": "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26"},
}
CURRENT_CATALOG = {"bytes": 233995,
    "sha256": "faa057a2318d88a0b4cd296f3eaf315c3a1dbbfd98909dc63c8bfa78a8398e74"}
CATALOG_RELATION_PIN = {'bytes': 12621,
 'sha256': '8add4b1d4292152725547ac9ad92e2e768d5b5ef97e0ea1ab72ab2db50c8c184',
 'git_blob': '4551033704456aba4b8f3771f30eb1219be97b2d',
 'mode': 420}
OLD_PROTOCOL = b"MCP, negotiated by the native HIA JSON-RPC session owner"
NEW_PROTOCOL = b"MCP; native HIA owns standalone sessions, and hepta-runtime rmcp owns runtime sessions"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def pin(raw, mode=0o644):
    return {**identity(raw), "git_blob": hashlib.sha1(
        b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(), "mode": mode}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def replace_once(raw, old, new):
    require(raw.count(old) == 1 and new not in raw, "complete helper transformation anchor differs")
    return raw.replace(old, new, 1)


def render(prior, catalog, catalog_relation):
    """Return exact data and helper changes; all prior bytes are caller-owned."""
    require(set(prior) == {MAP, HELPER, BINDING}, "complete prior public tuple is missing")
    for name, raw in prior.items():
        require(identity(raw) == PRIOR[name], "complete preceding public member differs: " + name)
    require(identity(catalog) == CURRENT_CATALOG and pin(catalog_relation) == CATALOG_RELATION_PIN,
            "complete reviewed current catalog input differs")
    require(catalog.count(NEW_PROTOCOL) == 1 and OLD_PROTOCOL not in catalog,
            "catalog protocol transformation anchor differs")
    previous_catalog = catalog.replace(NEW_PROTOCOL, OLD_PROTOCOL, 1)
    require(identity(previous_catalog) == PRIOR[CATALOG], "complete retained native catalog differs")
    old_map, old_binding = json.loads(prior[MAP]), json.loads(prior[BINDING])
    require(len(old_binding["sources"]) == 1849 and old_binding["sources"][CATALOG] == PRIOR[CATALOG]
            and len(old_map["additions"]) == 293
            and set(old_map["replacement_files"]) == {"scripts/hia_native_runtime_mcp_build.py"},
            "complete preceding public source domain differs")
    fixtures = {PREVIOUS_ROOT + name: raw for name, raw in prior.items()}
    fixtures[CATALOG_FIXTURE] = previous_catalog
    mapping = copy.deepcopy(old_map)
    for name, raw in fixtures.items():
        require(name not in old_binding["sources"] and name not in mapping["additions"],
                "retained public fixture collides with an old source")
        mapping["additions"][name] = pin(raw)
    require(CATALOG_RELATION not in old_binding["sources"] and CATALOG_RELATION not in mapping["additions"],
            "catalog relation collides with an old public source")
    mapping["additions"][CATALOG_RELATION] = CATALOG_RELATION_PIN
    mapping["replacement_files"][CATALOG] = {
        "prior": PRIOR[CATALOG], "current": CURRENT_CATALOG, "fixture": CATALOG_FIXTURE,
        "changes": [[OLD_PROTOCOL.decode(), NEW_PROTOCOL.decode()]],
    }
    mapping["catalog_input_source_relation"] = CATALOG_RELATION_PIN
    map_raw = encoded(mapping)
    helper = prior[HELPER]
    helper = replace_once(helper,
        b'REPLACEMENTS = ("scripts/hia_native_runtime_mcp_build.py",)\n',
        b'CATALOG = "src/mcp/hia_tool_catalog.json"\n'
        b'REPLACEMENTS = ("scripts/hia_native_runtime_mcp_build.py", CATALOG)\n')
    helper = replace_once(helper,
        b'            raw, _ = checked(root, replacement["fixture"], replacement["prior"])\n'
        b'            require(name not in restored or restored[name] == raw,\n',
        b'            raw, _ = checked(root, replacement["fixture"], replacement["prior"])\n'
        b'            if name == CATALOG:\n'
        b'                # The separate complete catalog/control relation owns its\n'
        b'                # older reference restoration in the outer source copy.\n'
        b'                # This public view only needs the exact retained native\n'
        b'                # catalog; do not overwrite that independent restoration.\n'
        b'                require(name not in restored, "catalog restoration crossed input domains")\n'
        b'                continue\n'
        b'            require(name not in restored or restored[name] == raw,\n')
    helper = replace_once(helper,
        b'              "source_profile": "current-public-hia-service-v1",\n',
        b'              "source_profile": "current-public-runtime-session-catalog-v1",\n'
        b'              "public_extension_catalog_input": {\n'
        b'                  "current": mapping["replacement_files"][CATALOG]["current"],\n'
        b'                  "retained_native": mapping["replacement_files"][CATALOG]["prior"],\n'
        b'                  "source_relation": mapping["catalog_input_source_relation"],\n'
        b'                  "outer_restoration_owner": "historical_catalog",\n'
        b'                  "catalog_restored_here": False},\n')
    text = helper.decode()
    pattern = r"^MAP_PIN = \{[^\n]*\}$"
    require(len(re.findall(pattern, text, re.M)) == 1, "complete helper map-pin anchor differs")
    helper = re.sub(pattern, "MAP_PIN = " + repr(identity(map_raw)), text, flags=re.M).encode()
    compile(helper, HELPER, "exec", dont_inherit=True)
    return map_raw, helper, fixtures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root, output = args.source.resolve(strict=True), args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(root), "fresh external author report required")
    prior = {name: (root / name).read_bytes() for name in (MAP, HELPER, BINDING)}
    map_raw, helper_raw, fixtures = render(prior, (root / CATALOG).read_bytes(),
                                            (root / CATALOG_RELATION).read_bytes())
    module = types.ModuleType("retained_public_catalog_source_reader")
    module.__file__ = str(root / HELPER)
    exec(compile(prior[HELPER], module.__file__, "exec", dont_inherit=True), module.__dict__)
    old_map, old_binding = json.loads(prior[MAP]), json.loads(prior[BINDING])
    inode_raw, _ = module.checked(root, INODE_PROFILE, module.INODE_PROFILE_PIN, 0o644)
    original_modes = json.loads(inode_raw)["current_bound_modes"]
    captured = {}
    for name, expected in old_binding["sources"].items():
        expected_mode = old_map["additions"].get(name, {}).get("mode", original_modes.get(name, 0o644))
        actual = CURRENT_CATALOG if name == CATALOG else expected
        data, mode = module.checked(root, name, actual, expected_mode)
        captured[name] = (data, mode)
    for name in (BINDING, CATALOG_RELATION):
        expected = PRIOR[BINDING] if name == BINDING else CATALOG_RELATION_PIN
        captured[name] = module.checked(root, name, expected, 0o644)
    require(all(not (root / name).exists() and not (root / name).is_symlink() for name in fixtures),
            "fresh complete retained public fixtures required")
    for name, (data, mode) in captured.items():
        require(module.checked(root, name) == (data, mode), "source changed before authoring: " + name)
    for name, data in fixtures.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)
        path.chmod(0o644)
    for name, data in ((MAP, map_raw), (HELPER, helper_raw)):
        require(module.checked(root, name) == captured[name], "source changed before publication: " + name)
        (root / name).write_bytes(data)
        (root / name).chmod(0o644)
    current = types.ModuleType("current_public_catalog_source_reader")
    current.__file__ = str(root / HELPER)
    exec(compile(helper_raw, current.__file__, "exec", dont_inherit=True), current.__dict__)
    binding = current.bind_sources(root)
    value = json.loads(binding)
    require(len(value["sources"]) == 1854 and len(old_binding["sources"]) == 1849,
            "complete public source counts changed")
    require(set(value["sources"]) - set(old_binding["sources"]) == {*fixtures, CATALOG_RELATION},
            "new public source domain changed")
    changed = {name for name in old_binding["sources"] if old_binding["sources"][name] != value["sources"][name]}
    require(changed == {CATALOG, HELPER, MAP}, "an unrelated retained public source changed")
    require({k: v for k, v in value.items() if k not in ("sources", "public_hia_service_extension")}
            == {k: v for k, v in old_binding.items() if k not in ("sources", "public_hia_service_extension")},
            "another retained public graph declaration changed")
    require(module.checked(root, BINDING) == captured[BINDING], "binding changed before publication")
    (root / BINDING).write_bytes(binding)
    (root / BINDING).chmod(0o644)
    verified = current.verify_current(root)
    for name, (data, mode) in captured.items():
        if name in (MAP, HELPER, BINDING):
            data = {MAP: map_raw, HELPER: helper_raw, BINDING: binding}[name]
        require(current.checked(root, name) == (data, mode), "source changed at author readback: " + name)
    for name, data in fixtures.items():
        require(current.checked(root, name, pin(data)) == (data, 0o644), "retained fixture readback differs")
    result = {"schema": "hepta.runtime.runtime-session-catalog-source-author.v1",
        "prior_public_sources": 1849, "current_public_sources": 1854,
        "retained_public_sources": 1554, "original_inode_sources": 1539,
        "changed_retained_source_paths": sorted(changed), "added_sources": sorted({*fixtures, CATALOG_RELATION}),
        "source_relation": pin(map_raw), "source_helper": pin(helper_raw), "source_binding": pin(binding),
        "catalog_source_relation": CATALOG_RELATION_PIN, "verified": verified,
        "historical_admission_only": True, "current_product_qualified": False,
        "historical_pass_relabelled": False, "native_or_rust_executed": False}
    with output.open("xb") as stream:
        stream.write(encoded(result))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
