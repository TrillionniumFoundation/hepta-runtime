#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author and read the explicit process-wait default-source successor.

The immediate source predecessor is the complete 25f32efe tuple. Historical
programs, source pins and qualifications are not changed or transferred. This
program performs source checks only; native and installed gates are separate.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

HERE = "authoring/public_process_wait_v1/"
EXACT = HERE + "retained/exact25/"
SELF = HERE + "integrate_source.py"
RELATION = HERE + "SOURCE_RELATION.json"
BASELINE = {"bytes": 2603, "sha256": "eb9c29301487625d9d60240588e02779cb69ee1ab8bee7e0762eb28ce5d7178e"}
COMMIT = "25f32efe9a51e53d4a1782f7165bddaaab00d635"
BUILDER = "scripts/public_nine_build.py"
ENTRY = "scripts/hia_native_runtime_mcp_build.py"
OLD_BUILD = "scripts/public_observation_build.py"
BUILD = "scripts/public_process_wait_build.py"
OLD_REGISTRY = "scripts/hia_native_route_registry.py"
REGISTRY = "scripts/hia_native_process_wait_registry.py"
OWNER = "scripts/hia_native_public_source.py"
MAP = ".github/scripts/hia_runtime_public_source_relation.json"
BINDING = "native/runtime_mcp_sources.json"
MIGRATION = "native/migration.json"
README = "native/README.md"
PREPARE = ".github/scripts/hia_native_prepare.py"
PROFILE = "public-process-wait-current-v1"
NATIVE = {name: "native/public_process_wait_" + name + "_v1.hepta"
          for name in ("frontend", "gateway")}
COMPONENTS = ("params", "preflight", "binding", "body", "execution", "finish",
              "completion", "gateway", "frontend")
GENERATED = {
    "params": {"f0", "f1", "f8", "f46", "f55", "f56", "f57"},
    "preflight": {"f0"}, "binding": {"f1", "f7"}, "body": {"f0"},
    "execution": {"f0", "f1", "f2", "f5"}, "finish": {"f0"},
    "completion": {"f0", "f2", "f34"}, "gateway": {"f11", "f37"},
    "frontend": {"f6", "f8", "f29", "f102"},
}
FALSE_FLAGS = ("native_executed", "public_route_qualified", "whole_runtime_qualified",
               "production_activated", "historical_qualification_transferred")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def full_pin(raw):
    return {**pin(raw), "git_blob": hashlib.sha1(
        b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def record(raw):
    return {**full_pin(raw), "mode": 0o644}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate source relation key")
        result[key] = value
    return result


def decoded(raw):
    return json.loads(raw, object_pairs_hook=unique)


def read(root, name):
    root = Path(root).resolve(strict=True)
    relative = Path(name)
    require(not relative.is_absolute() and ".." not in relative.parts
            and relative.as_posix() == name, "source escaped the Runtime root")
    path = root / name
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and stat.S_IMODE(before.st_mode) == 0o644,
            "canonical mode-0644 regular source required: " + name)
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    stamp = lambda value: tuple(getattr(value, field) for field in fields)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(before), "source changed before capture: " + name)
        chunks, size = [], 0
        while size <= before.st_size:
            block = os.read(descriptor, min(1 << 20, before.st_size + 1 - size))
            if not block:
                break
            chunks.append(block)
            size += len(block)
        raw = b"".join(chunks)
        require(len(raw) == before.st_size and stamp(os.fstat(descriptor)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), "source changed during capture: " + name)
        return raw
    finally:
        os.close(descriptor)


def module(root, name, raw=None):
    body = read(root, name) if raw is None else raw
    result = types.ModuleType("wait_source_" + Path(name).stem)
    result.__file__ = str(Path(root) / name)
    exec(compile(body, result.__file__, "exec", dont_inherit=True), result.__dict__)
    return result


def retained(root):
    raw = read(root, EXACT + "INPUTS.json")
    require(pin(raw) == BASELINE, "complete exact25 source manifest differs")
    value = decoded(raw)
    require(value["source_commit"] == COMMIT and value["source_root"] == "hia"
            and set(value["files"]) == {BUILDER, ENTRY, OLD_BUILD, OLD_REGISTRY,
                                        OWNER, MAP, BINDING, MIGRATION, README, PREPARE},
            "exact25 source domain differs")
    result = {}
    for name, expected in value["files"].items():
        body = read(root, EXACT + name)
        require(record(body) == expected, "complete exact25 retained file differs: " + name)
        result[name] = body
    return result


def apply(original, pairs):
    current = original.decode()
    for before, after in pairs:
        require(current.count(before) == 1, "source forward anchor is ambiguous: " + before[:80])
        current = current.replace(before, after, 1)
    inverse = current
    for before, after in reversed(pairs):
        require(inverse.count(after) == 1, "source inverse anchor is ambiguous: " + after[:80])
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == original, "complete source predecessor inverse differs")
    return current.encode(), {"prior": pin(original), "current": pin(current.encode()),
                              "changes": pairs, "whole_original_source_inverse_exact": True}


def function_parts(raw):
    text = raw.decode()
    matches = list(re.finditer(r"^fn (f\d+)\(", text, re.M))
    require(matches and text.startswith("hia-asm.v1 hepta.hia.program.v8 "), "HIA source framing differs")
    names = [match[1] for match in matches]
    require(len(names) == len(set(names)), "duplicate HIA function")
    ends = [match.start() for match in matches[1:]] + [len(text)]
    bodies = {match[1]: text[match.start():end] for match, end in zip(matches, ends, strict=True)}
    return text[:matches[0].start()], names, bodies


def component_inverse(kind, previous, current, proof):
    old_header, old_names, old = function_parts(previous)
    _, names, functions = function_parts(current)
    generated = GENERATED[kind]
    require(set(proof["generated_functions"]) == generated
            and len(names) == proof["functions"] <= 128
            and len(re.findall(rb"^block ", current, re.M)) == proof["blocks"] <= 1536
            and len(re.findall(rb"^  (?:v\d+:\w+|_) = ", current, re.M)) == proof["operations"] <= 8192,
            "complete generated function or compiler-capacity domain differs: " + kind)
    adjusted = dict(functions)
    if kind == "gateway":
        before = '  v57:bool = compare.ne(v55,v56)\n'
        after = '  v57:bool = call(v55) {"function":"f37"}\n'
        require(adjusted["f0"].count(after) == 1, "gateway wait admission anchor differs")
        adjusted["f0"] = adjusted["f0"].replace(after, before, 1)
        require(adjusted["f0"] == old["f0"], "complete retained gateway admission differs")
    else:
        require(not proof.get("changed_source_anchors"), "unexpected component source anchor")
    copies = {"f51": "f0", "f52": "f1", "f53": "f8", "f54": "f46"} if kind == "params" else {}
    if kind == "params":
        require(proof["retained_function_copies"] == copies, "parameter retained-copy domain differs")
        for duplicate, origin in copies.items():
            body = functions[duplicate].replace("fn " + duplicate + "(", "fn " + origin + "(", 1)
            if origin == "f0":
                after = '  v56:u64 = const() {"value":4}\n'
                before = '  v56:u64 = const() {"value":2}\n'
                require(body.count(after) == 1, "parameter operation-bound inverse differs")
                body = body.replace(after, before, 1)
            require(body == old[origin], "complete retained parameter copy differs: " + origin)
    require(set(names) == set(old_names) | generated | set(copies), "component added an undeclared function")
    for name in set(old_names) - generated:
        require(adjusted[name] == old[name], "unselected complete HIA function changed: " + kind + "/" + name)
    restored = old_header + "".join(old[name] if name in generated else adjusted[name] for name in old_names)
    require(restored.encode() == previous, "complete component predecessor bytes differ")


def components(root, capture=None, selected=False):
    root = Path(root).resolve(strict=True)
    captured = {}

    def take(name):
        body = read(root, name) if capture is None else capture(root / name)
        require(name not in captured or captured[name] == body, "component input changed: " + name)
        captured[name] = body
        return body

    manifest_raw = take(EXACT + "INPUTS.json")
    require(pin(manifest_raw) == BASELINE, "complete exact25 component source manifest differs")
    old_raw = take(EXACT + BINDING)
    require(record(old_raw) == decoded(manifest_raw)["files"][BINDING],
            "complete exact25 component binding differs")
    old_binding = decoded(old_raw)
    rows = {}
    for kind in COMPONENTS:
        folder = "generated/" if kind == "params" else "generated-components/"
        source = HERE + folder + "public_process_wait_" + kind + "_v1.hepta"
        composition = source[:-6] + "_composition.json"
        body, proof_raw = take(source), take(composition)
        proof = decoded(proof_raw)
        require(proof["schema"] == ("hepta.runtime.public-process-wait-params-source.v1" if kind == "params"
                                   else "hepta.runtime.public-process-wait-component-source.v1")
                and proof["source"] == pin(body) and proof["admitted_operations"] == [1, 2, 4]
                and proof["wait_operation"] == 4 and proof["whole_original_source_inverse_exact"] is True
                and all(proof.get(key, False) is False for key in FALSE_FLAGS),
                "complete wait component source scope differs: " + kind)
        previous = take(proof["baseline"])
        require(proof["baseline_identity"] == pin(previous)
                == old_binding["sources"][proof["baseline"]], "component predecessor is outside exact25")
        author = HERE + ("author_params.py" if kind == "params" else "author_components.py")
        require(pin(take(author)) == proof["author"] and pin(take(HERE + kind + ".pseudo")) == proof["pseudo"],
                "component author or policy differs: " + kind)
        for name, expected in proof["source_inputs"].items():
            require(pin(take(name)) == expected, "component author input differs: " + name)
        component_inverse(kind, previous, body, proof)
        if kind != "params":
            require(proof["required_global_wiring"] == {"body": 143, "frontend_selector": 45, "gateway": 142},
                    "wait component owned pair differs")
        path = NATIVE.get(kind, source)
        if selected and kind in NATIVE:
            require(take(path) == body, "selected native copy differs: " + kind)
        rows[kind] = {"source_path": path, "generated_source": source, "source": pin(body),
                      "composition": composition, "composition_identity": pin(proof_raw),
                      "baseline": proof["baseline"], "baseline_identity": pin(previous)}
    for name, body in captured.items():
        require(take(name) == body, "component input changed at terminal readback")
    return rows, captured


def selected_sources(root, capture, modules):
    rows, captured = components(root, capture, selected=True)
    relation = decoded(capture(Path(root) / RELATION))
    require(relation["schema"] == "hepta.runtime.public-process-wait-default-source.v1"
            and relation["baseline_commit"] == COMMIT and relation["components"] == rows,
            "selected wait component source relation differs")
    selected = {**modules, "configuration_validation": "native/public_observation_config_validation.hepta"}
    for kind, row in rows.items():
        selected[kind] = row["source_path"]
    require(len(selected) == 50 and set(selected) == set(modules) | {"configuration_validation"},
            "wait successor changed the original component ABI")
    return selected, {"relation": pin(encoded(relation)), "components": rows,
                      "source_inputs": {name: pin(body) for name, body in captured.items()},
                      "original_process_image_entries": 57, "shared_gateway": 142, "owned_body": 143,
                      **dict.fromkeys(FALSE_FLAGS, False)}


def programs(old):
    generated, relations = {}, {}

    def derive(name, base, pairs):
        body, relation = apply(old[base], pairs)
        relation["baseline_path"] = base
        generated[name], relations[name] = body, relation

    builder = old[BUILDER].decode()
    pairs = [
        ("from public_observation_build import (", "from public_process_wait_build import ("),
        ("('mcp', 'public_process_observation_host_frontend', 'history.v1')",
         "('mcp', 'public_process_wait_frontend_v1', 'history.v1')"),
        ("('observation_gateway', 'public_process_observation_gateway_v1', 'history.v1')",
         "('observation_gateway', 'public_process_wait_gateway_v1', 'history.v1')"),
        ("              'process_observation_selectors': [42,43], 'process_observation_globals': [142,143],\n",
         "              'process_observation_selectors': [42,43], 'process_observation_globals': [142,143],\n"
         "              'process_wait_selector': 45, 'process_wait_shared_gateway': 142,\n"
         "              'process_wait_source_registered': True, 'process_wait_public_qualified': False,\n"),
    ]
    for field in ("implemented_tools", "source_registered_tools"):
        line = next(line for line in builder.splitlines(keepends=True) if line.startswith("              '" + field + "': ["))
        require(line.count("'process_status',") == 1, "complete prior registration anchor differs")
        pairs.append([line, line.replace("'process_status',", "'process_status', 'process_wait',", 1)])
    pairs += [
        ("              'source_registered_route_count': 38,\n", "              'source_registered_route_count': 39,\n"),
        ("              'source_unregistered_route_count': 98,\n", "              'source_unregistered_route_count': 97,\n"),
    ]
    derive(BUILDER, BUILDER, pairs)
    derive(ENTRY, ENTRY, [
        ('"mcp": ("public_process_observation_host_frontend", "history.v1")',
         '"mcp": ("public_process_wait_frontend_v1", "history.v1")'),
        ('"observation_gateway": ("public_process_observation_gateway_v1", "history.v1")',
         '"observation_gateway": ("public_process_wait_gateway_v1", "history.v1")'),
    ])
    old_selection = '''    selected = {**modules, "frontend": FRONTEND, "gateway": GATEWAY,
                "configuration_validation": VALIDATION}
    # The gateway is the complete original HIA image source, now explicitly
    # selected by the normal direct-member table at global descriptor 142.
    require(capture(root / GATEWAY) == capture(root / modules["gateway"]),
            "selected observation gateway differs from the original source")
'''
    new_selection = '''    selection = module_at(root / W / "integrate_source.py")
    selected, successor = selection.selected_sources(root, capture, modules)
    require(selected["frontend"] == FRONTEND and selected["gateway"] == GATEWAY,
            "selected wait direct sources differ")
'''
    derive(BUILD, OLD_BUILD, [
        ('"""Build the fixed observation factory with the selected public compiler owner.',
         '"""Build the process-wait successor with the selected public compiler owner.'),
        ('C = "authoring/public_observation_composition/"\n',
         'C = "authoring/public_observation_composition/"\nW = "authoring/public_process_wait_v1/"\n'),
        ('FRONTEND = "native/public_process_observation_host_frontend.hepta"', 'FRONTEND = "' + NATIVE["frontend"] + '"'),
        ('GATEWAY = "native/public_process_observation_gateway_v1.hepta"', 'GATEWAY = "' + NATIVE["gateway"] + '"'),
        ('    require(pin(result["combined.S"]) == ASSEMBLY, "complete composed public assembly differs")\n    return result\n',
         '    require(pin(result["combined.S"]) == ASSEMBLY, "complete composed public assembly differs")\n'
         '    successor = module_at(root / W / "author_integration.py")\n'
         '    result["combined.S"], proof = successor.derive(result["combined.S"])\n'
         '    result["WAIT_PREPARATION.json"] = encoded(proof)\n    return result\n'),
        ('    capture(root / "scripts/public_observation_build.py")\n',
         '    capture(root / "scripts/public_observation_build.py")\n'
         '    capture(root / "scripts/public_process_wait_build.py")\n'
         '    capture(root / W / "author_integration.py")\n'
         '    capture(root / W / "integrate_source.py")\n'),
        (old_selection, new_selection),
        ('"schema": "hepta.runtime.current-public-observation-images.v1"',
         '"schema": "hepta.runtime.current-public-process-wait-images.v1"'),
        ('        "retained_table": TABLE_PIN, "components": components,\n',
         '        "retained_table": TABLE_PIN, "components": components, "wait_source_relation": successor,\n'),
    ])
    derive(REGISTRY, OLD_REGISTRY, [
        ('FRONTEND_COMPOSITION = "native/public_process_observation_host_frontend_composition.json"',
         'FRONTEND_COMPOSITION = "' + HERE + 'generated-components/public_process_wait_frontend_v1_composition.json"'),
        ('OBSERVATION_INTEGRATION = "authoring/public_observation_composition/author_integration.py"\n',
         'OBSERVATION_INTEGRATION = "authoring/public_observation_composition/author_integration.py"\n'
         'WAIT_INTEGRATION = "' + HERE + 'author_integration.py"\n'),
        ('    for source in (*INTEGRATIONS, OBSERVATION_INTEGRATION):\n',
         '    for source in (*INTEGRATIONS, OBSERVATION_INTEGRATION, WAIT_INTEGRATION):\n'),
        ('                  "python3 -I -B scripts/hia_native_route_registry.py --source .", tick * 3, "",\n',
         '                  "python3 -I -B scripts/hia_native_process_wait_registry.py --source .", tick * 3, "",\n'),
    ])
    return generated, relations


def derive_prepare(old, profile, migration, registration):
    anchor = "NATIVE_PUBLIC_PROFILES = {\n"
    added = '    "' + PROFILE + '": ' + json.dumps(profile, indent=4).replace("\n", "\n    ") + ",\n"
    constant = ('MIGRATION_PROCESS_WAIT_PINS = ' + repr(migration) + '\n'
                'PROCESS_WAIT_SOURCE_REGISTRATION = ' + repr(registration) + '\n')
    selection = ('    current_public = all(actual[name] == {**expected, "mode": 0o644}\n'
                 '                         for name, expected in MIGRATION_CURRENT_PUBLIC_PINS.items())\n')
    return apply(old, [
        (anchor, anchor + added),
        ('RUNTIME_REFERENCE_PROFILE = "tests/hia_native/historical_public58/REFERENCE_PROFILE.json"\n',
         constant + 'RUNTIME_REFERENCE_PROFILE = "tests/hia_native/historical_public58/REFERENCE_PROFILE.json"\n'),
        (selection, selection + '    process_wait = all(actual[name] == {**expected, "mode": 0o644}\n'
         '                           for name, expected in MIGRATION_PROCESS_WAIT_PINS.items())\n'),
        ('    require(sum((successor, closure, retained, host_processes, current_public)) == 1,\n',
         '    require(sum((successor, closure, retained, host_processes, current_public, process_wait)) == 1,\n'),
        ('    if successor or closure or host_processes or current_public:\n',
         '    if successor or closure or host_processes or current_public or process_wait:\n'),
        ('        if closure or host_processes or current_public:\n',
         '        if closure or host_processes or current_public or process_wait:\n'),
        ('                CURRENT_PUBLIC_SOURCE_REGISTRATION if current_public else HOST_PROCESSES_SOURCE_REGISTRATION),\n',
         '                PROCESS_WAIT_SOURCE_REGISTRATION if process_wait else\n'
         '                CURRENT_PUBLIC_SOURCE_REGISTRATION if current_public else HOST_PROCESSES_SOURCE_REGISTRATION),\n'),
        ('        "source_profile": ("public-host-processes-current-v1" if current_public else\n',
         '        "source_profile": ("' + PROFILE + '" if process_wait else\n'
         '                           "public-host-processes-current-v1" if current_public else\n'),
    ])


def publish(root, name, raw, write):
    path = Path(root) / name
    if write:
        path.parent.mkdir(parents=True, exist_ok=True)
        require(path.parent.resolve(strict=True) == path.parent,
                "source publication parent is not canonical")
        if path.exists() or path.is_symlink():
            read(root, name)
            require(path.lstat().st_nlink == 1, "source publication cannot replace a shared inode")
        path.write_bytes(raw)
        path.chmod(0o644)
    require(read(root, name) == raw, "complete source replay differs: " + name)


def source_names(root):
    names = set()
    for path in (root / HERE).rglob("*"):
        if path.is_file() and "__pycache__" not in path.parts:
            name = path.relative_to(root).as_posix()
            require(path.suffix in {".py", ".pseudo", ".hepta", ".json", ".md"},
                    "unrecognized wait source artifact: " + name)
            if name != RELATION:
                names.add(name)
    return names | {BUILD, REGISTRY, *NATIVE.values()}


def generate(root, write=False):
    root = Path(root).resolve(strict=True)
    old = retained(root)
    generated, program_relations = programs(old)
    rows, component_inputs = components(root)
    for name, path in NATIVE.items():
        generated[path] = component_inputs[rows[name]["generated_source"]]
    # Capture source artifacts only. Runtime receipts and build output belong
    # outside this source directory and never become qualification authorities.
    names = source_names(root)
    inputs = {name: generated.get(name, b"") or read(root, name) for name in sorted(names)}
    current_inputs = {name: pin(body) for name, body in inputs.items()}
    relation = {
        "schema": "hepta.runtime.public-process-wait-default-source.v1",
        "baseline_commit": COMMIT, "retained_manifest": BASELINE,
        "programs": program_relations, "components": rows,
        "source_inputs": current_inputs, "new_source_paths": sorted(names | {RELATION}),
        "descriptor_slots": 144, "process_image_entries": 57,
        "direct_members": 166, "private_components": 47, "component_images": 50,
        "physical_image_expectation": 220, "runtime_image_expectation": 388,
        "whole_original_source_inverse_exact": True,
        "complete_native_build_status": "NOT_RUN", "installed_gate_status": "NOT_RUN",
        **dict.fromkeys(FALSE_FLAGS, False),
    }
    generated[RELATION] = encoded(relation)
    mapping = decoded(old[MAP])
    mapping["builder_changes"].extend(program_relations[BUILDER]["changes"])
    mapping["current_builder"] = pin(generated[BUILDER])
    entry = mapping["replacement_files"][ENTRY]
    entry["changes"].extend(program_relations[ENTRY]["changes"])
    entry["current"] = pin(generated[ENTRY])
    for name in sorted(names | {RELATION}):
        require(name not in mapping["additions"] and name not in decoded(old[BINDING])["sources"],
                "new wait source replaced an existing binding member: " + name)
        mapping["additions"][name] = record(generated[name] if name in generated else inputs[name])
    mapping["native_implementation_additions"] = sorted(
        name for name in mapping["additions"] if name.startswith("native/")
        and Path(name).suffix not in {".json", ".md", ".txt", ".pseudo"})
    generated[MAP] = encoded(mapping)
    old_map_line = "MAP_PIN = " + repr(pin(old[MAP])) + "\n"
    owner_pairs = [
        (old_map_line, "MAP_PIN = " + repr(pin(generated[MAP])) + "\n"),
        ('REGISTRY_CHECK = "' + OLD_REGISTRY + '"', 'REGISTRY_CHECK = "' + REGISTRY + '"'),
    ]
    generated[OWNER], owner_relation = apply(old[OWNER], owner_pairs)
    for name, raw in generated.items():
        publish(root, name, raw, write)
    owner = module(root, OWNER)
    bound = owner.bind_sources(root)
    publish(root, BINDING, bound, write)
    current, prior = decoded(bound), decoded(old[BINDING])
    registry = module(root, REGISTRY)
    registration = current["source_registration"]
    old_routes = {row["name"]: row for row in prior["source_registration"]["routes"]}
    routes = {row["name"]: row for row in registration["routes"]}
    require(set(routes) == set(old_routes) | {"process_wait"}
            and registration["source_registered_route_count"] == 39
            and registration["source_unregistered_route_count"] == 97
            and registration["declaration_count"] == 136
            and registration["direct_hia_members"] == 166 and registration["descriptor_slots"] == 144,
            "complete wait source registration domain differs")
    for name, row in old_routes.items():
        if name in {"process_read", "process_status"}:
            expected = {**row, "owner_source": NATIVE["gateway"],
                        "owner_source_identity": rows["gateway"]["source"]}
            require(routes[name] == expected, "retained observation route changed beyond its successor owner")
        else:
            require(routes[name] == row, "an unrelated registered route changed: " + name)
    require([routes["process_wait"][key] for key in ("tool_selector", "child_selector", "owner_slot")]
            == [45, 45, 142] and routes["process_wait"]["public_qualified"] is False,
            "wait route differs from the shared owned pair")
    require(current["current_layout"]["expected_physical_containers"] == 220
            and current["current_layout"]["expected_runtime_hia_images"] == 388
            and all(registration[key] is False for key in registry.FALSE_FLAGS),
            "wait source registration changed build expectations or qualification")
    migration = registry.migration_registration(decoded(old[MIGRATION]), registration)
    migration_raw = encoded(migration)
    publish(root, MIGRATION, migration_raw, write)
    readme = old[README].decode()
    start, end = readme.index(registry.BEGIN), readme.index(registry.END) + len(registry.END)
    section = registry.readme_registration(registration, current["current_layout"], len(current["sources"]))
    documentation = (readme[:start] + section + readme[end:]).encode()
    publish(root, README, documentation, write)
    profile = {"binding": full_pin(bound), "helper": full_pin(generated[OWNER]), "map": full_pin(generated[MAP])}
    migration_pins = {"native/migration_target.json": full_pin(read(root, "native/migration_target.json")),
                      MIGRATION: full_pin(migration_raw)}
    prepared, prepare_relation = derive_prepare(old[PREPARE], profile, migration_pins,
                                               migration["current_source_registration"])
    publish(root, PREPARE, prepared, write)
    # Restore the complete immediate binding, including every metadata field;
    # subset comparisons cannot establish the historical predecessor.
    inverse = copy.deepcopy(current)
    require(set(inverse["sources"]) == set(prior["sources"]) | names | {RELATION},
            "current source closure added an unreviewed path")
    for name in names | {RELATION}:
        del inverse["sources"][name]
    for name in (BUILDER, ENTRY, OWNER, MAP):
        inverse["sources"][name] = pin(old[name])
    for name in ("source_registration", "current_layout", "public_hia_service_extension"):
        inverse[name] = prior[name]
    require(encoded(inverse) == old[BINDING], "complete exact25 binding or metadata inverse differs")
    require(owner.verify_current(root)["current_binding"] == pin(bound)
            and registry.verify_registry_documents(root) == registration,
            "actual source owner or registration document readback differs")
    # The original registry/main programs remain physical immutable inputs.
    require(read(root, OLD_REGISTRY) == old[OLD_REGISTRY] and read(root, OLD_BUILD) == old[OLD_BUILD],
            "an original registry or observation builder was changed")
    main = module(root, "authoring/main_runtime_composition/compose.py")
    main.verify_programs(root)
    for name, raw in {**inputs, **component_inputs}.items():
        require(read(root, name) == raw, "source changed before terminal readback: " + name)
    for name, raw in generated.items():
        require(read(root, name) == raw, "generated source changed before terminal readback: " + name)
    require(source_names(root) == names, "wait source inventory changed during source admission")
    return {
        "schema": "hepta.runtime.public-process-wait-source-admission.v1",
        "status": "SOURCE_ADMISSION_PASS", "baseline_commit": COMMIT,
        "current_binding": pin(bound), "prior_binding": pin(old[BINDING]),
        "source_relation": pin(generated[RELATION]), "source_map": pin(generated[MAP]),
        "source_owner": pin(generated[OWNER]), "source_count": len(current["sources"]),
        "registration": {key: registration[key] for key in (
            "source_registered_route_count", "source_unregistered_route_count", "declaration_count")},
        "whole_exact25_binding_inverse_exact": True, "original_main_programs_unchanged": True,
        "source_owner_inverse": owner_relation, "preparation_inverse": prepare_relation,
        "complete_native_build_status": "NOT_RUN", "installed_gate_status": "NOT_RUN",
        **dict.fromkeys(FALSE_FLAGS, False),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, default=Path(__file__).resolve().parents[2])
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--write", action="store_true")
    action.add_argument("--check", action="store_true")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    result = generate(args.runtime, args.write)
    if args.report:
        report = args.report.absolute()
        require(not report.is_relative_to(args.runtime.resolve(strict=True)), "source receipt must be external")
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_bytes(encoded(result))
    print(json.dumps({key: value for key, value in result.items()
                      if key not in {"source_owner_inverse", "preparation_inverse"}}, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
