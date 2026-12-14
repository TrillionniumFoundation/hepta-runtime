#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read complete source inverses for observation ownership in the host graph."""
from pathlib import Path
import ast
import hashlib
import json
import re
import stat
import types

C = "authoring/public_observation_composition/"
RELATION = C + "entry_composition.json"
BASE = "5bf50066f5a2a9125e032431b7de9670693233eb"
ASSEMBLY = {"bytes": 2431841, "sha256": "fc52611fc64ab9aafd1cb14ab721865ae07ea617bdc24fde4457e65aa17b93f0"}
REGISTRATION = {"bytes": 18546, "sha256": "8046f82373916f8b3968f9921da4322c2722c5e4138fde62c580fbd0dfd6346c"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read(root, name):
    path = Path(root) / name
    before = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode)
            and stat.S_IMODE(before.st_mode) == 0o644, "ordinary complete source required: " + name)
    raw = path.read_bytes()
    after = path.lstat()
    require(all(getattr(before, key) == getattr(after, key) for key in
                ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")),
            "source changed while reading: " + name)
    return raw


def module(root, name):
    result = types.ModuleType("observation_relation_" + Path(name).stem)
    result.__file__ = str(Path(root) / name)
    exec(compile(read(root, name), result.__file__, "exec", dont_inherit=True), result.__dict__)
    return result


def entries(root):
    value = json.loads(read(root, RELATION))
    require(value["schema"] == "hepta.runtime.public-observation-host.entry-source-relation.v1"
            and value["baseline_commit"] == BASE and value["whole_original_source_inverse_exact"] is True
            and value["public_route_qualified"] is False and value["whole_runtime_qualified"] is False,
            "complete observation entry relation differs")
    require(set(value["files"]) == {
        "scripts/public_nine_build.py", "scripts/hia_native_runtime_mcp_build.py",
        "scripts/public_current_member_compiler.py", "scripts/hia_native_route_registry.py",
        "scripts/test_hia_native_route_registry.py"}, "entry source change domain differs")
    restored = {}
    for name, row in value["files"].items():
        raw = read(root, name)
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
        original = raw.decode()
        for change in reversed(row["changes"]):
            require(change["count"] == 1 and original.count(change["after"]) == 1,
                    "entry inverse is ambiguous: " + name)
            original = original.replace(change["after"], change["before"], 1)
        require(pin(original.encode()) == row["prior"], "complete original entry inverse differs: " + name)
        current = original
        for change in row["changes"]:
            require(current.count(change["before"]) == 1, "entry replay is ambiguous: " + name)
            current = current.replace(change["before"], change["after"], 1)
        require(current.encode() == raw, "complete current entry replay differs: " + name)
        ast.parse(raw)
        restored[name] = original.encode()
    return value, restored


def pack_arguments(raw):
    calls = [node for node in ast.walk(ast.parse(raw)) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Name) and node.func.id == "selected_pack"]
    require(len(calls) == 1, "normal public pack call is ambiguous")
    return {keyword.arg: ast.dump(keyword.value, include_attributes=False) for keyword in calls[0].keywords}


def frontend(root):
    before = read(root, "native/public_host_processes_frontend.hepta")
    after = read(root, "native/public_process_observation_host_frontend.hepta")
    proof = json.loads(read(root, "native/public_process_observation_host_frontend_composition.json"))
    require(proof["baseline"] == pin(before) and proof["source"] == pin(after),
            "complete frontend byte identities differ")

    def functions(raw):
        text = raw.decode()
        starts = list(re.finditer(r"^fn (f\d+)\(", text, re.M))
        return {match[1]: text[match.start():starts[index + 1].start() if index + 1 < len(starts) else len(text)]
                for index, match in enumerate(starts)}

    old, new = functions(before), functions(after)
    changed = {proof["aliases"][name] for name in ("tool_kind", "prepare", "binary_request_magic", "after_tool")}
    require(old.keys() == new.keys() and len(new) == 103
            and {name for name in old if old[name] != new[name]} == changed,
            "an unrelated complete frontend function changed")
    require(len(re.findall(rb"^block ", before, re.M)) == len(re.findall(rb"^block ", after, re.M)) == 1530
            and len(re.findall(rb"^  (?:v\d+:\w+|_) = ", after, re.M)) == 7355
            and proof["compiler_capacity"] == {"functions": 128, "blocks": 1536, "operations": 8192}
            and (proof["functions"], proof["blocks"], proof["operations"]) == (103, 1530, 7355),
            "original compiler capacities or actual composed frontend extent differ")
    require(proof["required_global_wiring"] == {"42": 142, "43": 142, "44": 126}
            and proof["native_executed"] is False and proof["public_route_qualified"] is False,
            "frontend construction was relabelled as native qualification")
    return proof


def registration(root):
    prior = read(root, C + "retained_registration.json")
    require(pin(prior) == REGISTRATION, "complete retained registration differs")
    original = json.loads(prior)
    registry = module(root, "scripts/hia_native_route_registry.py")
    current = registry.source_registry(root)
    rows = {row["name"]: row for row in current["routes"]}
    require(all(rows[row["name"]] == row for row in original["routes"]),
            "an original complete route or source owner changed")
    require(current["declaration_count"] == original["declaration_count"] == 136
            and current["source_registered_route_count"] == 38
            and current["source_unregistered_route_count"] == 98
            and set(current["registered_tools"]) - set(original["registered_tools"]) == {"process_read", "process_status"},
            "source registration was not derived from exactly the two actual selectors")
    for name, selector in (("process_read", 42), ("process_status", 43)):
        row = rows[name]
        require((row["tool_selector"], row["child_selector"], row["owner_slot"]) == (selector, selector, 142)
                and row["owner_source"] == "native/public_process_observation_gateway_v1.hepta"
                and row["public_qualified"] is False, "observation owner route differs")
    return current


def assembly(root):
    author = module(root, C + "prepare.py")
    result = author.prepare(root, read(root, C + "retained_host_prefix.S"), read(root, C + "retained_intent_pump.S"))
    require(pin(result["combined.S"]) == ASSEMBLY, "complete host/observation assembly replay differs")
    proof = json.loads(result["PREPARATION.json"])
    require(proof["all_existing_host_audit_process_offsets_preserved"] is True
            and proof["integration"]["global_slots"] == [142, 143]
            and proof["integration"]["pending_kind"] == 9
            and proof["integration"]["node_wait_kind"] == 13
            and proof["fixed_process_image_entries"] == 57
            and proof["native_executed"] is False, "complete owned observation layout differs")
    return proof


def dependencies(root):
    """Read every actual table member, including the original base additions."""
    value = json.loads(read(root, C + "dependency_completion.json"))
    require(value["schema"] == "hepta.runtime.public-observation-original-dependencies.v1"
            and value["original_commit"] == "b39e8324216b1890c6295625cb597a526291e800"
            and value["whole_original_blobs_byte_exact"] is True
            and len(value["files"]) == 31, "complete original dependency declaration differs")
    table = module(root, "scripts/public_observation_build.py")
    members, _, slots, interfaces = table.process_table(root)
    names = {name for name in members.values() if not name.startswith("@hepta/")}
    names.update("authoring/public_process_v1/" + name for name in interfaces)
    require(names == set(value["complete_runtime_process_inputs"])
            and members["sha256"] == "@hepta/examples/hia_bootstrap/sha256.hepta"
            and len(members) == 49 and len(slots) == 57,
            "complete original process source and interface domain differs")
    for name, expected in {**value["files"], **value["complete_runtime_process_inputs"]}.items():
        raw = read(root, name)
        require(pin(raw) == {key: expected[key] for key in ("bytes", "sha256")}
                and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
                == expected["git_blob"], "an original complete process dependency differs: " + name)
    for name, expected in value["qualification_input_files"].items():
        raw = read(root, name)
        if pin(raw) != expected:
            adapter = module(root, "authoring/main_runtime_composition/compose.py")
            raw = adapter.qualification_input(root, name, expected)
        require(pin(raw) == expected, "complete qualification source differs: " + name)
    required = set(value["files"]) | set(value["complete_runtime_process_inputs"])
    required.update(value["qualification_input_files"])
    required.add(C + "dependency_completion.json")
    require(required == set(value["required_source_paths"]),
            "complete process and qualification source domain differs")
    return value


def verify(root):
    root = Path(root).resolve(strict=True)
    value, restored = entries(root)
    old = pack_arguments(restored["scripts/public_nine_build.py"])
    current = pack_arguments(read(root, "scripts/public_nine_build.py"))
    require(set(old) == {"create_images", "body_images", "authority_images", "batch_images", "extract_images"}
            and {name: current[name] for name in old} == old
            and set(current) - set(old) == {"observation_build"},
            "a complete original public pack argument changed")
    table = module(root, "scripts/public_observation_build.py")
    modules, groups, slots, interfaces = table.process_table(root)
    require((slots[3], slots[29], slots[44], slots[13], slots[23]) ==
            ("sha256", "sha256", "binary_codec", "errno", "serde_error"),
            "original distinct SHA/codec/error ABIs were collapsed")
    front = frontend(root)
    routes = registration(root)
    config = module(root, C + "author_configuration.py").verify_selected(root)[1]
    layout = assembly(root)
    dependencies(root)
    return {"schema": "hepta.runtime.public-observation-host.complete-source-readback.v1",
        "status": "SOURCE_COMPOSITION_PASS", "complete_entry_files": len(restored),
        "complete_original_pack_argument_asts_retained": True,
        "retained_source_components": len(modules), "process_entries": len(slots),
        "interface_headers": len(interfaces), "groups": len(groups),
        "frontend": {key: front[key] for key in ("source", "functions", "blocks", "operations", "compiler_capacity")},
        "registry": {key: routes[key] for key in ("source_registered_route_count", "source_unregistered_route_count", "declaration_count")},
        "configuration": config["source"], "assembly": ASSEMBLY,
        "all_existing_host_audit_process_offsets_preserved": layout["all_existing_host_audit_process_offsets_preserved"],
        "native_executed": False, "public_route_qualified": False, "whole_runtime_qualified": False}
