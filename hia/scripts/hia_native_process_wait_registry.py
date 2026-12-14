#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check selected HIA dispatch and build registration, without qualification.

The bounded reader executes selector/continuation integer and buffer operations.
It never executes a tool owner or an operating-system effect. The result records
source registration; native behavior needs its separate gates.
"""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import types

BUILDER = "scripts/public_nine_build.py"
ENTRYPOINT = "scripts/hia_native_runtime_mcp_build.py"
BINDING = "native/runtime_mcp_sources.json"
MIGRATION = "native/migration.json"
README = "native/README.md"
DECLARATION = "tests/hia_native/catalog_policy_ci/source/catalog-input.json"
CATALOG_COMPOSITION = "native/full_catalog_pipeline_composition.json"
FRONTEND_COMPOSITION = "authoring/public_process_wait_v1/generated-components/public_process_wait_frontend_v1_composition.json"
OBSERVATION_INTEGRATION = "authoring/public_observation_composition/author_integration.py"
WAIT_INTEGRATION = "authoring/public_process_wait_v1/author_integration.py"
OBSERVATION_VALIDATOR_AUTHOR = "authoring/public_observation_composition/author_configuration.py"
OBSERVATION_VALIDATOR = "native/public_observation_config_validation.hepta"
OBSERVATION_COMPOSITION = "native/public_observation_config_validation_composition.json"
OBSERVATION_VALIDATOR_INPUTS = (
    OBSERVATION_VALIDATOR_AUTHOR, OBSERVATION_VALIDATOR, OBSERVATION_COMPOSITION,
    ".github/scripts/hia_runtime_closure_reference_relation.json",
    ".github/source_reference/runtime_reference_131/src/mcp/hia_provider.rs",
    ".github/source_reference/runtime_reference_131/src/mcp/runtime/config.rs",
    ".github/source_reference/runtime_reference_131/src/mcp/runtime/config_tests.rs",
    "authoring/main_runtime_composition/read_relation.py",
    "authoring/main_runtime_composition/retained/src/mcp/hia_provider.rs",
    "authoring/main_runtime_composition/retained/src/mcp/runtime/config.rs",
    "authoring/main_runtime_composition/retained/src/mcp/runtime/config_tests.rs",
    "authoring/main_runtime_composition/rust_inputs.json",
    "authoring/public_process_v1/author_observation_config_validation.py",
    "authoring/public_process_v1/staged/public_process_config_validation_operator_cwd_v1.hepta",
    "authoring/public_process_v1/staged/public_process_config_validation_operator_cwd_v1_composition.json",
    "native/config_validation_span_native_jobs_current_catalog.hepta",
    "native/config_validation_span_native_jobs_current_catalog_v2.hepta",
    "native/config_validation_span_native_jobs_current_catalog_v2_composition.json",
    "src/mcp/hia_provider.rs",
    "src/mcp/runtime/config.rs",
    "src/mcp/runtime/config_tests.rs",
    "tests/hia_native/historical_public58/REFERENCE_PROFILE.json",
)
ENGINE = "scripts/runtime_mcp_extra_engine.S"
INTEGRATIONS = (
    "authoring/public_hia_worker_v1/author_integration.py",
    "authoring/public_service_status_v1/author_integration.py",
    "authoring/public_process_v1/author_integration.py",
    "authoring/host_processes_public/author_integration.py",
)
CURRENT_CATALOG = "src/mcp/hia_tool_catalog.json"
PRIOR_CATALOG = "authoring/public_hia_worker_v1/public_base/src/mcp/hia_tool_catalog.json"
PRIOR_VALIDATOR = "native/config_validation_span_native_jobs_current_catalog.hepta"
PRIOR_COMPOSITION = "native/config_validation_span_native_jobs_current_catalog_composition.json"
CURRENT_VALIDATOR = "native/config_validation_span_native_jobs_current_catalog_v2.hepta"
CURRENT_COMPOSITION = "native/config_validation_span_native_jobs_current_catalog_v2_composition.json"
BEGIN = "<!-- BEGIN CURRENT HIA SOURCE REGISTRATION -->"
END = "<!-- END CURRENT HIA SOURCE REGISTRATION -->"
FALSE_FLAGS = ("current_product_qualified", "whole_runtime_replaced",
               "production_activated", "old_stack_removal_qualified")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def read(root, name):
    path = Path(root) / name
    try:
        before = path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        raise ValueError("missing regular source: " + name) from None
    require(stat.S_ISREG(before.st_mode), "missing regular source: " + name)
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    stamp = tuple(getattr(before, key) for key in fields)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        opened = os.fstat(descriptor)
        require(stat.S_ISREG(opened.st_mode)
                and stamp == tuple(getattr(opened, key) for key in fields),
                "registry source changed before descriptor capture: " + name)
        chunks, size = [], 0
        while size <= before.st_size:
            chunk = os.read(descriptor, min(1 << 20, before.st_size + 1 - size))
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        raw = b"".join(chunks)
        after, selected = os.fstat(descriptor), path.lstat()
        require(len(raw) == before.st_size
                and stamp == tuple(getattr(after, key) for key in fields)
                and stamp == tuple(getattr(selected, key) for key in fields),
                "registry source changed while read: " + name)
    finally:
        os.close(descriptor)
    return raw


def literal(node, names=None):
    names = names or {}
    if isinstance(node, ast.Name) and node.id in names:
        return names[node.id]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return literal(node.left, names) + literal(node.right, names)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        left, right = literal(node.left, names), literal(node.right, names)
        require(isinstance(left, list) and type(right) is int and 0 <= right <= 1024,
                "unsupported source repetition")
        return left * right
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError):
        raise ValueError("nonliteral build expression") from None


def literal_fields(node, names=None):
    result = {}
    if isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                try:
                    result[key.value] = literal(value, names)
                except ValueError:
                    if isinstance(value, ast.Dict):
                        result[key.value] = literal_fields(value, names)
    return result


def build_tables(root):
    tree = ast.parse(read(root, BUILDER))
    names = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            try:
                value = literal(node.value, names)
            except ValueError:
                continue
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names[target.id] = value
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            if (isinstance(call.func, ast.Attribute)
                    and isinstance(call.func.value, ast.Name)
                    and call.func.value.id == "EXTRA" and len(call.args) == 1):
                if call.func.attr == "extend":
                    names["EXTRA"].extend(literal(call.args[0], names))
                elif call.func.attr == "append":
                    names["EXTRA"].append(literal(call.args[0], names))
    members, extra = names["MEMBERS"], names["EXTRA"]
    require(len({row[0] for row in members}) == len(members), "duplicate build member")
    reports = [literal_fields(node, names) for node in ast.walk(tree)
               if isinstance(node, ast.Dict)]
    reports = [row for row in reports if "source_registered_tools" in row]
    require(len(reports) == 1, "build registration report missing or ambiguous")
    report = reports[0]
    require(report["private_slots"] == len(extra), "build descriptor extent differs")
    return members, extra, report


class ChildRequest(Exception):
    def __init__(self, selector):
        self.selector = selector
        super().__init__(selector)


class HiaSelector:
    """A deliberately limited source reader; unsupported operations fail closed."""

    def __init__(self, raw, child):
        text = raw.decode()
        require(text.startswith("hia-asm.v1 hepta.hia.program.v8 "), "HIA header differs")
        self.functions = {}
        self._instruction_matches = {}
        self.child = child
        current = None
        block = None
        for line in text.splitlines()[1:]:
            if not line.strip():
                continue
            match = re.fullmatch(r"fn (f\d+)\((.*?)\) -> \((.*?)\) effects\(.*?\) entry\((b\d+)\)", line)
            if match:
                require(match[1] not in self.functions, "duplicate HIA function")
                current = {"entry": match[4], "blocks": {}}
                self.functions[match[1]] = current
                block = None
            elif line.startswith("block "):
                match = re.fullmatch(r"block (b\d+)\((.*?)\)", line)
                require(match is not None and current is not None, "invalid HIA block")
                require(match[1] not in current["blocks"], "duplicate HIA block")
                args = [part.split(":")[0] for part in match[2].split(",") if part]
                block = (args, [])
                current["blocks"][match[1]] = block
            elif line == "end":
                current = block = None
            else:
                require(block is not None, "HIA operation outside a block")
                block[1].append(line.strip())
        require(self.functions, "empty HIA selector program")

    @staticmethod
    def bounds(buffer, offset, size=1):
        require(isinstance(buffer, (bytes, bytearray)) and type(offset) is int
                and type(size) is int and 0 <= offset <= len(buffer)
                and 0 <= size <= len(buffer) - offset, "selector buffer extent differs")

    def run(self, function, arguments, *, stop_child=False, depth=0, budget=None):
        require(depth < 64, "selector recursion budget exceeded")
        budget = [100000] if budget is None else budget
        if stop_child and function == self.child:
            require(len(arguments) == 4, "child continuation signature differs")
            raise ChildRequest(arguments[1])
        require(function in self.functions, "selector function missing")
        fn = self.functions[function]
        label, values = fn["entry"], list(arguments)
        while True:
            require(label in fn["blocks"], "selector block missing")
            params, instructions = fn["blocks"][label]
            require(len(params) == len(values), "selector block arity differs")
            env = dict(zip(params, values))
            transferred = False
            for line in instructions:
                budget[0] -= 1
                require(budget[0] >= 0, "selector instruction budget exceeded")
                args_for = lambda raw: [env[name] for name in raw.split(",") if name]
                matches = self._instruction_matches.get(line)
                if matches is None:
                    matches = (
                        re.fullmatch('ret\\((.*?)\\)', line),
                        re.fullmatch('jump (b\\d+)\\((.*?)\\)', line),
                        re.fullmatch('branch (v\\d+) (b\\d+)\\((.*?)\\) (b\\d+)\\((.*?)\\)', line),
                        re.fullmatch('(?:(v\\d+):(\\w+)|_) = ([\\w.]+)\\((.*?)\\)(?: (.*))?', line),
                    )
                    self._instruction_matches[line] = matches
                match = matches[0]
                if match:
                    result = args_for(match[1])
                    require(len(result) == 1, "selector result arity differs")
                    return result[0]
                match = matches[1]
                if match:
                    label, values = match[1], args_for(match[2])
                    transferred = True
                    break
                match = matches[2]
                if match:
                    offset = 2 if env[match[1]] else 4
                    label, values = match[offset], args_for(match[offset + 1])
                    transferred = True
                    break
                match = matches[3]
                require(match is not None, "unsupported selector instruction: " + line)
                target, kind, op, rawargs, rawmeta = match.groups()
                args = args_for(rawargs)
                metadata = json.loads(rawmeta) if rawmeta else {}
                bits = 64 if kind == "usize" else int(kind[1:]) if kind and kind.startswith("u") else None
                mask = (1 << bits) - 1 if bits else None
                if op == "const":
                    value = metadata["value"]
                elif op == "call":
                    value = self.run(metadata["function"], args, stop_child=stop_child,
                                     depth=depth + 1, budget=budget)
                elif op.startswith("compare."):
                    require(len(args) == 2, "comparison arity differs")
                    left, right = args
                    relations = {"eq": left == right, "ne": left != right,
                                 "lt": left < right, "le": left <= right,
                                 "gt": left > right, "ge": left >= right}
                    require(op[8:] in relations, "unsupported comparison")
                    value = relations[op[8:]]
                elif op in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap"):
                    left, right = args
                    value = {"int.add.wrap": lambda: left + right,
                             "int.sub.wrap": lambda: left - right,
                             "int.mul.wrap": lambda: left * right}[op]() & mask
                elif op in ("bit.and", "bit.or", "bit.xor"):
                    left, right = args
                    value = {"bit.and": lambda: left & right, "bit.or": lambda: left | right,
                             "bit.xor": lambda: left ^ right}[op]()
                elif op in ("bool.and", "bool.or"):
                    value = (bool(args[0]) and bool(args[1])) if op == "bool.and" else (
                        bool(args[0]) or bool(args[1]))
                elif op == "select":
                    value = args[1] if args[0] else args[2]
                elif op == "int.cast":
                    require(metadata.get("mode") == "wrap" and mask is not None, "unsupported integer cast")
                    value = int(args[0]) & mask
                elif op in ("int.shl.checked", "int.shr.checked"):
                    require(0 <= args[1] < bits, "selector shift extent differs")
                    value = ((args[0] << args[1]) & mask if op == "int.shl.checked"
                             else args[0] >> args[1])
                elif op == "buffer.len":
                    value = len(args[0])
                elif op == "buffer.load":
                    self.bounds(*args)
                    value = args[0][args[1]]
                elif op == "buffer.store":
                    self.bounds(args[0], args[1])
                    require(isinstance(args[0], bytearray) and 0 <= args[2] < 256,
                            "invalid selector store")
                    args[0][args[1]] = args[2]
                    value = None
                elif op == "buffer.move_within":
                    buffer, target_at, source_at, size = args
                    self.bounds(buffer, target_at, size)
                    self.bounds(buffer, source_at, size)
                    buffer[target_at:target_at + size] = bytes(buffer[source_at:source_at + size])
                    value = None
                elif op == "buffer.copy_range":
                    target_buffer, source_buffer, target_at, source_at, size = args
                    self.bounds(target_buffer, target_at, size)
                    self.bounds(source_buffer, source_at, size)
                    target_buffer[target_at:target_at + size] = source_buffer[source_at:source_at + size]
                    value = None
                elif op == "buffer.fill_range":
                    buffer, offset, size, byte = args
                    self.bounds(buffer, offset, size)
                    require(0 <= byte < 256, "selector fill byte differs")
                    buffer[offset:offset + size] = bytes([byte]) * size
                    value = None
                else:
                    raise ValueError("unsupported selector operation: " + op)
                if target:
                    env[target] = value
            require(transferred, "selector block has no terminator")


def frontend_targets(root):
    engine = read(root, ENGINE).decode()
    table = re.search(r"runtime_grow_frontend_targets:\n((?:[ \t]+\.byte [^\n]+\n)+)", engine)
    limit = re.search(r"runtime_grow_target_frontend:\n[ \t]+cmp rsi, \d+\n", engine)
    require(table is not None and limit is not None, "frontend target table missing")
    fragment = limit[0] + table[0]
    for source in (*INTEGRATIONS, OBSERVATION_INTEGRATION, WAIT_INTEGRATION):
        tree = ast.parse(read(root, source))
        names = {}
        # Only literal rewrites touching this fragment are evaluated.
        # The authoring programs themselves are never imported or executed.
        for node in sorted(ast.walk(tree), key=lambda item: getattr(item, "lineno", 0)):
            if isinstance(node, ast.Assign):
                try:
                    value = literal(node.value, names)
                except ValueError:
                    continue
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        names[target.id] = value
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                  and node.func.id == "replace" and len(node.args) == 2):
                try:
                    old, new = [literal(arg, names) for arg in node.args]
                except ValueError:
                    continue
                if isinstance(old, str) and old in fragment:
                    require(fragment.count(old) == 1, "ambiguous frontend integration anchor")
                    fragment = fragment.replace(old, new, 1)
    maximum = int(re.search(r"cmp rsi, (\d+)", fragment)[1])
    rows = re.findall(r"^[ \t]+\.byte ([^\n]+)", fragment, re.M)
    targets = []
    for row in rows:
        row = row.split("/*", 1)[0]
        targets.extend(int(value.strip()) for value in row.split(",") if value.strip())
    require(len(targets) == maximum + 1, "frontend selector extent differs")
    return targets


def source_registry(root):
    root = Path(root)
    members, extra, build = build_tables(root)
    sources = {name: "native/" + source + ".hepta" for name, source, _ in members}
    frontend = sources["mcp"]
    raw = read(root, frontend)
    composition = json.loads(read(root, FRONTEND_COMPOSITION))
    require(identity(raw) == composition["source"], "selected frontend identity differs")
    catalog_raw = read(root, DECLARATION)
    catalog_composition = json.loads(read(root, CATALOG_COMPOSITION))
    require(identity(catalog_raw) == catalog_composition["declaration"], "catalog declaration differs")
    declarations = json.loads(catalog_raw)
    names = sorted(row["name"] for row in declarations)
    require(len(names) == len(set(names)) == catalog_composition["original_declaration_count"],
            "catalog name domain differs")
    aliases = composition["aliases"]
    reader = HiaSelector(raw, aliases["child"])
    targets = frontend_targets(root)
    routes = []
    unregistered = []
    for name in names:
        work = bytearray(65536)
        name_bytes = name.encode()
        work[4096:4096 + len(name_bytes)] = name_bytes
        selector = reader.run(aliases["tool_kind"], [work, 4096, len(name_bytes)])
        if selector == 0:
            unregistered.append(name)
            continue
        work = bytearray(65536)
        struct.pack_into("<Q", work, 112, selector)
        struct.pack_into("<Q", work, 384, 4160)
        struct.pack_into("<3Q", work, 544, 4096, 64, 34)
        struct.pack_into("<4Q", work, 4096, int.from_bytes(b"HJSVR002", "little"), 0, 2, 0)
        work[4128:4130] = b"{}"
        try:
            reader.run(aliases["after_value"], [b"", bytearray(4096), work, 32, 34], stop_child=True)
        except ChildRequest as request:
            child = request.selector
        else:
            raise ValueError("registered tool has no owner continuation: " + name)
        require(type(child) is int and 0 <= child < len(targets), "child selector is unbound")
        slot = targets[child]
        require(0 <= slot < len(extra), "owner descriptor is unbound")
        member = extra[slot]
        packed = build.get("packed_capabilities", {}).get(str(slot))
        if member is None:
            require(isinstance(packed, dict) and packed.get("runtime_hia_images", 0) > 0,
                    "owner slot is reserved: " + name)
            owner = None
            owner_identity = identity(read(root, "native/bellman_port_component.json"))
        else:
            require(member in sources, "registered owner lacks a direct build member: " + str(member))
            owner = sources[member]
            owner_identity = identity(read(root, owner))
        routes.append({"name": name, "tool_selector": selector, "child_selector": child,
                       "owner_slot": slot, "owner_source": owner,
                       "owner_source_identity": owner_identity,
                       "packed_capability": member is None, "public_qualified": False})
    registered = [row["name"] for row in routes]
    require(registered == sorted(build["source_registered_tools"])
            == sorted(build["implemented_tools"]), "actual HIA selectors differ from build registration")
    require(len(routes) == build["source_registered_route_count"]
            and len(unregistered) == build["source_unregistered_route_count"],
            "actual registration counts differ from builder")
    require(build["implemented_tools_is_source_registration_only"] is True,
            "builder conflates registration with implementation qualification")
    require(len({row["tool_selector"] for row in routes}) == len(routes), "duplicate tool selector")
    return {"schema": "hepta.runtime.native-source-registration.v1",
            "domain": "source_registration", "frontend": frontend,
            "frontend_identity": identity(raw), "routes": routes,
            "registered_tools": registered, "unregistered_tools": unregistered,
            "source_registered_route_count": len(routes),
            "source_unregistered_route_count": len(unregistered),
            "declaration_count": len(names), "direct_hia_members": len(members),
            "descriptor_slots": len(extra),
            "descriptor_base": build["private_descriptor_base"],
            "engine_bytes": build["private_engine_bytes"],
            "work_high": build["private_work_high"], "output_high": build["private_output_high"],
            **dict.fromkeys(FALSE_FLAGS, False)}


def current_layout(root, previous, registry):
    _, extra, build = build_tables(root)
    tree = ast.parse(read(root, ENTRYPOINT))
    expected = {}
    for node in ast.walk(tree):
        if (isinstance(node, ast.Compare) and len(node.ops) == 1
                and isinstance(node.ops[0], ast.Eq) and len(node.comparators) == 1
                and isinstance(node.left, ast.Subscript)
                and isinstance(node.left.value, ast.Name) and node.left.value.id == "md"):
            try:
                expected[literal(node.left.slice)] = literal(node.comparators[0])
            except ValueError:
                pass
    require({"physical_images", "runtime_hia_images"} <= set(expected),
            "entrypoint image expectations missing")
    direct = [keyword.value.value for node in ast.walk(tree) if isinstance(node, ast.Call)
              for keyword in node.keywords if keyword.arg == "direct_hia_members"
              and isinstance(keyword.value, ast.Constant)]
    require(direct == [registry["direct_hia_members"]], "entrypoint direct member count differs")
    packed = build["packed_capabilities"]
    result = copy.deepcopy(previous)
    result.update({key: registry[key] for key in (
        "descriptor_base", "descriptor_slots", "direct_hia_members", "engine_bytes",
        "work_high", "output_high", "source_registered_route_count", "source_unregistered_route_count")})
    result.update(implemented_route_count=registry["source_registered_route_count"],
                  implemented_route_count_domain="source_registration",
                  complete_catalog_declaration_input_count=registry["declaration_count"],
                  expected_physical_containers=expected["physical_images"],
                  expected_runtime_hia_images=expected["runtime_hia_images"],
                  packed_hia_members=sum(row["runtime_hia_images"] for row in packed.values()),
                  advertised_catalog_tools=build["advertised_catalog_tools"],
                  advertised_catalog_tools_by_presence=build["advertised_catalog_tools_by_presence"],
                  reserved_successor_slots=[slot for slot in (*range(101, 120), 126, 127)
                                            if slot < len(extra) and extra[slot] is None],
                  current_layout_domain="source_registration_and_build_expectations")
    return result


def migration_registration(document, registry):
    result = copy.deepcopy(document)
    by_name = {row["name"]: row for row in registry["routes"]}
    for handler in result["legacy_tool_handlers"]:
        handler["status_domain"] = "production_replacement"
        handler["source_registered"] = handler["name"] in by_name
        handler["source_registration"] = by_name.get(handler["name"])
    result["current_source_registration"] = {
        "source": BINDING + "#source_registration", "identity": identity(encoded(registry)),
        "declaration_count": registry["declaration_count"],
        "source_registered_route_count": registry["source_registered_route_count"],
        "source_unregistered_route_count": registry["source_unregistered_route_count"],
        **dict.fromkeys(FALSE_FLAGS, False)}
    return result


def readme_registration(registry, layout, source_count):
    tick = chr(96)
    quoted = lambda value: tick + value + tick
    groups = {}
    for route in registry["routes"]:
        groups.setdefault((route["owner_slot"], route["owner_source"]), []).append(route["name"])
    lines = [BEGIN, "## Current public HIA source registration", "",
             "The current default entry is " + quoted(ENTRYPOINT) + ".",
             "These counts are derived from its selected HIA frontend, the actual",
             "continuation target table and direct/packed build members:", "",
             f"- {registry['source_registered_route_count']} source-registered routes; "
             f"{registry['source_unregistered_route_count']} unregistered declarations out of "
             f"{registry['declaration_count']}.",
             f"- {registry['direct_hia_members']} direct HIA members, "
             f"{registry['descriptor_slots']} descriptor slots, "
             f"{layout['packed_hia_members']} separately packed HIA members.",
             f"- The entrypoint expects {layout['expected_physical_containers']} physical images and "
             f"{layout['expected_runtime_hia_images']} runtime HIA images.",
             f"- The complete current source binding contains {source_count} inputs.",
             "", "| Owner slot | Selected HIA owner | Registered public names |",
             "|---:|---|---|"]
    for (slot, owner), names in sorted(groups.items()):
        label = quoted(owner) if owner else "Packed Bellman capability"
        lines.append(f"| {slot} | {label} | " + ", ".join(map(quoted, names)) + " |")
    lines.extend(["", "Run the source consistency gate with:", "", tick * 3 + "sh",
                  "python3 -I -B scripts/hia_native_process_wait_registry.py --source .", tick * 3, "",
                  "Source registration does not qualify native execution, public tool semantics,",
                  "installation, production activation or removal of the previous stack. All",
                  "current qualification flags remain false. The image counts above are build",
                  "expectations until the complete current graph is rebuilt and its native",
                  "behavior and installed acceptance gates pass for the same exact source tuple.",
                  END])
    return "\n".join(lines)


def verify_registry_documents(root):
    registry = source_registry(root)
    manifest = json.loads(read(root, BINDING))
    require(manifest.get("source_registration") == registry, "current source registration manifest differs")
    layout = current_layout(root, manifest["current_layout"], registry)
    require(manifest["current_layout"] == layout, "current build layout manifest differs")
    migration = json.loads(read(root, MIGRATION))
    require(migration == migration_registration(migration, registry), "migration registration differs")
    require(all(migration.get(flag, False) is False for flag in FALSE_FLAGS),
            "source registration promoted production qualification")
    require(all(row.get("status") == "not_ported" and row.get("native_owner") is None
                for row in migration["legacy_tool_handlers"]), "legacy production status was promoted")
    readme = read(root, README).decode()
    require(readme.count(BEGIN) == readme.count(END) == 1, "README registration markers differ")
    section = readme.split(BEGIN, 1)[1].split(END, 1)[0]
    expected = readme_registration(registry, layout, len(manifest["sources"]))
    require(BEGIN + section + END == expected, "README registration differs")
    return registry


def derive_current_validator(root):
    prior = read(root, PRIOR_VALIDATOR)
    baseline = json.loads(read(root, PRIOR_COMPOSITION))
    old_catalog, catalog = read(root, PRIOR_CATALOG), read(root, CURRENT_CATALOG)
    require(identity(prior) == baseline["source"], "prior native validator identity differs")
    require(identity(old_catalog) == {key: baseline["catalog"][key] for key in ("bytes", "sha256")}, "prior validator catalog differs")
    require(json.loads(old_catalog)["tools"] == json.loads(catalog)["tools"],
            "catalog tool schema changed; digest-only validator adaptation is insufficient")
    before = b"o" + identity(old_catalog)["sha256"].encode() + b'{\n  "ho'
    after = b"o" + identity(catalog)["sha256"].encode() + b'{\n  "ho'
    require(len(before) == len(after) == 72, "catalog envelope extent differs")
    current = prior.decode()
    changes = []
    for index, old_change in enumerate(baseline["catalog_constant_changes"]):
        old_value = int.from_bytes(before[index * 8:(index + 1) * 8], "little")
        new_value = int.from_bytes(after[index * 8:(index + 1) * 8], "little")
        require(old_change["address"] == 24864 + index * 8 and old_change["after"] == old_value,
                "prior validator catalog constant differs")
        old_line = old_change["new_line"]
        new_line = old_line.replace(str(old_value), str(new_value))
        require(current.count(old_line) == 1 and new_line != old_line,
                "native catalog constant anchor differs")
        current = current.replace(old_line, new_line, 1)
        changes.append({"address": old_change["address"], "before": old_value, "after": new_value,
                        "old_line": old_line, "new_line": new_line, "function": "f57"})
    require(len(changes) == 9, "native catalog constant domain differs")
    inverse = current
    for change in reversed(changes):
        require(inverse.count(change["new_line"]) == 1, "native validator inverse anchor differs")
        inverse = inverse.replace(change["new_line"], change["old_line"], 1)
    require(inverse.encode() == prior, "complete prior native validator inverse differs")
    raw = current.encode()
    proof = {"schema": "hepta.runtime.native-current-catalog-digest.v2",
             "source": identity(raw), "baseline": {"path": PRIOR_VALIDATOR, **identity(prior)},
             "baseline_composition": {"path": PRIOR_COMPOSITION, **identity(read(root, PRIOR_COMPOSITION))},
             "prior_catalog": {"path": PRIOR_CATALOG, **identity(old_catalog)},
             "catalog": {"path": CURRENT_CATALOG, **identity(catalog)},
             "catalog_constant_changes": changes, "changed_functions": ["f57"],
             "whole_prior_program_inverse_exact": True, "tool_schemas_unchanged": True,
             "native_executed": False, **dict.fromkeys(FALSE_FLAGS, False)}
    return raw, proof


def verify_current_validator(root):
    raw, proof = derive_current_validator(root)
    require(read(root, CURRENT_VALIDATOR) == raw, "current native catalog validator differs")
    require(read(root, CURRENT_COMPOSITION) == encoded(proof), "current native catalog proof differs")
    members, _, _ = build_tables(root)
    selected = {name: "native/" + source + ".hepta" for name, source, _ in members}
    require(selected["validation"] == OBSERVATION_VALIDATOR, "builder selected a stale catalog validator")
    module = types.ModuleType("selected_observation_configuration_source")
    module.__file__ = str(Path(root) / OBSERVATION_VALIDATOR_AUTHOR)
    exec(compile(read(root, OBSERVATION_VALIDATOR_AUTHOR), module.__file__, "exec", dont_inherit=True), module.__dict__)
    observed, observed_proof = module.verify_selected(root)
    return {"source": OBSERVATION_VALIDATOR, "identity": identity(observed),
            "composition": OBSERVATION_COMPOSITION, "composition_identity": identity(encoded(observed_proof)),
            "retained_current_catalog_source": CURRENT_VALIDATOR,
            "retained_current_catalog_identity": identity(raw),
            "catalog_and_operator_composition_commute": True,
            "whole_prior_program_inverse_exact": True, "tool_schemas_unchanged": True,
            "native_executed": False, **dict.fromkeys(FALSE_FLAGS, False)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    try:
        registry = verify_registry_documents(args.source)
        validator = verify_current_validator(args.source)
        print(json.dumps({"status": "SOURCE_REGISTRATION_CONSISTENT",
                          "source_registered_route_count": registry["source_registered_route_count"],
                          "source_unregistered_route_count": registry["source_unregistered_route_count"],
                          "registry_identity": identity(encoded(registry)),
                          "current_catalog_validator": validator,
                          **dict.fromkeys(FALSE_FLAGS, False)}, sort_keys=True))
    except (ValueError, OSError, KeyError, TypeError, StopIteration) as error:
        print(json.dumps({"status": "SOURCE_REGISTRATION_MISMATCH", "error": str(error)}, sort_keys=True))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
