"""Rebind the complete fixed public graph without changing its packing algorithm.

This authoring operation changes only the reviewed constants in f0, f8 and f10.
The whole predecessor sources, inverse relation and all other function bodies
remain mandatory inputs. Native compilation and full output admission are
separate operations; this function does not award runtime qualification.
"""
from __future__ import annotations
import copy
import hashlib
import json
import re
import struct

OLD_GRAPH_SHA = "696ade3be6e40dd004d6d1f283a34b882c74d16b38ef1749916659acbf81c165"
OLD_PACKERS = ("1f39913d225214b11e6c2802dd7e395bc6b4aebb19acbf4a0661641752f013c6",
               "f39b3e02ee8493600b94a63a1bffed7275e742325044db5c5a77341e40435e33")
LIMIT = 8388608
HEADER = 936
sha = lambda raw: hashlib.sha256(raw).hexdigest()
canonical = lambda value: json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def geometry(sizes, prefix_bytes):
    ranges = []
    start = 0
    while start < len(sizes):
        prefix = prefix_bytes if not ranges else 0
        capacity = min(LIMIT - HEADER, LIMIT - prefix)
        end, size = start, 0
        while end < len(sizes) and size + sizes[end] <= capacity:
            size += sizes[end]
            end += 1
        if end == start:
            raise ValueError("an image cannot fit the original bounded call")
        ranges.append([start, end])
        start = end
    if len(ranges) != 3:
        raise ValueError("the original three image segments must suffice")
    return ranges


def patch_values(graph, sizes):
    positions, at = {}, graph["prefix_bytes"]
    for role, size in zip(graph["image_order"], sizes, strict=True):
        positions[role] = at
        at += size
    values = {}
    for row in graph["patches"]:
        offset = row["offset"]
        if offset in values:
            raise ValueError("duplicate fixed image slot")
        role = row["module"]
        if row["kind"] == "address":
            value = 0x400000 + positions[role]
        elif row["kind"] == "bytes":
            value = sizes[graph["image_order"].index(role)]
        else:
            raise ValueError("unknown fixed image slot kind")
        if not 0 <= value < 1 << 32:
            raise ValueError("fixed image slot exceeds its original encoding")
        values[offset] = value
    return values


def derive(old_graph_raw, old_sources, current_modules):
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    if sha(old_graph_raw) != OLD_GRAPH_SHA:
        raise ValueError("complete original public graph changed")
    old = json.loads(old_graph_raw)
    if (set(current_modules) != set(old["modules"])
            or len(old["image_order"]) != 114
            or len(old["roles"]) != 131):
        raise ValueError("complete selected image or alias domain changed")
    old_sizes = [old["modules"][k]["image_bytes"] for k in old["image_order"]]
    sizes = [current_modules[k]["image_bytes"] for k in old["image_order"]]
    if any(type(x) is not int or not 0 < x <= 1048576 for x in sizes):
        raise ValueError("a selected native image exceeds original capacity")
    current = copy.deepcopy(old)
    current["modules"] = copy.deepcopy(current_modules)
    old_slots, slots = patch_values(old, old_sizes), patch_values(old, sizes)
    complete = old["prefix_bytes"] + sum(sizes)
    current["executable_bytes"] = complete
    results, proofs = {}, []
    for part, descriptor in enumerate(old["packers"]):
        raw = old_sources[part]
        if sha(raw) != OLD_PACKERS[part]:
            raise ValueError("complete predecessor HIA packer changed")
        program = assemble_program(raw).as_dict()
        if render_assembly(program).encode() != raw:
            raise ValueError("predecessor packer is not its complete canonical source")
        changed = copy.deepcopy(program)
        fs = {f["name"]: f for f in changed["functions"]}
        original_fs = {f["name"]: f for f in program["functions"]}
        contract = copy.deepcopy(descriptor["contract"])
        if (contract["input_header_bytes"] != HEADER
                or contract["original_call_byte_limit"] != LIMIT
                or contract["complete_image_sizes"] != old_sizes
                or contract["input_magic"] != "HRISEG03"):
            raise ValueError("original complete packing contract changed")
        fragment = contract["fragment"]
        start, end = fragment["start"], fragment["end"]
        ranges = [[0, 0]] if part == 0 else geometry(sizes, end - start)
        body_sizes = [sum(sizes[a:z]) for a, z in ranges]
        inputs = [HEADER + x for x in body_sizes]
        outputs = [(end - start if i == 0 else 0) + x for i, x in enumerate(body_sizes)]
        if any(x > LIMIT for x in inputs + outputs):
            raise ValueError("original per-call byte limit exceeded")
        literal_map = {}
        if part == 0:
            literal_map[contract["complete_elf_bytes"]] = complete
        else:
            for old_value, new_value in zip(contract["input_bytes"], inputs, strict=True):
                literal_map[old_value] = new_value
            for old_value, new_value in zip(contract["output_bytes"], outputs, strict=True):
                if old_value in literal_map and literal_map[old_value] != new_value:
                    raise ValueError("ambiguous stage length constant")
                literal_map[old_value] = new_value
            literal_map[contract["input_bytes"][0] - HEADER] = body_sizes[0]
        seen = set()
        sites = []
        for block in fs["f0"]["blocks"]:
            for index, op in enumerate(block["ops"]):
                if op["op"] == "const" and op["attrs"]["value"] in literal_map:
                    before = op["attrs"]["value"]
                    op["attrs"]["value"] = literal_map[before]
                    seen.add(before)
                    sites.append(dict(function="f0", block=block["id"], operation=index,
                                      before=before, after=literal_map[before]))
        if seen != set(literal_map):
            raise ValueError("complete stage length sites differ from the predecessor")
        table = [(block["id"], i, op) for block in fs["f8"]["blocks"]
                 for i, op in enumerate(block["ops"]) if op["op"] == "const"]
        if len(table) != 116 or [x[2]["attrs"]["value"] for x in table[1:115]] != old_sizes or table[-1][2]["attrs"]["value"] != 0:
            raise ValueError("complete original 114-size initializer differs")
        for item, value in zip(table[1:115], sizes, strict=True):
            block, index, op = item
            before = op["attrs"]["value"]
            op["attrs"]["value"] = value
            if before != value:
                sites.append(dict(function="f8", block=block, operation=index,
                                  before=before, after=value))
        local_old = {at - start: value for at, value in old_slots.items()
                     if start <= at and at + 8 <= end}
        local_new = {at - start: value for at, value in slots.items()
                     if start <= at and at + 8 <= end}
        f10 = fs["f10"]
        if len(f10["blocks"]) != 1:
            raise ValueError("fixed patch writer gained control flow")
        ops = f10["blocks"][0]["ops"]
        constants = {o["out"][0]["name"]: (i, o) for i, o in enumerate(ops)
                     if o["op"] == "const"}
        packed_helper = changed["functions"][-1]["name"]
        written = set()
        for op in ops:
            if op["op"] != "call":
                continue
            target = op["attrs"]["function"]
            if target == packed_helper:
                if len(op["args"]) != 5:
                    raise ValueError("packed patch helper arity changed")
                bindings = []
                for arg in op["args"][1:]:
                    index, literal = constants[arg]
                    value = literal["attrs"]["value"]
                    offset, before = value & 0xffffffff, value >> 32
                    bindings.append((index, literal, offset, before, True))
            elif target == "f6":
                if len(op["args"]) != 4 or constants[op["args"][3]][1]["attrs"]["value"] != 8:
                    raise ValueError("direct fixed patch width changed")
                offset = constants[op["args"][1]][1]["attrs"]["value"]
                index, literal = constants[op["args"][2]]
                bindings = [(index, literal, offset, literal["attrs"]["value"], False)]
            else:
                raise ValueError("fixed patch writer gained another callee")
            for index, literal, offset, before, packed in bindings:
                if offset in written or local_old.get(offset) != before:
                    raise ValueError("original image slot value or multiplicity differs")
                written.add(offset)
                new_value = local_new[offset]
                previous_literal = literal["attrs"]["value"]
                value = (new_value << 32) | offset if packed else new_value
                literal["attrs"]["value"] = value
                if value != previous_literal:
                    sites.append(dict(function="f10", block="b0", operation=index,
                                      before=previous_literal, after=value, local_slot=offset))
        if written != set(local_old) or set(local_old) != set(local_new):
            raise ValueError("a complete fixed image slot was omitted")
        untouched = {name: sha(canonical(f)) for name, f in original_fs.items()
                     if name not in ("f0", "f8", "f10")}
        for name in untouched:
            if fs[name] != original_fs[name]:
                raise ValueError("an unchanged decoder or byte helper changed")
        restored = copy.deepcopy(changed)
        restored_fs = {f["name"]: f for f in restored["functions"]}
        for site in reversed(sites):
            block = next(b for b in restored_fs[site["function"]]["blocks"]
                         if b["id"] == site["block"])
            op = block["ops"][site["operation"]]
            if op["attrs"]["value"] != site["after"]:
                raise ValueError("inverse source site differs")
            op["attrs"]["value"] = site["before"]
        if render_assembly(restored).encode() != raw:
            raise ValueError("complete predecessor source inverse failed")
        output = render_assembly(changed).encode()
        function_edits = []
        replay = raw
        for name in ("f0", "f8", "f10"):
            def function_bytes(rendered):
                markers = list(re.finditer(rb"(?m)^fn\s+(\w+)\b", rendered))
                found = [(i, marker) for i, marker in enumerate(markers)
                         if marker.group(1) == name.encode()]
                if len(found) != 1:
                    raise ValueError("canonical function boundary changed")
                index, marker = found[0]
                end = markers[index + 1].start() if index + 1 < len(markers) else len(rendered)
                return rendered[marker.start():end]
            before_function = function_bytes(raw)
            after_function = function_bytes(output)
            if replay.count(before_function) != 1:
                raise ValueError("complete old function source boundary is not unique")
            replay = replay.replace(before_function, after_function, 1)
            function_edits.append(dict(function=name, before_hex=before_function.hex(),
                                       after_hex=after_function.hex()))
        if replay != output:
            raise ValueError("whole byte-level forward replay failed")
        for edit in reversed(function_edits):
            before_function, after_function = bytes.fromhex(edit["before_hex"]), bytes.fromhex(edit["after_hex"])
            if replay.count(after_function) != 1:
                raise ValueError("complete new function boundary is not unique")
            replay = replay.replace(after_function, before_function, 1)
        if replay != raw:
            raise ValueError("whole byte-level inverse replay failed")
        contract.update(complete_elf_bytes=complete, complete_image_sizes=sizes,
                        ranges=ranges, input_bytes=inputs, output_bytes=outputs)
        current["packers"][part]["source_sha256"] = sha(output)
        current["packers"][part]["contract"] = contract
        results[descriptor["source"]] = output
        proofs.append(dict(part=part, source=descriptor["source"], before_sha256=sha(raw),
                           before_bytes=len(raw), source_sha256=sha(output), source_bytes=len(output),
                           unchanged_functions=untouched, literal_sites=sites,
                           function_edits=function_edits, original_call_byte_limit=LIMIT,
                           original_workspace_bytes=descriptor["workspace_bytes"],
                           complete_source_forward_and_inverse=True))
    return current, results, proofs
