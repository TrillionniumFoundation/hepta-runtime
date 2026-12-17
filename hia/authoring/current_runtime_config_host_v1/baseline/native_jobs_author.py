#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author a reversible native_jobs extension over the admitted REA schema.

This file only produces HIA source and provenance. It is not a runtime parser,
validator, serializer, interpreter, or compiler qualification substitute.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ENCODE = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def captured_module(name, path, raw):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), result.__dict__)
    return result


def constant_table(functions, entry, put):
    """Read only the closed, literal initializer graph, without executing HIA."""
    memory = bytearray(32768)
    calls = []

    def invoke(name, arguments):
        if name == put:
            buffer, at, value = arguments
            if buffer != -1 or not 0 <= at <= len(memory) - 8:
                raise ValueError("schema literal write outside admitted table")
            memory[at:at + 8] = struct.pack("<Q", value)
            return at + 8
        function = functions[name]
        if len(function["blocks"]) != 1 or name in calls:
            raise ValueError("schema initializer is not an acyclic literal graph")
        calls.append(name)
        block = function["blocks"][0]
        values = {p["name"]: v for p, v in zip(block["params"], arguments, strict=True)}
        for operation in block["ops"]:
            args = [values[name] for name in operation["args"]]
            kind = operation["op"]
            value = None
            if kind == "const":
                value = operation["attrs"]["value"]
            elif kind == "int.cast":
                value = args[0]
            elif kind == "call":
                value = invoke(operation["attrs"]["function"], args)
            elif kind == "buffer.fill_range":
                buffer, at, size, byte = args
                if buffer != -1 or not 0 <= at <= at + size <= len(memory):
                    raise ValueError("schema literal fill outside admitted table")
                memory[at:at + size] = bytes([byte]) * size
            elif kind == "buffer.store":
                buffer, at, byte = args
                if buffer != -1 or not 0 <= at < len(memory):
                    raise ValueError("schema literal byte outside admitted table")
                memory[at] = byte
            else:
                raise ValueError("schema initializer contains nonliteral operation: " + kind)
            for output in operation["out"]:
                values[output["name"]] = value
        term = block["term"]
        if term["op"] != "ret":
            raise ValueError("schema initializer has nonliteral terminator")
        return values[term["values"][0]] if term["values"] else None

    invoke(entry, [-1])
    return memory, calls


def schema_delta(memory, validation):
    words = lambda at, count: list(struct.unpack_from("<" + str(count) + "Q", memory, at))
    host = words(8256, 8)
    if host != [9456, 19, 0 if validation else 40, 0, 0, 0, 0, 0]:
        raise ValueError("original HostConfig table changed")
    if any(memory[18000:22000]):
        raise ValueError("native_jobs schema extension area is occupied")
    statements = ["def schema_init(w:mutbuf) -> u64:", "    retained_schema_init(w)",
                  "    copy_range(w,w,18000,9456,760)"]
    writes = []

    def word(at, value):
        statements.append(f"    put(w,{at},{value})")
        writes.append([at, struct.pack("<Q", value).hex()])

    string_cursor = 20000

    def string(raw):
        nonlocal string_cursor
        at = string_cursor
        for offset in range(0, len(raw), 8):
            part = raw[offset:offset + 8].ljust(8, b"\0")
            word(at + offset, int.from_bytes(part, "little"))
        string_cursor += (len(raw) + 7) // 8 * 8
        return at, len(raw)

    word(8256, 18000)
    word(8264, 20)
    # Existing nineteen physical field indices remain unchanged. Required masks,
    # optional omission and nested deny_unknown_fields match original Rust.
    fields = [(18760, "native_jobs", 1109, 0, 2)]
    fields += [(19000 + 40 * n, key, 110, 0, 1)
               for n, key in enumerate(("entry", "submit", "observation", "cancel", "launcher"))]
    fields += [(19200 + 40 * n, key, 1, 0, 1)
               for n, key in enumerate(("executable", "sha256"))]
    for at, text, typ, default, flags in fields:
        pointer, length = (0, 0) if validation else string(text.encode())
        for index, value in enumerate((pointer, length, typ, default, 0 if validation else flags)):
            word(at + index * 8, value)
    for at, values in ((18816, (19000, 5, 31, 1)), (18880, (19200, 2, 3, 1))):
        for index, value in enumerate(values):
            word(at + index * 8, 0 if validation and index >= 2 else value)
        for index in range(4, 8):
            word(at + index * 8, 0)
    if validation:
        roles = ("hia-job-entry", "hia-job-submit", "hia-job-observation", "hia-job-cancel", "hia-job-launch")
        for index, role in enumerate(roles):
            pointer, length = string(role.encode())
            word(20480 + 16 * index, pointer)
            word(20488 + 16 * index, length)
        literals = (
            b"native job transport requires Linux on host `",
            b"native job profile for host `",
            b"`: invalid native job role ",
            b": expected a normalized absolute installed role path and lowercase SHA256",
        )
        for index, raw in enumerate(literals):
            pointer, length = string(raw)
            word(20560 + 16 * index, pointer)
            word(20568 + 16 * index, length)
    if string_cursor > 20480:
        raise ValueError("native_jobs literal storage overlaps descriptor table")
    statements.append("    return 0")
    return "\n".join(statements) + "\n", writes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    paths = {
        "support": runtime / "authoring/public_publication_v1/source_support.py",
        "original": runtime / "src/mcp/runtime/config.rs",
        "validation_composition": runtime / "native/config_validation_composition.json",
        "json": runtime / "native/config_json_span_rea.hepta",
        "identity": runtime / "native/config_identity_rea.hepta",
        "validation": runtime / "native/config_validation_span_rea.hepta",
        "serialization_pseudo": HERE / "serialization.pseudo",
        "parsing_pseudo": HERE / "parsing.pseudo",
        "validation_pseudo": HERE / "validation.pseudo",
        "author": Path(__file__).resolve(),
        "inputs": HERE / "INPUTS.json",
    }
    captures = {key: path.read_bytes() for key, path in paths.items()}
    inputs = json.loads(captures["inputs"])
    for name, pin in inputs["inputs"].items():
        if identity(captures[name]) != pin:
            raise ValueError("native_jobs original input changed: " + name)
    support = captured_module("native_jobs_author_support", paths["support"], captures["support"])
    api = support.tools(args.hepta)
    assemble, render = api[3:]
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    members = {}
    for kind, init, put, schema_types, serializer, arena_get, get in (
        ("json", "f19", "f38", ("f24",), "f12", "f6", "f37"),
        ("identity", "f32", "f39", ("f18", "f37"), "f26", "f24", "f38"),
        ("validation", "f71", "f77", ("f74",), None, None, "f76"),
    ):
        raw = captures[kind]
        before = assemble(raw).as_dict()
        old = {f["name"]: f for f in before["functions"]}
        memory, initializer_graph = constant_table(old, init, put)
        pseudo, writes = schema_delta(memory, kind == "validation")
        seed = copy.deepcopy(before)
        aliases = dict(schema_init=init, put=put, get=get)
        changed = {init, *schema_types}
        retained = {}

        def retain(name, alias):
            function = copy.deepcopy(old[name])
            function["name"] = "f" + str(len(seed["functions"]))
            seed["functions"].append(function)
            aliases[alias] = function["name"]
            retained[function["name"]] = name

        retain(init, "retained_schema_init")
        for index, function in enumerate(schema_types):
            alias = "schema_type_" + str(index)
            aliases[alias] = function
            retain(function, "retained_" + alias)
            pseudo += (f"\ndef {alias}(typ:u64) -> u64:\n"
                       "    if typ==109:\n        return 18816\n"
                       "    if typ==110:\n        return 18880\n"
                       f"    return retained_{alias}(typ)\n")
        if serializer:
            aliases["arena_get"] = arena_get
            pseudo += "\n" + captures["serialization_pseudo"].decode()
            changed.add(serializer)
            if kind == "json":
                pseudo += "\n" + captures["parsing_pseudo"].decode()
                changed.add("f40")
        else:
            aliases.update(json.loads(captures["validation_composition"])["function_names"])
            retain("f6", "retained_validate_host_header")
            retain("f40", "retained_render_error")
            changed.update(("f6", "f40"))
            pseudo += "\n" + captures["validation_pseudo"].decode()
        generated, names, proof = support.compile_delta(
            api, render(seed).encode(), aliases, pseudo, {}, before["module"])
        after = assemble(generated).as_dict()
        now = {f["name"]: f for f in after["functions"]}
        edits = []
        sequence_edits = []
        if serializer:
            for block_name, output_name, old_args, new_args, target in (
                ("b5", "v72", ["v31", "v71"], ["v31", "v35"], "serialized_first"),
                ("b27", "v399", ["v371", "v398"], ["v371", "v379", "v382"], "serialized_next"),
                ("b40", "v614", ["v598", "v613"], ["v598", "v606", "v609"], "serialized_next"),
            ):
                block = next(b for b in now[serializer]["blocks"] if b["id"] == block_name)
                matches = [(index, op) for index, op in enumerate(block["ops"])
                           if op["out"] == [dict(name=output_name, type="u64")]]
                if len(matches) != 1:
                    raise ValueError("serializer traversal anchor count differs")
                index, operation = matches[0]
                expected = dict(args=old_args, attrs=dict(function=arena_get), op="call",
                                out=[dict(name=output_name, type="u64")])
                if operation != expected:
                    raise ValueError("serializer traversal original operation changed")
                replacement = dict(args=new_args, attrs=dict(function=names[target]), op="call",
                                   out=copy.deepcopy(operation["out"]))
                edits.append(dict(function=serializer, block=block_name, index=index,
                                  before=copy.deepcopy(operation), after=replacement))
                block["ops"][index] = replacement
            restored_serializer = copy.deepcopy(now[serializer])
            for edit in edits:
                block = next(b for b in restored_serializer["blocks"] if b["id"] == edit["block"])
                if block["ops"][edit["index"]] != edit["after"]:
                    raise ValueError("serializer traversal replacement differs")
                block["ops"][edit["index"]] = edit["before"]
            if restored_serializer != old[serializer]:
                raise ValueError("serializer has an unrelated change")
            proof["retained_exact_functions"].pop(serializer)
        if kind == "json":
            # The original parser already admits serde struct sequences. Its
            # count remains in Rust declaration order; only the selected physical
            # field changes, before presence masks and the original type lookup.
            block = next(b for b in now["f40"]["blocks"] if b["id"] == "b71")
            original_block = copy.deepcopy(block)
            expected_term = dict(op="jump", target="b73", args=[
                "v1409", "v1410", "v1411", "v1420", "v1422", "v1423",
                "v1424", "v1425", "v1429", "v1432", "v1433"])
            if block["term"] != expected_term:
                raise ValueError("struct sequence original traversal changed")
            names_in_parser = {p["name"] for b in now["f40"]["blocks"] for p in b["params"]}
            names_in_parser.update(p["name"] for b in now["f40"]["blocks"] for op in b["ops"] for p in op["out"])
            if "v2201" in names_in_parser:
                raise ValueError("struct sequence extension SSA name occupied")
            block["ops"].append(dict(op="call", args=["v1424", "v1429"],
                attrs=dict(function=names["parsed_sequence_field"]),
                out=[dict(name="v2201", type="u64")]))
            block["term"]["args"][8] = "v2201"
            sequence_edits.append(dict(function="f40", block="b71",
                                       before=original_block, after=copy.deepcopy(block)))
            restored_parser = copy.deepcopy(now["f40"])
            restored_parser["blocks"] = [original_block if b["id"] == "b71" else b
                                           for b in restored_parser["blocks"]]
            if restored_parser != old["f40"]:
                raise ValueError("struct sequence parser has an unrelated change")
            proof["retained_exact_functions"].pop("f40")
        generated, stats = support.checked_program(api, after)
        for name, function in old.items():
            if name not in changed and now[name] != function:
                raise ValueError("unrelated original function changed: " + name)
        for destination, source in retained.items():
            restored = copy.deepcopy(now[destination])
            restored["name"] = source
            if restored != old[source]:
                raise ValueError("retained original function differs: " + source)
        inverse = copy.deepcopy(after)
        inverse["functions"] = [old[f["name"]] if f["name"] in changed else f
                                for f in after["functions"] if f["name"] in old]
        if render(inverse).encode() != raw:
            raise ValueError("whole original program inverse differs")
        proof.update(schema="hepta.runtime.native-jobs-config.author.v1", kind=kind,
            source=identity(generated), **stats, aliases=names,
            input_pins={name: identity(value) for name, value in captures.items()},
            baseline=identity(raw), changed_functions=sorted(changed),
            retained_function_destinations=retained, serializer_traversal_edits=edits,
            struct_sequence_traversal_edits=sequence_edits,
            original_initializer_graph=initializer_graph,
            original_schema_table_sha256=identity(memory)["sha256"],
            new_schema_literal_writes=writes,
            existing_host_field_indices_unchanged=True, native_jobs_physical_field=20,
            native_jobs_serialized_first=bool(serializer),
            native_jobs_none_omitted=bool(serializer),
            native_jobs_sequence_first=kind == "json",
            whole_original_program_inverse_exact=True,
            captured_modules_executed_from_captured_bytes=True,
            runtime_python_required=False, runtime_rust_required=False,
            native_qualified=False, public_activated=False)
        filename = "config_" + ("json_span" if kind == "json" else "validation_span" if kind == "validation" else "identity") + "_native_jobs"
        (output / (filename + ".hepta")).write_bytes(generated)
        (output / (filename + "_composition.json")).write_bytes(ENCODE(proof))
        (output / (kind + "_delta.pseudo")).write_text(pseudo)
        members[kind] = dict(source=identity(generated), **stats)
    if any(path.read_bytes() != captures[name] for name, path in paths.items()):
        raise ValueError("authoring input changed during source production")
    report = dict(schema="hepta.runtime.native-jobs-config.source-bundle.v1",
                  members=members, captured_inputs_rechecked=True,
                  native_qualified=False, public_activated=False)
    (output / "SOURCE.json").write_bytes(ENCODE(report))
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
