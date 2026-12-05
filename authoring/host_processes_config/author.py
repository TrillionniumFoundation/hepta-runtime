#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author exact host policy over the existing installed configuration snapshot."""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LITERALS = {
    "unknown_prefix": b"unknown host `",
    "unknown_suffix": b"`; call host_list for configured names",
    "isolated_prefix": b"host `",
    "isolated_suffix": b"` is isolated; operator authority must be configured by its administrator",
    "disabled": b"operator process inspection is disabled",
}


def captured_module(name, path, captured):
    raw = path.read_bytes()
    captured[path] = raw
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), result.__dict__)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    captured = {}
    support = captured_module("host_processes_config_support",
        runtime / "authoring/public_publication_v1/source_support.py", captured)
    schema = captured_module("host_processes_config_schema",
        runtime / "scripts/config_schema.py", captured)
    fields = schema.SCHEMAS[101][2]
    assert [(index, fields[index][:2]) for index in (2, 3, 4, 6)] == [
        (2, ("execution_mode", 11)), (3, ("ssh_target", 1)),
        (4, ("platform", 10)), (6, ("allow_execute", 2))]
    assert schema.ENUMS[10] == ["linux", "macos"]
    assert schema.ENUMS[11] == ["isolated", "operator"]
    assert schema.SCHEMAS[100][2][2][:2] == ("hosts", 300)
    inputs = {}
    for key, relative in {
        "identity": "native/config_identity_rea.hepta",
        "identity_composition": "native/config_identity_rea_composition.json",
        "installed_owner": "native/config_rea_profiles_owner_span.hepta",
        "installed_owner_composition": "native/config_rea_profiles_owner_composition.json",
        "config_json": "native/config_json_span_rea.hepta",
        "original_operator": "src/mcp/runtime/operator.rs",
        "original_config": "src/mcp/runtime/config.rs",
    }.items():
        path = runtime / relative
        raw = path.read_bytes()
        captured[path] = raw
        inputs[key] = raw
    assert json.loads(inputs["identity_composition"])["source"] == support.identity(inputs["identity"])
    owner = json.loads(inputs["installed_owner_composition"])
    assert owner["source"] == support.identity(inputs["installed_owner"])
    assert owner["operation"] == 16 and owner["immutable_private_snapshot"]
    assert b'"unknown host `{name}`; call host_list for configured names"' in inputs["original_config"]
    assert b'"host `{name}` is isolated; operator authority must be configured by its administrator"' in inputs["original_operator"]
    assert b'if !host.allow_execute {' in inputs["original_operator"]
    assert b'"operator process inspection is disabled"' in inputs["original_operator"]
    api = support.tools(args.hepta)
    assemble, render = api[3:]
    original = assemble(inputs["identity"]).as_dict()
    seed = copy.deepcopy(original)
    seed["schema"] = "hepta.hia.program.v9"
    view_path = HERE / "view.pseudo"
    captured[view_path] = view_path.read_bytes()
    with_helpers, helper_names, _ = support.compile_delta(api,
        render(seed).encode(), {}, captured[view_path].decode(), {}, seed["module"])
    transformed = assemble(with_helpers).as_dict()
    # The existing arena validator receives a logical readbuf subview. Replace
    # only readbuf byte/length primitives, never admission decisions or writes.
    changes = []
    for function in transformed["functions"][:len(original["functions"])]:
        for block in function["blocks"]:
            types = {p["name"]: p["type"] for p in block["params"]}
            for index, operation in enumerate(block["ops"]):
                if (operation["op"] in ("buffer.len", "buffer.load")
                        and types[operation["args"][0]] == "readbuf"):
                    helper = "view_length" if operation["op"] == "buffer.len" else "view_byte"
                    changes.append(dict(function=function["name"], block=block["id"],
                        index=index, before=copy.deepcopy(operation)))
                    operation.update(op="call", attrs={"function": helper_names[helper]})
                for value in operation["out"]:
                    types[value["name"]] = value["type"]
    inverse = copy.deepcopy(transformed)
    inverse["functions"] = inverse["functions"][:len(original["functions"])]
    by_name = {f["name"]: f for f in inverse["functions"]}
    for change in changes:
        block = next(b for b in by_name[change["function"]]["blocks"] if b["id"] == change["block"])
        block["ops"][change["index"]] = change["before"]
    inverse["schema"] = original["schema"]
    assert inverse == original
    pseudo_path = HERE / "config.pseudo"
    captured[pseudo_path] = pseudo_path.read_bytes()
    pseudo = captured[pseudo_path].decode()
    helper_path = HERE.parent / "host_processes_native/list.pseudo"
    captured[helper_path] = helper_path.read_bytes()
    helper_source = captured[helper_path].decode()
    for node in ast.parse(helper_source).body:
        if isinstance(node, ast.FunctionDef) and node.name in ("valid_utf8", "decode"):
            function = ast.get_source_segment(helper_source, node)
            function = function.replace("w:mutbuf", "w:readbuf")
            pseudo += "\n\n" + function + "\n"
    for name, raw in LITERALS.items():
        pseudo += f"\ndef literal_{name}(o:mutbuf,at:u64) -> u64:\n"
        pseudo += "".join(f"    store(o,at+{index},{value})\n" for index, value in enumerate(raw))
        pseudo += f"    return at+{len(raw)}\n"
    constants = dict(REQUEST=support.WORD("HPCFQ001"), RESPONSE=support.WORD("HRCFGM01"),
        IDENTITY=support.WORD("HRCFGI01"), CONFIG=support.WORD("HPCFI001"),
        GROW=support.WORD("HGRWS002"), INVALID=0xffffffff, CAPACITY=0xfffffffe,
        NEED_GROW=0xffffffd0, MAX_OUTPUT=4294901760, BAD_UTF8=(1 << 64) - 1,
        **{name.upper() + "_SIZE": len(raw) for name, raw in LITERALS.items()})
    roots = dict(admit_snapshot="f6", schema_init="f32", put="f39",
                 read64=helper_names["view_raw64"])
    raw, names, proof = support.compile_new(api, render(transformed).encode(), roots,
        pseudo, constants, "runtime_host_processes_config")
    captured[Path(__file__)] = Path(__file__).read_bytes()
    if any(path.read_bytes() != value for path, value in captured.items()):
        raise ValueError("configuration author input changed during generation")
    proof.update(schema="hepta.runtime.host-processes-config.author.v1",
        names=names, whole_original_arena_validator_inverse_exact=True,
        logical_readbuf_view_changes=changes, input_pins={key: support.identity(value)
            for key, value in inputs.items()},
        author=support.identity(captured[Path(__file__)]),
        pseudo=support.identity(captured[pseudo_path]),
        generated_pseudo=support.identity(pseudo.encode()),
        view=support.identity(captured[view_path]),
        source_support=support.identity(captured[runtime / "authoring/public_publication_v1/source_support.py"]),
        native_schema=support.identity(captured[runtime / "scripts/config_schema.py"]),
        utf8_source=support.identity(captured[helper_path]),
        config_operation=16, configured_name_only=True, operator_required=True,
        allow_execute_required=True, installed_owner_modified=False,
        public_registered=False, runtime_python_required=False, runtime_rust_required=False,
        source_author_only=True, native_executed=False,
        native_jobs_schema_supported=False,
        native_jobs_integration_blocker="Existing installed native schema does not represent native_jobs; the public binding must not admit a native_jobs configuration by dropping that field.")
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output / "host_processes_config.hepta").write_bytes(raw)
    (output / "host_processes_config_composition.json").write_bytes(support.ENCODE(proof))
    print(json.dumps({"source": proof["source"], **{k: proof[k]
        for k in ("functions", "blocks", "operations")}, "view_changes": len(changes)}))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
