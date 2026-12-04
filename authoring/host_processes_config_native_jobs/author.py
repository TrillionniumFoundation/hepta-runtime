#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Pair the unchanged process policy with the complete native_jobs arena schema."""
from __future__ import annotations

import argparse
import ast
import copy
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
PAIRED = {
    "identity": "2adee3054add7ca0d7e7585baaa34c10d745ee2606603c55a9f002546ed0bf03",
    "config_json": "30661d827ecda91661192121df0e67dfe1ecd5126526fa0b413d3b0ec821b410",
}


def captured_module(name, path, captures):
    raw = path.read_bytes()
    captures[path] = raw
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "native-jobs", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    paired = args.native_jobs.resolve(strict=True)
    captures = {}
    support = captured_module("paired_process_config_source_support",
        runtime / "authoring/public_publication_v1/source_support.py", captures)
    schema = captured_module("paired_process_config_original_schema",
        runtime / "scripts/config_schema.py", captures)
    fields = schema.SCHEMAS[101][2]
    assert len(fields) == 19
    assert [(index, fields[index][:2]) for index in (2, 3, 4, 6)] == [
        (2, ("execution_mode", 11)), (3, ("ssh_target", 1)),
        (4, ("platform", 10)), (6, ("allow_execute", 2))]
    assert schema.ENUMS[10] == ["linux", "macos"]
    assert schema.ENUMS[11] == ["isolated", "operator"]
    assert schema.SCHEMAS[100][2][2][:2] == ("hosts", 300)
    paths = {
        "identity": paired / "config_identity_native_jobs.hepta",
        "identity_composition": paired / "config_identity_native_jobs_composition.json",
        "config_json": paired / "config_json_span_native_jobs.hepta",
        "config_json_composition": paired / "config_json_span_native_jobs_composition.json",
        "installed_owner": runtime / "native/config_rea_profiles_owner_span.hepta",
        "installed_owner_composition": runtime / "native/config_rea_profiles_owner_composition.json",
        "original_operator": runtime / "src/mcp/runtime/operator.rs",
        "original_config": runtime / "src/mcp/runtime/config.rs",
        "legacy_identity": runtime / "native/config_identity_rea.hepta",
        "legacy_config_json": runtime / "native/config_json_span_rea.hepta",
        "policy_author": HERE.parent / "host_processes_config/author.py",
        "policy_pseudo": HERE.parent / "host_processes_config/config.pseudo",
        "view_pseudo": HERE.parent / "host_processes_config/view.pseudo",
        "utf8_source": HERE.parent / "host_processes_native/list.pseudo",
        "author": Path(__file__).resolve(),
    }
    inputs = {name: path.read_bytes() for name, path in paths.items()}
    captures.update({paths[name]: raw for name, raw in inputs.items()})
    for name, expected in PAIRED.items():
        if support.SHA(inputs[name]) != expected:
            raise ValueError("paired native_jobs source differs: " + name)
        proof = json.loads(inputs[name + "_composition"])
        assert proof["source"] == support.identity(inputs[name])
        assert proof["whole_original_program_inverse_exact"]
        assert proof["existing_host_field_indices_unchanged"]
        assert proof["native_jobs_physical_field"] == 20
        assert proof["native_jobs_none_omitted"] and proof["native_jobs_serialized_first"]
        assert proof["baseline"] == support.identity(inputs["legacy_" + name])
    identity_proof = json.loads(inputs["identity_composition"])
    assert identity_proof["kind"] == "identity"
    aliases = identity_proof["aliases"]
    assert {key: aliases[key] for key in ("schema_init", "put")} == {
        "schema_init": "f32", "put": "f39"}
    owner = json.loads(inputs["installed_owner_composition"])
    assert owner["source"] == support.identity(inputs["installed_owner"])
    assert owner["operation"] == 16 and owner["immutable_private_snapshot"]
    assert b'"unknown host `{name}`; call host_list for configured names"' in inputs["original_config"]
    assert b'"host `{name}` is isolated; operator authority must be configured by its administrator"' in inputs["original_operator"]
    assert b'if !host.allow_execute {' in inputs["original_operator"]
    assert b'"operator process inspection is disabled"' in inputs["original_operator"]
    literals = None
    for node in ast.parse(inputs["policy_author"].decode()).body:
        if isinstance(node, ast.Assign) and any(isinstance(v, ast.Name) and v.id == "LITERALS" for v in node.targets):
            assert literals is None
            literals = ast.literal_eval(node.value)
    assert literals is not None and all(isinstance(v, bytes) for v in literals.values())
    api = support.tools(args.hepta)
    assemble, render = api[3:]
    original = assemble(inputs["identity"]).as_dict()
    assert len(original["functions"]) == 49
    seed = copy.deepcopy(original)
    seed["schema"] = "hepta.hia.program.v9"
    with_helpers, helper_names, _ = support.compile_delta(api,
        render(seed).encode(), {}, inputs["view_pseudo"].decode(), {}, seed["module"])
    transformed = assemble(with_helpers).as_dict()
    changes = []
    for function in transformed["functions"][:len(original["functions"])]:
        for block in function["blocks"]:
            types = {p["name"]: p["type"] for p in block["params"]}
            for index, operation in enumerate(block["ops"]):
                if (operation["op"] in ("buffer.len", "buffer.load")
                        and types[operation["args"][0]] == "readbuf"):
                    helper = "view_length" if operation["op"] == "buffer.len" else "view_byte"
                    before = copy.deepcopy(operation)
                    operation.update(op="call", attrs={"function": helper_names[helper]})
                    changes.append(dict(function=function["name"], block=block["id"],
                        index=index, before=before, after=copy.deepcopy(operation)))
                for value in operation["out"]:
                    types[value["name"]] = value["type"]
    inverse = copy.deepcopy(transformed)
    inverse["functions"] = inverse["functions"][:len(original["functions"])]
    by_name = {f["name"]: f for f in inverse["functions"]}
    for change in changes:
        block = next(b for b in by_name[change["function"]]["blocks"] if b["id"] == change["block"])
        assert block["ops"][change["index"]] == change["after"]
        block["ops"][change["index"]] = change["before"]
    inverse["schema"] = original["schema"]
    assert inverse == original
    pseudo = inputs["policy_pseudo"].decode()
    helper_source = inputs["utf8_source"].decode()
    for node in ast.parse(helper_source).body:
        if isinstance(node, ast.FunctionDef) and node.name in ("valid_utf8", "decode"):
            function = ast.get_source_segment(helper_source, node).replace("w:mutbuf", "w:readbuf")
            pseudo += "\n\n" + function + "\n"
    for name, value in literals.items():
        pseudo += f"\ndef literal_{name}(o:mutbuf,at:u64) -> u64:\n"
        pseudo += "".join(f"    store(o,at+{index},{byte})\n" for index, byte in enumerate(value))
        pseudo += f"    return at+{len(value)}\n"
    constants = dict(REQUEST=support.WORD("HPCFQ001"), RESPONSE=support.WORD("HRCFGM01"),
        IDENTITY=support.WORD("HRCFGI01"), CONFIG=support.WORD("HPCFI001"),
        GROW=support.WORD("HGRWS002"), INVALID=0xffffffff, CAPACITY=0xfffffffe,
        NEED_GROW=0xffffffd0, MAX_OUTPUT=4294901760, BAD_UTF8=(1 << 64) - 1,
        **{name.upper() + "_SIZE": len(value) for name, value in literals.items()})
    roots = dict(admit_snapshot="f6", schema_init=aliases["schema_init"], put=aliases["put"],
                 read64=helper_names["view_raw64"])
    raw, names, proof = support.compile_new(api, render(transformed).encode(), roots,
        pseudo, constants, "runtime_host_processes_config_native_jobs")
    if any(path.read_bytes() != value for path, value in captures.items()):
        raise ValueError("paired projection input changed during generation")
    proof.update(schema="hepta.runtime.host-processes-config-native-jobs.author.v1",
        names=names, whole_original_arena_validator_inverse_exact=True,
        validator_original_functions=49, logical_readbuf_view_changes=changes,
        input_pins={name: support.identity(value) for name, value in inputs.items()},
        source_support=support.identity(captures[runtime / "authoring/public_publication_v1/source_support.py"]),
        original_native_schema=support.identity(captures[runtime / "scripts/config_schema.py"]),
        generated_pseudo=support.identity(pseudo.encode()),
        policy_source_unchanged=True, view_source_unchanged=True,
        native_jobs_schema_supported=True, native_jobs_physical_host_field=20,
        existing_host_field_indices_unchanged=True,
        config_operation=16, configured_name_only=True, operator_required=True,
        allow_execute_required=True, installed_owner_modified=False,
        installed_owner_lifecycle_qualified=False, public_registered=False,
        runtime_python_required=False, runtime_rust_required=False,
        source_author_only=True, native_executed=False)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output / "host_processes_config_native_jobs.hepta").write_bytes(raw)
    (output / "host_processes_config_native_jobs_composition.json").write_bytes(support.ENCODE(proof))
    print(json.dumps({"source": proof["source"], **{key: proof[key]
        for key in ("functions", "blocks", "operations")}, "view_changes": len(changes)}))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
