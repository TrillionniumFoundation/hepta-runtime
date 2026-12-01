#!/usr/bin/env python3
"""Compose the two pinned configuration source lines; never execute native code."""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
CANON = lambda obj: json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()
ENCODE = lambda obj: (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": SHA(raw)}


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def functions(document):
    return {fn["name"]: fn for fn in document["functions"]}


def ast_pin(value):
    return SHA(CANON(value))


def replace_value(document, function, block, output, before, after):
    fn = functions(document)[function]
    b = next(row for row in fn["blocks"] if row["id"] == block)
    targets = [op for op in b["ops"] if op["out"] == [{"name": output, "type": "u64"}]]
    require(len(targets) == 1, "constant site is not unique")
    op = targets[0]
    require(op == {"args": [], "attrs": {"value": before}, "op": "const",
                   "out": [{"name": output, "type": "u64"}]}, "constant site differs")
    op["attrs"]["value"] = after
    return {"function": function, "block": block, "output": output,
            "before": before, "after": after}


def rename_function(fn, destination, calls):
    result = copy.deepcopy(fn)
    result["name"] = destination
    for block in result["blocks"]:
        for op in block["ops"]:
            if op["op"] == "call":
                require(op["attrs"]["function"] in calls, "unbound imported call")
                op["attrs"]["function"] = calls[op["attrs"]["function"]]
    return result


def recursive_changes(current, original, path=()):
    """Explicit preimages, applied only when the selected current AST is exact."""
    if current == original:
        return []
    if type(current) is not type(original):
        return [{"path": list(path), "current": current, "original": original}]
    if isinstance(current, dict) and current.keys() == original.keys():
        return [row for key in sorted(current)
                for row in recursive_changes(current[key], original[key], path + (key,))]
    if isinstance(current, list) and len(current) == len(original):
        return [row for index, (left, right) in enumerate(zip(current, original, strict=True))
                for row in recursive_changes(left, right, path + (index,))]
    return [{"path": list(path), "current": current, "original": original}]


def apply_inverse(value, changes):
    result = copy.deepcopy(value)
    for change in changes:
        path = change["path"]
        if not path:
            require(result == change["current"], "inverse whole-value precondition differs")
            result = copy.deepcopy(change["original"])
            continue
        cursor = result
        for part in path[:-1]:
            cursor = cursor[part]
        require(cursor[path[-1]] == change["current"], "inverse preimage differs")
        cursor[path[-1]] = copy.deepcopy(change["original"])
    return result


def retained_view(api, combined, original_raw, mapping, role):
    assemble, render = api[3:]
    original = assemble(original_raw).as_dict()
    now = functions(combined)
    rows = []
    for old in original["functions"]:
        destination = mapping.get(old["name"])
        if destination is None:
            rows.append({"original": old["name"], "destination": None,
                         "retained_preimage": old, "original_ast_sha256": ast_pin(old)})
        else:
            projected = now[destination]
            rows.append({"original": old["name"], "destination": destination,
                         "selected_ast_sha256": ast_pin(projected),
                         "inverse_changes": recursive_changes(projected, old),
                         "original_ast_sha256": ast_pin(old)})
    view = {"role": role, "original_source": identity(original_raw),
            "original_document": {key: value for key, value in original.items() if key != "functions"},
            "functions": rows}
    restored = restore_view(combined, view)
    require(render(restored).encode() == original_raw, "whole retained source inverse differs")
    view["whole_original_source_inverse_exact"] = True
    view["unchanged_exact_function_count"] = sum(row.get("inverse_changes") == [] for row in rows)
    view["functions_with_explicit_preimages"] = sum(bool(row.get("inverse_changes")) or row["destination"] is None for row in rows)
    return view


def restore_view(combined, view):
    now = functions(combined)
    result = copy.deepcopy(view["original_document"])
    result["functions"] = []
    for row in view["functions"]:
        if row["destination"] is None:
            restored = copy.deepcopy(row["retained_preimage"])
        else:
            projected = now[row["destination"]]
            require(ast_pin(projected) == row["selected_ast_sha256"], "selected current function moved")
            restored = apply_inverse(projected, row["inverse_changes"])
        require(ast_pin(restored) == row["original_ast_sha256"], "restored original function moved")
        result["functions"].append(restored)
    return result


SCHEMAS = [
    ("json", "config_json_span_rea", "config_json_native_files_span", "config_json_current_filebytes_span", 19, 38),
    ("identity", "config_identity_rea", "config_identity_native_files", "config_identity_current_filebytes", 32, 39),
    ("validation", "config_validation_span_rea", "config_validation_native_files_span", "config_validation_current_filebytes_span", 71, 77),
]


def compose_schema(api, support, inputs, kind, current_name, files_name, output_name, init_id, put_id):
    assemble, render = api[3:]
    original = inputs[("filebytes", "native/" + files_name + ".hepta")]
    current = inputs[("current", "native/" + current_name + ".hepta")]
    before = assemble(original).as_dict()
    doc = copy.deepcopy(before)
    old = functions(before)
    aliases = {"schema_init": "f" + str(init_id), "put": "f" + str(put_id)}
    clones = {}

    def clone(name, alias):
        target = "f" + str(len(doc["functions"]))
        fn = copy.deepcopy(old[name]); fn["name"] = target
        doc["functions"].append(fn); aliases[alias] = target; clones[target] = name
        return target

    clone("f" + str(init_id), "retained_schema_init")
    pseudo = inputs[("current", "authoring/rea_profiles/schema_delta.pseudo")].decode()
    changes = []
    changed = {"f" + str(init_id)}
    if kind == "validation":
        pseudo = "def schema_init(w:mutbuf) -> u64:\n    retained_schema_init(w)\n    put(w,8968,13)\n    return 0\n"
        meta = json.loads(inputs[("current", "native/config_validation_span_rea_composition.json")])
        for name in ["field", "present", "number", "first", "next", "validate_ghidra"]:
            aliases[name] = meta["aliases"][name]
        clone("f44", "retained_validate_ghidra")
        pseudo += "\n" + inputs[("current", "authoring/rea_profiles/ghidra_delta.pseudo")].decode()
        changes.append(replace_value(doc, "f43", "b67", "v717", 3968, 8064))
        changed.update(("f43", "f44"))
    raw, names, proof = support.compile_delta(api, render(doc).encode(), aliases, pseudo,
        {"INSTRUCTIONS_FIRST": int.from_bytes(b"instruct", "little"), "GHIDRA_PROFILE": 52}, output_name)
    combined = assemble(raw).as_dict(); now = functions(combined)
    for name, fn in old.items():
        if name not in changed:
            require(now[name] == fn, "filebytes schema retained function changed: " + name)
    for destination, source in clones.items():
        restored = copy.deepcopy(now[destination]); restored["name"] = source
        require(restored == old[source], "schema retained initializer/policy differs")
    current_doc = assemble(current).as_dict()
    current_map = {fn["name"]: fn["name"] for fn in current_doc["functions"]}
    if kind == "validation":
        current_map["f95"] = names["retained_validate_ghidra"]
    views = {
        "filebytes": retained_view(api, combined, original, {name: name for name in old}, "filebytes"),
        "current": retained_view(api, combined, current, current_map, "current"),
    }
    proof.update(schema="hepta.runtime.current-filebytes-config-schema.author.v1", kind=kind,
                 aliases=names, filebytes_original=identity(original), current_original=identity(current),
                 changed_filebytes_functions=sorted(changed), constant_changes=changes,
                 host_fields=21, native_jobs_first=True, native_files_last=True,
                 native_files_named_only=True, positional_host_maximum=20,
                 current_rea_instructions=True, current_ghidra_revision_3_4_policy=True,
                 original_json_positional_guard_unchanged=(kind != "json" or now["f40"] == old["f40"]),
                 original_filebytes_refusals_preserved=True,
                 inverse_views={role: {k: v for k, v in view.items() if k != "functions"} for role, view in views.items()},
                 native_compiled=False, native_executed=False, public_route_qualified=False,
                 whole_runtime_qualified=False)
    return output_name, raw, proof, views, pseudo


def literal_sequence(fn):
    require(len(fn["blocks"]) == 1 and [p["type"] for p in fn["params"]] == ["mutbuf", "u64"], "literal shape differs")
    block = fn["blocks"][0]
    values = {fn["params"][0]["name"]: ("buffer", 0), fn["params"][1]["name"]: ("at", 0)}
    stores = []
    for op in block["ops"]:
        args = [values[arg] for arg in op["args"]]
        if op["op"] == "const":
            value = op["attrs"]["value"]
        elif op["op"] == "int.cast":
            require(op["attrs"] == {"mode": "wrap"}, "literal cast mode differs")
            value = args[0]
        elif op["op"] == "int.add.wrap":
            require(isinstance(args[0], tuple) and args[0][0] == "at" and type(args[1]) == int, "literal address differs")
            value = ("at", args[0][1] + args[1])
        elif op["op"] == "buffer.store":
            require(args[0] == ("buffer", 0) and args[1] == ("at", len(stores)) and type(args[2]) == int and 0 <= args[2] <= 255, "literal store differs")
            stores.append(args[2]); value = None
        else:
            raise ValueError("literal contains nonlocal operation " + op["op"])
        if op["out"]:
            require(len(op["out"]) == 1, "literal multiple output")
            values[op["out"][0]["name"]] = value
    require(block["term"]["op"] == "ret" and values[block["term"]["values"][0]] == ("at", len(stores)), "literal return differs")
    return bytes(stores)


def lower_literal(name, raw):
    lines = [f"def {name}(o:mutbuf,at:u64) -> u64:"]
    whole = len(raw) // 8 * 8
    for at in range(0, whole, 8):
        lines.append(f"    put(o,at+{at},{int.from_bytes(raw[at:at+8], 'little')})")
    for at in range(whole, len(raw)):
        lines.append(f"    store(o,at+{at},{raw[at]})")
    lines.append(f"    return at+{len(raw)}")
    return "\n".join(lines) + "\n"


def compose_owner(api, support, inputs):
    assemble, render = api[3:]
    current_path = "native/config_rea_profiles_owner_span.hepta"
    files_path = "native/config_transport_files_owner_span.hepta"
    current = inputs[("current", current_path)]; filebytes = inputs[("filebytes", files_path)]
    before = assemble(current).as_dict(); old = functions(before)
    file_doc = assemble(filebytes).as_dict(); file_fns = functions(file_doc)
    meta = json.loads(inputs[("current", "native/config_rea_profiles_owner_composition.json")])
    aliases = dict(meta["aliases"])
    literal_pseudo = ""
    literal_rows = []
    for name in ("multi_operator_literal", "multi_root_literal"):
        source = aliases[name]; literal = literal_sequence(old[source])
        literal_pseudo += lower_literal(name, literal) + "\n"
        literal_rows.append({"function": source, "alias": name, "bytes": len(literal), "literal_hex": literal.hex(),
                             "before_ast_sha256": ast_pin(old[source]), "writer": "f42",
                             "writer_is_original_byte_loop": True})
    lowered, _, lowering_proof = support.compile_delta(api, current,
        {name: aliases[name] for name in ["put", "multi_operator_literal", "multi_root_literal"]},
        literal_pseudo, {}, before["module"])
    doc = assemble(lowered).as_dict()
    require(functions(doc)["f42"] == old["f42"], "original byte writer changed")
    imported_ids = [61, 62, 63, 64, 65, 66, 67, 68, 69, 71, 72, 73, 74, 76]
    callmap = {"f" + str(i): "f" + str(i) for i in range(61)}
    for i in imported_ids:
        callmap["f" + str(i)] = "f" + str(len(doc["functions"]) + len(callmap) - 61)
    imported = {}
    for i in imported_ids:
        source = "f" + str(i); destination = callmap[source]
        fn = rename_function(file_fns[source], destination, callmap)
        require(destination == "f" + str(len(doc["functions"])), "import functions are not dense")
        doc["functions"].append(fn)
        imported[source] = {"destination": destination, "source_ast_sha256": ast_pin(file_fns[source]),
                            "renamed_ast_sha256": ast_pin(fn)}
    ids = {"transport": 61, "transport_size": 62, "transport_flags": 63, "transport_emit": 64,
           "transport_string": 65, "transport_named_host": 66, "transport_list_size": 67,
           "transport_list_count": 68, "transport_list_emit": 69, "legacy_host_fields": 71,
           "native_jobs": 72, "native_jobs_size": 73, "native_jobs_emit": 74, "native_files": 76}
    aliases.update({name: callmap["f" + str(i)] for name, i in ids.items()})
    shifted = []
    for name, values in {"f24": {"v262", "v867"}, "f52": {"v544"}, "f54": {"v73"}}.items():
        found = set()
        for block in functions(doc)[name]["blocks"]:
            for op in block["ops"]:
                outputs = {out["name"] for out in op["out"]}
                if outputs & values:
                    require(op["op"] == "call" and op["attrs"] == {"function": "f41"}, "legacy host load differs")
                    shifted.append({"function": name, "block": block["id"], "output": sorted(outputs),
                                    "before": "f41", "after": aliases["legacy_host_fields"]})
                    op["attrs"]["function"] = aliases["legacy_host_fields"]; found |= outputs
        require(found == values, "legacy host field load not unique")
    renumbered = []
    for source, previous, selected in [("f61", 10, 17), ("f72", 11, 18), ("f76", 12, 19)]:
        fn = functions(doc)[callmap[source]]
        sites = [(block, op) for block in fn["blocks"] for op in block["ops"]
                 if op["op"] == "const" and op["attrs"] == {"value": previous}]
        require(len(sites) == 1, "filebytes operation constant not unique")
        block, op = sites[0]
        renumbered.append(replace_value(doc, fn["name"], block["id"], op["out"][0]["name"], previous, selected))
    entry_change = replace_value(doc, "f0", "b39", "v647", 16, 20)
    retained = copy.deepcopy(old["f8"]); retained["name"] = "f" + str(len(doc["functions"]))
    doc["functions"].append(retained); aliases["retained_current_query"] = retained["name"]
    query_pseudo = '''def query(s:readbuf,o:mutbuf,w:mutbuf) -> u64:
    if length(s)>=24:
        if load(s,0)==REQUEST:
            operation=load(s,8)
            if operation==17:
                return transport(s,o,w)
            if operation==18:
                return native_jobs(s,o,w)
            if operation==19:
                return native_files(s,o,w)
            if operation==20:
                return file_selection(s,o,w)
    return retained_current_query(s,o,w)

def file_selection(s:readbuf,o:mutbuf,w:mutbuf) -> u64:
    if length(s)<24:
        return INVALID
    if load(s,0)!=REQUEST or load(s,8)!=20 or load(s,16)!=length(s)-24:
        return INVALID
    name_size=length(s)-24
    if valid_utf8(s,24,name_size)==0:
        return INVALID
    classification=0
    if get(w,24)!=0:
        classification=1
        host=transport_named_host(s,w,name_size)
        if host!=0:
            kind=get(w,region(w,2)+24+host+1216)
            if kind!=0 and kind!=110:
                return INVALID
            classification=2
            if kind==110:
                classification=3
    if length(o)<32:
        return CAPACITY
    if length(o)<64:
        return growth(o,2,64)
    put(o,0,RESPONSE)
    put(o,8,0)
    put(o,16,0)
    put(o,24,32)
    put(o,32,SELECTION)
    put(o,40,1)
    put(o,48,classification)
    put(o,56,0)
    return 64
'''
    raw, names, proof = support.compile_delta(api, render(doc).encode(), aliases, query_pseudo,
        {"REQUEST": int.from_bytes(b"HRCFGQ01", "little"), "RESPONSE": int.from_bytes(b"HRCFGM01", "little"),
         "SELECTION": int.from_bytes(b"HRCFSL01", "little"), "INVALID": 0xffffffff, "CAPACITY": 0xfffffffe},
        "config_current_filebytes_owner_span")
    combined = assemble(raw).as_dict(); now = functions(combined)
    changed = {"f0", "f8", "f24", "f52", "f54", "f65", "f66"}
    for name, fn in old.items():
        if name not in changed:
            require(now[name] == fn, "current owner function changed: " + name)
    retained_copy = copy.deepcopy(now[retained["name"]]); retained_copy["name"] = "f8"
    require(retained_copy == old["f8"], "full current query dispatch frame changed")
    for i in [61, 62, 63, 68]:
        fn = now["f" + str(i)]
        require(fn == old[fn["name"]], "current target/health body changed")
        require(any(op["op"] == "call" and op["attrs"] == {"function": "f54"}
                    for block in fn["blocks"] for op in block["ops"]), "current host query bypasses named-host adapter")
    views = {
        "current": retained_view(api, combined, current, {name: name for name in old}, "current"),
        "filebytes": retained_view(api, combined, filebytes, callmap, "filebytes"),
    }
    proof.update(schema="hepta.runtime.current-filebytes-config-owner.author.v1", aliases=names,
        current_original=identity(current), filebytes_original=identity(filebytes),
        changed_current_functions=sorted(changed), exact_current_query_frame_clone=retained["name"],
        entry_change=entry_change, current_query_operations=list(range(10, 17)), new_query_operations=[17, 18, 19, 20],
        file_selection={"query": 20, "request_magic": "HRCFGQ01", "response_magic": "HRCFGM01",
                        "payload_magic": "HRCFSL01", "version": 1, "response_bytes": 64,
                        "classes": {"0": "not_installed", "1": "host_missing", "2": "native_files_absent", "3": "native_files_kind_110"},
                        "malformed_kind": "original_INVALID", "malformed_request": "original_INVALID",
                        "malformed_kind_precedes_output_capacity": True,
                        "under_32_bytes": "original_CAPACITY", "under_64_bytes": "original_growth_2_64",
                        "effects": "pure query of already validated installed arena; no child or transport",
                        "class_0_1_2_preserve_original_frontend_error_order": True},
        imported_filebytes_functions=imported, imported_call_mapping=callmap, operation_rebindings=renumbered,
        physical_host_field_pointer_changes=shifted,
        host_layout={"current_fields": 19, "physical_fields": 21, "native_jobs_index": 0,
                     "legacy_fields_first_index": 1, "legacy_pointer_adjustment": 64, "native_files_index": 20},
        current_host_access_audit={"direct_host_field_pointer_loads": shifted,
            "through_binary_named_host": {"f61": "target_query", "f62": "multi_root", "f63": "mode_query", "f68": "health_config"},
            "non_host_root_profiles_unchanged": ["f72", "f73", "f74", "f76", "f78"],
            "new_transport_named_host_already_adjusted": aliases["transport_named_host"]},
        literal_lowering={"functions": literal_rows, "original_put_unchanged": True,
                          "method": "same original eight-byte sequential store loop, then original tail stores",
                          "no_word_store": True, "before_operations": 7678,
                          "lowered_operations": lowering_proof["operations"]},
        inverse_views={role: {k: v for k, v in view.items() if k != "functions"} for role, view in views.items()},
        native_compiled=False, native_executed=False, public_route_qualified=False, whole_runtime_qualified=False)
    return "config_current_filebytes_owner_span", raw, proof, views, literal_pseudo + "\n" + query_pseudo


ORIGINAL_INPUTS_PIN = {'bytes': 14564, 'sha256': '94234586fe8caffe9ff13868e60cd901cd5c908c881e2e4a15bc3535e9c16f8c'}
COMPILER_INPUTS_PIN = {'bytes': 11083, 'sha256': '6f3dbdaa4a0aeebea3e0f80ea07ff79508b53032bc323cccc40c227480eddf18'}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.source.resolve(strict=True)
    own = root / "authoring/public_current_filebytes_config"
    manifest_raw = (own / "ORIGINAL_INPUTS.json").read_bytes()
    compiler_manifest_raw = (own / "COMPILER_INPUTS.json").read_bytes()
    paths_raw = (own / "INPUT_PATHS.json").read_bytes()
    require(identity(manifest_raw) == ORIGINAL_INPUTS_PIN, "fixed original input catalog differs")
    require(identity(compiler_manifest_raw) == COMPILER_INPUTS_PIN, "fixed compiler input catalog differs")
    manifest = json.loads(manifest_raw)
    physical = json.loads(paths_raw)
    inputs, source_paths = {}, {}
    expected_keys = {row["role"] + "/" + row["path"] for row in manifest}
    require(set(physical) == expected_keys, "exact physical author source mapping differs")
    for row in manifest:
        logical = row["path"]
        chosen = physical[row["role"] + "/" + logical]
        require(chosen in (logical, "authoring/public_filebytes_combined_v1/" + row["role"] + "_base/" + logical),
                "original author path mapping escaped its source domain")
        path = root / chosen
        require(path.resolve(strict=True) == path and path.is_file() and path.stat().st_nlink == 1,
                "original author input is not a physical source")
        raw = path.read_bytes()
        require(identity(raw) == {k: row[k] for k in ("bytes", "sha256")}, "original source pin differs")
        require(hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row["git_blob"],
                "original Git blob differs")
        key = row["role"], logical
        require(key not in inputs, "original author input is duplicated")
        inputs[key], source_paths[key] = raw, path
    require(len(inputs) == 47, "original source catalog differs")
    compiler = args.hepta.resolve(strict=True)
    compiler_manifest = json.loads(compiler_manifest_raw)
    require(len(compiler_manifest) == 32, "original compiler authoring dependency extent differs")
    compiler_inputs = {}
    for relative, row in compiler_manifest.items():
        path = compiler / relative
        require(path.resolve(strict=True) == path and path.is_file(), "compiler input is not a physical source")
        raw = path.read_bytes()
        require(identity(raw) == {k: row[k] for k in ("bytes", "sha256")}
                and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row["git_blob"],
                "exact original compiler authoring input differs")
        require("/blob/d3e2c90173cf733e42b299d0c4274df4b593a12f/" in row["source_url"], "compiler source commit differs")
        compiler_inputs[relative] = raw, row
    support = module("combined_config_source_support", source_paths[("current", "authoring/public_publication_v1/source_support.py")])
    api = support.tools(compiler)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    generated = []
    try:
        for spec in SCHEMAS:
            generated.append(compose_schema(api, support, inputs, *spec))
        generated.append(compose_owner(api, support, inputs))
        loaded = {}
        for name, item in tuple(sys.modules.items()):
            if name == "hepta" or name.startswith("hepta.") or name == "tools" or name.startswith("tools."):
                location = getattr(item, "__file__", None)
                if location:
                    path = Path(location).resolve(strict=True)
                    require(path.is_relative_to(compiler), "another compiler Python package was imported")
                    relative = path.relative_to(compiler).as_posix()
                    require(relative in compiler_inputs, "unbound compiler authoring dependency was imported: " + relative)
                    loaded[name] = relative
        files = {}
        for name, raw, proof, views, pseudo in generated:
            proof.update(author=identity(Path(__file__).read_bytes()), original_manifest=identity(manifest_raw),
                         original_inputs=manifest, compiler_inputs=compiler_manifest,
                         compiler_commit="d3e2c90173cf733e42b299d0c4274df4b593a12f", source_authoring_only=True)
            products = {"native/" + name + ".hepta": raw,
                        "native/" + name + "_composition.json": ENCODE(proof),
                        "authoring/" + name + ".pseudo": pseudo.encode(),
                        "inverse/" + name + ".json": ENCODE(views)}
            for relative, data in products.items():
                path = output / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as stream:
                    stream.write(data)
                path.chmod(0o644)
                files[relative] = identity(data)
        require(all(path.read_bytes() == inputs[key] for key, path in source_paths.items()), "original source changed during authoring")
        require(all((compiler / name).read_bytes() == row[0] for name, row in compiler_inputs.items()), "compiler source changed during authoring")
        require((own / "ORIGINAL_INPUTS.json").read_bytes() == manifest_raw
                and (own / "COMPILER_INPUTS.json").read_bytes() == compiler_manifest_raw
                and (own / "INPUT_PATHS.json").read_bytes() == paths_raw, "author input catalogs changed")
        report = dict(schema="hepta.runtime.current-filebytes-config-source-preparation.v2", passed=True,
                      original_heads={"current": "0bf0c48a19ddbf53f5784da008ef475d4c82b4bb", "filebytes": "9ebe0f5281eb44559b3ec30b0bfdf184df71ef4d"},
                      original_manifest=identity(manifest_raw), originals_unchanged=True,
                      compiler_commit="d3e2c90173cf733e42b299d0c4274df4b593a12f", compiler_inputs=compiler_manifest,
                      compiler_inputs_unchanged=True, actual_compiler_modules=loaded, output=str(output), files=files,
                      selected_modules={name: {k: proof[k] for k in ("source", "functions", "blocks", "operations")} for name, _, proof, _, _ in generated},
                      compiler_limits={"functions": 128, "blocks": 1536, "operations": 8192,
                                       "function_blocks": 256, "block_arguments": 16},
                      native_compiled=False, native_executed=False, public_route_qualified=False, whole_runtime_qualified=False)
        (output / "preparation-report.json").write_bytes(ENCODE(report))
        print(json.dumps({k: report[k] for k in ["passed", "output", "selected_modules", "native_executed"]}, sort_keys=True))
    except Exception as exc:
        (output / "failure.json").write_bytes(ENCODE({"passed": False, "error": type(exc).__name__ + ": " + str(exc), "native_executed": False}))
        raise

if __name__ == "__main__":
    main()
