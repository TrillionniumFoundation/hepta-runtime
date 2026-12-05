#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Pair the current REA value with the complete native_jobs identity closure."""
from __future__ import annotations

import argparse
import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
from types import SimpleNamespace

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CHANGED = {"f18", "f26", "f32", "f37"}
ADDED = {"f44", "f45", "f46", "f47", "f48"}
BACKUPS = {"f44": "f32", "f45": "f18", "f46": "f37"}
RESET = dict(args=["v0", "v3", "v4"], attrs=dict(function="f39"), op="call",
             out=[dict(name="v5", type="u64")])


def module_from_bytes(name, path, raw, injected=None):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    if injected:
        module.__dict__.update(injected)
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def replace_counted(text, old, new, count, edits):
    if text.count(old) != count:
        raise ValueError("original REA author source anchor differs")
    edits.append(dict(before=old, after=new, count=count))
    return text.replace(old, new)


def project_author(raw, paired):
    text = raw.decode()
    edits = []
    text = replace_counted(text, "a=p.parse_args()", "a=_arguments", 1, edits)
    text = replace_counted(text,
        "spec=importlib.util.spec_from_file_location('rea_value_support',a.runtime/"
        "'authoring/public_publication_v1/source_support.py');"
        "support=importlib.util.module_from_spec(spec);spec.loader.exec_module(support)",
        "support=_captured_support", 1, edits)
    if paired:
        text = replace_counted(text, "config_identity_rea.hepta",
                               "config_identity_native_jobs.hepta", 1, edits)
        text = replace_counted(text, "config_identity_rea_composition.json",
                               "config_identity_native_jobs_composition.json", 2, edits)
    inverse = text
    for edit in reversed(edits):
        if inverse.count(edit["after"]) != edit["count"]:
            raise ValueError("projected REA author inverse anchor differs")
        inverse = inverse.replace(edit["after"], edit["before"])
    if inverse.encode() != raw:
        raise ValueError("complete original REA author inverse differs")
    return text.encode(), edits


def relocated(function, mapping):
    result = copy.deepcopy(function)
    result["name"] = mapping[result["name"]]
    for block in result["blocks"]:
        for operation in block["ops"]:
            if operation["op"] == "call":
                operation["attrs"]["function"] = mapping[operation["attrs"]["function"]]
    return result


def relocated_operation(operation, mapping):
    result = copy.deepcopy(operation)
    if result["op"] == "call":
        result["attrs"]["function"] = mapping[result["attrs"]["function"]]
    return result


def functions(document):
    return {function["name"]: function for function in document["functions"]}


def metadata(document):
    return {key: value for key, value in document.items() if key != "functions"}


def serializer_undo(function, edits, mapping):
    result = copy.deepcopy(function)
    for edit in edits:
        block = next(block for block in result["blocks"] if block["id"] == edit["block"])
        if block["ops"][edit["index"]] != relocated_operation(edit["after"], mapping):
            raise ValueError("native_jobs serializer inverse anchor differs")
        block["ops"][edit["index"]] = relocated_operation(edit["before"], mapping)
    return result


def seeded_identity(document):
    seed = copy.deepcopy(document)
    extra = copy.deepcopy(functions(document)["f26"])
    extra["name"] = "f" + str(len(seed["functions"]))
    block = extra["blocks"][0]
    if block["id"] != "b0" or block["ops"][2] != RESET:
        raise ValueError("original append serializer reset differs")
    del block["ops"][2]
    seed["functions"].append(extra)
    return seed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "native-jobs", "hepta", "compiler-admission", "manifest",
                 "source-reader", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    inputs_raw = (HERE / "INPUTS.json").read_bytes()
    pins = json.loads(inputs_raw)
    reader_raw = args.source_reader.read_bytes()
    reader = module_from_bytes("rea_native_jobs_captured_reader", args.source_reader, reader_raw)
    require, pin = reader.require, reader.identity
    require(pin(reader_raw) == pins["pins"]["source_reader"], "source reader differs")
    runtime = args.runtime.resolve(strict=True)
    native_root = args.native_jobs.resolve(strict=True)
    paths = {key: runtime / relative for key, relative in pins["current_paths"].items()}
    paths.update({key: native_root / relative for key, relative in pins["native_paths"].items()})
    paths.update(manifest=args.manifest.resolve(strict=True),
                 compiler_admission=args.compiler_admission.resolve(strict=True),
                 source_reader=args.source_reader.resolve(strict=True),
                 author=Path(__file__).resolve(), inputs=HERE / "INPUTS.json")
    captures = {key: path.read_bytes() for key, path in paths.items()}
    for key, expected in pins["pins"].items():
        require(pin(captures[key]) == expected, "pinned REA source differs: " + key)
    manifest = json.loads(captures["manifest"])
    for key, relative in pins["current_paths"].items():
        require(manifest["source_binding"]["files"][relative] == pin(captures[key]),
                "current325 member binding differs: " + key)
    admission = json.loads(captures["compiler_admission"])
    require(admission["source_identity"] == pins["compiler_source_identity"],
            "source authoring compiler identity differs")

    class CapturedAuthorModules(reader.CapturedHepta):
        def find_spec(self, fullname, path=None, target=None):
            if fullname != "tools" and not fullname.startswith("tools."):
                return super().find_spec(fullname, path, target)
            relative = fullname.replace(".", "/")
            if fullname == "tools" and relative + "/__init__.py" not in self.pins:
                spec = importlib.util.spec_from_loader(fullname, self, is_package=True)
                spec.loader_state = None
                return spec
            package = relative + "/__init__.py"
            is_package = package in self.pins
            relative = package if is_package else relative + ".py"
            require(relative in self.pins, "unadmitted authoring module: " + relative)
            source = self.root / relative
            require(source.resolve(strict=True).is_relative_to(self.root),
                    "authoring module escapes source checkout")
            raw = source.read_bytes()
            expected = self.pins[relative]
            require(pin(raw) == {key: expected[key] for key in ("bytes", "sha256")},
                    "authoring module source differs: " + relative)
            self.captured[relative] = raw
            spec = importlib.util.spec_from_loader(fullname, self, origin=str(source),
                                                  is_package=is_package)
            spec.loader_state = (relative, raw, is_package)
            return spec

        def exec_module(self, module):
            if module.__spec__.loader_state is None:
                module.__path__ = [str(self.root / "tools")]
                return
            super().exec_module(module)

    require(not any(name.split(".")[0] in ("hepta", "tools") for name in sys.modules),
            "Hepta source was already imported")
    loader = CapturedAuthorModules(args.hepta, admission["source_inputs"])
    sys.meta_path.insert(0, loader)
    support = module_from_bytes("rea_native_jobs_source_support", paths["support"], captures["support"])
    api = support.tools(args.hepta)
    assemble, render = api[3:]
    original_identity = assemble(captures["legacy_identity"]).as_dict()
    native_identity = assemble(captures["native_identity"]).as_dict()
    old_identity, new_identity = functions(original_identity), functions(native_identity)
    require(render(original_identity).encode() == captures["legacy_identity"] and
            render(native_identity).encode() == captures["native_identity"],
            "identity source roundtrip differs")
    identity_proof = json.loads(captures["native_identity_proof"])
    require(identity_proof["source"] == pin(captures["native_identity"]) and
            identity_proof["baseline"] == pin(captures["legacy_identity"]) and
            identity_proof["whole_original_program_inverse_exact"] and
            identity_proof["existing_host_field_indices_unchanged"] and
            identity_proof["native_jobs_physical_field"] == 20 and
            identity_proof["native_jobs_none_omitted"] and
            identity_proof["native_jobs_serialized_first"], "native_jobs identity proof differs")
    require(set(identity_proof["changed_functions"]) == CHANGED and
            identity_proof["retained_function_destinations"] == BACKUPS and
            set(new_identity) - set(old_identity) == ADDED and
            metadata(native_identity) == metadata(original_identity),
            "identity function delta differs")
    require({name for name in old_identity if old_identity[name] != new_identity[name]} == CHANGED,
            "identity has an unrelated original change")
    undone = copy.deepcopy(native_identity)
    undone_functions = functions(undone)
    for backup, name in BACKUPS.items():
        restored = copy.deepcopy(new_identity[backup])
        restored["name"] = name
        require(restored == old_identity[name], "identity backup differs")
        undone_functions[name] = restored
    identity_mapping = {name: name for name in new_identity}
    undone_functions["f26"] = serializer_undo(new_identity["f26"],
        identity_proof["serializer_traversal_edits"], identity_mapping)
    undone["functions"] = [undone_functions[function["name"]]
                           for function in original_identity["functions"]]
    require(undone == original_identity and render(undone).encode() == captures["legacy_identity"],
            "complete original identity inverse differs")

    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    generated, projected_authors = {}, {}
    for label, paired in (("baseline", False), ("paired", True)):
        projected, edits = project_author(captures["original_author"], paired)
        projected_authors[label] = dict(source=pin(projected), changes=edits,
                                       whole_original_author_inverse_exact=True)
        arguments = SimpleNamespace(runtime=runtime, hepta=args.hepta,
            schema=native_root if paired else runtime / "native", output=output / label)
        module = module_from_bytes("rea_value_" + label, paths["original_author"], projected,
            dict(_arguments=arguments, _captured_support=support))
        log = io.StringIO()
        with contextlib.redirect_stdout(log):
            module.main()
        (output / (label + "-author.stdout")).write_text(log.getvalue())
        source = (output / label / "rea_profiles_value.hepta").read_bytes()
        proof_raw = (output / label / "rea_profiles_value_composition.json").read_bytes()
        pseudo = (output / label / "generated_value.pseudo").read_bytes()
        document = assemble(source).as_dict()
        require(render(document).encode() == source, "generated value source roundtrip differs")
        generated[label] = dict(source=source, proof=json.loads(proof_raw),
                                proof_raw=proof_raw, pseudo=pseudo, document=document)
    before, after = generated["baseline"], generated["paired"]
    require(before["source"] == captures["current_value"],
            "exact current325 REA value did not reproduce")
    require(before["proof_raw"] == captures["current_value_proof"],
            "exact current325 REA composition did not reproduce")
    require(before["pseudo"] == after["pseudo"], "REA profile projection source changed")
    require(metadata(before["document"]) == metadata(after["document"]),
            "REA module identity or metadata changed")
    old_seed, new_seed = seeded_identity(original_identity), seeded_identity(native_identity)
    for item, seed in ((before, old_seed), (after, new_seed)):
        require(item["proof"]["source_import"] == pin(render(seed).encode()),
                "imported complete schema seed differs")
        seed_functions = functions(seed)
        mapping = {name: record["destination"]
                   for name, record in item["proof"]["imports_inverse_ast_exact"].items()}
        imported = functions(item["document"])
        for name, destination in mapping.items():
            require(imported[destination] == relocated(seed_functions[name], mapping),
                    "whole identity function import differs: " + name)

    old_mapping = {name: record["destination"]
                   for name, record in before["proof"]["imports_inverse_ast_exact"].items()}
    new_mapping = {name: record["destination"]
                   for name, record in after["proof"]["imports_inverse_ast_exact"].items()}
    old_extra, new_extra = "f44", "f49"
    role_mapping = {name: new_extra if name == old_extra else name for name in old_mapping}
    require(set(role_mapping.values()).issubset(new_mapping), "paired imported role disappeared")
    old_to_new = {old_mapping[name]: new_mapping[role_mapping[name]] for name in old_mapping}
    old_functions, new_functions = functions(before["document"]), functions(after["document"])
    old_generated = set(old_functions) - set(old_mapping.values())
    new_generated = set(new_functions) - set(new_mapping.values())
    require(old_generated == new_generated == {"f" + str(n) for n in range(9)},
            "REA projection function set changed")
    old_to_new.update({name: name for name in old_generated})
    new_to_old = {value: key for key, value in old_to_new.items()}
    require(len(new_to_old) == len(old_to_new), "REA role relocation is not bijective")
    for name in old_generated:
        require(relocated(old_functions[name], old_to_new) == new_functions[name],
                "original REA projection body changed: " + name)

    forward_functions = {old_to_new[name]: relocated(function, old_to_new)
                         for name, function in old_functions.items()}
    seed_functions = functions(new_seed)
    for name in CHANGED | ADDED | {new_extra}:
        require(name in new_mapping, "paired identity import closure missing function")
        forward_functions[new_mapping[name]] = relocated(seed_functions[name], new_mapping)
    forward = copy.deepcopy(after["document"])
    forward["functions"] = [forward_functions[function["name"]]
                            for function in after["document"]["functions"]]
    require(forward == after["document"] and render(forward).encode() == after["source"],
            "complete REA forward composition differs")

    inverse_functions = copy.deepcopy(new_functions)
    for backup, name in BACKUPS.items():
        restored = copy.deepcopy(inverse_functions[new_mapping[backup]])
        restored["name"] = new_mapping[name]
        inverse_functions[new_mapping[name]] = restored
    for name in ("f26", new_extra):
        inverse_functions[new_mapping[name]] = serializer_undo(
            inverse_functions[new_mapping[name]], identity_proof["serializer_traversal_edits"], new_mapping)
    inverse = copy.deepcopy(before["document"])
    inverse["functions"] = [relocated(inverse_functions[old_to_new[function["name"]]], new_to_old)
                            for function in before["document"]["functions"]]
    require(inverse == before["document"] and render(inverse).encode() == captures["current_value"],
            "complete current325 REA value inverse differs")
    loader.recheck()
    require(all(path.read_bytes() == captures[key] for key, path in paths.items()),
            "REA source input changed during authoring")
    report = dict(schema="hepta.runtime.rea-profiles-native-jobs.author.v1",
        source=pin(after["source"]), current_value=pin(captures["current_value"]),
        current_value_composition=pin(captures["current_value_proof"]),
        current_manifest=pin(captures["manifest"]),
        native_identity=pin(captures["native_identity"]),
        legacy_identity=pin(captures["legacy_identity"]),
        original_current_value_reproduced_byte_exact=True,
        original_current_composition_reproduced_byte_exact=True,
        original_projection_pseudo_unchanged=True,
        whole_original_identity_program_inverse_exact=True,
        whole_current_value_program_inverse_exact=True,
        whole_paired_value_forward_exact=True,
        original_projection_functions_relocated_exact=sorted(old_generated),
        value_function_relocation=old_to_new,
        identity_function_delta=dict(changed=sorted(CHANGED), added=sorted(ADDED),
                                     backups=BACKUPS),
        serializer_traversal_edits=identity_proof["serializer_traversal_edits"],
        append_serializer_single_reset_removal=before["proof"]["append_serializer_single_reset_removal"],
        projected_original_authors=projected_authors,
        profile_struct_order_retained=True, public_value_keys_sorted=True,
        sha256_original_native_core=True, original_profile_digest_body_unchanged=True,
        existing_host_field_indices_unchanged=True, native_jobs_physical_host_field=20,
        paired_composition=after["proof"], input_pins={key: pin(raw) for key, raw in captures.items()},
        executed_authoring_sources={name: pin(raw) for name, raw in loader.captured.items()},
        captured_modules_executed_from_captured_bytes=True, all_inputs_rechecked=True,
        source_only=True, native_qualified=False, public_activated=False,
        original_full_semantic_suite_replayed=False, fresh_cold_admission_executed=False,
        **{key: after["proof"][key] for key in ("functions", "blocks", "operations")})
    final = output / "authored"
    final.mkdir()
    (final / "rea_profiles_value_native_jobs.hepta").write_bytes(after["source"])
    (final / "rea_profiles_value_native_jobs_composition.json").write_bytes(reader.encoded(report))
    print(json.dumps(dict(status="PAIRED_REA_SOURCE_PASS", source=report["source"],
        inverse_exact=True, forward_exact=True, original_value_reproduced=True,
        native_qualified=False, **{key: report[key] for key in ("functions", "blocks", "operations")}),
        sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
