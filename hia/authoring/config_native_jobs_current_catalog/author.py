#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose two admitted source deltas and prove both complete program inverses.

This is a source author. It does not compile or execute a native image, replace
the installed configuration owner, or qualify the public service graph.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import importlib.abc
import importlib.util
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CATALOG_FUNCTION = "f57"
NATIVE_CHANGED = ["f40", "f6", "f71", "f74"]
NATIVE_ADDED = ["f96", "f97", "f98", "f99", "f100", "f101"]
RETAINED = {"f96": "f71", "f97": "f74", "f98": "f6", "f99": "f40"}
WINDOW = (24864, 24936)
LITERAL = (24865, 24929)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def function_digest(function):
    return hashlib.sha256(json.dumps(function, sort_keys=True,
                                    separators=(",", ":")).encode()).hexdigest()


class CapturedHepta(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    """Execute only captured, admitted .py bytes; never a cached .pyc."""

    def __init__(self, root, pins):
        self.root, self.pins = root.resolve(strict=True), pins
        self.captured = {}

    def find_spec(self, fullname, path=None, target=None):
        if fullname != "hepta" and not fullname.startswith("hepta."):
            return None
        relative = fullname.replace(".", "/")
        package = relative + "/__init__.py"
        module = relative + ".py"
        if package in self.pins:
            relative, is_package = package, True
        else:
            relative, is_package = module, False
        require(relative in self.pins, "unadmitted authoring module: " + relative)
        source = self.root / relative
        require(source.resolve(strict=True).is_relative_to(self.root),
                "authoring module escapes captured root")
        raw = source.read_bytes()
        pin = self.pins[relative]
        require(identity(raw) == {key: pin[key] for key in ("bytes", "sha256")},
                "authoring module differs: " + relative)
        self.captured[relative] = raw
        spec = importlib.util.spec_from_loader(fullname, self, origin=str(source),
                                              is_package=is_package)
        spec.loader_state = (relative, raw, is_package)
        return spec

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        relative, raw, is_package = module.__spec__.loader_state
        source = self.root / relative
        module.__file__ = str(source)
        if is_package:
            module.__path__ = [str(source.parent)]
        exec(compile(raw, str(source), "exec"), module.__dict__)

    def recheck(self):
        for relative, raw in self.captured.items():
            require((self.root / relative).read_bytes() == raw,
                    "loaded authoring module changed: " + relative)


def indexed(document):
    functions = document["functions"]
    names = [function["name"] for function in functions]
    require(names == ["f" + str(index) for index in range(len(names))],
            "function index is not dense and ordered")
    return {function["name"]: function for function in functions}


def metadata(document):
    return {key: value for key, value in document.items() if key != "functions"}


def verify_changes(changes, catalog, previous_digest):
    require(len(changes) == 9, "catalog must change exactly nine literal words")
    require([change["address"] for change in changes] == list(range(*WINDOW, 8)),
            "catalog literal addresses differ")
    require([change["output"] for change in changes] ==
            ["v" + str(index) for index in range(110, 135, 3)],
            "catalog literal SSA anchors differ")
    old = b"".join(struct.pack("<Q", change["before"]) for change in changes)
    new = b"".join(struct.pack("<Q", change["after"]) for change in changes)
    start, end = LITERAL[0] - WINDOW[0], LITERAL[1] - WINDOW[0]
    require(old[start:end] == previous_digest.encode("ascii"),
            "old catalog digest bytes differ")
    require(new[start:end] == hashlib.sha256(catalog).hexdigest().encode("ascii"),
            "new catalog digest does not identify the actual catalog")
    require(old[:start] == new[:start] and old[end:] == new[end:],
            "catalog edit overwrites a neighboring literal")
    for change in changes:
        require(change["function"] == CATALOG_FUNCTION and change["block"] == "b0",
                "catalog instruction location differs")
        for key, value_key in (("old_line", "before"), ("new_line", "after")):
            expected = ("  " + change["output"] + ':u64 = const() {"value":' +
                        str(change[value_key]) + "}\n")
            require(change[key] == expected, "catalog source instruction differs")


def catalog_edit(document, changes, reverse=False):
    result = copy.deepcopy(document)
    function = indexed(result)[CATALOG_FUNCTION]
    require(len(function["blocks"]) == 1 and function["blocks"][0]["id"] == "b0",
            "catalog initializer CFG differs")
    ops = function["blocks"][0]["ops"]
    source, destination = ("after", "before") if reverse else ("before", "after")
    for change in changes:
        matches = [(index, operation) for index, operation in enumerate(ops)
                   if operation["out"] == [{"name": change["output"], "type": "u64"}]]
        require(len(matches) == 1, "catalog instruction is missing or duplicated")
        index, operation = matches[0]
        require(operation == dict(op="const", args=[], attrs=dict(value=change[source]),
                                  out=[dict(name=change["output"], type="u64")]),
                "catalog constant instruction differs")
        number = int(change["output"][1:])
        require(index > 0 and index + 1 < len(ops), "catalog write anchor is incomplete")
        require(ops[index - 1] == dict(op="const", args=[],
                    attrs=dict(value=change["address"]),
                    out=[dict(name="v" + str(number - 1), type="u64")]),
                "catalog write address differs")
        require(ops[index + 1] == dict(op="call",
                    args=["v0", "v" + str(number - 1), change["output"]],
                    attrs=dict(function="f77"),
                    out=[dict(name="v" + str(number + 1), type="u64")]),
                "catalog write destination differs")
        operation["attrs"]["value"] = change[destination]
    return result


def native_overlay(baseline, native, target, reverse=False):
    old, new, destination = indexed(baseline), indexed(native), indexed(target)
    require(metadata(baseline) == metadata(native) == metadata(target),
            "nonfunction program metadata differs")
    changed = sorted(name for name in old if new.get(name) != old[name])
    added = [name for name in new if name not in old]
    require(changed == NATIVE_CHANGED and added == NATIVE_ADDED,
            "native_jobs function delta differs")
    for relocated, original in RETAINED.items():
        restored = copy.deepcopy(new[relocated])
        restored["name"] = original
        require(restored == old[original], "retained original function differs")
    require(CATALOG_FUNCTION not in changed, "native_jobs changes catalog initializer")
    expected_names = list(new if reverse else old)
    require(list(destination) == expected_names, "overlay destination function set differs")
    for name in changed:
        require(destination[name] == (new if reverse else old)[name],
                "overlay replacement anchor differs: " + name)
    result = copy.deepcopy(target)
    if reverse:
        for name in added:
            require(destination[name] == new[name], "added function changed: " + name)
        result["functions"] = [copy.deepcopy(old[function["name"]])
            if function["name"] in changed else function
            for function in result["functions"] if function["name"] in old]
    else:
        result["functions"] = [copy.deepcopy(new[function["name"]])
            if function["name"] in changed else function for function in result["functions"]]
        result["functions"].extend(copy.deepcopy(new[name]) for name in added)
    return result


def rejected(label, operation):
    try:
        operation()
    except ValueError:
        return label
    raise ValueError("negative source control was accepted: " + label)


def source_controls(base, native, current, changes):
    controls = []
    bad = copy.deepcopy(changes)
    bad[0]["address"] += 8
    controls.append(rejected("literal_destination_changed",
                             lambda: catalog_edit(base, bad)))
    bad = copy.deepcopy(changes)
    bad[0]["before"] ^= 1
    controls.append(rejected("literal_before_changed", lambda: catalog_edit(base, bad)))
    bad = copy.deepcopy(native)
    bad["functions"][95]["name"] = "f200"
    controls.append(rejected("unexpected_function_identity",
                             lambda: native_overlay(base, bad, current)))
    bad = copy.deepcopy(current)
    target = indexed(bad)["f6"]
    target["effects"] = []
    controls.append(rejected("native_replacement_anchor_changed",
                             lambda: native_overlay(base, native, bad)))
    bad = copy.deepcopy(native)
    bad["functions"][-1]["effects"] = []
    composed = catalog_edit(native, changes)
    controls.append(rejected("added_function_changed_during_inverse",
                             lambda: native_overlay(base, bad, composed, reverse=True)))
    return controls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "native-jobs", "hepta", "compiler-admission", "manifest", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    pins_raw = (HERE / "INPUTS.json").read_bytes()
    pins = json.loads(pins_raw)
    runtime, native_root = args.runtime.resolve(strict=True), args.native_jobs.resolve(strict=True)
    paths = {key: runtime / value for key, value in pins["current_paths"].items()}
    paths.update({key: native_root / value for key, value in pins["native_paths"].items()})
    paths.update(manifest=args.manifest.resolve(strict=True),
                 compiler_admission=args.compiler_admission.resolve(strict=True),
                 author=Path(__file__).resolve(), inputs=HERE / "INPUTS.json")
    captures = {key: path.read_bytes() for key, path in paths.items()}
    admission = captures["compiler_admission"]
    if admission[:2] == b"\x1f\x8b":
        admission = gzip.decompress(admission)
    for key, pin in pins["pins"].items():
        raw = admission if key == "compiler_admission" else captures[key]
        require(identity(raw) == pin, "pinned source differs: " + key)
    manifest = json.loads(captures["manifest"])
    binding = manifest["source_binding"]["files"]
    for key, relative in pins["current_paths"].items():
        require(binding[relative] == identity(captures[key]),
                "current325 manifest binding differs: " + relative)
    compiler = json.loads(admission)
    require(compiler["source_identity"] == pins["compiler_source_identity"],
            "source authoring compiler identity differs")
    require(not any(name == "hepta" or name.startswith("hepta.") for name in sys.modules),
            "authoring environment already imported Hepta")
    loader = CapturedHepta(args.hepta, compiler["source_inputs"])
    sys.meta_path.insert(0, loader)
    from hepta.hia_agent_assembly import assemble_program, render_assembly

    documents = {}
    for key in ("baseline", "current", "native"):
        document = assemble_program(captures[key]).as_dict()
        require(render_assembly(document).encode() == captures[key],
                "complete HIA source roundtrip differs: " + key)
        indexed(document)
        documents[key] = document
    base, current, native = (documents[key] for key in ("baseline", "current", "native"))
    current_proof = json.loads(captures["current_proof"])
    native_proof = json.loads(captures["native_proof"])
    for key, proof in (("current", current_proof), ("native", native_proof)):
        require(proof["source"] == identity(captures[key]) and
                proof["baseline"] == identity(captures["baseline"]) and
                proof["whole_original_program_inverse_exact"],
                "admitted source composition binding differs: " + key)
    require(current_proof["changed_functions"] == [CATALOG_FUNCTION] and
            current_proof["literal_range"] == list(LITERAL), "catalog composition differs")
    require(native_proof["changed_functions"] == NATIVE_CHANGED and
            native_proof["retained_function_destinations"] == RETAINED and
            native_proof["native_jobs_physical_field"] == 20 and
            native_proof["existing_host_field_indices_unchanged"],
            "native_jobs composition differs")
    changes = current_proof["constant_changes"]
    verify_changes(changes, captures["catalog"], current_proof["previous_catalog_sha256"])
    require(catalog_edit(base, changes) == current and
            catalog_edit(current, changes, reverse=True) == base,
            "complete catalog forward/inverse differs")
    require(native_overlay(base, native, base) == native and
            native_overlay(base, native, native, reverse=True) == base,
            "complete native_jobs forward/inverse differs")
    combined_catalog_last = catalog_edit(native, changes)
    combined_native_last = native_overlay(base, native, current)
    require(combined_catalog_last == combined_native_last,
            "catalog and native_jobs deltas do not commute")
    combined = combined_catalog_last
    raw = render_assembly(combined).encode()
    require(assemble_program(raw).as_dict() == combined and
            render_assembly(combined_native_last).encode() == raw,
            "composed whole program byte roundtrip differs")
    restored_native = catalog_edit(combined, changes, reverse=True)
    restored_current = native_overlay(base, native, combined, reverse=True)
    require(restored_native == native and render_assembly(restored_native).encode() == captures["native"],
            "complete native_jobs source inverse differs")
    require(restored_current == current and render_assembly(restored_current).encode() == captures["current"],
            "complete current325 source inverse differs")
    functions = indexed(combined)
    stats = dict(functions=len(functions),
                 blocks=sum(len(function["blocks"]) for function in functions.values()),
                 operations=sum(len(block["ops"]) for function in functions.values()
                                for block in function["blocks"]))
    require(stats == {key: native_proof[key] for key in stats},
            "catalog edit changed the native_jobs module structure")
    require(stats["functions"] <= 128 and stats["blocks"] <= 1536 and
            stats["operations"] <= 8192 and
            all(len(function["blocks"]) <= 256 and
                all(len(block["params"]) <= 16 for block in function["blocks"])
                for function in functions.values()), "composed module exceeds source budget")
    controls = source_controls(base, native, current, changes)
    loader.recheck()
    require(all(path.read_bytes() == captures[key] for key, path in paths.items()),
            "authoring input changed during composition")
    proof = dict(schema="hepta.runtime.native-jobs-current-catalog.author.v1",
        source=identity(raw), baseline=identity(captures["baseline"]),
        current_catalog_source=identity(captures["current"]),
        native_jobs_source=identity(captures["native"]),
        current_manifest=identity(captures["manifest"]),
        current_manifest_source_root=manifest["source_root"],
        catalog={"path": pins["current_paths"]["catalog"], **identity(captures["catalog"])},
        catalog_changed_function=CATALOG_FUNCTION, catalog_constant_changes=changes,
        catalog_literal_range=list(LITERAL), catalog_literal_neighbors_unchanged=True,
        native_jobs_changed_functions=NATIVE_CHANGED, native_jobs_added_functions=NATIVE_ADDED,
        native_jobs_retained_function_destinations=RETAINED,
        native_jobs_physical_host_field=20, existing_host_field_indices_unchanged=True,
        whole_native_jobs_program_inverse_exact=True,
        whole_current_catalog_program_inverse_exact=True,
        both_orders_whole_program_byte_identical=True,
        retained_exact_functions={name: function_digest(function)
            for name, function in functions.items() if name != CATALOG_FUNCTION},
        input_pins={key: identity(value) for key, value in captures.items()},
        compiler_source_identity=compiler["source_identity"],
        executed_authoring_sources={name: identity(value) for name, value in loader.captured.items()},
        captured_modules_executed_from_captured_bytes=True,
        all_inputs_rechecked=True, negative_source_controls=controls,
        source_only=True, fresh_cold_admission_executed=False,
        native_qualified=False, public_activated=False,
        old_path_removed=False, whole_runtime_replaced=False, **stats)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    stem = "config_validation_span_native_jobs_current_catalog"
    (output / (stem + ".hepta")).write_bytes(raw)
    (output / (stem + "_composition.json")).write_bytes(encoded(proof))
    print(json.dumps(dict(status="SOURCE_COMPOSITION_PASS", source=identity(raw),
                         both_inverse_exact=True, commute_exact=True,
                         negative_controls=len(controls), native_qualified=False,
                         **stats), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
