#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Rebind the complete native authority packer and execute the original ELF body.

Only the fixed profile's source/image identity constants are rebound in HIA.
Every other function AST, including the original executable adapter, is exact.
This independent candidate gate does not publish a normal public image profile.
"""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import traceback
import types
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_images as support

HERE, REFERENCE, CASE = support.HERE, support.REFERENCE, support.CASE
RETAINED = "tests/hia_native/public_authority_ci/authority-retained"
pin, read, put, require, encode, git = (getattr(support, k) for k in ("pin", "read", "put", "require", "encode", "git"))
PACKER = "native/caller_owner_export_packer.hepta"
PROVENANCE = "native/caller_owner_export_packer_provenance.json"
SCOPE = {"candidate_images_qualified": False, "serial_kernel_body_executed": False,
    "original_native_packer_mutations_executed": False, "original_cache_tests_executed": False,
    "full_loader_transport_domain_executed": False, "current_rust_replay_qualified": False,
    "public_route_qualified": False, "production_activated": False}


def author_identity(expected):
    root = Path(__file__).resolve().parents[2]
    require(git(root, "rev-parse", "HEAD").decode().strip() == expected
            and not git(root, "status", "--porcelain=v1", "--untracked-files=all"),
            "exact clean packing qualification author required")
    names = [HERE + "/" + n for n in
        ("README.md", "INPUTS.json", "qualify_images.py", "qualify_packing.py", "PACK_INPUTS.json")]
    return root, {"commit": expected, "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip(),
                  "files": {n: support.git_file(root, expected, n) for n in names}}


def capture(root, author, expected_commit):
    profile = json.loads(read(author / HERE / "PACK_INPUTS.json"))
    require(profile["schema"] == "hepta.runtime.current-authority-pack-inputs.v1", "pack input contract differs")
    rows = {}
    for name, expected in profile["files"].items():
        require(support.git_file(root, expected_commit, name) == expected, "original pack input changed: " + name)
        rows[name] = read(root / name)
    return profile, rows


def original_functions(raw, names, namespace):
    """Execute selected complete original functions, without changing their ASTs."""
    parsed = ast.parse(raw)
    nodes = [n for n in parsed.body if isinstance(n, ast.FunctionDef) and n.name in names]
    require({n.name for n in nodes} == set(names) and len(nodes) == len(names), "original function inventory differs")
    projected = ast.Module(body=copy.deepcopy(nodes), type_ignores=[])
    ast.fix_missing_locations(projected)
    exec(compile(projected, "<complete-original-authority-functions>", "exec"), namespace)
    return {n.name: pin(ast.get_source_segment(raw.decode(), n).encode()) for n in nodes}


def derive_packer(old, prior_profile, current_profile):
    from hepta.hia_agent_assembly import _parse_assembly_document, render_assembly
    from hepta.hia_program import verify_program
    before = _parse_assembly_document(old)
    after = copy.deepcopy(before)
    edits = []
    require(len(prior_profile["members"]) == len(current_profile["members"]) == 9,
            "whole native packer member inventory differs")
    for index, (prior, current) in enumerate(zip(prior_profile["members"], current_profile["members"], strict=True)):
        stable = set(prior) - {"source_sha256", "image_sha256", "image_bytes"}
        require(stable == set(current) - {"source_sha256", "image_sha256", "image_bytes"}
                and all(prior[k] == current[k] for k in stable), "native packer capability or source path changed")
        changes = [("b0", "v7", prior["image_bytes"], current["image_bytes"])]
        old_tags = struct.unpack("<8Q", bytes.fromhex(prior["source_sha256"] + prior["image_sha256"]))
        new_tags = struct.unpack("<8Q", bytes.fromhex(current["source_sha256"] + current["image_sha256"]))
        changes += [("b" + str(16 + 2*i), "v" + str(110 + 13*i), a, b)
                    for i, (a, b) in enumerate(zip(old_tags, new_tags, strict=True))]
        old_digest = struct.unpack(">8I", bytes.fromhex(prior["image_sha256"]))
        new_digest = struct.unpack(">8I", bytes.fromhex(current["image_sha256"]))
        changes += [("b" + str(32 + 2*i), "v" + str(219 + 11*i), a, b)
                    for i, (a, b) in enumerate(zip(old_digest, new_digest, strict=True))]
        function = after["functions"][21 + index]
        require(function["name"] == "f" + str(21 + index), "original identity function differs")
        for block_id, value_id, a, b in changes:
            # The loader's flags are 8, so its original b8 reuses the existing
            # read-width constant. Every later SSA value is one lower than in
            # the other eight fixed identity functions. Preserve that exact
            # original layout instead of pretending all nine are identical.
            if index == 8 and block_id != "b0":
                value_id = "v" + str(int(value_id[1:]) - 1)
            blocks = [n for n in function["blocks"] if n["id"] == block_id]
            require(len(blocks) == 1, "original native identity block differs")
            ops = [n for n in blocks[0]["ops"] if n["out"] == [{"name": value_id, "type": "u64"}]]
            require(len(ops) == 1 and ops[0] == {"op": "const", "args": [],
                    "out": [{"name": value_id, "type": "u64"}], "attrs": {"value": a}},
                    "original descriptor or independently calculated digest constant differs: "
                    + function["name"] + "/" + block_id + "/" + value_id)
            ops[0]["attrs"]["value"] = b
            edits.append({"function": function["name"], "block": block_id, "value": value_id,
                          "before": a, "after": b})
    verify_program(after)
    inverse = copy.deepcopy(after)
    for row in reversed(edits):
        function = inverse["functions"][int(row["function"][1:])]
        block = next(n for n in function["blocks"] if n["id"] == row["block"])
        op = next(n for n in block["ops"] if n["out"] == [{"name": row["value"], "type": "u64"}])
        require(op["attrs"]["value"] == row["after"], "native packer inverse constant differs")
        op["attrs"]["value"] = row["before"]
    require(inverse == before, "whole original native packer AST inverse differs")
    raw = render_assembly(after).encode()
    require(_parse_assembly_document(raw) == after, "native packer rendering changed its AST")
    return raw, {"original": pin(old), "current": pin(raw), "identity_constants": edits,
                 "all_153_original_identity_contexts_checked": len(edits) == 153,
                 "identity_values_changed": sum(n["before"] != n["after"] for n in edits),
                 "whole_original_ast_inverse_exact": True, "mechanical_elf_adapter_unchanged": True}


def independent_compile(compiler, path):
    from public_current_member_compiler import project_manifest
    source = read(path)
    original = compiler._core.compile("current-authority-candidate-packer", path)
    native_raw = read(original)
    native = json.loads(native_raw)
    projected = original.parent / "current-packer.manifest.json"
    put(projected, project_manifest(native, "standard"))
    saved = {str(p): read(p) for p in (original, projected, original.parent / "build.json",
              original.parent / native["source"], original.parent / native["image"], path)}
    require(read(original.parent / native["source"]) == source
            and native["source_sha256"] == pin(source)["sha256"]
            and json.loads(saved[str(original.parent / "build.json")])["compiler_dependency"] == compiler.identity,
            "candidate native packer compilation differs")
    def opener():
        compiler._recheck()
        require(all(read(Path(n)) == raw for n, raw in saved.items()), "actual native packer source/image/receipt changed")
        return compiler._loader.NativeModule(projected, manifest_sha256=pin(read(projected))["sha256"])
    return projected, opener, {"original_native_manifest": pin(native_raw), "manifest": pin(read(projected)),
        "source": pin(source), "image": pin(read(original.parent / native["image"])),
        "original_compile_receipt": pin(saved[str(original.parent / "build.json")]),
        "runtime_binding_member": False, "independent_source_derivation": True}


def packer_mutations(raw, counts_source, frame, executable, profile, provenance, opener, validator):
    """Execute all three complete original native-method bodies, unchanged."""
    parsed = ast.parse(raw)
    classes = [n for n in parsed.body if isinstance(n, ast.ClassDef) and n.name == "PackerTests"]
    require(len(classes) == 1, "original packer test class differs")
    selected = {"invoke", "test_native_valid_and_capacity_boundaries", "test_native_exact_profile_and_actual_image_pins"}
    nodes = [n for n in classes[0].body if isinstance(n, ast.FunctionDef) and n.name in selected]
    require({n.name for n in nodes} == selected and len(nodes) == 3, "whole original native packer method domain differs")
    count_nodes = [n for n in ast.parse(counts_source).body if isinstance(n, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == "PACKER_COUNTS" for t in n.targets)]
    require(len(count_nodes) == 1, "original packer count declaration differs")
    expected = ast.literal_eval(count_nodes[0].value)
    counts, controls = {name: 0 for name in expected}, []
    namespace = {"struct": struct, "unittest": unittest, "COUNTS": counts, "CONTROLS": controls,
                 "validate_authority_layout": validator}
    current_class = ast.ClassDef(name="CurrentNativePackerTests", bases=[ast.Attribute(value=ast.Name(id="unittest", ctx=ast.Load()),
        attr="TestCase", ctx=ast.Load())], keywords=[], body=copy.deepcopy(nodes), decorator_list=[], type_params=[])
    tree = ast.Module(body=[current_class], type_ignores=[])
    ast.fix_missing_locations(tree)
    exec(compile(tree, "<unchanged-native-packer-test-methods>", "exec"), namespace)
    target = namespace["CurrentNativePackerTests"]
    target.frame, target.executable = frame, executable
    target.profile, target.provenance = profile, provenance
    target.images = []
    target.offsets = []
    cursor = 32
    for row in profile["members"]:
        target.offsets.append(cursor)
        target.images.append(frame[cursor + 128:cursor + 128 + row["image_bytes"]])
        cursor += 128 + row["image_bytes"]
    require(cursor == len(frame), "complete actual native packer frame differs")
    with opener() as packer:
        target.packer = packer
        result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(target))
    require(result.wasSuccessful() and result.testsRun == 2 and not any((result.skipped, result.failures,
            result.errors, result.expectedFailures, result.unexpectedSuccesses)), "original native packer cases failed")
    active = {"native_packer_calls", "valid_native_packs", "capacity_refusals", "profile_refusals", "image_pin_refusals"}
    require(all(counts[name] == (expected[name] if name in active else 0) for name in expected),
            "original native packer invocation/refusal counts differ")
    return {"tests_run": 2, "counts": counts, "controls": controls,
            "original_method_sources": {n.name: pin(ast.get_source_segment(raw.decode(), n).encode()) for n in nodes},
            "all_selected_original_method_asts_exact": True, "original_cache_test_methods_executed": False}


def qualify(args):
    author, producer = author_identity(args.producer_commit)
    root, output = args.runtime.resolve(strict=True), args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(), "fresh pack candidate output required")
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-authority-packing-candidate.v1", "status": "INCOMPLETE",
              "scope": dict(SCOPE), "qualification_author": producer}
    try:
        input_profile, captured = capture(root, author, args.expected_runtime_commit)
        sys.path.insert(0, str(root / "scripts"))
        from public_current_member_compiler import CurrentPublicCompiler
        compiler = CurrentPublicCompiler(root, args.hepta, args.cold, output / "compiler",
            expected_runtime_commit=args.expected_runtime_commit, expected_runtime_tree=args.expected_runtime_tree,
            expected_hepta_commit=args.expected_hepta_commit, expected_hepta_tree=args.expected_hepta_tree,
            compiler_profile=args.compiler_profile)
        profile = json.loads(captured[support.PROFILE])
        profile.update(compiler_commit=compiler.identity["commit"], compiler_sha256=compiler.compiler_sha256)
        images, members = [], []
        for row in profile["members"]:
            path = compiler.compile("current-authority-pack-member-" + str(row["id"]), root / row["source"])
            record = compiler.manifests[str(path)]
            image = read(path.parent / json.loads(read(path))["image"])
            require(pin(image) == record["image"] and pin(read(root / row["source"]))["sha256"] == row["source_sha256"],
                    "current pack member source/image differs")
            row.update(image_sha256=record["image"]["sha256"], image_bytes=record["image"]["bytes"])
            images.append(image)
            members.append({"manifest": os.path.relpath(path, output), "manifest_sha256": pin(read(path))["sha256"]})
        original_profile = json.loads(captured[REFERENCE + "/" + support.PROFILE])
        packer_source, relation = derive_packer(captured[REFERENCE + "/" + PACKER], original_profile, profile)
        generated = output / "generated/current_authority_packer.hepta"
        put(generated, packer_source)
        put(output / "PACKER_SOURCE_RELATION.json", relation)
        provenance = json.loads(captured[REFERENCE + "/" + PROVENANCE])
        provenance.update(profile_sha256=pin(encode(profile))["sha256"], source_sha256=pin(packer_source)["sha256"])
        provenance["current_candidate_rebind"] = {"relation": pin(encode(relation)), "profile": pin(encode(profile)),
                                                "qualification_author": producer["commit"], "candidate_only": True}
        manifest, opener, packer_record = independent_compile(compiler, generated)
        original_namespace = {"hashlib": hashlib, "struct": struct}
        frame_sources = original_functions(captured[REFERENCE + "/scripts/hia_native_owner_export_build.py"],
                                          ("sha", "require", "make_frame"), original_namespace)
        frame = original_namespace["make_frame"](profile, images)
        layout_source = captured[REFERENCE + "/scripts/hia_native_authority_layout.py"]
        layout = support.module("_current_original_authority_layout", root / REFERENCE / "scripts/hia_native_authority_layout.py", layout_source)
        with opener() as packer:
            code, entire_output, workspace = packer.invoke_raw(frame, output_capacity=8 << 20,
                workspace_capacity=1 << 20, output_fill=0xcc, workspace_fill=0xa7)
        require(0 < code < 8 << 20 and entire_output[code:] == b"\xcc" * (len(entire_output) - code),
                "actual native packer result or unused output bytes differ")
        executable = entire_output[:code]
        inspection = layout.validate_authority_layout(executable, frame, profile, provenance)
        for label, raw in (("input", frame), ("output", entire_output), ("workspace", workspace)):
            put(output / "pack" / ("full-" + label + ".bin"), raw)
        binary = output / "native-authority.elf"
        put(binary, executable); binary.chmod(0o500)
        graph = output / "candidate-graph.json"
        put(graph, {"members": members, "profile": profile["members"], "candidate_only": True,
            "executable": binary.name, "executable_sha256": pin(executable)["sha256"]})
        put(output / "candidate-profile.json", profile)
        put(output / "candidate-provenance.json", provenance)
        mutations = packer_mutations(captured[RETAINED + "/tests/hia_native/test_authority_packer.py"],
            captured[RETAINED + "/scripts/hia_native_authority_qualification.py"], frame, executable,
            profile, provenance, opener, layout.validate_authority_layout)
        put(output / "PACKER_MUTATIONS.json", mutations)
        def recheck():
            compiler._recheck()
            require(author_identity(args.producer_commit)[1] == producer
                    and all(read(root / name) == raw for name, raw in captured.items())
                    and read(generated) == packer_source and read(binary) == executable,
                    "packing author, original input or actual native executable changed")
        def kernel():
            recheck()
            folder = root / REFERENCE / CASE
            for name in ("common", "cases", "execution", "kernel"):
                support.module(name, folder / (name + ".py"), captured[REFERENCE + "/" + CASE + "/" + name + ".py"])
            sys.modules["kernel"].run(types.SimpleNamespace(source_root=root, manifest=graph,
                output=output / "kernel", source_pins_sha256=None))
            recheck()
        process = support.run_child("kernel", kernel, output, 60)
        actual = json.loads(read(output / "kernel/summary.json"))
        require(actual["status"] == "PASS" and actual["original_rows"] == 16 and actual["requests"] == 12
                and actual["executable_sha256"] == pin(executable)["sha256"], "complete original native ELF domain differs")
        recheck()
        report["scope"].update(serial_kernel_body_executed=True, original_native_packer_mutations_executed=True)
        report.update(status="CURRENT_NATIVE_PACKER_AND_SERIAL_KERNEL_PASS", runtime_source=compiler.runtime_tuple,
            source_binding=pin(compiler.binding_raw), compiler=compiler.identity, compiler_image=pin(read(compiler.compiler)),
            original_inputs=input_profile, members=compiler.manifests, packer=packer_record,
            source_relation=relation, frame_original_functions=frame_sources, frame=pin(frame),
            executable=pin(executable), exact_original_layout=inspection, mutations=mutations,
            kernel_process=process, kernel=actual, complete_original_kernel_body_executed=True,
            historical_source_pins_reader_executed=False)
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        put(output / "QUALIFICATION.json", report)


if __name__ == "__main__":
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-commit", "runtime-tree", "hepta-commit", "hepta-tree"):
        parser.add_argument("--expected-" + name, required=True)
    parser.add_argument("--producer-commit", required=True)
    parser.add_argument("--compiler-profile", required=True)
    result = qualify(parser.parse_args())
    print(json.dumps({"status": result["status"], "scope": result["scope"]}), flush=True)
