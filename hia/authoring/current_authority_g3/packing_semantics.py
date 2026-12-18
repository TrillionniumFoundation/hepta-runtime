# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Read the retained current packing behavior without inventing missing raw.

The original thirty mutation calls retained twenty-seven refusal observations,
the exact original test source and counters, but no per-call borrowed arrays.
Those observations stay distinct from the independently retained initial pack.
The two real ELF processes retain full input/output streams; their original
semantic reader is reused with only its old outer-command lookup made explicit.
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import types

REFERENCE = "tests/hia_native/public_authority_ci/owner-reference"
RETAINED = "tests/hia_native/public_authority_ci/authority-retained"
CASE = REFERENCE + "/tests/hia_native/caller_owner_export"
READER = CASE + "/reader.py"
READER_PIN = {"bytes": 32033, "sha256": "4e63297590ed184b3a9a440a80fcd073307ce6ba313dc39664c628151c533025"}
DRIVER = "authoring/current_authority_g3/run_authority.py"
ORIGINAL = "authoring/current_authority"
TEST = RETAINED + "/tests/hia_native/test_authority_packer.py"
COUNTS = RETAINED + "/scripts/hia_native_authority_qualification.py"
PROFILE_CASES = ("magic", "count-eight", "count-ten", "header-reserved-one",
    "header-reserved-two", "root-flags", "root-mask", "root-input", "root-output",
    "root-workspace", "old-codec-capacity", "entropy-flag", "loader-flag",
    "loader-input", "member-reserved", "trailing-byte")
IMAGE_CASES = tuple("actual-image-" + str(index) for index in range(9)) + ("source-tag", "image-tag")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def functions(raw, names, namespace, filename):
    nodes = [node for node in ast.parse(raw).body
             if isinstance(node, ast.FunctionDef) and node.name in names]
    require(len(nodes) == len(names) and {node.name for node in nodes} == set(names),
            "complete original semantic function inventory differs")
    module = ast.Module(body=copy.deepcopy(nodes), type_ignores=[])
    ast.fix_missing_locations(module)
    exec(compile(module, filename, "exec", dont_inherit=True), namespace)
    return {node.name: pin(ast.get_source_segment(raw.decode(), node).encode()) for node in nodes}


def module(raw, path, name):
    result = types.ModuleType(name)
    result.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), result.__dict__)
    return result


def mutation_record(record, test_raw, counts_raw):
    """Check only observations actually retained by the unchanged old body."""
    classes = [node for node in ast.parse(test_raw).body
               if isinstance(node, ast.ClassDef) and node.name == "PackerTests"]
    require(len(classes) == 1, "one complete original packer class required")
    names = {"invoke", "test_native_valid_and_capacity_boundaries",
             "test_native_exact_profile_and_actual_image_pins"}
    methods = [node for node in classes[0].body
               if isinstance(node, ast.FunctionDef) and node.name in names]
    require(len(methods) == 3 and {node.name for node in methods} == names,
            "all three complete original native methods required")
    declarations = [node for node in ast.parse(counts_raw).body if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == "PACKER_COUNTS"
                            for target in node.targets)]
    require(len(declarations) == 1, "one complete original packer counter declaration required")
    original = ast.literal_eval(declarations[0].value)
    active = {"native_packer_calls", "valid_native_packs", "capacity_refusals",
              "profile_refusals", "image_pin_refusals"}
    expected_counts = {name: count if name in active else 0 for name, count in original.items()}
    require({name: expected_counts[name] for name in active} == {
        "native_packer_calls": 30, "valid_native_packs": 1, "capacity_refusals": 2,
        "profile_refusals": 16, "image_pin_refusals": 11}, "complete original active counter domain differs")
    expected_controls = ([{"kind": "native-profile", "case": label, "code": 0xffffffff}
                          for label in PROFILE_CASES] +
                         [{"kind": "native-image", "case": label, "code": 0xffffffff}
                          for label in IMAGE_CASES])
    method_pins = {node.name: pin(ast.get_source_segment(test_raw.decode(), node).encode())
                   for node in methods}
    require(type(record) is dict and set(record) == {"tests_run", "counts", "controls",
        "original_method_sources", "all_selected_original_method_asts_exact", "original_cache_test_methods_executed"},
        "actual mutation record has a different retained evidence schema")
    require(type(record["tests_run"]) is int and record["tests_run"] == 2
            and record["counts"] == expected_counts
            and all(type(value) is int for value in record["counts"].values())
            and record["controls"] == expected_controls
            and all(type(row["code"]) is int for row in record["controls"])
            and record["original_method_sources"] == method_pins
            and record["all_selected_original_method_asts_exact"] is True
            and record["original_cache_test_methods_executed"] is False,
            "complete actual mutation controls, counts, or original methods differ")
    return {"native_calls": 30, "tests_run": 2, "retained_refusal_observations": 27,
        "original_method_sources": method_pins,
        "complete_original_test_result_gate_required_by_executed_source": True,
        "per_call_full_buffer_records_retained": False,
        "serialized_test_result_failure_fields_retained": False,
        "valid_and_capacity_results_supported_by_original_executed_test_bodies": True,
        "initial_full_pack_buffers_are_a_separate_call": True,
        "cache_test_methods_qualified": False}


def kernel_program(reader_raw):
    """Keep every original kernel guard, replacing only an absent argv lookup."""
    require(pin(reader_raw) == READER_PIN, "complete original kernel semantic reader changed")
    selected = [node for node in ast.parse(reader_raw).body
                if isinstance(node, ast.FunctionDef) and node.name == "read_capture"]
    require(len(selected) == 1, "one complete original capture reader required")
    body = selected[0].body
    starts = [index for index, node in enumerate(body)
              if isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "kernel"]
    require(len(starts) == 1 and isinstance(body[-1], ast.Return), "original complete kernel region differs")
    original = copy.deepcopy(body[starts[0]:-1])
    current = copy.deepcopy(original)
    loops = [node for node in current if isinstance(node, ast.For)]
    require(len(loops) == 1, "one complete original kernel process loop required")
    loop = loops[0]
    expected = ast.parse("argv=outer['command'];manifest=Path(argv[argv.index('--manifest')+1])").body
    matches = [index for index in range(len(loop.body) - 1)
               if [ast.dump(node, include_attributes=False) for node in loop.body[index:index+2]] ==
                  [ast.dump(node, include_attributes=False) for node in expected]]
    require(len(matches) == 1, "one historical kernel command lookup required")
    index = matches[0]
    replacement = ast.parse("manifest=actual_manifest").body
    loop.body[index:index+2] = replacement
    restored = copy.deepcopy(current)
    restored_loop = next(node for node in restored if isinstance(node, ast.For))
    restored_loop.body[index:index+1] = copy.deepcopy(expected)
    require([ast.dump(node, include_attributes=False) for node in restored] ==
            [ast.dump(node, include_attributes=False) for node in original],
            "whole original kernel semantic region inverse differs")
    guards = lambda nodes: [ast.dump(node, include_attributes=False)
        for parent in nodes for node in ast.walk(parent)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "require"]
    require(guards(current) == guards(original), "an original kernel semantic refusal changed")
    wrapper = ast.parse("def check_original_kernel():\n    pass\n").body[0]
    wrapper.body = current
    tree = ast.Module(body=[wrapper], type_ignores=[])
    ast.fix_missing_locations(tree)
    return tree, {"original_reader": pin(reader_raw), "whole_original_kernel_region_inverse_exact": True,
        "all_original_kernel_require_asts_exact": True,
        "original_require_count": len(guards(original)),
        "only_adapter": "actual registered graph path replaces old subprocess argv lookup",
        "original_outer_subprocess_command_fabricated": False}


def current_kernel_process(evidence):
    row = evidence.document(evidence.folder / "kernel.process.json")
    require(row == evidence.report["kernel_process"]
            and row["schema"] == "hepta.runtime.current-authority-process.v1"
            and row["label"] == "kernel"
            and row["transport"] == "fork-inherited-actual-current-native-owner"
            and type(row["returncode"]) is int and row["returncode"] == 0
            and row["timed_out"] is False and row["timeout_seconds"] == 60
            and type(row["elapsed_ns"]) is int and 0 < row["elapsed_ns"] <= 61_000_000_000
            and type(row["pid"]) is int and row["pid"] == row["pgid"] > 1
            and row["parent_pid"] == evidence.process["pid"]
            and row["owned_group_cleanup_attempted"] is True,
            "actual current kernel fork or original sixty-second budget differs")
    for field in ("stdout", "stderr"):
        require(pin(evidence.read(evidence.folder / ("kernel." + field))) == row[field],
                "complete actual kernel process stream changed")
    require(evidence.read(evidence.folder / "kernel.stderr") == b"", "actual kernel process wrote stderr")
    return row


def qualifier_source(evidence):
    """Rebuild the exact executed qualifier from its complete captured input."""
    raw = evidence.bound(DRIVER)
    driver = module(raw, evidence.owner.runtime / DRIVER, "_captured_packing_semantic_driver")
    actual = evidence.document(evidence.folder / "CURRENT_G3_DRIVER.json")
    require(actual["schema"] == "hepta.runtime.current-authority-g3-driver.v1"
            and actual["role"] == "packing" and actual["status"] == "PASS"
            and actual["original_qualification_status"] == evidence.report["status"]
            and actual["runtime_source"] == evidence.owner.runtime_tuple
            and actual["compiler_custody"] == evidence.report["compiler_custody"]
            and actual["original_gates_reused"] is True
            and actual["production_activated"] is False
            and actual["new_default_profile_published"] is False,
            "actual complete packing driver qualification differs")
    author = actual["qualification_author"]
    expected_author = evidence.report["qualification_author"]
    matching_author_identity(author, expected_author)
    for name, observed in expected_author["files"].items():
        source = evidence.bound(name)
        require(observed == {**pin(source), "git_blob": hashlib.sha1(
            b"blob " + str(len(source)).encode() + b"\0" + source).hexdigest(), "mode": "100644"},
            "complete original packing author source differs")
    relation = {}
    for role, name in (("serial", "qualify_images.py"), ("packing", "qualify_packing.py")):
        original = evidence.bound(ORIGINAL + "/" + name)
        derived, proof = driver.derive(role, original)
        require(evidence.read(evidence.folder / ("executed-" + name)) == derived,
                "actual executed complete qualifier source differs")
        relation[name] = proof
    require(json.dumps(actual["source_relations"], sort_keys=True, separators=(",", ":"), allow_nan=False)
            == json.dumps(relation, sort_keys=True, separators=(",", ":"), allow_nan=False),
            "actual full qualifier inverse relation differs")
    rows = author["current_driver_sources"]
    names = {DRIVER, ORIGINAL + "/qualify_images.py", ORIGINAL + "/qualify_packing.py"}
    require(set(rows) == names, "complete packing driver source inventory differs")
    for name in names:
        source = evidence.bound(name)
        require(rows[name] == {**pin(source), "git_blob": hashlib.sha1(
            b"blob " + str(len(source)).encode() + b"\0" + source).hexdigest(), "mode": "100644"},
            "actual packing driver source body or Git identity differs")
    public_source = evidence.bound("scripts/public_current_member_compiler.py")
    require(actual["actual_public_compiler_source"] == {**pin(public_source),
        "git_blob": hashlib.sha1(b"blob " + str(len(public_source)).encode() + b"\0" + public_source).hexdigest(),
        "mode": "100644"}, "actual packing compiler adapter source differs")
    return {"driver": pin(raw), "complete_executed_sources_rederived": relation,
            "author": expected_author, "native_calls_executed_by_reader": 0}


def matching_author_identity(driver_author, packing_author):
    """The original support captures three files; packing captures five."""
    support_names = {ORIGINAL + "/" + name for name in ("README.md", "INPUTS.json", "qualify_images.py")}
    packing_names = support_names | {ORIGINAL + "/qualify_packing.py", ORIGINAL + "/PACK_INPUTS.json"}
    require(set(driver_author) == {"commit", "tree", "files", "current_driver_sources"}
            and set(packing_author) == {"commit", "tree", "files"}
            and all(driver_author[key] == packing_author[key] for key in ("commit", "tree"))
            and set(driver_author["files"]) == support_names
            and set(packing_author["files"]) == packing_names
            and all(value == packing_author["files"][name] for name, value in driver_author["files"].items()),
            "actual complete packing/support author domains differ")


def check(evidence):
    """Add complete kernel streams and honestly scoped mutation observations."""
    source = qualifier_source(evidence)
    mutations = evidence.document(evidence.folder / "PACKER_MUTATIONS.json")
    require(mutations == evidence.report["mutations"], "actual mutation report is not its retained observation")
    mutation_proof = mutation_record(mutations, evidence.bound(TEST), evidence.bound(COUNTS))
    outer = current_kernel_process(evidence)
    kernel = evidence.document(evidence.folder / "kernel/summary.json")
    require(kernel == evidence.report["kernel"]
            and evidence.report["complete_original_kernel_body_executed"] is True
            and evidence.report["scope"]["serial_kernel_body_executed"] is True
            and evidence.report["scope"]["original_native_packer_mutations_executed"] is True,
            "actual retained kernel or mutation domain differs")
    reader_raw = evidence.bound(READER)
    cases = module(evidence.bound(CASE + "/cases.py"), evidence.owner.runtime / CASE / "cases.py",
                   "_captured_current_kernel_cases")
    namespace = {"read": evidence.read, "document": evidence.document, "require": require,
        "sha": lambda raw: pin(raw)["sha256"], "Path": Path, "struct": struct, "json": json,
        "os": os, "stat": stat, "capture": evidence.folder, "BASE": "tests/hia_native/caller_owner_export",
        "LIMITS": {"kernel-http": 60, "kernel-stdio": 60},
        "build": {"executable_sha256": pin(evidence.executable)["sha256"]},
        "actual_manifest": evidence.folder / "candidate-graph.json"}
    namespace.update({name: getattr(cases, name) for name in ("TOKEN", "GOOD", "FORBIDDEN", "UNAUTHORIZED", "wire")})
    originals = functions(reader_raw, ("lines", "process", "attributed"), namespace, "<original-kernel-process-reader>")
    originals.update(functions(evidence.bound(CASE + "/common.py"), ("tree_files",), namespace,
                               "<original-complete-tree-reader>"))
    original_process = namespace["process"]
    def process(folder, label):
        if label == "kernel-replay":
            require(folder == evidence.folder, "actual kernel parent capture differs")
            return outer
        require(folder == evidence.folder / "kernel" and label in ("kernel-http", "kernel-stdio"),
                "unregistered actual kernel child process")
        return original_process(folder, label)
    namespace["process"] = process
    program, proof = kernel_program(reader_raw)
    exec(compile(program, "<complete-original-kernel-semantic-guards>", "exec", dont_inherit=True), namespace)
    namespace["check_original_kernel"]()
    evidence.recheck()
    return {"schema": "hia.current-authority-packing-behavior-readback.v1", "status": "PASS",
        "source": source, "mutation_observations": mutation_proof,
        "kernel": {"semantic_source": proof, "complete_original_functions": originals,
            "requests": 12, "original_rows": 16, "actual_elf_processes": 2,
            "actual_parent_process": outer, "full_input_output_streams_read_back": True},
        "serial_493_call_qualification_read_by_this_reader": False,
        "native_calls_executed_by_reader": 0, "production_activated": False}
