#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the original 35 clear pairs with four actually admitted cold-B3 members.

The selected public compiler retains its complete multi-owner custody. Each of
these four fixed sources must independently select cold-B3 and retain its real
full producer output. The B3 pin in the old pair reader denotes only that actual
producer; it never stands in for the multi-owner compiler descriptor.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import traceback
import types

HERE = "authoring/current_authority_g3"
ORIGINAL = "authoring/current_authority"
CLEAR_PIN = {"bytes": 21840, "sha256": "39add29f42cd63cd4872794b574e885fff8f719077a4d2a76f8291cfe3941c5a"}
INPUT_PIN = {"bytes": 5537, "sha256": "aff0ad70a020c9c5a026481c7752b17a18251c4833d01776fac22b134a8ea905"}
TREE_PIN = {"bytes": 64481, "sha256": "e3de5ef37568e378477832de13cb66f7feeac865c6a86fc0be7532eb4bbd8b89"}
OS_DRIVER_PIN = {"bytes": 13448, "sha256": "fdf15bed67c821e94b586c9fbabb0b5ad59dee814e1de44b417acc8dfe8206b2"}
ROLES = ("before-owner", "after-owner", "before-helper", "after-helper")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def complete_function(raw, name):
    found = [node for node in ast.parse(raw).body
             if isinstance(node, ast.FunctionDef) and node.name == name]
    require(len(found) == 1, "one complete original clear function required: " + name)
    return found[0]


def fixed_sources(originals, assemble):
    """Derive exactly the two original entry probes, retaining every other body."""
    require(set(originals) == {"before.hepta", "candidate.hepta", "probe_entry.txt"},
            "complete fixed clear source domain required")
    values = {"before-owner": originals["before.hepta"], "after-owner": originals["candidate.hepta"]}
    relations = {}
    for side, source in (("before", originals["before.hepta"]), ("after", originals["candidate.hepta"])):
        matches = list(re.finditer(rb"fn f0\([\s\S]*?\nend\n", source))
        require(len(matches) == 1, "one original clear entry required")
        start, end = matches[0].span()
        value = source[:start] + originals["probe_entry.txt"] + source[end:]
        previous, current = assemble(source).as_dict(), assemble(value).as_dict()
        require(previous["functions"][1:] == current["functions"][1:],
                "clear probe changed a complete non-entry function")
        values[side + "-helper"] = value
        relations[side] = {"original": pin(source), "probe": pin(value),
                           "all_non_entry_function_asts_exact": True}
    return values, relations


def derive(raw):
    require(pin(raw) == CLEAR_PIN, "complete original clear qualifier differs")
    text = raw.decode()
    original_compile = ast.get_source_segment(text, complete_function(raw, "compile_image"))
    forwarded = '''def compile_image(compiler, name, source, capture):
    return current_clear_compile_image(compiler, name, source, capture)'''
    edits = [
        (original_compile, forwarded),
        ('    out.mkdir(mode=0o700)\n',
         '    out.mkdir(mode=0o700)\n    current_driver_output_claimed(out)\n'),
        ('hepta.runtime.current-authority-clear-qualification.v1',
         'hepta.runtime.current-authority-clear-qualification.v2'),
        ('            compiler_profile=args.compiler_profile)\n',
         '            compiler_profile=args.compiler_profile,\n'
         '            g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)\n'
         '        current_clear_prepare(compiler, out)\n'),
        ('        require(images["after-owner"]["pin"] == CURRENT_OWNER_IMAGE, "current clear owner differs from serial and OS qualification")\n',
         '        current_clear_check_packed_owner(compiler, images["after-owner"])\n'),
        ('        build = {"compiler": pin(read(compiler.compiler)), "dependency": compiler.identity,\n',
         '        build = {"compiler": current_clear_cold_identity(compiler), "dependency": compiler.identity,\n'
         '                 "compiler_custody": compiler.bootstrap(),\n'
         '                 "all_four_actual_producer_paths": ["cold-b3"] * 4,\n'
         '                 "single_image_pin_scope": "actual-four-cold-b3-member-producer-only",\n'),
        ('("COMPILER_ADMISSION.json", compiler.area / "COMPILER_ADMISSION.json")',
         '("COMPILER_CUSTODY.json", Path(compiler.bootstrap()["record"]))'),
        ('        def recheck():\n            compiler._recheck()\n',
         '        def recheck():\n            compiler._recheck()\n            current_clear_recheck(compiler)\n'),
        ('        current_compiler_identity = pin(read(compiler.compiler))\n',
         '        current_compiler_identity = current_clear_cold_identity(compiler)\n'),
        ('        compiler._recheck()\n        require(identity(args.producer_commit)[1] == producer and\n',
         '        compiler._recheck()\n        current_clear_recheck(compiler)\n'
         '        require(identity(args.producer_commit)[1] == producer and\n'),
        ('            source_binding=pin(compiler.binding_raw), compiler=compiler.identity, build=build, source_relations=relations,\n',
         '            source_binding=pin(compiler.binding_raw), compiler=compiler.identity, build=build, source_relations=relations,\n'
         '            compiler_custody=compiler.bootstrap(), complete_current_producer_readback=current_clear_proof(compiler),\n'),
    ]
    for before, after in edits:
        require(text.count(before) == 1, "one complete clear source context required: " + before[:100])
        text = text.replace(before, after, 1)
    inverse = text
    for before, after in reversed(edits):
        require(inverse.count(after) == 1, "current clear source inverse is ambiguous")
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == raw, "whole original clear qualifier inverse differs")
    for name in ("identity", "derive", "original_tree_proof", "reader_changes"):
        require(ast.dump(complete_function(raw, name), include_attributes=False)
                == ast.dump(complete_function(text, name), include_attributes=False),
                "original clear source or read-only derivation function changed")
    before, after = complete_function(raw, "qualify"), complete_function(text, "qualify")
    original_gate = next(node for node in ast.walk(before) if isinstance(node, ast.Call)
                         and isinstance(node.func, ast.Name) and node.func.id == "require"
                         and any(isinstance(arg, ast.Constant) and arg.value ==
                                 "complete original current clear domain or reader controls differ" for arg in node.args))
    current_gate = next(node for node in ast.walk(after) if isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Name) and node.func.id == "require"
                        and any(isinstance(arg, ast.Constant) and arg.value ==
                                "complete original current clear domain or reader controls differ" for arg in node.args))
    require(ast.dump(original_gate, include_attributes=False) == ast.dump(current_gate, include_attributes=False),
            "original 35-pair/70-call/trap/reader refusal gate changed")
    return text.encode(), {"schema": "hia.current-authority-clear-source-relation.v1",
        "original": pin(raw), "current": pin(text.encode()), "edits": edits,
        "whole_original_source_inverse_exact": True,
        "original_selected_git_object_and_path_proof_ast_exact": True,
        "original_complete_buffer_reader_derivation_ast_exact": True,
        "original_final_35_pairs_70_calls_7_traps_4_refusals_44_probes_gate_exact": True,
        "original_180_second_lane_and_60_second_exchange_bodies_unchanged": True,
        "all_four_members_require_actual_cold_b3_producer_under_multi_owner_custody": True,
        "historical_image_pin_replaced_by_complete_same_runtime_packing_image_binding": True,
        "native_execution_inferred_from_source": False}


class ClearMembers:
    def __init__(self, owner, output, args, api, support, io, packing_reader, semantic_reader, originals, profile):
        require(type(owner) is api.CurrentPublicCompiler and owner._v2 is True,
                "an actual complete current public compiler is required for clear qualification")
        self.owner, self.output, self.api, self.io = owner, output, api, io
        self.compiled, self.captured, self.proofs = {}, {}, {}
        self.expected, self.probe_relations = fixed_sources({name: originals[name] for name in
            ("before.hepta", "candidate.hepta", "probe_entry.txt")}, owner._core.assemble_program)
        self.paths = {"before-owner": output / "source/original/before.hepta",
            "after-owner": owner.runtime / profile["runtime_source"],
            "before-helper": output / "generated/before-helper.hepta",
            "after-helper": output / "generated/after-helper.hepta"}
        require(profile["runtime_source"] == "native/caller_authority.hepta"
                and api.pin(self.expected["after-owner"])["sha256"] == profile["runtime_source_sha256"]
                and owner.binding["sources"].get(profile["runtime_source"]) == api.pin(self.expected["after-owner"]),
                "complete current Runtime caller authority source differs")
        self.packing = packing_reader.PackingEvidence(owner, args.packing, args.packing_report_sha256,
            args.packing_driver_report, args.packing_driver_report_sha256,
            args.packing_producer_commit, api)
        self.packing.behavior_proof = semantic_reader.check(self.packing)
        self.descriptor = owner.bootstrap()
        pair_name = "scripts/public_current_paired_audit.py"
        pair_raw = io.read(owner.runtime / pair_name)
        require(owner.binding["sources"].get(pair_name) == pin(pair_raw),
                "current complete producer reader is outside Runtime source binding")
        helper = types.SimpleNamespace(require=api.require, identity=api.pin, unique=api.unique)
        pair = io.captured("_current_clear_complete_producer_reader", owner.runtime / pair_name, pair_raw)
        self.pair = pair.CompilerPair(owner, {"compiler_custody": self.descriptor,
            "compiler_dependency": owner.identity}, owner._core.profile, owner._core.profile_raw,
            owner._core.area, owner._core.cold, helper)
        self.cold_record = self.pair.custody["cold_compiler"]["image"]
        self.cold_raw = self.pair.read_record(self.cold_record)
        require(pin(self.cold_raw) == owner._core.profile["compiler"], "actual selected cold seed differs")
        self.capture(owner.runtime / pair_name, pair_raw)
        self.recheck()

    def capture(self, path, expected=None):
        path = Path(path).absolute()
        raw = self.io.read(path)
        require(expected is None or raw == expected, "complete clear captured bytes differ")
        require(path not in self.captured or self.captured[path] == raw,
                "clear input changed before capture")
        self.captured[path] = raw
        return raw

    def copy_output(self, path, raw):
        path = Path(path).absolute()
        require(path.is_relative_to(self.output / "capture"), "clear receipt copy escaped its output")
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        require(path.parent.resolve(strict=True) == path.parent, "clear receipt parent is not canonical")
        self.api.write(path, raw)
        self.capture(path, raw)

    def recheck(self):
        self.owner._recheck()
        self.pair.recheck()
        self.packing.recheck()
        require(self.owner.bootstrap() == self.descriptor
                and all(self.io.read(path) == raw for path, raw in self.captured.items()),
                "complete current clear source or producer bytes changed")

    def cold_identity(self):
        require(tuple(self.compiled) == ROLES, "four complete actual clear producers required")
        self.recheck()
        require(self.pair.read_record(self.cold_record) == self.cold_raw,
                "actual four-member cold producer changed")
        return pin(self.cold_raw)

    def compile(self, name, source, capture):
        require(type(name) is str and name in ROLES and name not in self.compiled
                and name == ROLES[len(self.compiled)] and Path(source).absolute() == self.paths[name]
                and Path(capture).absolute() == self.output / "capture",
                "one ordered fixed clear member source is required")
        raw = self.capture(source, self.expected[name])
        self.recheck()
        manifest = self.owner._compile_admitted("current-clear-" + name, Path(source), raw, "standard")
        public = self.owner.admit_member(manifest)
        registration = self.owner.manifests[str(manifest)]
        original_path = Path(registration["original_native_manifest"]["path"])
        original_raw = self.capture(original_path)
        original = json.loads(original_raw, object_pairs_hook=self.api.unique)
        require(original["producer_path"] == "cold-b3" and public["producer_path"] == "cold-b3"
                and registration["source"] == pin(raw)
                and registration["complete_original_producer_directory_preserved"] is True,
                "all four clear members require their actual cold-B3 producer; no bridge substitution")
        image = self.capture(original_path.parent / original["image"])
        require(self.capture(original_path.parent / original["source"]) == raw
                and registration["image"] == pin(image) and original["image_sha256"] == pin(image)["sha256"],
                "complete clear actual source/image relation differs")
        proof = self.pair.admit_inner(original, image)
        require(proof["producer_path"] == "cold-b3"
                and proof["complete_cold_producer"]["source"] == pin(raw)
                and proof["complete_cold_producer"]["published_image"] == pin(image)
                and proof["complete_cold_producer"]["compiler"] == pin(self.cold_raw),
                "complete current cold producer readback differs")
        names = {"path": "images/" + name + ".image.bin", "source": "images/" + name + ".hepta"}
        for target, value in ((capture / names["path"], image), (capture / names["source"], raw)):
            self.copy_output(target, value)
        copied = {}
        for label, filename in (("receipt", "module.receipt.json"), ("manifest", "manifest.json"), ("record", "build.json")):
            data = self.capture(original_path.parent / filename)
            relative = "receipts/" + name + "." + label + ".json"
            self.copy_output(capture / relative, data)
            copied[label] = relative
        inventory = []
        for path in sorted(original_path.parent.rglob("*")):
            require(not path.is_symlink(), "clear original producer contains a symbolic link")
            if path.is_file():
                data = self.capture(path)
                relative = "receipts/" + name + ".producer/" + path.relative_to(original_path.parent).as_posix()
                self.copy_output(capture / relative, data)
                inventory.append({"path": relative, **pin(data)})
            else:
                require(path.is_dir(), "clear original producer has a special entry")
        require(inventory, "complete clear producer inventory is empty")
        self.compiled[name] = manifest
        self.proofs[name] = {"complete_original_producer": proof, "registration": registration,
            "source": pin(raw), "image": pin(image), "copied_complete_producer_files": inventory,
            "producer_path": "cold-b3", "native_target_calls": 0}
        self.copy_output(capture / ("receipts/" + name + ".current-producer.json"), self.api.encode(self.proofs[name]))
        self.recheck()
        return {**names, "pin": pin(image), "source_pin": pin(raw)}, copied

    def check_owner(self, image):
        require(tuple(self.compiled) == ROLES, "all four actual clear members required before identity comparison")
        rows = [row for row in self.packing.profile["members"] if row["source"] == "native/caller_authority.hepta"]
        require(len(rows) == 1 and image["source_pin"] == pin(self.expected["after-owner"])
                and image["source_pin"]["sha256"] == rows[0]["source_sha256"]
                and image["pin"] == {"bytes": rows[0]["image_bytes"], "sha256": rows[0]["image_sha256"]},
                "actual same-Runtime packed owner and fresh clear owner differ")
        self.recheck()

    def proof(self):
        self.cold_identity()
        return {"compiler_custody": self.descriptor, "actual_four_member_cold_producer": pin(self.cold_raw),
            "single_image_pin_denotes_whole_multi_owner_compiler": False,
            "members": self.proofs, "whole_original_entry_probe_relations": self.probe_relations,
            "packing_full_buffer_relation": self.packing.buffer_proof,
            "packing_behavior_readback": self.packing.behavior_proof, "native_target_calls_by_this_reader": 0}


def run(args):
    author = Path(__file__).resolve().parents[2]
    # This already published helper supplies descriptor-safe complete reads and
    # captured-raw execution. Its exact bytes are a separate author dependency.
    helper_path = author / HERE / "run_os.py"
    helper_raw = helper_path.read_bytes()
    require(pin(helper_raw) == OS_DRIVER_PIN, "complete current captured-source helper differs")
    io = types.ModuleType("_clear_captured_source_io")
    io.__file__ = str(helper_path)
    exec(compile(helper_raw, str(helper_path), "exec", dont_inherit=True), io.__dict__)
    require(io.read(helper_path) == helper_raw, "clear IO helper changed")
    support_raw, packing_raw = io.read(author / ORIGINAL / "qualify_images.py"), io.read(author / ORIGINAL / "qualify_packing.py")
    require(io.pin(support_raw) == io.SUPPORT_PIN and io.pin(packing_raw) == io.PACKING_PIN,
            "complete original clear support sources differ")
    support = io.captured("qualify_images", author / ORIGINAL / "qualify_images.py", support_raw)
    io.captured("qualify_packing", author / ORIGINAL / "qualify_packing.py", packing_raw)
    _, author_identity = support.producer(args.producer_commit)
    names = [HERE + "/" + name for name in ("run_clear.py", "run_os.py", "packing_readback.py", "packing_semantics.py")]
    names += [ORIGINAL + "/" + name for name in ("qualify_clear.py", "qualify_images.py", "qualify_packing.py", "CLEAR_INPUTS.json", "CLEAR_GIT_TREES.json")]
    input_raw = io.read(author / ORIGINAL / "CLEAR_INPUTS.json")
    tree_raw = io.read(author / ORIGINAL / "CLEAR_GIT_TREES.json")
    require(pin(input_raw) == INPUT_PIN and pin(tree_raw) == TREE_PIN, "complete original clear source profiles differ")
    input_profile = json.loads(input_raw)
    names += list(input_profile["selected_complete_original_sources"])
    source_rows = {name: support.git_file(author, args.producer_commit, name) for name in names}
    source_bytes = {name: io.read(author / name) for name in names}
    originals = {Path(name).name: source_bytes[name] for name in input_profile["selected_complete_original_sources"]}
    for name, row in input_profile["selected_complete_original_sources"].items():
        require(pin(source_bytes[name]) == {key: row[key] for key in ("bytes", "sha256")},
                "complete selected original clear bytes differ")
    runtime = args.runtime.resolve(strict=True)
    current_path = runtime / "scripts/public_current_member_compiler.py"
    current_raw = io.read(current_path)
    current_pin = support.git_file(runtime, args.expected_runtime_commit, "scripts/public_current_member_compiler.py")
    sys.path.insert(0, str(runtime / "scripts"))
    api = io.captured("public_current_member_compiler", current_path, current_raw)
    reader = io.captured("_clear_captured_packing_reader", author / HERE / "packing_readback.py", source_bytes[HERE + "/packing_readback.py"])
    semantics = io.captured("_clear_captured_packing_semantics", author / HERE / "packing_semantics.py", source_bytes[HERE + "/packing_semantics.py"])
    derived, relation = derive(source_bytes[ORIGINAL + "/qualify_clear.py"])
    claims, states = [], []
    def claim(path):
        require(not claims and path == args.output.absolute(), "one original exclusive clear output required")
        claims.append((path, path.stat().st_dev, path.stat().st_ino))
    def prepare(owner, output):
        require(not states, "one complete clear compiler context required")
        states.append(ClearMembers(owner, output, args, api, support, io, reader, semantics, originals, input_profile))
    def state(owner):
        require(len(states) == 1 and states[0].owner is owner, "same actual clear compiler context required")
        return states[0]
    qualifier = io.captured("_current_original_clear_qualifier", author / ORIGINAL / "qualify_clear.py", derived,
        {"current_driver_output_claimed": claim, "current_clear_prepare": prepare,
         "current_clear_compile_image": lambda owner, name, source, capture: state(owner).compile(name, source, capture),
         "current_clear_check_packed_owner": lambda owner, image: state(owner).check_owner(image),
         "current_clear_cold_identity": lambda owner: state(owner).cold_identity(),
         "current_clear_recheck": lambda owner: state(owner).recheck(),
         "current_clear_proof": lambda owner: state(owner).proof()})
    report = {"schema": "hia.current-authority-clear-driver.v1", "status": "INCOMPLETE",
        "qualification_author": author_identity, "actual_driver_sources": source_rows,
        "actual_public_compiler_source": current_pin, "source_relation": relation,
        "production_activated": False, "whole_public_runtime_qualified": False}
    try:
        result = qualifier.qualify(args)
        require(all(io.read(author / name) == raw for name, raw in source_bytes.items())
                and io.read(current_path) == current_raw and support.producer(args.producer_commit)[1] == author_identity,
                "current clear source changed during qualification")
        report.update(status="PASS", original_qualification_status=result["status"],
            paired_read=result["paired_read"], controls=result["controls"],
            runtime_source=result["runtime_source"], compiler_custody=result["compiler_custody"])
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        if claims:
            output, device, inode = claims[0]
            require((output.stat().st_dev, output.stat().st_ino) == (device, inode), "owned clear output changed")
            with (output / "executed-qualify_clear.py").open("xb") as stream:
                stream.write(derived)
            with (output / "CURRENT_G3_DRIVER.json").open("xb") as stream:
                stream.write((json.dumps(report, sort_keys=True, indent=2) + "\n").encode())


def main():
    sys.dont_write_bytecode = True
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output", "packing", "g3-baseline", "g3-generations", "packing-driver-report"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-commit", "runtime-tree", "hepta-commit", "hepta-tree"):
        parser.add_argument("--expected-" + name, required=True)
    for name in ("producer-commit", "compiler-profile", "packing-producer-commit", "packing-report-sha256", "packing-driver-report-sha256"):
        parser.add_argument("--" + name, required=True)
    result = run(parser.parse_args())
    print(json.dumps({"status": result["status"], "paired_read": result["paired_read"]}), flush=True)


if __name__ == "__main__":
    main()
