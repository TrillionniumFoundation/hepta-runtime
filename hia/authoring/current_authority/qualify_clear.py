#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare the full original 35 clear cases using four fresh current HIA images.

This independent operator qualification requires the complete current cold
admission. It does not impersonate the historical GitHub Actions package or
claim that its retained D3 image/archive admission ran. The capture's historical
CI-context assertion is replaced explicitly by current artifact custody; the
original native process, buffer, trap, resource and deadline checks are exact.
"""
from __future__ import annotations
import argparse
import ast
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sys
import time
import traceback

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_images as support
import qualify_packing as packing

HERE = support.HERE
pin, read, put, require, encode, git = (getattr(support, k) for k in
    ("pin", "read", "put", "require", "encode", "git"))
CURRENT_OWNER_IMAGE = {"bytes": 127942, "sha256": "950706bc2ccd513ec7b77953c6f70736a08c05645d374100bfe4998b2b3b2363"}
SCOPE = {"current_clear_complete_buffers_qualified": False, "historical_ci_package_executed": False,
    "historical_retained_compiler_image_executed": False, "fresh_current_images": 4,
    "current_rust_replay_qualified": False, "public_route_qualified": False,
    "production_activated": False, "whole_runtime_replaced": False}


def identity(expected):
    root = Path(__file__).resolve().parents[2]
    require(git(root, "rev-parse", "HEAD").decode().strip() == expected and
            not git(root, "status", "--porcelain=v1", "--untracked-files=all"),
            "exact clean current clear qualification author required")
    names = [n.decode() for n in git(root, "ls-files", "-z", "--", HERE).split(b"\0") if n]
    rows = {n: support.git_file(root, expected, n) for n in names}
    return root, {"commit": expected, "tree": git(root, "rev-parse", "HEAD^{tree}").decode().strip(), "files": rows}


def derive(raw, changes):
    text = raw.decode()
    for old, new in changes:
        require(old and new and text.count(old) == 1, "original clear qualification context differs")
        text = text.replace(old, new, 1)
    inverse = text
    for old, new in reversed(changes):
        require(inverse.count(new) == 1, "current clear qualification inverse is ambiguous")
        inverse = inverse.replace(new, old, 1)
    require(inverse.encode() == raw, "whole original clear qualification inverse differs")
    ast.parse(text)
    return text.encode(), {"original": pin(raw), "current": pin(text.encode()), "changes": changes,
        "whole_original_inverse_exact": True, "historical_environment_or_archive_admission_claimed": False}


def original_tree_proof(inputs, proof):
    """Verify complete original commit/path objects without retaining old refs.

    The proof retains the actual commit and full raw Git trees, not a list of
    invented path hashes. Every object is rehashed with Git's typed framing;
    every selected blob is reached from that original commit's exact root tree.
    """
    require(proof["schema"] == "hepta.runtime.selected-source-git-tree-proof.v1"
            and proof["full_historical_archive_claimed"] is False, "original selected Git proof differs")
    objects, used = {}, set()
    for oid, item in proof["complete_selected_path_objects"].items():
        raw = base64.b64decode(item["raw_base64"], validate=True)
        kind = item["kind"]
        require(kind in ("commit", "tree") and pin(raw) == {k: item[k] for k in ("bytes", "sha256")}
                and hashlib.sha1(kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == oid,
                "complete original Git object differs")
        objects[oid] = (kind, raw)
    def tree(oid):
        require(oid in objects and objects[oid][0] == "tree", "original selected path tree is missing")
        used.add(oid)
        raw, rows, at = objects[oid][1], {}, 0
        while at < len(raw):
            end = raw.find(b"\0", at)
            require(end >= at and end + 21 <= len(raw), "original Git tree framing differs")
            mode, name = raw[at:end].split(b" ", 1)
            require(name not in rows and name and b"/" not in name and name not in (b".", b".."),
                    "original Git tree path is ambiguous")
            rows[name] = (mode, raw[end + 1:end + 21].hex())
            at = end + 21
        require(at == len(raw), "original Git tree length differs")
        return rows
    result = {}
    for name, row in inputs["selected_complete_original_sources"].items():
        commit = row["source_commit"]
        require(commit == proof["original_commit"] and commit in objects and objects[commit][0] == "commit",
                "original selected commit is missing")
        used.add(commit)
        first = objects[commit][1].split(b"\n", 1)[0]
        require(first.startswith(b"tree ") and len(first) == 45, "original commit root tree differs")
        current = first[5:].decode()
        parts = Path(row["source_path"]).parts
        require(parts and not Path(row["source_path"]).is_absolute() and ".." not in parts,
                "original selected source path differs")
        for index, part in enumerate(parts):
            rows = tree(current)
            require(part.encode() in rows, "original selected source is absent from its Git tree")
            mode, current = rows[part.encode()]
            require(mode == (b"100644" if index == len(parts) - 1 else b"40000"),
                    "original selected Git entry kind differs")
        require(current == row["git_blob_sha1"], "original selected blob differs from its actual Git path")
        result[name] = current
    require(used == set(objects), "selected original Git object proof has unused entries")
    return result


def compile_image(compiler, name, source, capture):
    """Use the complete admitted current compiler, preserving its real receipt."""
    raw = read(source)
    manifest = compiler._core.compile("current-clear-" + name, source)
    native_raw = read(manifest)
    native = json.loads(native_raw)
    record_raw = read(manifest.parent / "build.json")
    record = json.loads(record_raw)
    receipt_raw = read(manifest.parent / "module.receipt.json")
    receipt = json.loads(receipt_raw)
    image = read(manifest.parent / native["image"])
    require(read(manifest.parent / native["source"]) == raw and native["source_sha256"] == pin(raw)["sha256"]
            and native["image_sha256"] == pin(image)["sha256"]
            and native["compiler_commit"] == compiler.identity["commit"]
            and native["compiler_sha256"] == compiler.compiler_sha256
            and native["qualification"] == "original_native_cold_admission"
            and record["compiler_dependency"] == compiler.identity and record["compile_receipt"] == receipt,
            "actual current clear source, manifest or native receipt differs")
    require(receipt["status"] == "returned" and receipt["abi_status"] == 0
            and receipt["source_unchanged"] is True and receipt["forbidden_compiler_modules_loaded"] == []
            and receipt["artifact_sha256"] == compiler.compiler_sha256
            and receipt["input_sha256"] == pin(raw)["sha256"]
            and receipt["produced_sha256"] == pin(image)["sha256"] and receipt["produced_bytes"] == len(image),
            "complete actual current compilation did not return its admitted image")
    names = {"path": "images/" + name + ".image.bin", "source": "images/" + name + ".hepta"}
    put(capture / names["path"], image)
    put(capture / names["source"], raw)
    copied = {}
    for label, value in (("receipt", receipt_raw), ("manifest", native_raw), ("record", record_raw)):
        path = "receipts/" + name + "." + label + ".json"
        put(capture / path, value)
        copied[label] = path
    return {**names, "pin": pin(image), "source_pin": pin(raw)}, copied


def reader_changes(raw):
    text = raw.decode()
    start = text.index("    package=json.loads(regular(source/'PACKAGE.json'));")
    end = text.index("    image_rows=build['images'];", start)
    original_admission = text[start:end]
    return [("import cases,archive_stream,restore\n", "import cases\n"),
        (original_admission, "    build=current_source_admission(root,source)\n"),
        ("need(image_rows['before-owner']['pin']=={'bytes':128422,'sha256':'795da0a7234853e9e1afbf8f993321a2f12aa86f16c06a6374a1913473693417'},'retained production owner image')",
         "need(image_rows['before-owner']['pin']==CURRENT_BEFORE_IMAGE,'fresh current compiler before-owner image')"),
        ("name in ('after-owner','before-helper','after-helper')", "name in ('before-owner','after-owner','before-helper','after-helper')")]


def qualify(args):
    author, producer = identity(args.producer_commit)
    runtime, out = args.runtime.resolve(strict=True), args.output.absolute()
    require(out.parent.resolve(strict=True) == out.parent and not out.exists(), "fresh current clear output required")
    out.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-authority-clear-qualification.v1", "status": "INCOMPLETE",
              "scope": dict(SCOPE), "qualification_author": producer}
    try:
        input_profile = json.loads(read(author / HERE / "CLEAR_INPUTS.json"))
        require(input_profile["schema"] == "hepta.runtime.current-authority-clear-inputs.v1", "clear input profile differs")
        tree_proof_raw = read(author / HERE / "CLEAR_GIT_TREES.json")
        tree_paths = original_tree_proof(input_profile, json.loads(tree_proof_raw))
        originals = {}
        for name, row in input_profile["selected_complete_original_sources"].items():
            raw = read(author / name)
            require(tree_paths[name] == row["git_blob_sha1"] and pin(raw) == {k: row[k] for k in ("bytes", "sha256")}
                    and hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest() == row["git_blob_sha1"],
                    "complete selected historical clear source differs")
            originals[Path(name).name] = raw
        require(len(originals) == 13, "complete selected clear source inventory differs")
        sys.path.insert(0, str(runtime / "scripts"))
        from public_current_member_compiler import CurrentPublicCompiler
        compiler = CurrentPublicCompiler(runtime, args.hepta, args.cold, out / "compiler",
            expected_runtime_commit=args.expected_runtime_commit, expected_runtime_tree=args.expected_runtime_tree,
            expected_hepta_commit=args.expected_hepta_commit, expected_hepta_tree=args.expected_hepta_tree,
            compiler_profile=args.compiler_profile)
        require(read(runtime / input_profile["runtime_source"]) == originals["candidate.hepta"]
                and pin(originals["candidate.hepta"])["sha256"] == input_profile["runtime_source_sha256"],
                "actual current Runtime clear source differs")
        source = out / "source"
        for name, raw in originals.items():
            put(source / "original" / name, raw)
        put(source / "observer.S", originals["observer.S"])
        original_author = support.module("_current_clear_original_author", source / "original/author.py", originals["author.py"])
        source_proof = original_author.verify(originals["before.hepta"], originals["candidate.hepta"], originals["zero_helper.txt"])
        capture = out / "capture"
        capture.mkdir(mode=0o700)
        from hepta.hia_agent_assembly import assemble_program
        sources = {"before-owner": source / "original/before.hepta", "after-owner": runtime / input_profile["runtime_source"]}
        probe_relations = {}
        for side, raw in (("before", originals["before.hepta"]), ("after", originals["candidate.hepta"])):
            matches = list(re.finditer(rb"fn f0\([\s\S]*?\nend\n", raw))
            require(len(matches) == 1, "original clear probe entry differs")
            begin, end = matches[0].span()
            changed = raw[:begin] + originals["probe_entry.txt"] + raw[end:]
            left, right = assemble_program(raw).as_dict(), assemble_program(changed).as_dict()
            require(left["functions"][1:] == right["functions"][1:], "clear probe changed an owner function")
            probe_relations[side] = {"original": pin(raw), "probe": pin(changed), "all_non_entry_function_asts_exact": True}
            sources[side + "-helper"] = out / "generated" / (side + "-helper.hepta")
            put(sources[side + "-helper"], changed)
        images, compiles = {}, {}
        for name in ("before-owner", "after-owner", "before-helper", "after-helper"):
            images[name], compiles[name] = compile_image(compiler, name, sources[name], capture)
        require(images["after-owner"]["pin"] == CURRENT_OWNER_IMAGE, "current clear owner differs from serial and OS qualification")
        retained = support.module("retained_pairs", source / "original/retained_pairs.py", originals["retained_pairs.py"])
        cases = support.module("cases", source / "original/cases.py", originals["cases.py"])
        observer = capture / "observer"
        observer.mkdir(mode=0o700)
        command_namespace = {"subprocess": __import__("subprocess"), "time": time,
                             "pin": retained.pin, "put": lambda path, value: path.write_bytes(encode(value))}
        command_sources = packing.original_functions(originals["run.py"], ("command",), command_namespace)
        command_namespace["command"](observer, "assemble", ["as", "--64", "-o", str(observer / "observer.o"), str(source / "original/observer.S")])
        command_namespace["command"](observer, "link", ["ld", "-m", "elf_x86_64", "-z", "noexecstack", "-o", str(observer / "observer.elf"), str(observer / "observer.o")])
        build = {"compiler": pin(read(compiler.compiler)), "dependency": compiler.identity,
                 "fresh_leaf_compiles": 4, "retained_owner_images": 0, "images": images, "compiles": compiles,
                 "observer": pin(read(observer / "observer.elf")), "historical_retained_build_claimed": False}
        put(capture / "BUILD.json", build)
        for name, path in (("source-binding.json", runtime / "native/runtime_mcp_sources.json"),
                           ("COMPILER_ADMISSION.json", compiler.area / "COMPILER_ADMISSION.json"),
                           ("CURRENT_LOADER_RELATION.json", compiler.area / "CURRENT_LOADER_RELATION.json")):
            put(capture / "admission" / name, read(path))
        capture_raw, capture_relation = derive(originals["capture.py"], [
            ("assert os.environ.get('GITHUB_ACTIONS')=='true'", "assert current_qualification_admitted()")])
        reader_raw, reader_relation = derive(originals["read_pairs.py"], reader_changes(originals["read_pairs.py"]))
        put(source / "capture.py", capture_raw)
        put(source / "read_pairs.py", reader_raw)
        relations = {"capture": capture_relation, "reader": reader_relation, "helper_probes": probe_relations,
                     "source_proof": source_proof, "original_inputs": input_profile,
                     "complete_original_commit_and_path_trees": pin(tree_proof_raw),
                     "original_capture_native_logic_and_deadlines_unchanged": True,
                     "all_original_complete_buffer_and_trap_comparisons_unchanged": True,
                     "operator_cold_admission_replaces_historical_ci_context": True}
        put(source / "SOURCE_RELATIONS.json", relations)
        shutil.copytree(source, capture / "source")
        source_bytes = {p.relative_to(source).as_posix(): read(p) for p in source.rglob("*") if p.is_file()}
        admission_bytes = {p.relative_to(capture).as_posix(): read(p) for sub in ("admission", "receipts")
                           for p in (capture / sub).rglob("*") if p.is_file()}
        build_bytes = read(capture / "BUILD.json")
        actual_artifacts = {str(capture / row[key]): read(capture / row[key]) for row in images.values() for key in ("path", "source")}
        actual_artifacts[str(observer / "observer.elf")] = read(observer / "observer.elf")
        admitted = [True]
        def custody():
            return admitted[0] and all(read(Path(path)) == raw for path, raw in actual_artifacts.items())
        native_capture = support.module("_current_clear_capture", source / "capture.py", capture_raw)
        native_capture.current_qualification_admitted = custody
        lane_namespace = {"time": time, "signal": signal, "cases": cases, "capture": native_capture,
                          "pin": retained.pin, "save": retained.save, "Path": Path, "json": json}
        lane_sources = packing.original_functions(originals["run.py"], ("put", "run_pairs"), lane_namespace)
        def recheck():
            compiler._recheck()
            require(identity(args.producer_commit)[1] == producer and custody()
                    and read(runtime / input_profile["runtime_source"]) == originals["candidate.hepta"]
                    and all(read(source / name) == raw for name, raw in source_bytes.items()),
                    "current clear author, Runtime, compiler or source changed")
        recheck()
        lane_namespace["run_pairs"](capture, build)
        recheck()
        admitted[0] = False
        # The reader must be self-contained inside its read-only roots. The
        # compiler file is verified before activation, then its actual identity
        # is retained by value rather than read from outside those roots.
        current_compiler_identity = pin(read(compiler.compiler))
        def reader_admission(root, actual_source):
            require(actual_source == source, "independent current clear source root differs")
            require({p.relative_to(source).as_posix() for p in source.rglob("*") if p.is_file()} == set(source_bytes)
                    and {p.relative_to(root / "source").as_posix() for p in (root / "source").rglob("*") if p.is_file()} == set(source_bytes),
                    "complete current clear source inventory differs")
            require(all(read(source / name) == raw == read(root / "source" / name) for name, raw in source_bytes.items())
                    and read(root / "BUILD.json") == build_bytes
                    and all(read(root / name) == raw for name, raw in admission_bytes.items()),
                    "complete current source, cold admission or native compile receipt differs")
            require(build["fresh_leaf_compiles"] == 4 and build["retained_owner_images"] == 0
                    and build["compiler"] == current_compiler_identity, "fresh current image domain differs")
            return json.loads(build_bytes)
        paired_reader = support.module("read_pairs", source / "read_pairs.py", reader_raw)
        paired_reader.current_source_admission = reader_admission
        paired_reader.CURRENT_BEFORE_IMAGE = images["before-owner"]["pin"]
        guard_module = support.module("read_only_guard", source / "original/read_only_guard.py", originals["read_only_guard.py"])
        guarded = guard_module.guarded(lambda: paired_reader.read(capture, source), roots=[capture, source], foreign_path="/proc/self/status")
        put(out / "READONLY.json", guarded)
        controls = support.module("_current_clear_controls", source / "original/controls.py", originals["controls.py"])
        refusals = controls.run(capture, source, out / "reader-controls")
        compiler._recheck()
        require(identity(args.producer_commit)[1] == producer and
                all(read(Path(path)) == raw for path, raw in actual_artifacts.items()), "final clear artifact or source custody differs")
        result = guarded["evidence"]
        require(result["status"] == "COMPLETE_CALLER_CLEAR_BUFFER_DIFFERENTIAL_PASS"
                and result["pairs"] == 35 and result["actual_native_calls_retained"] == 70
                and result["actual_trap_pairs"] == 7 and len(guarded["probes"]) == 11
                and refusals["refusals"] == 4 and refusals["guard_probes"] == 44,
                "complete original current clear domain or reader controls differ")
        report["scope"]["current_clear_complete_buffers_qualified"] = True
        report.update(status="CURRENT_HIA_CLEAR_35_COMPLETE_BUFFER_PAIRS_PASS", runtime_source=compiler.runtime_tuple,
            source_binding=pin(compiler.binding_raw), compiler=compiler.identity, build=build, source_relations=relations,
            original_lane_functions=lane_sources, original_assembler_driver=command_sources, paired_read=result,
            readonly_report=pin(read(out / "READONLY.json")), controls=refusals,
            original_60_second_exchanges_and_180_second_lane_preserved=True,
            historical_ci_environment_claimed=False, original_full_historical_archive_reader_executed=False)
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        put(out / "QUALIFICATION.json", report)


if __name__ == "__main__":
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-commit", "runtime-tree", "hepta-commit", "hepta-tree"):
        parser.add_argument("--expected-" + name, required=True)
    parser.add_argument("--producer-commit", required=True)
    parser.add_argument("--compiler-profile", required=True)
    outcome = qualify(parser.parse_args())
    print(json.dumps({"status": outcome["status"], "scope": outcome["scope"], "paired_read": outcome["paired_read"]}), flush=True)
