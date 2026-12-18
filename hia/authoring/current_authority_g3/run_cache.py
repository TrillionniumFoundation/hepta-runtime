#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run all original cache/packer/checkout tests on an explicit current cold cohort.

All twelve sources must actually select cold-B3 under the full current compiler
descriptor. This compatibility view preserves the original composition builder,
all flat receipt checks, the four unchanged tests and their 120/20/30 budgets.
It never claims that one B3 hash describes the whole multi-owner compiler.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import os
import sys
import traceback
import types

HERE = "authoring/current_authority_g3"
ORIGINAL = "authoring/current_authority"
CACHE_PIN = {"bytes": 22074, "sha256": "270fffbced0ff7f73cb1ef80471d8df9342b52e15d4b89bb9590229b46e71f55"}
INPUT_PIN = {"bytes": 11919, "sha256": "d8e4c7be942c9245120831501a36601107792842b2781923de9b67c725d59c1c"}
IO_PIN = {"bytes": 13448, "sha256": "fdf15bed67c821e94b586c9fbabb0b5ad59dee814e1de44b417acc8dfe8206b2"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def derive(raw):
    require(pin(raw) == CACHE_PIN, "complete original cache qualifier differs")
    text = raw.decode()
    first = text.index('        require(compiler.identity == qualified["compiler"]')
    last = text.index('        view = out / "source-view"\n', first)
    original_admission = text[first:last]
    replacement_admission = '''        current_cache_prepare(compiler, out, args, captured)
        cache_state = current_cache_state(compiler)
        profile_raw, provenance_raw = cache_state.profile_raw, cache_state.provenance_raw
        profile, provenance = cache_state.profile, cache_state.provenance
        packer_source, source_relation = cache_state.packer_source, cache_state.packing.report["source_relation"]
'''
    trees = ast.parse(raw)
    providers = [node for node in ast.walk(trees) if isinstance(node, ast.ClassDef) and node.name == "CurrentCacheBuild"]
    require(len(providers) == 1, "one complete original cache compile provider required")
    original_provider = ast.get_source_segment(text, providers[0])
    require(original_provider.count('compiler._core.compile(name, path)') == 1
            and original_provider.count('project_manifest(original, "standard")') == 2,
            "complete original flat provider body differs")
    edits = [
        ('    out.mkdir(mode=0o700)\n', '    out.mkdir(mode=0o700)\n    current_cache_claim_output(out)\n'),
        ('hepta.runtime.current-authority-cache-qualification.v1', 'hepta.runtime.current-authority-cache-qualification.v2'),
        ('pin(prior_raw) == os_gate.PACK_REPORT', 'pin(prior_raw) == selected_actual_packing_report'),
        ('            compiler_profile=args.compiler_profile)\n',
         '            compiler_profile=args.compiler_profile,\n'
         '            g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)\n'),
        (original_admission, replacement_admission),
        (original_provider,
         'CurrentCacheBuild = current_cache_state(compiler).provider(native_sources, original_source_view, produced)'),
        ('        builder.NativeBuild = CurrentCacheBuild\n',
         '        builder.NativeBuild = CurrentCacheBuild\n        current_cache_state(compiler).install_builder(builder)\n'),
        ('        require(pin(fixture_image) == {"bytes": 22191, "sha256": "a30e8ad9abcbbf9cdd39bb0a783ad8285823baa8fe8206c0af0a94dfa805be67"},\n'
         '                "fresh synthetic entropy fixture differs from the serial qualification")\n',
         '        current_cache_state(compiler).fixture(fixture_image)\n'),
        ('            "compiler_sha256": compiler.compiler_sha256, "members": scope_members, "profile": scope_profile,\n',
         '            "compiler_sha256": current_cache_state(compiler).cold_identity()["sha256"], "members": scope_members, "profile": scope_profile,\n'),
        ('            current_compile_provider="actual complete cold-admitted compiler; complete manifest inverse plus unchanged original receipt checks")\n',
         '            compiler_custody=compiler.bootstrap(),\n'
         '            complete_current_cold_producer_readback=current_cache_state(compiler).proof(),\n'
         '            current_compile_provider="twelve actual cold-B3 members under full multi-owner custody; complete compatibility inverse and unchanged original receipt checks")\n'),
    ]
    for before, after in edits:
        require(text.count(before) == 1, "one complete original cache edit required: " + before[:100])
        text = text.replace(before, after, 1)
    inverse = text
    for before, after in reversed(edits):
        require(inverse.count(after) == 1, "current cache qualifier inverse is ambiguous")
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == raw and "compiler.compiler" not in text
            and "compiler._core.compile" not in text,
            "whole original cache qualifier inverse or multi-owner dispatch differs")
    updated = ast.parse(text)
    function = lambda tree, name: next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name)
    require(ast.dump(function(trees, "child_suite"), include_attributes=False)
            == ast.dump(function(updated, "child_suite"), include_attributes=False),
            "complete original 120-second cache/checkout program owner changed")
    # All test execution and final strict TestResult checks stay in their
    # original full statement sequence. Only explicit admission is replaced.
    original_qualify, current_qualify = function(trees, "qualify"), function(updated, "qualify")
    def region(node):
        body = next(value for value in node.body if isinstance(value, ast.Try)).body
        start = next(index for index, value in enumerate(body)
                     if isinstance(value, ast.FunctionDef) and value.name == "original_program")
        end = next(index for index, value in enumerate(body) if index > start and isinstance(value, ast.Assign)
                   and any(isinstance(target, ast.Subscript) for target in value.targets))
        require(end > start + 4, "complete original test execution and result statements required")
        return ast.Module(body=body[start:end], type_ignores=[])
    require(ast.dump(region(original_qualify), include_attributes=False)
            == ast.dump(region(current_qualify), include_attributes=False),
            "complete original four-test invocation or strict TestResult gate changed")
    return text.encode(), {"schema": "hia.current-authority-cache-source-relation.v1",
        "original": pin(raw), "current": pin(text.encode()), "edits": edits,
        "whole_original_source_inverse_exact": True,
        "original_four_test_program_bytes_and_main_unchanged": True,
        "original_strict_test_result_count_gate_ast_exact": True,
        "original_120_second_suite_and_20_30_second_checkout_budgets_unchanged": True,
        "complete_original_build_authority_body_unchanged": True,
        "all_twelve_members_must_really_compile_through_cold_b3": True,
        "native_execution_inferred_from_source": False}


def run(args):
    author = Path(__file__).resolve().parents[2]
    io_path = author / HERE / "run_os.py"
    io_raw = io_path.read_bytes()
    require(pin(io_raw) == IO_PIN, "complete captured source IO helper differs")
    io = types.ModuleType("_cache_captured_io")
    io.__file__ = str(io_path)
    exec(compile(io_raw, str(io_path), "exec", dont_inherit=True), io.__dict__)
    require(io.read(io_path) == io_raw, "captured cache IO helper changed")
    original_names = ("qualify_images.py", "qualify_packing.py", "qualify_os.py", "qualify_clear.py", "qualify_cache.py")
    originals = {name: io.read(author / ORIGINAL / name) for name in original_names}
    require(pin(originals["qualify_images.py"]) == io.SUPPORT_PIN
            and pin(originals["qualify_packing.py"]) == io.PACKING_PIN,
            "complete original cache support sources differ")
    for name in original_names[:-1]:
        io.captured(name.removesuffix(".py"), author / ORIGINAL / name, originals[name])
    support = sys.modules["qualify_images"]
    _, author_identity = support.producer(args.producer_commit)
    input_raw = io.read(author / ORIGINAL / "CACHE_INPUTS.json")
    require(pin(input_raw) == INPUT_PIN, "complete original cache input profile differs")
    names = [HERE + "/" + name for name in
        ("run_cache.py", "cache_cold_members.py", "run_os.py", "packing_readback.py", "packing_semantics.py")]
    names += [ORIGINAL + "/" + name for name in (*original_names, "CACHE_INPUTS.json")]
    source_rows = {name: support.git_file(author, args.producer_commit, name) for name in names}
    source_bytes = {name: io.read(author / name) for name in names}
    require(all(source_bytes[ORIGINAL + "/" + name] == raw for name, raw in originals.items()),
            "original cache source changed before execution")
    runtime = args.runtime.resolve(strict=True)
    current_path = runtime / "scripts/public_current_member_compiler.py"
    current_raw = io.read(current_path)
    current_pin = support.git_file(runtime, args.expected_runtime_commit, "scripts/public_current_member_compiler.py")
    sys.path.insert(0, str(runtime / "scripts"))
    api = io.captured("public_current_member_compiler", current_path, current_raw)
    readers = {}
    for name in ("packing_readback.py", "packing_semantics.py", "cache_cold_members.py"):
        readers[name] = io.captured("_current_cache_" + name.removesuffix(".py"), author / HERE / name,
                                   source_bytes[HERE + "/" + name])
    packing_raw = io.read(args.packing / "QUALIFICATION.json")
    require(pin(packing_raw)["sha256"] == args.packing_report_sha256,
            "explicit actual packing report differs")
    derived, relation = derive(originals["qualify_cache.py"])
    states, claims = [], []
    def claim(path):
        require(not claims and path == args.output.absolute(), "one original exclusive cache output required")
        claims.append((path, path.stat().st_dev, path.stat().st_ino))
    def prepare(owner, output, actual_args, captured):
        require(not states and actual_args is args and output == args.output.absolute(),
                "one complete current cache context required")
        states.append(readers["cache_cold_members.py"].CacheMembers(owner, output, args, captured, api, io,
            readers["packing_readback.py"], readers["packing_semantics.py"]))
    def state(owner):
        require(len(states) == 1 and states[0].owner is owner, "same actual current cache compiler required")
        return states[0]
    qualifier = io.captured("_current_original_cache_qualifier", author / ORIGINAL / "qualify_cache.py", derived,
        {"selected_actual_packing_report": pin(packing_raw), "current_cache_claim_output": claim,
         "current_cache_prepare": prepare, "current_cache_state": state})
    report = {"schema": "hia.current-authority-cache-driver.v1", "status": "INCOMPLETE",
        "qualification_author": author_identity, "actual_driver_sources": source_rows,
        "actual_public_compiler_source": current_pin, "source_relation": relation,
        "production_activated": False, "whole_public_runtime_qualified": False}
    try:
        result = qualifier.qualify(args)
        require(all(io.read(author / name) == raw for name, raw in source_bytes.items())
                and io.read(current_path) == current_raw
                and io.read(args.packing / "QUALIFICATION.json") == packing_raw
                and support.producer(args.producer_commit)[1] == author_identity,
                "complete current cache source changed during qualification")
        report.update(status="PASS", original_qualification_status=result["status"],
            runtime_source=result["runtime_source"], compiler_custody=result["compiler_custody"],
            result=result["result"], process=result["process"])
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        if claims:
            output, device, inode = claims[0]
            require((output.stat().st_dev, output.stat().st_ino) == (device, inode), "owned cache output changed")
            with (output / "executed-qualify_cache.py").open("xb") as stream: stream.write(derived)
            with (output / "CURRENT_G3_DRIVER.json").open("xb") as stream:
                stream.write((json.dumps(report, sort_keys=True, indent=2) + "\n").encode())


def main():
    sys.dont_write_bytecode = True
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "packing", "output", "g3-baseline", "g3-generations", "packing-driver-report"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-commit", "runtime-tree", "hepta-commit", "hepta-tree"):
        parser.add_argument("--expected-" + name, required=True)
    for name in ("producer-commit", "compiler-profile", "packing-producer-commit", "packing-report-sha256", "packing-driver-report-sha256"):
        parser.add_argument("--" + name, required=True)
    result = run(parser.parse_args())
    print(json.dumps({"status": result["status"], "original_qualification_status": result["original_qualification_status"]}), flush=True)


if __name__ == "__main__":
    main()
