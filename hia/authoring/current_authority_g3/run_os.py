#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the original eleven OS groups with complete current packing custody.

The original loader and transport tests, their 120-second suites, all inner
deadlines, syscall observations and exact TestResult counts remain unchanged.
Only the independent compiler/packing admission and explicit identity records
are replaced. The historical single-B3 qualifier remains an immutable input.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import traceback
import types

HERE = "authoring/current_authority_g3"
ORIGINAL = "authoring/current_authority"
OS_PIN = {"bytes": 17947, "sha256": "3d411abb568690a8eb21037a4a015619c63dde9137296e27462875c6857feb3a"}
SUPPORT_PIN = {"bytes": 19900, "sha256": "c39344587890d58e51dd6d5cb922d13453c773f5fc65943a3e2a9a7abad721c1"}
PACKING_PIN = {"bytes": 19751, "sha256": "4d1e28db30710c881b374c97bf129e0d90db1eaee54b22aca175b1bc8ced2400"}


def require(value, reason):
    if not value:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read(path):
    path = Path(path).absolute()
    before = path.lstat()
    stamp = lambda info: tuple(getattr(info, key) for key in
        ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))
    require(path.resolve(strict=True) == path and stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "canonical complete OS qualification input required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        require(stamp(os.fstat(fd)) == stamp(before), "OS source changed before capture")
        remaining, chunks = before.st_size + 1, []
        while remaining:
            part = os.read(fd, min(remaining, 1 << 20))
            if not part:
                break
            chunks.append(part); remaining -= len(part)
        raw = b"".join(chunks)
        require(len(raw) == before.st_size and stamp(os.fstat(fd)) == stamp(before)
                and stamp(path.lstat()) == stamp(before), "OS source changed during capture")
        return raw
    finally:
        os.close(fd)


def captured(name, path, raw, injected=None):
    require(name not in sys.modules, "OS qualification module is already loaded: " + name)
    result = types.ModuleType(name)
    result.__file__ = str(path)
    result.__dict__.update(injected or {})
    sys.modules[name] = result
    try:
        exec(compile(raw, str(path), "exec", dont_inherit=True), result.__dict__)
    except BaseException:
        if sys.modules.get(name) is result:
            del sys.modules[name]
        raise
    return result


def derive(raw):
    require(pin(raw) == OS_PIN, "complete original OS qualifier differs")
    text = raw.decode()
    start = text.index('        require(compiler.identity == qualified["compiler"]')
    finish = text.index('        view = output / "source-view"\n', start)
    original_admission = text[start:finish]
    require(original_admission.count('pin(read(compiler.compiler))') == 1
            and original_admission.count('metadata == project_manifest(old_metadata, row["buffer_profile"])') == 1,
            "complete original single-producer admission block differs")
    current_admission = '''        admitted_packing = admit_current_packing(compiler, prior, args)
        registry = compiler.authority_sources(output / "source-registry")
        qualified = admitted_packing.report
        profile, provenance = admitted_packing.profile, admitted_packing.provenance
        frame, executable = admitted_packing.frame, admitted_packing.executable
        physical = {str(path): raw for path, raw in admitted_packing.files.items()}
'''
    edits = [
        ('PACK_REPORT = {"bytes": 65986, "sha256": "755ba47c4961b8773993a1c9f654c81c2dbc0c233a44e272a70528a2787072f3"}',
         'PACK_REPORT = selected_actual_packing_report'),
        ('    output.mkdir(mode=0o700)\n',
         '    output.mkdir(mode=0o700)\n    current_driver_output_claimed(output)\n'),
        ('hepta.runtime.current-authority-os-candidate.v1', 'hepta.runtime.current-authority-os-candidate.v2'),
        ('qualified["qualification_author"]["commit"] == "b7e5157ca204019e5f0803b2db49c137ba4616b4"',
         'qualified["qualification_author"]["commit"] == args.packing_producer_commit'),
        ('            compiler_profile=args.compiler_profile)\n',
         '            compiler_profile=args.compiler_profile,\n'
         '            g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)\n'),
        (original_admission, current_admission),
        ('        put(graph, {"compiler_commit": compiler.identity["commit"], "compiler_sha256": compiler.compiler_sha256,\n',
         '        put(graph, {"compiler_commit": compiler.identity["commit"],\n'
         '            "compiler_custody": qualified["compiler_custody"],\n'),
        ('        pack_manifest, _, probe_record = packing.independent_compile(compiler, probe_source)\n',
         '        pack_manifest, probe_record = registry.fixture("os-loader-probe")\n'
         '        require(probe_record["source"] == pin(read(probe_source)),\n'
         '                "complete original registered OS probe source differs")\n'),
        ('            "compiler_commit": compiler.identity["commit"], "compiler_sha256": compiler.compiler_sha256,\n',
         '            "compiler_commit": compiler.identity["commit"], "compiler_custody": compiler.bootstrap(),\n'),
        ('        def recheck():\n            compiler._recheck()\n',
         '        def recheck():\n            compiler._recheck()\n'
         '            admitted_packing.recheck()\n            registry.recheck()\n'),
        ('            admitted_packing=PACK_REPORT, native_packing_layout=qualified["exact_original_layout"],\n',
         '            admitted_packing=PACK_REPORT, native_packing_layout=qualified["exact_original_layout"],\n'
         '            complete_original_packing_buffers=admitted_packing.buffer_proof,\n'
         '            complete_packing_behavior_readback=admitted_packing.behavior_proof,\n'
         '            compiler_custody=compiler.bootstrap(),\n'),
    ]
    for before, after in edits:
        require(text.count(before) == 1, "one complete original OS context required: " + before[:100])
        text = text.replace(before, after, 1)
    inverse = text
    for before, after in reversed(edits):
        require(inverse.count(after) == 1, "current OS qualifier inverse context differs")
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == raw, "whole original OS qualifier source inverse differs")
    trees = [ast.parse(source) for source in (raw, text)]
    for name in ("execute", "rebase_test", "author_identity"):
        nodes = [[node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
                 for tree in trees]
        require(all(len(row) == 1 for row in nodes)
                and ast.dump(nodes[0][0], include_attributes=False) == ast.dump(nodes[1][0], include_attributes=False),
                "complete original OS process, test derivation, or author function changed")
    return text.encode(), {"schema": "hia.current-authority-os-qualifier-source-relation.v1",
        "original": pin(raw), "current": pin(text.encode()), "edits": edits,
        "whole_original_source_inverse_exact": True,
        "original_120_second_suite_executor_ast_exact": True,
        "original_test_literal_identity_deriver_ast_exact": True,
        "complete_test_programs_and_final_eleven_group_counters_unchanged": True,
        "single_b3_metadata_admission_replaced_by_complete_multi_owner_producer_readback": True,
        "native_execution_inferred_from_source": False}


def run(args):
    author = Path(__file__).resolve().parents[2]
    support_raw = read(author / ORIGINAL / "qualify_images.py")
    packing_raw = read(author / ORIGINAL / "qualify_packing.py")
    original = read(author / ORIGINAL / "qualify_os.py")
    require(pin(support_raw) == SUPPORT_PIN and pin(packing_raw) == PACKING_PIN,
            "complete original OS support sources differ")
    support = captured("qualify_images", author / ORIGINAL / "qualify_images.py", support_raw)
    captured("qualify_packing", author / ORIGINAL / "qualify_packing.py", packing_raw)
    _, original_author = support.producer(args.producer_commit)
    names = [HERE + "/run_os.py", HERE + "/packing_readback.py", HERE + "/packing_semantics.py",
             *(ORIGINAL + "/" + name for name in ("qualify_images.py", "qualify_packing.py", "qualify_os.py", "OS_INPUTS.json"))]
    source_rows = {name: support.git_file(author, args.producer_commit, name) for name in names}
    sources = {name: read(author / name) for name in names}
    require(sources[ORIGINAL + "/qualify_os.py"] == original, "OS qualifier source changed")
    runtime = args.runtime.resolve(strict=True)
    current_path = runtime / "scripts/public_current_member_compiler.py"
    current_raw = read(current_path)
    current_pin = support.git_file(runtime, args.expected_runtime_commit, "scripts/public_current_member_compiler.py")
    sys.path.insert(0, str(runtime / "scripts"))
    current = captured("public_current_member_compiler", current_path, current_raw)
    reader = captured("_captured_current_os_packing_readback", author / HERE / "packing_readback.py",
                      sources[HERE + "/packing_readback.py"])
    semantics = captured("_captured_current_os_packing_semantics", author / HERE / "packing_semantics.py",
                         sources[HERE + "/packing_semantics.py"])
    packing_report = read(args.packing / "QUALIFICATION.json")
    require(pin(packing_report)["sha256"] == args.packing_report_sha256,
            "explicit actual packing report pin differs")
    derived, relation = derive(original)
    claims = []
    def claim(path):
        require(not claims and path == args.output.absolute(), "one original OS output claim required")
        claims.append((path, path.stat().st_dev, path.stat().st_ino))
    def admit(owner, prior, actual_args):
        require(actual_args is args and prior == args.packing.resolve(strict=True),
                "actual OS packing source selection changed")
        evidence = reader.PackingEvidence(owner, prior, args.packing_report_sha256,
            args.packing_driver_report, args.packing_driver_report_sha256,
            args.packing_producer_commit, current)
        evidence.behavior_proof = semantics.check(evidence)
        return evidence
    qualifier = captured("_current_original_os_qualifier", author / ORIGINAL / "qualify_os.py", derived,
        {"selected_actual_packing_report": pin(packing_report),
         "current_driver_output_claimed": claim, "admit_current_packing": admit})
    report = {"schema": "hia.current-authority-os-driver.v1", "status": "INCOMPLETE",
        "qualification_author": original_author, "actual_driver_sources": source_rows,
        "actual_public_compiler_source": current_pin, "source_relation": relation,
        "prior_native_packing_report": pin(packing_report), "production_activated": False}
    try:
        result = qualifier.qualify(args)
        require(all(read(author / name) == raw for name, raw in sources.items())
                and read(current_path) == current_raw
                and read(args.packing / "QUALIFICATION.json") == packing_report
                and support.producer(args.producer_commit)[1] == original_author,
                "actual current OS qualification inputs changed")
        report.update(status="PASS", original_qualification_status=result["status"],
            compiler_custody=result["compiler_custody"], runtime_source=result["runtime_source"])
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        if claims:
            output, device, inode = claims[0]
            require((output.stat().st_dev, output.stat().st_ino) == (device, inode), "owned OS output changed")
            with (output / "executed-qualify_os.py").open("xb") as stream:
                stream.write(derived)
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
    for name in ("producer-commit", "compiler-profile", "packing-producer-commit",
                 "packing-report-sha256", "packing-driver-report-sha256"):
        parser.add_argument("--" + name, required=True)
    result = run(parser.parse_args())
    print(json.dumps({"status": result["status"], "original_qualification_status": result["original_qualification_status"]}), flush=True)


if __name__ == "__main__":
    main()
