#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay the unchanged controller corpus after complete current cache admission.

The eight original test groups, all 122 semantic rows and the original sixty
second child owner are retained. This gate does not qualify the separate
nineteen-role controller installation or the production public route.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import sys
import traceback
import types

HERE = "authoring/current_authority_g3"
ORIGINAL = "authoring/current_authority"
TEST = "tests/hia_native/test_caller_authority.py"
PIN = {"bytes": 11439, "sha256": "ab07f1cd153068677b2a4ac957b144b83df0f58810683b08d2176cdf339b7c1a"}
INPUT_PIN = {"bytes": 12229, "sha256": "0ae4c9be62706e50bcaa02995e22ef2e4e17a0d78fb2d332c2e6ff4ff87c469a"}
IO_PIN = {"bytes": 13448, "sha256": "fdf15bed67c821e94b586c9fbabb0b5ad59dee814e1de44b417acc8dfe8206b2"}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def derive(raw):
    require(pin(raw) == PIN, "complete original controller qualifier differs")
    text = raw.decode()
    edits = [
        ('CACHE_REPORT = {"bytes": 31886, "sha256": "aa7e850e5724832ea6368aad1de3478bea0cd86d0d8dbc5b46dc089c82b48e7f"}',
         'CACHE_REPORT = selected_actual_cache_report'),
        ('    output.mkdir(mode=0o700)\n', '    output.mkdir(mode=0o700)\n    current_controller_claim(output)\n'),
        ('hepta.runtime.current-authority-controller-qualification.v1',
         'hepta.runtime.current-authority-controller-qualification.v2'),
        ('             "fresh_native_compilations": 0, "original_rust_replay_executed": False,\n',
         '             "fresh_cache_business_compilations": 0, "original_rust_replay_executed": False,\n'
         '             "separate_nineteen_role_installation_qualified": False,\n'),
        ('            compiler_profile=args.compiler_profile)\n',
         '            compiler_profile=args.compiler_profile,\n'
         '            g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)\n'),
        ('        require(compiler.identity == cache["compiler"] and pin(compiler.binding_raw) == cache["source_binding"],\n'
         '                "current controller admission differs from actual cache construction")\n',
         '        current_cache_admit(compiler, args)\n'),
        ('        process = execute([sys.executable, "-I", "-B", str(view / TEST)], env, output)\n',
         '        process = execute(current_controller_command(compiler, view, captured[RETAINED + "/" + TEST]), env, output)\n'),
        ('        compiler._recheck()\n',
         '        current_controller_loaded(compiler, view, manifest, scope_manifest, result)\n'
         '        current_cache_evidence(compiler).recheck()\n'
         '        compiler._recheck()\n'),
        ('            source_binding=pin(compiler.binding_raw), compiler=compiler.identity, compiler_image=pin(read(compiler.compiler)),\n',
         '            source_binding=pin(compiler.binding_raw), compiler=compiler.identity,\n'
         '            compiler_custody=compiler.bootstrap(),\n'
         '            actual_cache_cold_image=pin(current_cache_evidence(compiler).cold),\n'
         '            complete_original_cache_readback=current_cache_evidence(compiler).proof(),\n'),
    ]
    for before, after in edits:
        require(text.count(before) == 1, "one complete original controller edit required: " + before[:100])
        text = text.replace(before, after, 1)
    inverse = text
    for before, after in reversed(edits):
        require(inverse.count(after) == 1, "complete controller inverse is ambiguous")
        inverse = inverse.replace(after, before, 1)
    require(inverse.encode() == raw and "compiler.compiler" not in text,
            "whole original controller inverse or multi-owner selection differs")
    before, after = ast.parse(raw), ast.parse(text)
    for name in ("execute", "snapshot"):
        functions = [[node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == name]
                     for tree in (before, after)]
        require(tuple(map(len, functions)) == (1, 1)
                and ast.dump(functions[0][0], include_attributes=False) == ast.dump(functions[1][0], include_attributes=False),
                "complete original controller owner or physical snapshot changed")
    corpus = lambda tree: next(node.value for node in tree.body if isinstance(node, ast.Assign)
        and any(isinstance(target, ast.Name) and target.id == "CORPUS" for target in node.targets))
    require(ast.dump(corpus(before), include_attributes=False) == ast.dump(corpus(after), include_attributes=False),
            "original complete semantic corpus oracle changed")
    return text.encode(), {"schema": "hia.current-controller-complete-source-inverse.v1",
        "original": pin(raw), "current": pin(text.encode()), "edits": edits,
        "whole_original_source_inverse_exact": True,
        "original_sixty_second_owner_ast_exact": True,
        "original_122_row_semantic_corpus_unchanged": True,
        "original_eight_test_bodies_and_exporter_unchanged": True,
        "native_execution_inferred_from_source": False}


def captured_command(rows):
    """Execute exact captured sources inside the original timed child."""
    require(type(rows) is tuple and len(rows) == 3
            and [row[0] for row in rows] == ["hia_native_loader", "authority_native_harness", "__main__"]
            and all(type(row[1]) is str and type(row[2]) is bytes and type(row[3]) is tuple and len(row[3]) == 7
                    for row in rows), "complete original controller source closure required")
    code = '''import os, stat, sys, types
from pathlib import Path
rows = CAPTURED_ROWS
def stamp(info):
    return tuple(getattr(info, name) for name in ("st_dev","st_ino","st_mode","st_nlink","st_size","st_mtime_ns","st_ctime_ns"))
def check():
    for name, filename, expected, identity in rows:
        path=Path(filename)
        assert path.resolve(strict=True)==path
        info=path.lstat()
        assert stat.S_ISREG(info.st_mode) and info.st_nlink==1 and stamp(info)==identity
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        try:
            assert stamp(os.fstat(fd))==identity
            raw=[]; remaining=len(expected)+1
            while remaining:
                part=os.read(fd,min(remaining,1048576))
                if not part: break
                raw.append(part); remaining-=len(part)
            assert b"".join(raw)==expected and stamp(os.fstat(fd))==identity and stamp(path.lstat())==identity
        finally:
            os.close(fd)
check()
try:
    for name, filename, raw, identity in rows[:-1]:
        assert name not in sys.modules
        module=types.ModuleType(name)
        module.__file__=filename
        sys.modules[name]=module
        try:
            exec(compile(raw,filename,"exec",dont_inherit=True),module.__dict__)
        except BaseException:
            if sys.modules.get(name) is module: del sys.modules[name]
            raise
    name, filename, raw, identity=rows[-1]
    sys.argv=[filename]
    namespace={"__name__":"__main__","__file__":filename,"__package__":None,"__spec__":None}
    exec(compile(raw,filename,"exec",dont_inherit=True),namespace)
finally:
    check()
'''
    require(code.count("CAPTURED_ROWS") == 1, "one captured controller source insertion required")
    return [sys.executable, "-I", "-B", "-c", code.replace("CAPTURED_ROWS", repr(rows), 1)]


def loaded_observation(evidence, view, manifest, scope_manifest, result, packing_reader):
    raw = evidence.source_view["tests/hia_native/authority_native_harness.py"]
    require(evidence.io.read(view / "tests/hia_native/authority_native_harness.py") == raw,
            "executed complete controller harness differs")
    namespace = {"ROOT": view, "Path": Path, "hashlib": hashlib, "json": json}
    sources = packing_reader.complete_functions(raw, ("sha", "inspect_loaded"), namespace,
                                               "<complete-original-controller-loaded-admission>")
    paths, profile, observation = namespace["inspect_loaded"](
        manifest.parent / "module_00.json", manifest.parent / "module_08.json", scope_manifest)
    require(len(paths) == len(profile) == len(observation["members"]) == 9
            and evidence.api.encode(observation) == evidence.api.encode(result["loaded_artifacts"]),
            "actual original controller loaded identities differ")
    for index, path in enumerate(paths):
        metadata = json.loads(evidence.read(path), object_pairs_hook=evidence.api.unique)
        row = observation["members"][index]
        require(pin(evidence.read(path))["sha256"] == row["manifest_sha256"]
                and pin(evidence.read(path.parent / metadata["source"]))["sha256"] == row["source_sha256"]
                and pin(evidence.read(path.parent / metadata["image"])) == {
                    "bytes": row["image_bytes"], "sha256": row["image_sha256"]}
                and row["compiler_commit"] == evidence.owner.expected_hepta["commit"]
                and row["compiler_sha256"] == pin(evidence.cold)["sha256"],
                "actual mapped controller source, image or cold cohort differs")
    return {"whole_original_loaded_admission_functions": sources,
        "actual_loaded_observation": observation, "same_actual_twelve_producer_cache": True,
        "separate_nineteen_role_installation_qualified": False}


def run(args):
    author = Path(__file__).resolve().parents[2]
    io_path = author / HERE / "run_os.py"
    io_raw = io_path.read_bytes()
    require(pin(io_raw) == IO_PIN, "complete captured controller IO source differs")
    io = types.ModuleType("_controller_captured_io")
    io.__file__ = str(io_path)
    exec(compile(io_raw, str(io_path), "exec", dont_inherit=True), io.__dict__)
    require(io.read(io_path) == io_raw, "captured controller IO source changed")
    originals = ("qualify_images.py", "qualify_packing.py", "qualify_os.py", "qualify_clear.py", "qualify_cache.py")
    original_bytes = {name: io.read(author / ORIGINAL / name) for name in originals}
    require(pin(original_bytes["qualify_images.py"]) == io.SUPPORT_PIN
            and pin(original_bytes["qualify_packing.py"]) == io.PACKING_PIN,
            "complete original controller support differs")
    for name in originals:
        io.captured(name.removesuffix(".py"), author / ORIGINAL / name, original_bytes[name])
    support = sys.modules["qualify_images"]
    _, author_identity = support.producer(args.producer_commit)
    input_raw = io.read(author / ORIGINAL / "CONTROLLER_INPUTS.json")
    require(pin(input_raw) == INPUT_PIN, "complete original controller input profile differs")
    selected = ("run_controller.py", "cache_readback.py", "run_cache.py", "cache_cold_members.py",
                "run_os.py", "packing_readback.py", "packing_semantics.py")
    names = [HERE + "/" + name for name in selected]
    names += [ORIGINAL + "/" + name for name in
              (*originals, "qualify_controller.py", "CONTROLLER_INPUTS.json", "CACHE_INPUTS.json")]
    source_rows = {name: support.git_file(author, args.producer_commit, name) for name in names}
    source_bytes = {name: io.read(author / name) for name in names}
    require(all(source_bytes[ORIGINAL + "/" + name] == raw for name, raw in original_bytes.items()),
            "original controller support changed before execution")
    runtime = args.runtime.resolve(strict=True)
    current_path = runtime / "scripts/public_current_member_compiler.py"
    current_raw = io.read(current_path)
    current_pin = support.git_file(runtime, args.expected_runtime_commit, "scripts/public_current_member_compiler.py")
    sys.path.insert(0, str(runtime / "scripts"))
    api = io.captured("public_current_member_compiler", current_path, current_raw)
    modules = {}
    for name in ("packing_readback.py", "packing_semantics.py", "run_cache.py", "cache_cold_members.py", "cache_readback.py"):
        modules[name] = io.captured("_controller_captured_" + name.removesuffix(".py"), author / HERE / name,
                                   source_bytes[HERE + "/" + name])
    cache_raw = io.read(args.cache / "QUALIFICATION.json")
    require(pin(cache_raw)["sha256"] == args.cache_report_sha256,
            "explicit actual cache qualification differs")
    derived, relation = derive(source_bytes[ORIGINAL + "/qualify_controller.py"])
    states, claims, loaded = [], [], []
    def claim(path):
        require(not claims and path == args.output.absolute(), "one original exclusive controller output required")
        claims.append((path, path.stat().st_dev, path.stat().st_ino))
    def admit(owner, actual_args):
        require(not states and actual_args is args, "one complete current controller compiler required")
        states.append(modules["cache_readback.py"].CacheEvidence(owner, args, api, io, support,
            modules["packing_readback.py"], modules["packing_semantics.py"],
            modules["run_cache.py"], modules["cache_cold_members.py"]))
    def state(owner):
        require(len(states) == 1 and states[0].owner is owner, "same complete current controller compiler required")
        return states[0]
    def command(owner, view, original_test):
        evidence = state(owner)
        require(original_test == evidence.bound("tests/hia_native/public_authority_ci/authority-retained/" + TEST),
                "complete original controller test differs")
        rows = []
        for name, relative in (("hia_native_loader", "scripts/hia_native_loader.py"),
                               ("authority_native_harness", "tests/hia_native/authority_native_harness.py"),
                               ("__main__", TEST)):
            path = view / relative
            raw = io.read(path)
            require(raw == (original_test if name == "__main__" else evidence.source_view[relative]),
                    "complete captured controller execution source differs")
            info = path.lstat()
            identity = tuple(getattr(info, key) for key in
                ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))
            require(io.read(path) == raw, "controller source changed before command construction")
            rows.append((name, str(path), raw, identity))
        return captured_command(tuple(rows))
    def check_loaded(owner, view, manifest, scope_manifest, result):
        require(not loaded, "one complete actual loaded observation required")
        loaded.append(loaded_observation(state(owner), view, manifest, scope_manifest, result,
                                         modules["packing_readback.py"]))
    qualifier = io.captured("_controller_complete_original_qualifier", author / ORIGINAL / "qualify_controller.py", derived,
        {"selected_actual_cache_report": pin(cache_raw), "current_controller_claim": claim,
         "current_cache_admit": admit, "current_cache_evidence": state,
         "current_controller_command": command, "current_controller_loaded": check_loaded})
    report = {"schema": "hia.current-controller-captured-driver.v1", "status": "INCOMPLETE",
        "qualification_author": author_identity, "actual_driver_sources": source_rows,
        "actual_public_compiler_source": current_pin, "source_relation": relation,
        "production_activated": False, "whole_public_runtime_qualified": False,
        "separate_nineteen_role_installation_qualified": False}
    try:
        result = qualifier.qualify(args)
        require(len(states) == len(loaded) == 1
                and all(io.read(author / name) == raw for name, raw in source_bytes.items())
                and io.read(current_path) == current_raw
                and io.read(args.cache / "QUALIFICATION.json") == cache_raw
                and support.producer(args.producer_commit)[1] == author_identity,
                "complete current controller source changed during qualification")
        states[0].recheck()
        report.update(status="PASS", original_qualification_status=result["status"],
            runtime_source=result["runtime_source"], compiler_custody=result["compiler_custody"],
            result=result["result"], process=result["process"], complete_loaded_admission=loaded[0])
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        if claims:
            output, device, inode = claims[0]
            require((output.stat().st_dev, output.stat().st_ino) == (device, inode), "owned controller output changed")
            with (output / "executed-qualify_controller.py").open("xb") as stream: stream.write(derived)
            with (output / "CURRENT_G3_DRIVER.json").open("xb") as stream:
                stream.write((json.dumps(report, sort_keys=True, indent=2) + "\n").encode())


def main():
    sys.dont_write_bytecode = True
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "cache", "packing", "output", "g3-baseline", "g3-generations",
                 "cache-driver-report", "packing-driver-report"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-commit", "runtime-tree", "hepta-commit", "hepta-tree"):
        parser.add_argument("--expected-" + name, required=True)
    for name in ("producer-commit", "compiler-profile", "cache-producer-commit", "cache-report-sha256",
                 "cache-driver-report-sha256", "packing-producer-commit", "packing-report-sha256",
                 "packing-driver-report-sha256"):
        parser.add_argument("--" + name, required=True)
    result = run(parser.parse_args())
    print(json.dumps({"status": result["status"], "original_qualification_status": result["original_qualification_status"]}), flush=True)


if __name__ == "__main__":
    main()
