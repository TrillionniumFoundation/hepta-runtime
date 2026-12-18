#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify current helper candidates before authoring their fixed image profile.

This private author has its own exact Git source tuple. Runtime/compiler inputs
are independently admitted from the selected complete checkout. A candidate is
never accepted by the normal builder merely because it was freshly compiled.
All original service helper native gates must pass before a profile is emitted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import traceback
import types

SELF = "authoring/current_service_helper_g3/qualify_service_helper_images_g3.py"
IMAGE_MODULE = "scripts/public_current_service_helper_images_g3.py"
HELPER_MODULE = "scripts/public_current_service_helper_g3.py"
LEGACY_COMPILER = {"commit": "d3e2c90173cf733e42b299d0c4274df4b593a12f",
                   "tree": "8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49"}
LEGACY_GENERATION = "bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encode(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def write(path, value):
    with Path(path).open("xb") as stream:
        stream.write(encode(value))


def producer(args):
    root = Path(__file__).resolve().parents[2]
    def git(*words):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *words],
                                       timeout=30)
    source = {"commit": git("rev-parse", "HEAD").decode().strip(),
              "tree": git("rev-parse", "HEAD^{tree}").decode().strip()}
    require(source["commit"] == args.producer_commit
            and not git("status", "--porcelain", "--untracked-files=all"),
            "exact clean qualification author source required")
    files = {}
    prefix = git("rev-parse", "--show-prefix").decode().strip()
    for name in (SELF, IMAGE_MODULE):
        path = root / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and path.resolve(strict=True) == path, "qualification author source custody differs")
        raw = path.read_bytes()
        require(raw == git("show", "HEAD:" + prefix + name), "qualification author differs from Git")
        files[name] = pin(raw)
    return root, {"source": source, "files": files}


def load(args):
    source, identity = producer(args)
    root = args.runtime.resolve(strict=True)
    sys.path.insert(0, str(root / "scripts"))
    from public_current_member_compiler import read
    helper_path = root / HELPER_MODULE
    helper_raw = read(helper_path)
    helper = types.ModuleType("_captured_qualification_helper_g3")
    helper.__file__ = str(helper_path)
    exec(compile(helper_raw, str(helper_path), "exec", dont_inherit=True), helper.__dict__)
    require(helper.SELF == HELPER_MODULE and read(helper_path) == helper_raw,
            "complete qualification helper source changed")
    path = source / IMAGE_MODULE
    raw = helper.read(path)
    require(pin(raw) == identity["files"][IMAGE_MODULE], "captured qualification image author differs")
    images = types.ModuleType("_qualified_service_image_author_g3")
    images.__file__ = str(path)
    images._captured_helper = helper
    exec(compile(raw, str(path), "exec", dont_inherit=True), images.__dict__)
    require(helper.read(path) == raw and producer(args)[1] == identity,
            "qualification source changed during captured execution")
    return root, helper, images, identity


def compiler(args, output):
    from public_current_member_compiler import CurrentPublicCompiler
    return CurrentPublicCompiler(args.runtime, args.hepta, args.cold, output,
        compiler_profile=args.compiler_profile,
        expected_runtime_commit=args.expected_runtime_commit,
        expected_runtime_tree=args.expected_runtime_tree,
        expected_hepta_commit=args.expected_hepta_commit,
        expected_hepta_tree=args.expected_hepta_tree,
        g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)


def stage(args):
    root, helper, images, author_identity = load(args)
    output = args.output.absolute()
    require(not output.exists() and output.parent.resolve(strict=True) == output.parent,
            "fresh candidate stage output required")
    report = {"schema": "hepta.runtime.current-helper-candidate-stage.v2", "stage": args.stage,
              "status": "INCOMPLETE", "scope": images.SCOPE, "qualification_author": author_identity}
    try:
        build = compiler(args, output.parent / (output.name + "-compiler"))
        captured = helper.captured_inputs(root, build)
        inputs = args.inputs.resolve(strict=True)
        require(all(helper.read(inputs / destination) == captured[name]
                    for name, destination in helper.COPIES.items()), "whole candidate helper inputs differ")
        arguments = types.SimpleNamespace(runtime=root, hepta=build.hepta, compiler=build.hepta,
            inputs=inputs, output=output, actor=args.actor)
        relations = {}
        admitted = {}
        if args.stage == "actor":
            original, relations[helper.ACTOR] = images.current_actor(root)
            def admit(builder, name, source, manifest, expected):
                require(builder is build and Path(source).stem == name, "candidate compiler owner differs")
                row = images.actual_member(build, source, manifest)
                require(row["path"] not in admitted, "candidate image repeated")
                admitted[row["path"]] = row
            original.construct(arguments, build, admit)
        else:
            original, relations[helper.HELPER] = helper.module_from(root, helper.HELPER)
            policy, relations[helper.POLICY] = helper.module_from(root, helper.POLICY)
            observation, relations[helper.OBSERVATION] = helper.module_from(root, helper.OBSERVATION)
            original.construct(arguments, build, policy.main, observation.main)
            for path, record in build.manifests.items():
                name = record["name"].removeprefix("service-status-")
                source = root / "native" / (images.HELPER_LAYOUT[name] + ".hepta")
                row = images.actual_member(build, source, path)
                require(row["path"] not in admitted, "candidate image repeated")
                admitted[row["path"]] = row
        count = 5 if args.stage == "actor" else 3
        details = json.loads(helper.read(output / "BUILD.json"))
        require(len(build.manifests) == len(admitted) == len(details["members"]) == count,
                "complete current helper fresh compilation domain differs")
        rows, results = {}, {}
        if args.stage == "helper":
            for name in ("policy", "observation", "actual"):
                path = output / name / "RESULT.json"
                raw = helper.read(path)
                results[name] = json.loads(raw)
                rows[name] = {"path": str(path), **pin(raw), "result": results[name]}
            report["qualification"] = images.qualifications(results)
            require(results["actual"]["pins"]["helper"] == pin(helper.read(output / "service-status-helper"))["sha256"],
                    "actual qualification did not execute this current helper")
        helper.recheck(root, build, captured)
        require(producer(args)[1] == author_identity, "qualification author changed during execution")
        report.update(status="CURRENT_CANDIDATE_NATIVE_PASS", runtime_source=build.runtime_tuple,
            source_binding=pin(build.binding_raw), compiler=images.compiler_identity(build),
            compiler_dependency=build.identity, **helper.compiler_fields(build),
            source_inputs={name: pin(raw) for name, raw in captured.items()},
            author_relations=relations, fresh_module_compiles=count, actual_images=admitted,
            build=details, qualifications=rows, native_manifests=build.manifests)
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        write(output.parent / (output.name + ".candidate-stage.json"), report)


def original_baseline(args, helper, images, build):
    path = args.reference_baseline.resolve(strict=True)
    raw = helper.read(path)
    require(pin(raw)["sha256"] == args.reference_baseline_sha256, "exact original baseline receipt required")
    report = json.loads(raw)
    require(report.get("passed") is True and report.get("runtime") == build.runtime_tuple
            and report.get("executable") == helper.HELPER_PIN
            and {key: report["compiler_dependency"][key] for key in ("commit", "tree")} == LEGACY_COMPILER,
            "original complete helper baseline differs")
    construction = report["construction"]
    require(construction["fresh_module_compiles"] == 8 and construction["compiler_image_sha256"] == LEGACY_GENERATION
            and [row["timeout_seconds"] for row in construction["processes"]] == [600, 600]
            and all(row["returncode"] == 0 and row["timed_out"] is False for row in construction["processes"]),
            "original native helper construction or time limits differ")
    for name, expected in report["bootstrap"].items():
        require(pin(helper.read(path.parent / "build/bootstrap" / name)) == expected,
                "original baseline full seed or generations changed")
    for name, expected in construction["source_inputs"].items():
        require(pin(helper.read(build.runtime / name)) == expected,
                "original baseline construction input differs")
    results = {}
    for name, row in report["qualifications"].items():
        actual = helper.read(Path(row["path"]))
        require(pin(actual) == {key: row[key] for key in ("bytes", "sha256")}
                and json.loads(actual) == row["result"], "original baseline qualification changed")
        results[name] = row["result"]
    images.qualifications(results)
    members = {}
    for part, layout in (("actor", images.ACTOR_LAYOUT), ("helper", images.HELPER_LAYOUT)):
        for label, name in layout.items():
            row = construction[part]["members"][label]
            key = "native/" + name + ".hepta"
            require(row["source"] == pin(helper.read(build.runtime / key)), "original helper source differs")
            require(pin(helper.read(path.parent / "public-service-helper-fresh" / part / (label + ".bin"))) == row["image"],
                    "original helper image changed")
            members[key] = {key: row[key] for key in ("source", "image")}
    executable = path.parent / "public-service-helper-fresh/helper/service-status-helper"
    require(pin(helper.read(executable)) == helper.HELPER_PIN, "original complete helper executable changed")
    return {"report": pin(raw), "compiler": LEGACY_COMPILER, "helper": helper.HELPER_PIN,
            "images": members}, results


def qualify(args):
    root, helper, images, author_identity = load(args)
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(),
            "fresh candidate qualification output required")
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-helper-image-qualification.v2", "passed": False,
              "scope": images.SCOPE, "qualification_author": author_identity}
    try:
        build = compiler(args, output / "compiler")
        captured = helper.captured_inputs(root, build)
        original, original_results = original_baseline(args, helper, images, build)
        inputs = output / "inputs"
        inputs.mkdir(mode=0o700)
        for name, destination in helper.COPIES.items():
            target = inputs / destination
            with target.open("xb") as stream:
                stream.write(captured[name])
            target.chmod(0o644)
        common = [sys.executable, "-I", "-B", str(Path(__file__).resolve()),
                  "--runtime", str(root), "--producer-commit", args.producer_commit,
                  "--inputs", str(inputs), *helper.options(build)]
        from public_hia_service_build import execute
        processes = [execute(output, "actor", common + ["--stage", "actor", "--output", str(output / "actor")], root, 600,
                             env=helper.stage_environment(build))]
        processes.append(execute(output, "helper", common + ["--stage", "helper", "--actor", str(output / "actor"),
            "--output", str(output / "helper")], root, 600, env=helper.stage_environment(build)))
        stages = {name: json.loads(helper.read(output / (name + ".candidate-stage.json"))) for name in ("actor", "helper")}
        compiler_identity = images.compiler_identity(build)
        admissions = {}
        for name, count in (("actor", 5), ("helper", 3)):
            row = stages[name]
            require(row["status"] == "CURRENT_CANDIDATE_NATIVE_PASS" and row["fresh_module_compiles"] == count
                    and row["compiler"] == compiler_identity and row["runtime_source"] == build.runtime_tuple
                    and row["source_binding"] == pin(build.binding_raw)
                    and row["qualification_author"] == author_identity,
                    "current native qualification stage identity differs")
            admissions[name] = images.admit_stage(build, output, name, row, candidate=True, captured=captured)
        results = {name: row["result"] for name, row in stages["helper"]["qualifications"].items()}
        summary = images.qualifications(results)
        require(results["policy"]["observations_sha256"] == original_results["policy"]["observations_sha256"]
                and results["observation"]["files"] == original_results["observation"]["files"],
                "current whole native observations differ from the original complete baseline")
        members = {path: {key: row[key] for key in ("source", "image")}
                   for stage in stages.values() for path, row in stage["actual_images"].items()}
        require(set(members) == images.SOURCE_NAMES
                and all(members[path]["source"] == original["images"][path]["source"] for path in members),
                "current and original eight helper source domains differ")
        current = {"images": members, "actor_library": pin(helper.read(output / "actor/service-probe-actor.so")),
                   "helper": pin(helper.read(output / "helper/service-status-helper"))}
        helper.recheck(root, build, captured)
        require(producer(args)[1] == author_identity, "qualification author changed")
        require(original_baseline(args, helper, images, build) == (original, original_results),
                "complete original baseline changed during current qualification")
        readbacks = {name: value.recheck() for name, value in admissions.items()}
        report.update(passed=True, runtime_source=build.runtime_tuple, source_binding=pin(build.binding_raw),
            compiler=compiler_identity, original=original, current=current, processes=processes,
            stages=stages, qualification=summary, original_observation_bytes_exact=True,
            stage_producer_readbacks=readbacks, complete_original_baseline_terminal_reread=True)
        write(output / "QUALIFICATION.json", report)
        profile = {"schema": "hepta.runtime.current-service-helper-image-profile.v2", "scope": images.SCOPE,
            "compiler": compiler_identity, "original": original, "current": current,
            "construction_inputs": {name: pin(captured[name]) for name in images.CONSTRUCTION_INPUTS},
            "image_admission_source": author_identity["files"][IMAGE_MODULE],
            "qualification": summary, "qualification_results": results,
            "qualification_evidence": pin(helper.read(output / "QUALIFICATION.json")),
            "qualification_author": author_identity, "qualification_runtime_source": build.runtime_tuple}
        profile_path = output / ("current_service_helper_" + build.expected_hepta['commit'][:8] + "_g3.json")
        write(profile_path, profile)
        print(json.dumps({"passed": True, "profile": pin(helper.read(profile_path)),
                          "qualification": report["qualification"], "current": current, "scope": images.SCOPE}), flush=True)
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        if not (output / "QUALIFICATION.json").exists():
            write(output / "QUALIFICATION.json", report)
        raise


def main():
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-commit", "runtime-tree", "hepta-commit", "hepta-tree"):
        parser.add_argument("--expected-" + name, required=True)
    parser.add_argument("--compiler-profile", required=True)
    parser.add_argument("--g3-baseline", type=Path, required=True)
    parser.add_argument("--g3-generations", type=Path, required=True)
    parser.add_argument("--producer-commit", required=True)
    parser.add_argument("--reference-baseline", type=Path)
    parser.add_argument("--reference-baseline-sha256")
    parser.add_argument("--stage", choices=("actor", "helper"))
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--actor", type=Path)
    args = parser.parse_args()
    require(sys.flags.optimize == 0, "all original assertions must execute")
    if args.stage:
        require(args.inputs is not None and (args.stage == "actor" or args.actor is not None),
                "explicit candidate inputs and actor required")
        stage(args)
    else:
        require(args.reference_baseline is not None and args.reference_baseline_sha256 is not None,
                "an exact complete original native baseline is required before current qualification")
        qualify(args)


if __name__ == "__main__":
    main()
