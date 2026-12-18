# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Construct and qualify all eight service helper images with the current owner.

The complete original actor, helper and policy qualification sources are kept.
Only explicit compiler/loader injection, bound input locations, and the retained
reference location are derived. Each original construction stage keeps 600 s.
This component receipt does not qualify the remaining public graph.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import traceback
import types

SELF = "scripts/public_current_service_helper_g3.py"
IMAGE_OWNER = "scripts/public_current_service_helper_images_g3.py"
CURRENT_CUSTODY = "scripts/public_current_build_custody.py"
PAIRED_CUSTODY = "scripts/public_current_paired_audit.py"
RAW_QUALIFIER = "authoring/current_service_helper_g3/build_legacy_baseline.py"
CURRENT_INPUTS = {SELF, IMAGE_OWNER, CURRENT_CUSTODY, PAIRED_CUSTODY, RAW_QUALIFIER}
RELATION = "authoring/current_public_compiler/service_helper_authors.json"
RELATION_PIN = {"bytes": 13378,
    "sha256": "dfbfe3841b5410ff993a1af06edbcb326d5646cd9f2d7db96cd36dbe90b71b63"}
ACTOR = "authoring/service_status/build_actor.py"
HELPER = "authoring/service_status/build_helper.py"
POLICY = "authoring/service_status/qualify_policy.py"
OBSERVATION = "scripts/hia_native_service_status_qualification.py"
REFERENCE = "authoring/public_hia_service_default_v1/reference_service_inspect.py"
EXECUTOR = "scripts/public_hia_service_build.py"
HELPER_PIN = {"bytes": 977536,
    "sha256": "71b4d05b7c9a752570e6aca924caa066ed4d352868da9481a7fa01741713ab21"}
REFERENCE_PIN = {"bytes": 6019,
    "sha256": "39348053ba5db4e5b788a3b70399128fa9859d61306ec3b6a42b4e45917a95e1"}
COPIES = {
    **{"native/service_status_" + name + suffix: "service_status_" + name + suffix
       for name in ("command", "controller", "observation", "capture_io")
       for suffix in (".hepta", "_composition.json")},
    **{"authoring/service_status/" + name: name
       for name in ("helper.S", "dynamic_capture.S", "qualify_policy.py", "qualify_helper.py")},
    OBSERVATION: "qualify_observation.py", REFERENCE: "reference_service_inspect.py",
}
OTHER_INPUTS = {
    *("asm/ssh_direct/" + name + ".S"
      for name in ("core", "api", "spawn", "ownership", "io", "owner", "future")),
    "asm/ssh_public_exec_path.S",
    *("native/" + name + suffix
      for name in ("host_health_probe_child", "ssh_request_admission", "ssh_shared_owner", "ssh_capture_future")
      for suffix in (".hepta", "_composition.json")),
}


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read(path):
    path = Path(path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and path.resolve(strict=True) == path, "helper source or output custody differs: " + str(path))
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    stamp = lambda value: tuple(getattr(value, name) for name in fields)
    # The descriptor must still identify the inspected regular file. A raced
    # FIFO or symlink is refused before capture can block or consume its data.
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        require(stamp(os.fstat(descriptor)) == stamp(info), "helper input changed before read")
        remaining, chunks = info.st_size + 1, []
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        require(len(raw) == info.st_size
                and stamp(os.fstat(descriptor)) == stamp(info)
                and stamp(path.lstat()) == stamp(info), "helper source or output changed during read")
        return raw
    finally:
        os.close(descriptor)


def write(path, value):
    with Path(path).open("x") as stream:
        stream.write(json.dumps(value, indent=2, sort_keys=True) + "\n")


def guard_nodes(source, kind):
    return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(source))
            if isinstance(node, kind)]


def bound_module(compiler, name):
    """Execute one complete captured helper adapter from the admitted tree."""
    from public_current_member_compiler import CurrentPublicCompiler
    require(type(compiler) is CurrentPublicCompiler and compiler._v2 is True,
            "explicit current G3 compiler required for service helper")
    require(name in CURRENT_INPUTS, "unknown current helper adapter")
    compiler._recheck()
    path = compiler.runtime / name
    raw = read(path)
    require(pin(raw) == compiler.binding["sources"].get(name),
            "current helper executable source is not bound to Runtime")
    module = types.ModuleType("_captured_service_helper_" + Path(name).stem)
    module.__file__ = str(path)
    if name == IMAGE_OWNER:
        owner = types.ModuleType("captured_service_helper_owner")
        owner.__dict__.update(globals())
        module._captured_helper = owner
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    require(read(path) == raw and getattr(module, "SOURCE_BYTES", raw) == raw,
            "current helper captured executable source changed")
    compiler._recheck()
    return module


def image_owner(compiler):
    return bound_module(compiler, IMAGE_OWNER)


def compiler_fields(compiler):
    return bound_module(compiler, CURRENT_CUSTODY).compiler_fields(compiler)


def derive(root, name):
    """Retain the whole source and every original assertion and refusal node."""
    require(name in (ACTOR, HELPER, POLICY, OBSERVATION), "unknown original helper author")
    relation_raw = read(Path(root) / RELATION)
    require(pin(relation_raw) == RELATION_PIN, "current helper author relation differs")
    relations = json.loads(relation_raw)
    require(relations["schema"] == "hepta.runtime.current-service-helper-author-relations.v1"
            and set(relations["derivations"]) == {ACTOR, HELPER, POLICY, OBSERVATION},
            "complete helper derivation domain differs")
    row = relations["derivations"][name]
    original = read(Path(root) / name)
    require(pin(original) == row["original"], "complete original helper author differs: " + name)
    source = original.decode()
    for change in row["changes"]:
        require(change["count"] == 1 and source.count(change["before"]) == 1,
                "original helper author context differs")
        source = source.replace(change["before"], change["after"])
    require(pin(source.encode()) == row["derived"], "derived complete helper source differs")
    inverse = source
    for change in reversed(row["changes"]):
        require(inverse.count(change["after"]) == 1, "helper author inverse context differs")
        inverse = inverse.replace(change["after"], change["before"])
    require(inverse.encode() == original
            and guard_nodes(original, ast.Assert) == guard_nodes(source, ast.Assert)
            and guard_nodes(original, ast.Raise) == guard_nodes(source, ast.Raise),
            "whole original helper guard or source inverse differs")
    return source, {"original": row["original"], "derived": row["derived"],
        "relation": RELATION_PIN, "whole_original_source_inverse_exact": True,
        "all_original_assert_nodes_exact": True, "all_original_raise_nodes_exact": True}


def captured_inputs(root, compiler, helper_image_profile=None):
    from public_current_member_compiler import CurrentPublicCompiler
    root = Path(root).resolve(strict=True)
    require(type(compiler) is CurrentPublicCompiler and compiler.runtime == root and compiler._v2 is True,
            "an admitted current Runtime compiler is required")
    require(sys.flags.optimize == 0, "original helper assertions must execute")
    compiler._recheck()
    names = {*CURRENT_INPUTS, RELATION, ACTOR, HELPER, POLICY, OBSERVATION, EXECUTOR,
             *COPIES, *OTHER_INPUTS}
    if helper_image_profile is not None:
        owner = image_owner(compiler)
        owner.load_profile(root, compiler, helper_image_profile)
        names.update((owner.SELF, helper_image_profile))
    require(names <= compiler.binding["sources"].keys(), "complete helper build input is not source-bound")
    values = {name: read(root / name) for name in names}
    require(all(pin(raw) == compiler.binding["sources"][name] for name, raw in values.items()),
            "complete helper build source differs from Runtime admission")
    require(pin(values[REFERENCE]) == REFERENCE_PIN, "whole original service reference differs")
    return values


def recheck(root, compiler, captured):
    compiler._recheck()
    require(all(read(root / name) == raw for name, raw in captured.items()),
            "current helper input changed during actual construction")


def module_from(root, name):
    source, relation = derive(root, name)
    module = types.ModuleType("_current_service_helper_" + Path(name).stem)
    module.__file__ = str(Path(root) / name)
    exec(compile(source, module.__file__, "exec", dont_inherit=True), module.__dict__)
    return module, relation


def options(compiler):
    result = ["--hepta", str(compiler.hepta), "--cold", str(compiler._core.cold),
              "--compiler-profile", compiler._core.profile_path.relative_to(compiler.runtime).as_posix()]
    for prefix, expected in (("runtime", compiler.expected_runtime), ("hepta", compiler.expected_hepta)):
        for part in ("commit", "tree"):
            result += ["--expected-" + prefix + "-" + part, expected[part]]
    require(compiler._v2 is True, "current helper requires both original G3 lineage directories")
    result += ["--g3-baseline", str(compiler._core.baseline),
               "--g3-generations", str(compiler._core.generations)]
    return result


def stage_environment(compiler):
    """Give a fresh child its own workspace without changing the parent owner.

    The admitted compiler sets these two historical output selectors to its
    scratch directory. They are not authority for a second interpreter's
    output. Remove exactly those owned values from a private environment copy;
    a foreign value or ambient native selector remains a hard refusal.
    """
    from public_current_member_compiler import CurrentPublicCompiler
    require(type(compiler) is CurrentPublicCompiler and compiler._v2 is True,
            "current helper child requires its admitted G3 parent")
    compiler._recheck()
    environment = dict(os.environ)
    require(not any(key.startswith("HEPTA_HIA_") for key in environment),
            "current helper child refuses ambient native selectors")
    for key in ("HIA_COMPILER_MODULE_V4_OUTPUT", "HIA_COMPILER_MODULE_V5_OUTPUT"):
        require(environment.get(key) == str(compiler._core.area),
                "current helper parent output selection differs")
        del environment[key]
    return environment


def run_stage(args):
    """One compiler owner, its actual images, and the original whole stage."""
    from public_current_member_compiler import CurrentPublicCompiler
    root = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(),
            "fresh canonical current helper stage required")
    area = output.parent / (output.name + "-compiler")
    report = {"schema": "hepta.runtime.current-service-helper-stage.v2", "stage": args.stage,
              "status": "INCOMPLETE", "whole_public_graph_current": False}
    try:
        compiler = CurrentPublicCompiler(root, args.hepta, args.cold, area,
            compiler_profile=args.compiler_profile,
            expected_runtime_commit=args.expected_runtime_commit,
            expected_runtime_tree=args.expected_runtime_tree,
            expected_hepta_commit=args.expected_hepta_commit,
            expected_hepta_tree=args.expected_hepta_tree,
            g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)
        captured = captured_inputs(root, compiler, args.helper_image_profile)
        inputs = args.inputs.resolve(strict=True)
        require(all(read(inputs / destination) == captured[name] for name, destination in COPIES.items()),
                "copied helper input differs from its complete bound Runtime source")
        profile = profile_identity = None
        images = image_owner(compiler)
        if args.helper_image_profile is not None:
            profile, profile_identity = images.load_profile(root, compiler, args.helper_image_profile)
        require(profile is not None, "ordinary G3 helper construction requires a qualified named image profile")
        if args.stage == "actor" and profile is not None:
            author, relation = images.current_actor(root)
        else:
            author, relation = module_from(root, ACTOR if args.stage == "actor" else HELPER)
        arguments = types.SimpleNamespace(runtime=root, hepta=compiler.hepta, compiler=compiler.hepta,
                                           inputs=inputs, output=output, actor=args.actor)
        relations = {ACTOR if args.stage == "actor" else HELPER: relation}
        if args.stage == "actor":
            if profile is None:
                author.construct(arguments, compiler)
            else:
                author.construct(arguments, compiler, images.admitted_callback(compiler, profile))
        else:
            policy, relations[POLICY] = module_from(root, POLICY)
            observation, relations[OBSERVATION] = module_from(root, OBSERVATION)
            author.construct(arguments, compiler, policy.main, observation.main)
        count = 5 if args.stage == "actor" else 3
        require(len(compiler.manifests) == count, "fresh current helper compilation count differs")
        build = json.loads(read(output / "BUILD.json"))
        require(len(build["members"]) == count, "original helper build member domain differs")
        qualifications = {}
        if args.stage == "helper":
            for name in ("policy", "observation", "actual"):
                path = output / name / "RESULT.json"
                raw = read(path)
                qualifications[name] = {"path": str(path), **pin(raw), "result": json.loads(raw)}
            policy = qualifications["policy"]["result"]
            observation = qualifications["observation"]["result"]
            actual = qualifications["actual"]["result"]
            require(policy["exact"] is True and policy["native_image_executed"] is True
                    and policy["semantic_fallback"] is False
                    and observation["passed"] is True and observation["native_image_executed"] is True
                    and observation["semantic_python_fallback"] is False
                    and actual["all_exact_values"] is True and actual["all_exact_canonical"] is True
                    and actual["native_image_executed"] is True and actual["semantic_python_fallback"] is False
                    and actual["cancellation"]["original_child_gone"] is True
                    and actual["output_owner_closed"]["original_child_gone"] is True,
                    "complete original current helper native qualifications did not pass")
            expected_helper = HELPER_PIN if profile is None else profile["current"]["helper"]
            require(pin(read(output / "service-status-helper")) == expected_helper,
                    "current compiler changed the qualified complete service helper image")
            if profile is not None:
                images.qualifications({name: row["result"] for name, row in qualifications.items()})
                admit = images.admitted_callback(compiler, profile)
                for path, record in compiler.manifests.items():
                    label = record["name"].removeprefix("service-status-")
                    name = images.HELPER_LAYOUT[label]
                    admit(compiler, name, root / "native" / (name + ".hepta"), path, {})
        elif profile is not None:
            require(pin(read(output / "service-probe-actor.so")) == profile["current"]["actor_library"],
                    "current service helper actor differs from its qualified profile")
        recheck(root, compiler, captured)
        report.update(status="CURRENT_NATIVE_STAGE_PASS", compiler_dependency=compiler.identity,
            **compiler_fields(compiler), compiler=images.compiler_identity(compiler), runtime_source=compiler.runtime_tuple,
            source_binding=pin(compiler.binding_raw), source_inputs={name: pin(raw) for name, raw in captured.items()},
            author_relations=relations, fresh_module_compiles=count, build=build,
            current_native_manifests=compiler.manifests, qualifications=qualifications)
        if profile_identity is not None:
            report["qualified_current_helper_image_profile"] = profile_identity
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        write(output.parent / (output.name + ".current-stage.json"), report)


def build_current_service_helper(root, compiler, folder, *, helper_image_profile=None):
    """Keep the original two 600-second processes and complete native gates."""
    root = Path(root).resolve(strict=True)
    captured = captured_inputs(root, compiler, helper_image_profile)
    profile = profile_identity = None
    if helper_image_profile is not None:
        images = image_owner(compiler)
        profile, profile_identity = images.load_profile(root, compiler, helper_image_profile)
    require(profile is not None, "ordinary G3 helper construction requires a qualified named image profile")
    area = Path(folder).resolve(strict=True) / "public-service-helper-current"
    area.mkdir(mode=0o700)
    inputs = area / "inputs"
    inputs.mkdir(mode=0o700)
    for name, destination in COPIES.items():
        path = inputs / destination
        with path.open("xb") as stream:
            stream.write(captured[name])
        path.chmod(0o644)
    from public_hia_service_build import execute
    common = [sys.executable, "-I", "-B", str(root / SELF), "--runtime", str(root),
              "--inputs", str(inputs), *options(compiler)]
    if helper_image_profile is not None:
        common += ["--helper-image-profile", helper_image_profile]
    processes = [execute(area, "actor", common + ["--stage", "actor", "--output", str(area / "actor")], root, 600,
                         env=stage_environment(compiler))]
    processes.append(execute(area, "helper", common + ["--stage", "helper",
        "--actor", str(area / "actor"), "--output", str(area / "helper")], root, 600,
        env=stage_environment(compiler)))
    stages = {name: json.loads(read(area / (name + ".current-stage.json"))) for name in ("actor", "helper")}
    admissions = {}
    for name, count in (("actor", 5), ("helper", 3)):
        row = stages[name]
        require(row["status"] == "CURRENT_NATIVE_STAGE_PASS" and row["fresh_module_compiles"] == count
                and {key: row["compiler_dependency"][key] for key in ("commit", "tree")} == compiler.expected_hepta
                and row["compiler"] == images.compiler_identity(compiler)
                and row["runtime_source"] == compiler.runtime_tuple
                and row["source_binding"] == pin(compiler.binding_raw)
                and row["source_inputs"] == {name: pin(raw) for name, raw in captured.items()},
                "actual service helper stage used a different compiler or Runtime source")
        admissions[name] = images.admit_stage(compiler, area, name, row, candidate=False, captured=captured)
        if profile_identity is not None:
            require(row.get("qualified_current_helper_image_profile") == profile_identity,
                    "current service helper stage used a different qualified image profile")
    binary = area / "helper/service-status-helper"
    expected_helper = HELPER_PIN if profile is None else profile["current"]["helper"]
    require(pin(read(binary)) == expected_helper, "actual whole current helper executable differs")
    recheck(root, compiler, captured)
    report = {"schema": "hepta.runtime.public-service-helper.current-source-build.v2",
        "status": "ACTUAL_COMPLETE_SOURCE_NATIVE_PASS", "fresh_module_compiles": 8,
        "runtime_hia_image_instances": 8, "reused_native_images": 0,
        "compiler_dependency": compiler.identity, **compiler_fields(compiler),
        "compiler": images.compiler_identity(compiler),
        "runtime_source": compiler.runtime_tuple, "source_binding": pin(compiler.binding_raw),
        "source_inputs": {name: pin(raw) for name, raw in captured.items()},
        "executable": pin(read(binary)), "processes": processes, "stages": stages,
        "all_original_assertions_and_refusals_retained": profile is None,
        "all_original_semantic_assertions_and_refusals_retained": True,
        "historical_image_identity_assertions_executed_for_current": profile is None,
        "all_original_native_qualification_bodies_executed": True,
        "all_eight_images_use_current_compiler": True,
        "actor": stages["actor"]["build"], "helper": stages["helper"]["build"],
        "public_route_qualified": False, "darwin_qualified": False, "whole_public_graph_current": False}
    if profile_identity is not None:
        report["qualified_current_helper_image_profile"] = profile_identity
    report['stage_producer_readbacks'] = {name: value.recheck() for name, value in admissions.items()}
    write(area / "BUILD.json", report)
    return binary, report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("runtime-commit", "runtime-tree", "hepta-commit", "hepta-tree"):
        parser.add_argument("--expected-" + name, required=True)
    parser.add_argument("--compiler-profile", required=True)
    parser.add_argument("--g3-baseline", type=Path, required=True)
    parser.add_argument("--g3-generations", type=Path, required=True)
    parser.add_argument("--helper-image-profile")
    parser.add_argument("--stage", choices=("actor", "helper"))
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--actor", type=Path)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    require(Path(__file__).resolve() == root / SELF, "invoke the current helper from its admitted Runtime")
    sys.path.insert(0, str(root / "scripts"))
    sys.dont_write_bytecode = True
    if args.stage:
        require(args.inputs is not None and (args.stage == "actor" or args.actor is not None),
                "explicit copied inputs and actor required for current helper stage")
        report = run_stage(args)
    else:
        from public_current_member_compiler import CurrentPublicCompiler
        output = args.output.absolute()
        require(output.parent.resolve(strict=True) == output.parent and not output.exists(),
                "fresh canonical current helper output required")
        output.mkdir(mode=0o700)
        compiler = CurrentPublicCompiler(root, args.hepta, args.cold, output / "compiler",
            compiler_profile=args.compiler_profile,
            expected_runtime_commit=args.expected_runtime_commit,
            expected_runtime_tree=args.expected_runtime_tree,
            expected_hepta_commit=args.expected_hepta_commit,
            expected_hepta_tree=args.expected_hepta_tree,
            g3_baseline=args.g3_baseline, g3_generations=args.g3_generations)
        _, report = build_current_service_helper(root, compiler, output,
                                               helper_image_profile=args.helper_image_profile)
    print(json.dumps({"status": report["status"], "whole_public_graph_current": False}), flush=True)


if __name__ == "__main__":
    main()
