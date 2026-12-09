#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extend the original complete 300-second gate with actual post-fork custody."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
import traceback
import types

PRIOR = dict(bytes=9512, sha256="6e769059ea0f35b516d6ac89fb5e25cd63ffca6e726e507a53f851850ed393aa")
PREQUEUE = dict(bytes=16391, sha256="aaf2d35b539f5417786b2e5bb8b00946c39e415494045dad0e85b5186f30760a")
ORIGINAL_OUTER_LIMIT_SECONDS = 300
EXTRA = ("derive_postfork.py", "derive_postfork_cases.py", "derive_postfork_fixture.py",
         "read_postfork.py", "postfork_case_extra.py", "postfork_fixture_extra.c",
         "qualify_postfork.py", "POSTFORK_OWNER.md")
RUNTIME_INPUTS = tuple("authoring/ssh_master_lifecycle/" + name for name in (
    "author_postfork_custody.py", "postfork_custody.pseudo", "postfork_custody.hepta",
    "postfork_custody_composition.json", "postfork_spawn_witness.S"))
PROGRAMS = (
    ("independent-owned-master-postfork-twelve", "qualify_prequeue_original.py", "original_twelve_program", "postfork-original-twelve"),
    ("independent-owned-master-postfork-thirtytwo", "qualify_prequeue_cases.py", "original_thirty_two_program", "postfork-original-thirtytwo"),
    ("independent-owned-master-postfork-prefork-nine", "qualify_spawn_error_cases.py", "original_nine_program", "postfork-original-nine"),
    ("independent-owned-master-postfork-nine", "qualify_postfork_cases.py", "additional_program", "postfork-failed-nine"),
)


def pin(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def module(path, name, raw=None):
    raw = path.read_bytes() if raw is None else raw
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), value.__dict__)
    return value


def construction(folder, sources):
    raw = sources["qualify_spawn_error.py"]
    assert pin(raw) == PRIOR
    original = module(folder / "qualify_spawn_error.py", "postfork_original_construction_author", raw)
    before = sources["qualify_prequeue.py"]
    assert pin(before) == PREQUEUE
    preceding = module(folder / "qualify_prequeue.py", "postfork_original_prequeue_author", before)
    _, source, prior = original.construction(preceding, folder, sources)
    text, records = source.decode(), []
    for before, after in (
        ('"current-spawn-error-custody"', '"current-postfork-custody"'),
        ('"spawn_error_custody"', '"postfork_custody"'),
        ('"spawn-error-build"', '"postfork-build"'),
        ('"derive_spawn_error.py"', '"derive_postfork.py"'),
        ('"derive_spawn_error_fixture.py"', '"derive_postfork_fixture.py"'),
        ('"derive_spawn_error_cases.py"', '"derive_postfork_cases.py"'),
        ('"read_spawn_error.py"', '"read_postfork.py"'),
        ('"SPAWN_ERROR_SOURCE_RELATION.json"', '"POSTFORK_SOURCE_RELATION.json"'),
        ('"SPAWN_ERROR_CASE_RELATION.json"', '"POSTFORK_CASE_RELATION.json"'),
        ('"SPAWN_ERROR_FIXTURE_RELATION.json"', '"POSTFORK_FIXTURE_RELATION.json"'),
        ('"SPAWN_ERROR_PARENT_READER_RELATION.json"', '"POSTFORK_PARENT_READER_RELATION.json"'),
        ('"SPAWN_ERROR_CUSTODY_READER_RELATION.json"', '"POSTFORK_CUSTODY_READER_RELATION.json"'),
        ('"hepta.runtime.current-accepted-spawn-error-build.v1"', '"hepta.runtime.current-postfork-spawn-build.v1"'),
        ('actual_fresh_current_images=9', 'actual_fresh_current_images=10'),
    ):
        count = text.count(before)
        assert before != after and count > 0 and after not in text, before
        text = text.replace(before, after)
        records.append(dict(before=before, after=after, count=count))
    inverse = text
    for row in reversed(records):
        assert inverse.count(row["after"]) == row["count"]
        inverse = inverse.replace(row["after"], row["before"])
    assert inverse.encode() == source
    namespace = types.ModuleType("postfork_complete_native_construction")
    namespace.__dict__.update(preceding.__dict__)
    namespace.RUNTIME_INPUTS = RUNTIME_INPUTS
    namespace.EXTRA = EXTRA
    exec(compile(text, "postfork_construction.py", "exec", dont_inherit=True), namespace.__dict__)
    return namespace.construct, text.encode(), dict(original=pin(source), derived=pin(text.encode()),
        changes=records, complete_prior_construction_inverse_exact=True, prior=prior,
        complete_original_program=PRIOR, original_checks_and_timeouts_preserved=True)


def main():
    # This clock includes every original stage. It is never reset when the
    # successor starts. Invocation still requires the original external
    # 300-second supervisor; this internal check also refuses a late PASS.
    started = time.monotonic_ns()
    folder = Path(__file__).resolve(strict=True).parent
    raw = (folder / "qualify_spawn_error.py").read_bytes()
    assert pin(raw) == PRIOR
    original = module(folder / "qualify_spawn_error.py", "postfork_complete_original_qualification", raw)
    original.EXTRA = (*original.EXTRA, *EXTRA)
    assert len(original.EXTRA) == len(set(original.EXTRA))
    captured = {}
    original_construction = original.construction
    def capture(preceding, source_folder, sources):
        construct, body, proof = original_construction(preceding, source_folder, sources)
        def capture_build(context, base, build_folder, driver, inputs):
            actual = construct(context, base, build_folder, driver, inputs)
            captured.update(context=context, base=actual, driver=driver, sources=inputs)
            return actual
        return capture_build, body, proof
    original.construction = capture
    report = dict(schema="hepta.runtime.postfork-spawn-qualification.v1", status="INCOMPLETE",
        complete_original_program=PRIOR, original_program_body_changed=False,
        original_outer_limit_seconds=ORIGINAL_OUTER_LIMIT_SECONDS,
        original_outer_limit_includes_all_prior_stages=True, original_inner_limits_unchanged=True,
        original_domains=[12, 32, 9], additional_postfork_cases=9,
        post_fork_exec_failure_qualified=False, complete_master_async_integrated=False,
        public_hub_integrated=False, production_activated=False, historical_pass_relabelled=False)
    context = None
    def budget():
        elapsed = time.monotonic_ns() - started
        assert elapsed < ORIGINAL_OUTER_LIMIT_SECONDS * 1_000_000_000, "original 300-second aggregate gate exhausted"
        return elapsed
    try:
        # The complete original owner, prequeue and nine pre-fork failures
        # execute first. No prior PASS report supplies an execution result.
        original.main()
        context, base, driver, sources = (captured[name] for name in ("context", "base", "driver", "sources"))
        read, put, require = driver.read, driver.put, driver.require
        budget()
        previous_report = read(context.args.output / "SPAWN_ERROR_QUALIFICATION.json")
        previous_result = json.loads(previous_report)
        require(previous_result["status"] == "CURRENT_ACCEPTED_SPAWN_ERROR_NATIVE_PASS"
                and previous_result["all_original_domains_and_nine_failed_spawns_qualified"] is True,
                "the complete original same-run qualification did not pass")
        report.update(runtime=context.compiler.runtime_tuple, compiler=context.compiler.identity,
            qualification_author=context.author, complete_prior_qualification=pin(previous_report),
            runtime_source_subdirectory=driver.git(context.root, "rev-parse", "--show-prefix").decode().strip(),
            qualification_author_subdirectory=driver.git(folder.parents[1], "rev-parse", "--show-prefix").decode().strip())
        construct, source, relation = construction(folder, sources)
        put(context.args.output / "POSTFORK_CONSTRUCTION.py", source)
        put(context.args.output / "POSTFORK_CONSTRUCTION_RELATION.json", relation)
        build = construct(context, base, folder, driver, sources)
        report["construction"] = pin(read(build / "BUILD.json"))
        budget()
        previous_program = context.program
        names = {key: (filename, field) for key, filename, field, _ in PROGRAMS}
        def program(relative, builder=False):
            if relative not in names:
                return previous_program(relative, builder=builder)
            require(not builder, "private postfork cases cannot construct runtime images")
            filename, field = names[relative]
            path = build / filename
            body = read(path)
            proof = json.loads(read(build / "POSTFORK_CASE_RELATION.json"))
            require(pin(body) == proof[field], "actual complete case program bytes changed")
            value = module(path, "postfork_" + field, body)
            value.GENERATED_PROGRAM_SHA256 = pin(body)["sha256"]
            context.relations[relative] = proof
            return value
        context.program = program
        root_reader = module(folder / "read_root.py", "postfork_original_root_reader")
        parent_reader = module(folder / "read_parent.py", "postfork_original_parent_reader")
        reader = module(folder / "read_postfork.py", "postfork_complete_reader")
        trace = context.program("authoring/ssh_master_lifecycle/qualify_owner.py", builder=False)
        for index, (key, _, _, label) in enumerate(PROGRAMS):
            budget()
            area = context.args.output / label
            report[label + "_stage"] = context.invoke(key, label,
                ["--runtime", context.root, "--build", build, "--output", area])
            budget()
            args = (context, area, driver, root_reader, parent_reader, trace)
            if index == 0:
                observed = reader.inspect_original(*args)
            elif index == 1:
                observed = reader.inspect_additional(*args, context.program(key, builder=False))
            elif index == 2:
                observed = reader.inspect_failed(*args, context.program(key, builder=False))
            else:
                observed = reader.inspect_postfork(*args, context.program(key, builder=False))
            report[label + "_readback"] = observed
            budget()
        context.recheck()
        require(len(context.compiler.manifests) == 10, "actual fresh compilation count differs")
        elapsed = budget()
        report.update(status="CURRENT_POSTFORK_SPAWN_CUSTODY_NATIVE_PASS", actual_fresh_current_images=10,
            source_binding=pin(context.compiler.binding_raw),
            new_runtime_inputs={name: context.source_identity[name] for name in RUNTIME_INPUTS},
            all_original_domains_rerun_on_successor=True, all_nine_actual_postfork_cases_qualified=True,
            post_fork_exec_failure_qualified=True, retained_postfork_root_custody_qualified=True,
            complete_buffers_terminal_reread=True, within_original_aggregate=True,
            qualified_elapsed_ns=elapsed)
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_ns"] = time.monotonic_ns() - started
        if context is None:
            context = captured.get("context")
        if context is not None:
            report["source_transformations"] = context.relations
            context_driver = captured["driver"]
            context_driver.put(context.args.output / "POSTFORK_QUALIFICATION.json", report)
        print(json.dumps(dict(status=report["status"], native_qualified=report["post_fork_exec_failure_qualified"])), flush=True)


if __name__ == "__main__":
    os.umask(0o022)
    main()
