#!/usr/bin/env python3
"""Compile a complete source with the current cold-derived recursive/bool G3.

The unchanged compiler repository and the four driver files have independent
source inventories. Complete Core verification remains inside each original
20 wall / 10 CPU / 3 cleanup / 256 MiB owner. Source partitioning and complete
predecessor admission retain their original parent scope and separate timings.
This command compiles an internal-slot target and never executes that target.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import resource
import sys
import time
import traceback
import types

HERE = Path(__file__).resolve().parent

def admission_module():
    name = "_hia_current_g3_consumer_admission"
    if name not in sys.modules:
        path = HERE / "current_consumer_admission.py"
        module = types.ModuleType(name)
        module.__file__ = str(path)
        sys.modules[name] = module
        exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    module = sys.modules[name]
    if Path(module.__file__).resolve() != HERE / "current_consumer_admission.py":
        raise ValueError("current driver import origin differs")
    return module

def child(compiler_root, request_path, expected_sha):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_STACK, (8 << 20, 8 << 20))
    a = admission_module()
    folder = request_path.parent
    root, observer, transport, selection, pipeline, chain, _behavior = a.bootstrap(compiler_root, folder)
    a.require(folder == Path.cwd() and request_path.name == "request.json", "private current consumer request required")
    request = selection.capture_file(request_path, 65536)
    a.require(a.check_digest(expected_sha) and a.digest(request.raw) == expected_sha, "current request digest differs")
    value = a.document(request.raw)
    a.validate_request(value, root)
    pins = selection.capture_file(folder / "source-map.json", observer.MAX_PIN_BYTES)
    driver_pins = selection.capture_file(folder / "driver-source-map.json", 65536)
    pin_raw, sources = chain.snapshot(observer, selection)
    driver_raw, drivers = a.driver_snapshot(selection, observer)
    a.require(pins.raw == pin_raw and a.digest(pin_raw) == value["source_map_sha256"]
            and driver_pins.raw == driver_raw and a.digest(driver_raw) == value["driver_source_map_sha256"],
            "current compiler or independent driver inventory differs")
    source = selection.capture_file(folder / "input.hepta", a.LIMIT)
    workspace = selection.capture_file(folder / "workspace.json", 8 << 20)
    facts = selection.capture_file(folder / "partition.json", 2 << 20)
    a.require(a.digest(source.raw) == value["source_sha256"]
            and a.digest(workspace.raw) == value["workspace_sha256"]
            and a.digest(facts.raw) == value["partition_sha256"], "complete current consumer inputs differ")
    from experiments.hia_compiler_owners_modular.run_bool_consumer import bind_partition
    bind_partition(workspace.raw, facts.raw, value["namespace"], value["parts"])
    corpus, captures = chain.read_corpus(folder, value["corpus_sha256"], observer, selection)
    a.require(corpus["baseline_selection_sha256"] == value["baseline_selection_sha256"]
            and corpus["baseline_chain_report_sha256"] == value["baseline_chain_report_sha256"],
            "current complete cold-derived baseline identity differs")
    images, selected = chain.selected_images(folder, value["selection_sha256"], 3, corpus, observer, selection)
    retained = (request, pins, driver_pins, source, workspace, facts, *captures, *selected)
    observations, events, result, error, status = [], [], None, None, "HOLD"
    try:
        from experiments.hia_compiler_owners_modular.owned_successor import AdmittedOwner
        result = pipeline._compile_with_owner_factory(workspace.raw, "f0", folder, transport, observations, events,
            lambda: {row["role"]: AdmittedOwner(folder, row, image, observations, value["selection_sha256"])
                     for row, image in images})
        a.require(len(observations) == 2 * value["parts"] + 2, "current complete consumer call count differs")
        status = a.STATUS
    except pipeline.CompilationRefused as refused:
        status = "WORKSPACE_REJECTED"
        error = {"phase": refused.phase, "code": refused.status, "message": str(refused)}
    except BaseException as exception:
        error = {"type": type(exception).__name__, "message": str(exception), "traceback": traceback.format_exc()}
        raise
    finally:
        for item in (*sources, *drivers, *retained):
            item.recheck()
        a.require(chain.snapshot(observer, selection)[0] == pin_raw
                and a.driver_snapshot(selection, observer)[0] == driver_raw, "current source inventories changed")
        observer.save(folder / "native-result.json", observer.canonical({
            "schema": a.CHILD_SCHEMA, "status": status, "request_sha256": expected_sha,
            **{key: value[key] for key in a.BINDING_FIELDS},
            "completed_native_calls": len(observations), "observations": observations,
            "events": events, "result": result, "error": error,
            "retained_inputs_unchanged": True, "target_image_loaded": False, "target_image_executed": False}))
        print(json.dumps({"status": status, "completed_native_calls": len(observations)}), flush=True)

def run(compiler_root, baseline, baseline_sha, generations, generations_sha,
        source_path, source_sha, namespace, parts, output, *, session=None):
    a = admission_module()
    if session is None:
        return _run(compiler_root, baseline, baseline_sha, generations, generations_sha, source_path, source_sha, namespace, parts, output)
    a.require(type(session) is a.CurrentG3Session, "actual current G3 construction session required")
    with session.request():
        return _run(compiler_root, baseline, baseline_sha, generations, generations_sha, source_path, source_sha, namespace, parts, output, session=session)

def _run(compiler_root, baseline, baseline_sha, generations, generations_sha,
        source_path, source_sha, namespace, parts, output, *, session=None):
    started, parent_cpu = time.monotonic_ns(), time.process_time_ns()
    children_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    a = admission_module()
    root, output = compiler_root.resolve(strict=True), output.resolve()
    a.require(output != root and root not in output.parents
            and output != HERE and HERE not in output.parents,
            "fresh consumer evidence must be outside compiler and driver source directories")
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    context = a.current_context(root, baseline, baseline_sha, generations, generations_sha, output, session)
    observer, selection = context.observer, context.selection
    source = selection.capture_file(source_path.resolve(strict=True), a.LIMIT)
    a.require(a.check_digest(source_sha) and a.digest(source.raw) == source_sha, "complete source digest differs")
    from experiments.hia_compiler_owners_modular.run_bool_consumer import partition
    analysis_wall, analysis_cpu = time.monotonic_ns(), time.process_time_ns()
    workspace, facts = partition(source.raw, namespace, parts)
    analysis_wall, analysis_cpu = time.monotonic_ns() - analysis_wall, time.process_time_ns() - analysis_cpu
    files = {**context.handoff(), "input.hepta": source.raw, "workspace.json": workspace, "partition.json": facts}
    request = {"schema": a.REQUEST_SCHEMA, "source_root": str(root), "driver_root": str(HERE),
        "source_map_sha256": a.digest(context.pins), "driver_source_map_sha256": a.digest(context.driver_pins),
        "corpus_sha256": a.digest(context.corpus), "selection_sha256": a.digest(context.selected),
        "baseline_selection_sha256": a.digest(files["baseline-selected-owners.json"]),
        "baseline_chain_report_sha256": baseline_sha, "generations_report_sha256": generations_sha,
        "source_sha256": source_sha, "workspace_sha256": a.digest(workspace), "partition_sha256": a.digest(facts),
        "namespace": namespace, "parts": parts, "entry": "f0", "budgets": a.BUDGETS}
    a.validate_request(request, root)
    for name, raw in files.items():
        observer.save(output / name, raw)
    request_raw = observer.canonical(request)
    observer.save(output / "request.json", request_raw)
    report = {"schema": a.REPORT_SCHEMA, "status": "HOLD", "source_root": str(root), "driver_root": str(HERE),
        **{key: request[key] for key in a.BINDING_FIELDS},
        "baseline_folder": str(context.baseline), "generations_folder": str(context.generations),
        "request_sha256": a.digest(request_raw), "partition": a.document(facts),
        "budgets_per_owned_process": a.BUDGETS, "all_160_predecessor_calls_admitted": True,
        "target_image_loaded": False, "target_image_executed": False,
        "classic_six_argument_entry_provided": False, "full_cold_qualification_passed": False,
        "whole_product_native_complete": False, "ordinary_compiler_profile_changed": False,
        "source_partition_derived_before_original_owner": True,
        "whole_Core_admission_retained_in_original_owner": True,
        "first_source_analysis": {"scope": "parent complete Core verification and SCC partition before original owner",
            "already_outside_original_native_owner_in_source_f8a87d5": True,
            "wall_ns": analysis_wall, "parent_CPU_ns": analysis_cpu, "source_sha256": source_sha,
            "source_bytes": len(source.raw), "workspace_bytes": len(workspace), "partition_bytes": len(facts)}}
    try:
        from tools.hia_selfhost_process_owner import run_owned
        command = a.captured_driver_command(Path(__file__).name,
            ["--compiler-root", str(root), "--child", str(output / "request.json"),
             "--request-sha256", a.digest(request_raw)],
            a.capture_driver_files(context.driver_pins, observer, selection))
        owner = run_owned(command, cwd=output,
            env={"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1",
                "HIA_COMPILER_MODULE_V4_OUTPUT": str(output), "HIA_COMPILER_MODULE_V5_OUTPUT": str(output)},
            stdout_path=output / "child.stdout.raw", stderr_path=output / "child.stderr.raw",
            receipt_path=output / "owner.json", qualification_seconds=20, cleanup_seconds=3)
        report["owner"] = owner
        a.require(observer.owner_completed(owner), "current consumer failed original 20/10/3 process owner")
        a.bind_owner(output, owner, observer, selection, command_tail=command[3:])
        captured = selection.capture_file(output / "native-result.json", 2 << 20)
        observed = a.document(captured.raw)
        report.update(child=observed, native_report_sha256=a.digest(captured.raw))
        a.validate_child(observed, request, request_raw, observer)
        mutable, products = a.reconcile_compile(output, observed, context.selected, workspace,
            observer, context.transport, selection, context.behavior)
        report.update(mutable_files_reconciled=mutable, native_products_bound_to_actual_outputs=products)
        for name, initial in files.items():
            a.require(selection.capture_file(output / name, 8 << 20).raw == initial, "retained current input changed")
        source.recheck()
        captured.recheck()
        context.recheck()
        report.update(status=a.STATUS, completed_native_calls=observed["completed_native_calls"],
            entry=observed["result"]["entry"], linked_image_sha256=observed["result"]["linked_image_sha256"],
            linked_payload_sha256=observed["result"]["linked_payload_sha256"])
    except BaseException as error:
        report["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        child_end = resource.getrusage(resource.RUSAGE_CHILDREN)
        parent_elapsed_cpu = time.process_time_ns() - parent_cpu
        child_user = child_end.ru_utime - children_start.ru_utime
        child_system = child_end.ru_stime - children_start.ru_stime
        report["complete_request_observation"] = {
            "lineage_admission": ("fresh-complete" if session is None else "same-construction-full-recheck"),
            "scope": "run entry through current lineage admission and final physical reconciliation; excludes CLI startup",
            "wall_ns": time.monotonic_ns() - started, "parent_CPU_ns": parent_elapsed_cpu,
            "waited_children_user_seconds": child_user, "waited_children_system_seconds": child_system,
            "parent_plus_waited_children_CPU_seconds": parent_elapsed_cpu / 1e9 + child_user + child_system,
            "same_as_original_native_owner_budget": False}
        observer.save(output / "report.json", observer.canonical(report))
    return report

def parse_arguments(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-root", type=Path, required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--baseline-report-sha256")
    parser.add_argument("--generations", type=Path)
    parser.add_argument("--generations-report-sha256")
    parser.add_argument("--source", type=Path)
    parser.add_argument("--source-sha256")
    parser.add_argument("--namespace", default="consumer")
    parser.add_argument("--parts", type=int, default=4)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--child", type=Path)
    parser.add_argument("--request-sha256")
    return parser.parse_args(arguments)

def run_in_session(session, arguments):
    a = admission_module()
    a.require(sys.flags.isolated == 1 and sys.dont_write_bytecode,
              "isolated Python without bytecode writes required")
    args = parse_arguments(arguments)
    a.require(args.child is None and args.request_sha256 is None,
              "construction session selects only the parent driver")
    a.require(all(value is not None for value in (args.baseline, args.baseline_report_sha256, args.generations, args.generations_report_sha256,
            args.source, args.source_sha256, args.output)),
              "complete explicit construction request required")
    result = run(args.compiler_root, args.baseline, args.baseline_report_sha256,
        args.generations, args.generations_report_sha256, args.source, args.source_sha256,
        args.namespace, args.parts, args.output, session=session)
    print(json.dumps({key: result[key] for key in ("status", "source_sha256", "completed_native_calls", "entry", "linked_image_sha256", "linked_payload_sha256")}, sort_keys=True), flush=True)
    return result

def main():
    a = admission_module()
    a.require(sys.flags.isolated == 1 and sys.dont_write_bytecode, "isolated Python without bytecode writes required")
    args = parse_arguments()
    if args.child is not None:
        child(args.compiler_root, args.child, args.request_sha256)
    else:
        if any(value is None for value in (args.baseline, args.baseline_report_sha256,
                args.generations, args.generations_report_sha256, args.source, args.source_sha256, args.output)):
            parser.error("complete baseline, all current generations, source and explicit digests and fresh output required")
        result = run(args.compiler_root, args.baseline, args.baseline_report_sha256,
            args.generations, args.generations_report_sha256, args.source, args.source_sha256,
            args.namespace, args.parts, args.output)
        print(json.dumps({key: result[key] for key in ("status", "source_sha256",
            "completed_native_calls", "entry", "linked_image_sha256", "linked_payload_sha256")}, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()

