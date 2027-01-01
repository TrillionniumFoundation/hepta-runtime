#!/usr/bin/env python3
"""Emit a classic six-C entry with an actual current-G3-compiled HIA packer.

Both complete consumer products are independently admitted from the full current
cold-derived G0/G1/G2/G3 lineage. All 25 original packer cases retain their exact
inputs, guarded mutable outputs and original process budgets. The complete
target is copied by HIA; this command never loads or executes that target.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import resource
import struct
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
    root, observer, _transport, selection, _pipeline, chain, _behavior = a.bootstrap(compiler_root, folder)
    from experiments.hia_compiler_owners_modular import generate_slot_bridge as bridge
    from experiments.hia_compiler_owners_modular.run_source_slot_bridge import cases
    a.require(folder == Path.cwd() and request_path.name == "request.json", "private current bridge request required")
    request = selection.capture_file(request_path, 65536)
    a.require(a.check_digest(expected_sha) and a.digest(request.raw) == expected_sha, "current bridge request differs")
    value = a.document(request.raw)
    a.validate_bridge_request(value, root)
    pins = selection.capture_file(folder / "source-map.json", observer.MAX_PIN_BYTES)
    driver_pins = selection.capture_file(folder / "driver-source-map.json", 65536)
    pin_raw, sources = chain.snapshot(observer, selection)
    driver_raw, drivers = a.driver_snapshot(selection, observer)
    a.require(pins.raw == pin_raw and a.digest(pin_raw) == value["source_map_sha256"]
            and driver_pins.raw == driver_raw and a.digest(driver_raw) == value["driver_source_map_sha256"],
            "bridge compiler or independent driver source inventory differs")
    compiler = selection.capture_file(folder / "packer.selected.bin", a.LIMIT)
    origin = selection.capture_file(folder / "packer-origin-report.json", 2 << 20)
    chosen = selection.capture_file(folder / "packer-selection.json", 65536)
    original, selected = a.document(origin.raw), a.document(chosen.raw)
    a.require(a.digest(origin.raw) == value["packer_report_sha256"]
            and a.digest(chosen.raw) == value["packer_selection_sha256"]
            and original["schema"] == a.REPORT_SCHEMA and original["status"] == a.STATUS
            and original["baseline_chain_report_sha256"] == value["baseline_chain_report_sha256"]
            and original["generations_report_sha256"] == value["generations_report_sha256"]
            and original["source_map_sha256"] == value["source_map_sha256"]
            and original["driver_source_map_sha256"] == value["driver_source_map_sha256"]
            and original["budgets_per_owned_process"] == a.BUDGETS
            and original["target_image_loaded"] is False and original["target_image_executed"] is False
            and observer.owner_completed(original["owner"])
            and selected == a.packer_metadata(original, value["packer_report_sha256"]),
            "current complete packer origin and slot selection required")
    producer_source = selection.capture_file(folder / "slot_bridge.hepta", a.LIMIT)
    producer_metadata = selection.capture_file(folder / "slot_bridge.json", 65536)
    fixed_source = selection.capture_file(bridge.HERE / "slot_bridge.hepta", a.LIMIT)
    fixed_metadata = selection.capture_file(bridge.HERE / "slot_bridge.json", 65536)
    packet = selection.capture_file(folder / "input.packet", a.LIMIT + 32)
    a.require(a.digest(compiler.raw) == value["packer_image_sha256"] == selected["image_sha256"]
            and len(compiler.raw) == selected["image_bytes"]
            and original["source_sha256"] == a.digest(producer_source.raw)
            and a.digest(producer_source.raw) == value["bridge_source_sha256"]
            and a.digest(producer_metadata.raw) == value["bridge_metadata_sha256"]
            and producer_source.raw == fixed_source.raw and producer_metadata.raw == fixed_metadata.raw
            and a.digest(packet.raw) == value["packet_sha256"],
            "current HIA packer/source/metadata/packet bytes differ")
    target = packet.raw[32:]
    a.require(packet.raw[:32] == struct.pack("<4Q", bridge.MAGIC, 1, len(target), value["target_entry_offset"])
            and a.digest(target) == value["target_image_sha256"]
            and len(target) == value["target_image_bytes"] <= bridge.MAX_IMAGE_BYTES,
            "packet differs from the admitted complete consumer")
    retained = (request, pins, driver_pins, compiler, origin, chosen, producer_source,
        producer_metadata, fixed_source, fixed_metadata, packet)
    observations, outcomes, error, status = [], [], None, "HOLD"
    try:
        from experiments.hia_compiler_owners_modular.owned_slot_packer import AdmittedSlotPacker
        loaded = AdmittedSlotPacker(folder, selected, compiler.raw, observations, a.digest(chosen.raw))
        expected = a.packed_bytes(target, {"callable_offset": value["target_entry_offset"]}, bridge)
        packed = None
        for name, raw, capacity, wanted in cases(packet.raw, bridge):
            size, out, work = loaded.invoke(raw, b"\xa5" * capacity, bytes(a.LIMIT),
                output_limit=capacity, workspace_limit=a.LIMIT)
            a.require(size == wanted and work == bytes(a.LIMIT), "HIA packer result or workspace differs: " + name)
            if wanted < 0xfffffffe:
                a.require(out[:size] == expected and out[size:] == b"\xa5" * (capacity - size),
                    "actual HIA packer prefix, complete target or untouched tail differs: " + name)
                if packed is None:
                    packed = out[:size]
            else:
                a.require(out == b"\xa5" * capacity, "refused HIA packer partially wrote output: " + name)
            outcomes.append({"name": name, "result": size, "output_capacity": capacity})
        a.require(packed == expected and len(observations) == len(outcomes) == 25,
            "all original packer cases and the complete actual product required")
        observer.save(folder / "consumer.classic.bin", packed)
        status = a.BRIDGE_STATUS
    except BaseException as exception:
        error = {"type": type(exception).__name__, "message": str(exception), "traceback": traceback.format_exc()}
        raise
    finally:
        for item in (*sources, *drivers, *retained):
            item.recheck()
        a.require(chain.snapshot(observer, selection)[0] == pin_raw
                and a.driver_snapshot(selection, observer)[0] == driver_raw, "current bridge sources changed")
        observer.save(folder / "native-result.json", observer.canonical({
            "schema": a.BRIDGE_CHILD_SCHEMA, "status": status, "request_sha256": expected_sha,
            **{key: value[key] for key in a.BRIDGE_BINDING_FIELDS},
            "observations": observations, "outcomes": outcomes, "completed_native_calls": len(observations),
            "error": error, "retained_inputs_unchanged": True,
            "target_image_loaded": False, "target_image_executed": False}))
        print(json.dumps({"status": status, "completed_native_calls": len(observations)}), flush=True)

def run(compiler_root, baseline, baseline_sha, generations, generations_sha,
        consumer_folder, consumer_sha, packer_folder, packer_sha, output, *, session=None):
    a = admission_module()
    if session is None:
        return _run(compiler_root, baseline, baseline_sha, generations, generations_sha, consumer_folder, consumer_sha, packer_folder, packer_sha, output)
    a.require(type(session) is a.CurrentG3Session, "actual current G3 construction session required")
    with session.request():
        return _run(compiler_root, baseline, baseline_sha, generations, generations_sha, consumer_folder, consumer_sha, packer_folder, packer_sha, output, session=session)

def _run(compiler_root, baseline, baseline_sha, generations, generations_sha,
        consumer_folder, consumer_sha, packer_folder, packer_sha, output, *, session=None):
    started, parent_cpu = time.monotonic_ns(), time.process_time_ns()
    children_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    a = admission_module()
    root, output = compiler_root.resolve(strict=True), output.resolve()
    a.require(output != root and root not in output.parents
            and output != HERE and HERE not in output.parents,
            "fresh source bridge evidence must be outside compiler and driver source directories")
    output.mkdir(parents=True, mode=0o700, exist_ok=False)
    context = a.current_context(root, baseline, baseline_sha, generations, generations_sha, output, session)
    observer, selection = context.observer, context.selection
    consumer_folder, packer_folder = consumer_folder.resolve(strict=True), packer_folder.resolve(strict=True)
    image, abi, consumer_captures = a.admit_consumer(context, consumer_folder, consumer_sha)
    packer, packer_abi, packer_captures = a.admit_consumer(context, packer_folder, packer_sha)
    origin = selection.capture_file(packer_folder / "report.json", 2 << 20)
    packer_source = selection.capture_file(packer_folder / "input.hepta", a.LIMIT)
    original = a.document(origin.raw)
    a.require(a.digest(origin.raw) == packer_sha, "current packer origin changed")
    selected = observer.canonical(a.packer_metadata(original, packer_sha))
    from experiments.hia_compiler_owners_modular import generate_slot_bridge as bridge
    from experiments.hia_compiler_owners_modular.run_source_slot_bridge import cases
    generated, metadata = bridge.document()
    source = selection.capture_file(bridge.HERE / "slot_bridge.hepta", a.LIMIT)
    source_metadata = selection.capture_file(bridge.HERE / "slot_bridge.json", 65536)
    a.require(source.raw == generated == packer_source.raw
            and original["source_sha256"] == a.digest(source.raw)
            and a.document(source_metadata.raw) == metadata, "complete HIA source packer regeneration differs")
    packet = struct.pack("<4Q", bridge.MAGIC, 1, len(image), abi["callable_offset"]) + image
    request = {"schema": a.BRIDGE_REQUEST_SCHEMA, "source_root": str(root), "driver_root": str(HERE),
        "source_map_sha256": a.digest(context.pins), "driver_source_map_sha256": a.digest(context.driver_pins),
        "baseline_chain_report_sha256": baseline_sha, "generations_report_sha256": generations_sha,
        "packer_image_sha256": a.digest(packer), "packer_report_sha256": packer_sha,
        "packer_selection_sha256": a.digest(selected), "consumer_report_sha256": consumer_sha,
        "bridge_source_sha256": a.digest(source.raw), "bridge_metadata_sha256": a.digest(source_metadata.raw),
        "target_image_sha256": a.digest(image), "target_image_bytes": len(image),
        "target_entry_offset": abi["callable_offset"], "packet_sha256": a.digest(packet), "budgets": a.BUDGETS}
    a.validate_bridge_request(request, root)
    files = {"source-map.json": context.pins, "driver-source-map.json": context.driver_pins,
        "packer.selected.bin": packer, "packer-origin-report.json": origin.raw, "packer-selection.json": selected,
        "slot_bridge.hepta": source.raw, "slot_bridge.json": source_metadata.raw, "input.packet": packet}
    for name, raw in files.items():
        observer.save(output / name, raw)
    request_raw = observer.canonical(request)
    observer.save(output / "request.json", request_raw)
    report = {"schema": a.BRIDGE_REPORT_SCHEMA, "status": "HOLD",
        "source_root": str(root), "driver_root": str(HERE),
        **{key: request[key] for key in a.BRIDGE_BINDING_FIELDS},
        "baseline_folder": str(context.baseline), "generations_folder": str(context.generations),
        "consumer_folder": str(consumer_folder), "packer_folder": str(packer_folder),
        "request_sha256": a.digest(request_raw), "compiler_scope": "CURRENT_COLD_DERIVED_G3_COMPILED_HIA_PACKER",
        "packer_source_compile_native_calls": original["completed_native_calls"],
        "packer_entry_offset": packer_abi["callable_offset"], "historical_classic_compiler_selected_for_packer": False,
        "internal_slot_image_sha256": a.digest(image), "internal_entry_offset": abi["callable_offset"],
        "prefix_bytes": bridge.PREFIX_BYTES, "classic_entry_offset": 0,
        "classic_parameters": ["pointer", "u64", "pointer", "u64", "pointer", "u64"],
        "Core_parameters": abi["parameters"], "Core_returns": abi["returns"],
        "budgets_per_owned_process": a.BUDGETS, "all_160_predecessor_calls_admitted": True,
        "target_image_loaded": False, "target_image_executed": False,
        "whole_product_native_complete": False, "full_cold_qualification_passed": False}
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
        a.require(observer.owner_completed(owner), "current HIA source packer failed original 20/10/3 owner")
        a.bind_owner(output, owner, observer, selection, command_tail=command[3:])
        child_file = selection.capture_file(output / "native-result.json", 2 << 20)
        observed = a.document(child_file.raw)
        report.update(child=observed, native_report_sha256=a.digest(child_file.raw))
        a.require(observed["request_sha256"] == a.digest(request_raw), "source packer child request differs")
        packed = selection.capture_file(output / "consumer.classic.bin", a.LIMIT)
        a.require(packed.raw == a.packed_bytes(image, abi, bridge), "actual HIA complete output differs")
        count, mutable_captures = a.reconcile_packer(output, observed, request, packed.raw, selected,
            packer_abi, cases(packet, bridge), observer, selection, context.behavior)
        report["owned_mutable_files_reconciled"] = count
        for name, initial in files.items():
            a.require(selection.capture_file(output / name, 8 << 20).raw == initial, "current packer input changed")
        for item in (*consumer_captures, *packer_captures, *mutable_captures, origin, packer_source,
                     source, source_metadata, child_file, packed):
            item.recheck()
        context.recheck()
        report.update(status=a.BRIDGE_STATUS, completed_native_calls=25,
            image_sha256=a.digest(packed.raw), image_bytes=len(packed.raw),
            all_target_image_bytes_preserved=True, actual_HIA_packer_emitted_prefix_and_copy=True)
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
            "scope": "run entry through current lineage/product admission and final physical reconciliation; excludes CLI startup",
            "wall_ns": time.monotonic_ns() - started, "parent_CPU_ns": parent_elapsed_cpu,
            "waited_children_user_seconds": child_user, "waited_children_system_seconds": child_system,
            "parent_plus_waited_children_CPU_seconds": parent_elapsed_cpu / 1e9 + child_user + child_system,
            "same_as_original_native_owner_budget": False}
        observer.save(output / "bridge.json", observer.canonical(report))
    return report

def parse_arguments(arguments=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler-root", type=Path, required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--baseline-report-sha256")
    parser.add_argument("--generations", type=Path)
    parser.add_argument("--generations-report-sha256")
    parser.add_argument("--consumer", type=Path)
    parser.add_argument("--consumer-report-sha256")
    parser.add_argument("--packer", type=Path)
    parser.add_argument("--packer-report-sha256")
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
            args.consumer, args.consumer_report_sha256, args.packer, args.packer_report_sha256, args.output)),
              "complete explicit construction request required")
    result = run(args.compiler_root, args.baseline, args.baseline_report_sha256,
        args.generations, args.generations_report_sha256, args.consumer, args.consumer_report_sha256,
        args.packer, args.packer_report_sha256, args.output, session=session)
    print(json.dumps({key: result[key] for key in ("status", "image_sha256", "image_bytes", "completed_native_calls", "classic_entry_offset")}, sort_keys=True), flush=True)
    return result

def main():
    a = admission_module()
    a.require(sys.flags.isolated == 1 and sys.dont_write_bytecode, "isolated Python without bytecode writes required")
    args = parse_arguments()
    if args.child is not None:
        child(args.compiler_root, args.child, args.request_sha256)
    else:
        if any(value is None for value in (args.baseline, args.baseline_report_sha256,
                args.generations, args.generations_report_sha256, args.consumer,
                args.consumer_report_sha256, args.packer, args.packer_report_sha256, args.output)):
            parser.error("complete current lineage and both consumer products with explicit digests and fresh output required")
        result = run(args.compiler_root, args.baseline, args.baseline_report_sha256,
            args.generations, args.generations_report_sha256, args.consumer, args.consumer_report_sha256,
            args.packer, args.packer_report_sha256, args.output)
        print(json.dumps({key: result[key] for key in ("status", "image_sha256", "image_bytes",
            "completed_native_calls", "classic_entry_offset")}, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()

