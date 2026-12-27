#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build complete ordinary-dispatch pure owners from admitted current G3.

The existing consumer and source-packer drivers retain all predecessor
admission, native calls and process budgets. This command records their exact
inputs and complete products. It does not execute a service target or qualify
an installed worker. No host backend produces an image here.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import traceback
import types


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def outer_driver_completed(owner):
    """The parent source/admission process has its own 180-second budget.

    This does not replace the independent 20/10/3 native owner admission in
    either retained driver. The parent must also exit before its own deadline
    and leave an actual, complete descendant cleanup receipt.
    """
    cleanup = owner.get("cleanup")
    return (owner.get("status") == "OWNED_PROCESS_COMPLETED"
        and type(owner.get("returncode")) is int and owner["returncode"] == 0
        and type(owner.get("supervisor_returncode")) is int and owner["supervisor_returncode"] == 0
        and owner.get("timed_out") is False and owner.get("exit_observed_before_deadline") is True
        and owner.get("qualification_seconds") == 180 and owner.get("cleanup_seconds") == 3
        and type(cleanup) is dict and cleanup.get("complete") is True
        and cleanup.get("observed_echild") is True and cleanup.get("leader_reaped") is True
        and cleanup.get("remaining_direct_children") == [] and cleanup.get("errors") == []
        and owner.get("event_overflow") is False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler-root", "baseline", "generations", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("baseline-report-sha256", "generations-report-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "isolated nonoptimized Python without bytecode writes required")
    require(not any(key.startswith("HEPTA_HIA_") for key in os.environ), "ambient native selectors refused")
    runtime, root, baseline, generations = (getattr(args, name).resolve(strict=True)
        for name in ("runtime", "compiler_root", "baseline", "generations"))
    output = args.output.resolve()
    require(all(output != path and path not in output.parents
                for path in (runtime, root, baseline, generations)),
            "fresh component evidence outside source and lineage trees required")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    components, selected = output / "components", output / "selected-sources"
    components.mkdir(mode=0o700)
    selected.mkdir(mode=0o700)
    captures, context = {}, None

    def capture(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        require(path not in captures or captures[path] == raw, "captured input changed")
        captures[path] = raw
        return raw

    def recheck():
        require(all(path.read_bytes() == raw for path, raw in captures.items()),
                "component source, driver or lineage input changed")
        if context is not None:
            context.recheck()

    def load(name, path):
        require(name not in sys.modules, "fresh captured module name required")
        raw = capture(path)
        module = types.ModuleType(name)
        module.__file__, module.__package__ = str(path), ""
        sys.modules[name] = module
        exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
        return module

    capture(Path(__file__).resolve())
    driver_root = runtime / "scripts/service_current_g3"
    admission = load("_hia_current_g3_consumer_admission", driver_root / "current_consumer_admission.py")
    drivers = {name: capture(driver_root / name) for name in admission.DRIVER_FILES}
    require(admission.check_digest(args.baseline_report_sha256)
            and admission.check_digest(args.generations_report_sha256)
            and pin(capture(baseline / "chain.json"))["sha256"] == args.baseline_report_sha256
            and pin(capture(generations / "chain.json"))["sha256"] == args.generations_report_sha256,
            "explicit complete current lineage report digests required")
    custody = output / "compiler-custody"
    custody.mkdir(mode=0o700)
    context = admission.CurrentG3(root, baseline, args.baseline_report_sha256,
        generations, args.generations_report_sha256, custody)
    (output / "source-map.json").write_bytes(context.pins)
    (output / "driver-source-map.json").write_bytes(context.driver_pins)
    projector = load("current_dispatch_word64_projection",
        runtime / "scripts/service_word64/project_word64_workspace.py")
    base = load("current_dispatch_word64_base", runtime / "scripts/service_word64/project_word64_v1.py")
    sys.path.insert(0, str(root))
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    from tools.hia_selfhost_process_owner import run_owned
    recheck()
    report = {"schema": "hia.current-G3-ordinary-pure-components.v1", "status": "HOLD",
        "baseline_report_sha256": args.baseline_report_sha256,
        "generations_report_sha256": args.generations_report_sha256, "components": {},
        "target_entries_executed": False, "whole_service_native_complete": False,
        "installed_worker_qualified": False, "direct_native_backend_selected": False,
        "compile_native_calls": 0, "bridge_native_calls": 0, "steps": [],
        "compiler_source_map": pin(context.pins), "driver_source_map": pin(context.driver_pins),
        "all_160_original_predecessor_calls_admitted_before_projection": True,
        "native_owner_budgets": dict(admission.BUDGETS),
        "outer_driver_budgets": {"wall_seconds": 180, "cleanup_seconds": 3}}
    started = time.monotonic()

    def run_driver(driver, arguments, folder, receipt_name, expected_status, calls):
        recheck()
        common = ["--compiler-root", str(root), "--baseline", str(baseline),
            "--baseline-report-sha256", args.baseline_report_sha256,
            "--generations", str(generations),
            "--generations-report-sha256", args.generations_report_sha256,
            *arguments, "--output", str(folder)]
        command = admission.captured_driver_command(driver, common, drivers)
        label = folder.name
        (output / (label + ".command.json")).write_bytes(canonical(command))
        supervision = output / "outer-processes" / label
        supervision.mkdir(mode=0o700, parents=True)
        began = time.monotonic()
        owner = run_owned(command, cwd=supervision,
            env={"PATH": os.defpath, "PYTHONDONTWRITEBYTECODE": "1",
                "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "TZ": "UTC"},
            stdout_path=supervision / "child.stdout.raw", stderr_path=supervision / "child.stderr.raw",
            receipt_path=supervision / "owner.json", qualification_seconds=180, cleanup_seconds=3)
        completed = outer_driver_completed(owner)
        path = folder / receipt_name
        raw = path.read_bytes() if completed and path.is_file() else None
        value = admission.document(raw) if raw is not None else {}
        row = {"driver": driver, "output": str(folder), "returncode": owner.get("returncode"),
            "outer_process_owner": owner, "outer_process_evidence": str(supervision),
            "elapsed_seconds": time.monotonic() - began, "status": value.get("status"),
            "report": None if raw is None else pin(raw),
            "completed_native_calls": value.get("completed_native_calls")}
        report["steps"].append(row)
        print(json.dumps(row, sort_keys=True), flush=True)
        require(completed and owner.get("returncode") == 0 and value.get("status") == expected_status
                and value.get("completed_native_calls") == calls,
                "complete current consumer or all original source-packer cases failed")
        actual = capture(supervision / "owner.json")
        request = capture(supervision / "owner.json.request.json")
        wanted = admission.document(request)
        require(owner == {**admission.document(actual), "receipt_sha256": pin(actual)["sha256"],
                          "supervisor_returncode": 0}
                and owner["request_sha256"] == pin(request)["sha256"]
                and wanted["command"] == command and wanted["cwd"] == str(supervision)
                and wanted["qualification_seconds"] == 180 and wanted["cleanup_seconds"] == 3
                and wanted["deadline_ns"] - wanted["started_ns"] == 180_000_000_000,
                "actual outer process receipt, command or original budget differs")
        recheck()
        return pin(raw)["sha256"], value

    try:
        sources = {}
        for role, name in (("sdk", "sdk_request"), ("input_schema", "input_schema"),
                           ("output_schema", "output_schema")):
            original = capture(runtime / ("native/public_hia_slot_service_" + name + "_v1.hepta"))
            proof = None
            if role in ("sdk", "input_schema"):
                lowered, proof = projector.project(assemble_program(original), base)
                require(proof["complete_original_v9_inverse_exact"]
                        and proof["complete_generic_projection_inverse_exact"]
                        and proof["whole_eight_byte_precheck_order_preserved"],
                        "complete original source and word-memory inverse required")
                chosen = render_assembly(lowered).encode()
            else:
                assemble_program(original)
                chosen = original
            path = selected / (role + ".hepta")
            path.write_bytes(chosen)
            capture(path)
            sources[role] = (path, {"original_source": pin(original), "selected_source": pin(chosen),
                "projection": proof})
        packer = output / "current-slot-packer"
        packer_source = root / "experiments/hia_compiler_owners_modular/slot_bridge.hepta"
        packer_sha, _ = run_driver("run_current_consumer.py", ["--source", str(packer_source),
            "--source-sha256", pin(capture(packer_source))["sha256"], "--namespace", "ordinary_slot_packer",
            "--parts", "2"], packer, "report.json", admission.STATUS, 6)
        report.update(packer=str(packer), packer_report_sha256=packer_sha, compile_native_calls=6)
        for role, (source, row) in sources.items():
            consumer, bridge = components / (role + "-consumer"), components / (role + "-bridge")
            consumer_sha, _ = run_driver("run_current_consumer.py", ["--source", str(source),
                "--source-sha256", row["selected_source"]["sha256"], "--namespace", "ordinary_" + role,
                "--parts", "4"], consumer, "report.json", admission.STATUS, 10)
            report["compile_native_calls"] += 10
            bridge_sha, bridged = run_driver("run_current_source_slot_bridge.py", ["--consumer", str(consumer),
                "--consumer-report-sha256", consumer_sha, "--packer", str(packer),
                "--packer-report-sha256", packer_sha], bridge, "bridge.json", admission.BRIDGE_STATUS, 25)
            report["bridge_native_calls"] += 25
            image = (bridge / "consumer.classic.bin").read_bytes()
            require(bridged["image_bytes"] == len(image) and bridged["image_sha256"] == pin(image)["sha256"],
                    "complete actual source-packer product differs")
            report["components"][role] = {**row, "consumer": str(consumer), "bridge": str(bridge),
                "consumer_report_sha256": consumer_sha, "bridge_report_sha256": bridge_sha,
                "classic_image": pin(image)}
        recheck()
        require(report["compile_native_calls"] == 36 and report["bridge_native_calls"] == 75,
                "complete three-source and packer native call inventory differs")
        report["status"] = "ALL_THREE_CURRENT_G3_COMPILED_AND_HIA_BRIDGED_UNEXECUTED"
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        report["source_inputs"] = {str(path): pin(raw) for path, raw in captures.items()}
        (components / "SUMMARY.json").write_bytes(canonical(report))
    print(json.dumps({"status": report["status"], "components": str(components),
        "summary": pin((components / "SUMMARY.json").read_bytes()), "packer": str(packer),
        "packer_report_sha256": packer_sha}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
