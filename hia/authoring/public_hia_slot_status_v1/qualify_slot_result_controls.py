#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Fresh HIA result/ledger controls suitable for CI; no SQL or cold claim."""
from __future__ import annotations
import argparse, hashlib, importlib.util, json, os, sys, time, traceback
from pathlib import Path

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def imported(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "bootstrap", "sources", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    require(not sys.flags.optimize, "native controls require assertions")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "foreign native selection")
    runtime, hepta, bootstrap, sources = [getattr(args, name).resolve(strict=True)
        for name in ("runtime", "hepta", "bootstrap", "sources")]
    output = args.output.resolve(); output.mkdir(mode=0o700, parents=True, exist_ok=False)
    folder = runtime / "authoring/public_hia_slot_status_v1"
    sys.path.insert(0, str(hepta))
    from tools import qualify_hia_selfhost as compiler
    from tools.build_hia_json_preflight import current_sources
    from hepta.hia_agent_service import HIAAgentService
    transport = imported("slot_result_control_transport", folder / "qualify_native.py")
    loader, loader_proof = transport.admitted_loader(runtime, output)
    inputs = loader.Inputs(); own = inputs.read(Path(__file__).resolve())
    controls_path = folder / "qualify_slot_result.py"
    control_source = inputs.read(controls_path)
    controls = imported("slot_result_control_cases", controls_path)
    base_path = folder / "qualify_slot_transactions.py"
    require(pin(inputs.read(base_path))["sha256"] == controls.BASE_SHA, "qualified base harness differs")
    base = imported("slot_result_control_base", base_path)
    support_path = folder / "qualify_output_schema.py"
    require(pin(inputs.read(support_path))["sha256"] == base.OUTPUT_CALLER_SHA, "qualified guarded buffers differ")
    support = imported("slot_result_control_buffers", support_path)
    Runner, runner_proof = base.derived_runner(inputs, folder / "qualify_sdk_native.py")
    bootstrap_proof = transport.admit_bootstrap(inputs, bootstrap,
        inputs.read(hepta / "examples/hia_bootstrap/selfhost.hepta"))
    source_report_raw = inputs.read(sources / "REPORT.json")
    source_report = json.loads(source_report_raw)
    manifest = current_sources()
    require(source_report["status"] == "SOURCE_VERIFIED" and source_report["source_manifest"] == manifest
        and source_report["maximum_block_parameters"] == 15, "result source proof differs")
    result_source = inputs.read(sources / "slot_status_result.hepta")
    require(pin(result_source) == {"bytes": controls.SOURCE_BYTES, "sha256": controls.SOURCE_SHA}
        and result_source == inputs.read(runtime / "native/public_hia_slot_status_result_v1.hepta"),
        "complete checked-in result HIA differs from reproduced source")
    require(pin(inputs.read(folder / "author_slot_result.py"))["sha256"] == controls.AUTHOR_SHA,
        "result author changed")
    catalog = inputs.read(hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
    require(pin(catalog)["sha256"] == controls.CATALOG_SHA, "complete catalog differs")
    ledger_source = inputs.read(hepta / "examples/hia_bootstrap/slot_ledger.hepta")
    require(pin(ledger_source)["sha256"] == base.ROLE_PINS["slot_ledger"][0], "complete original ledger source differs")
    images, rows, run, caller, error = {}, {}, None, None, None
    started = time.monotonic()
    report = {"schema": "hepta.runtime.slot-result-native-controls.v1", "status": "HOLD",
        "source_author": pin(own), "controls_source": pin(control_source),
        "source_report": pin(source_report_raw), "compiler": bootstrap_proof,
        "loader_derivation": loader_proof, "caller_derivation": runner_proof,
        "controlled_valid_ledger_requests": True, "controlled_bad_receipt_negatives": True,
        "native_result_constraints_JSON_and_receipt_SHA256": True,
        "original_business_method_as_test_oracle_only": True,
        "SQL_transactions_executed": False, "request_journal_executed": False,
        "complete_output_schema_executed": False, "cold_qualified": False,
        "ordinary_selector_modified": False, "public_route_qualified": False}
    try:
        for role, raw in (("slot_result", result_source), ("slot_ledger", ledger_source)):
            directory = output / role; directory.mkdir(mode=0o700)
            path = directory / "source.hepta"; path.write_bytes(raw)
            image, _receipt = compiler.compile_stage(directory, "native", bootstrap / "B3.image.bin", raw)
            row = {"source": str(path), "source_sha256": pin(raw)["sha256"],
                "image": str(image), "image_sha256": pin(image.read_bytes())["sha256"],
                "compile_receipt": str(directory / "native.receipt.json")}
            rows[role] = row; images[role] = loader.Image(row, inputs)
        selected = {"schema": "hepta.runtime.development-result-ledger-controls.v1",
            "source_sha256": rows["slot_ledger"]["source_sha256"],
            "image_sha256": rows["slot_ledger"]["image_sha256"],
            "cold_qualified": False, "ordinary_installed_manifest": False}
        raw = (json.dumps(selected, sort_keys=True, indent=2) + "\n").encode()
        selection_path = output / "ledger.DEVELOPMENT_SELECTION.json"; selection_path.write_bytes(raw)
        require(inputs.read(selection_path) == raw, "explicit selection changed")
        identity = {"manifest_sha256": pin(raw)["sha256"],
            "source_sha256": selected["source_sha256"], "image_sha256": selected["image_sha256"]}
        run = Runner(images, output / "native-cases", support)
        ledger = base.DevelopmentImage("slot_ledger", run, identity)
        caller = controls.ResultCaller(run, output)
        controls.controlled_probes(caller, ledger, HIAAgentService._hia_slot_status)
        inputs.recheck(); require(current_sources() == manifest, "source dependencies changed")
        report.update(status="PASS", native_controls_qualified=True)
    except BaseException as exc:
        error = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
        report.update(status="FAIL", native_controls_qualified=False)
        raise
    finally:
        report.update(error=error, elapsed_seconds=time.monotonic() - started, images=rows,
            native_calls=0 if run is None else len(run.rows),
            observations=[] if run is None else run.rows,
            result_observations=[] if caller is None else caller.records,
            result_probes=[] if caller is None else caller.probes)
        (output / "REPORT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        for image in images.values(): image.close()
        print(json.dumps({k: report.get(k) for k in ("status", "native_calls", "elapsed_seconds",
            "native_controls_qualified", "cold_qualified", "error")}, sort_keys=True), flush=True)

if __name__ == "__main__":
    main()
