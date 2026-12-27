#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Current-source ordinary native dispatch and durable audit qualification.

Fresh matching cold B3 builds all state owners. The complete recursive SDK and
both schemas use independently admitted current G3 and the HIA source packer.
No direct backend or owned-scratch wrapper is selected. Business child output
remains controlled; installed worker, SQL business and whole-service cold are
separate gates. Existing development observations are never relabeled current.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time
import traceback
import types


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def load(name, path, captures):
    path = path.resolve(strict=True)
    raw = path.read_bytes()
    require(name not in sys.modules, "fresh captured helper module required")
    captures[path] = raw
    module = types.ModuleType(name)
    module.__file__, module.__package__ = str(path), ""
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler-root", "cold-report", "baseline", "generations", "components", "packer", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("baseline-report", "generations-report", "components", "packer-report"):
        parser.add_argument("--" + name + "-sha256", required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "isolated nonoptimized Python without bytecode writes required")
    require(not any(name.startswith("HEPTA_HIA_") for name in os.environ), "ambient selectors refused")
    runtime, root = args.runtime.resolve(strict=True), args.compiler_root.resolve(strict=True)
    output = args.output.resolve()
    require(output != root and root not in output.parents and output != runtime
            and runtime not in output.parents, "fresh evidence outside source repositories required")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    helper = runtime / "authoring/public_hia_slot_status_v1"
    captures = {Path(__file__).resolve(): Path(__file__).read_bytes()}
    typed_path = helper / "qualify_dispatch_typed.py"
    captures[typed_path] = typed_path.read_bytes()
    ordinary = load("current_slot_ordinary_fixture", helper / "qualify_dispatch_audit.py", captures)
    require(Path(ordinary.typed.__file__).resolve() == typed_path
            and typed_path.read_bytes() == captures[typed_path], "typed fixture import changed")
    typed = ordinary.typed
    admission = load("_hia_current_g3_consumer_admission",
        runtime / "scripts/service_current_g3/current_consumer_admission.py", captures)
    executor = load("current_slot_sealed_image", helper / "current_protocol_executor.py", captures)
    started = time.monotonic()
    images, builds, retained, audit, context = {}, {}, [], None, None
    report = {"schema": "hia.current-source-ordinary-dispatch-audit.v1", "status": "INCOMPLETE",
        "compiler_current_cold_qualified": False, "current_cold_qualified": False,
        "ordinary_audit_composed": False, "installed_worker_qualified": False,
        "controlled_business_response_fixture": True, "SQL_business_transactions_qualified": False,
        "whole_service_native_complete": False, "default_route_enabled": False, "old_stack_removed": False,
        "direct_native_backend_selected": False, "original_pure_buffer_extents_preserved": True}
    try:
        context = admission.CurrentG3(root, args.baseline, args.baseline_report_sha256,
            args.generations, args.generations_report_sha256, output)
        from experiments.hia_compiler_owners_modular import cold_chain_inputs
        cold_files, cold_manifest, cold_captures = cold_chain_inputs.capture(
            args.cold_report, context.observer, context.selection)
        selected = cold_chain_inputs.validate(cold_files, context.observer)
        retained.extend(cold_captures)
        baseline_file = context.selection.capture_file(context.baseline / "chain.json", 1 << 20)
        baseline = admission.document(baseline_file.raw)
        require(baseline["cold_report_sha256"] == selected["cold_report_sha256"]
                and baseline["compiler_sha256"] == selected["compiler_sha256"],
                "ordinary owners must share the G3 baseline cold source pair")
        retained.append(baseline_file)
        bootstrap = output / "current-cold-inputs"
        bootstrap.mkdir(mode=0o700)
        (bootstrap / "B3.image.bin").write_bytes(cold_files["compiler.image.bin"])
        (bootstrap / "COLD_INPUTS.json").write_bytes(cold_manifest)
        report.update(compiler_current_cold_qualified=True, compiler_image=pin(cold_files["compiler.image.bin"]),
            cold_report_sha256=selected["cold_report_sha256"], cold_inputs=pin(cold_manifest),
            baseline_report_sha256=args.baseline_report_sha256,
            generations_report_sha256=args.generations_report_sha256,
            compiler_source_map_sha256=admission.digest(context.pins),
            driver_source_map_sha256=admission.digest(context.driver_pins),
            all_160_original_predecessor_calls_admitted=True)
        upstream = runtime / "authoring/public_hia_service_upstream/examples/hia_bootstrap"
        sources = {role: runtime / ("native/public_hia_slot_service_" + role + "_v1.hepta")
            for role in ("dispatch", "response", "admission", "http_session")}
        sources.update({role: upstream / (name + ".hepta") for role, name in (
            ("audit_transport", "mcp_service_audit_transport"), ("canonical", "mcp_canonical"),
            ("json", "mcp_service_json"), ("reply", "mcp_service_reply"))})
        sources.update({"audit_" + role: upstream / ("mcp_request_audit_" + role + ".hepta")
                        for role in ordinary.AUDIT_ROLES})
        for role, path in sources.items():
            source = context.selection.capture_file(path, 1 << 20)
            image, receipt = typed.compile_flat(role, path, output / role, bootstrap)
            images[role] = image
            require(receipt["artifact_sha256"] == selected["compiler_sha256"]
                    and receipt["source_sha256"] == admission.digest(source.raw)
                    and receipt["produced_sha256"] == pin(image.raw)["sha256"]
                    and receipt["produced_bytes"] == len(image.raw)
                    and receipt["source_unchanged"] is True and receipt["abi_status"] == 0
                    and receipt["status"] == "returned" and receipt["format"] == "flat-x86-64"
                    and receipt["return_encoding"] == "zero-extended-u32"
                    and receipt["forbidden_compiler_modules_loaded"] == [],
                    "fresh ordinary owner source/compiler pair differs")
            builds[role] = {"profile": "matching-current-cold-B3", "source": pin(source.raw),
                "source_path": str(path), "image": pin(image.raw), "native_receipt": receipt}
            retained.append(source)
        bundle_file = context.selection.capture_file(args.components.resolve(strict=True) / "SUMMARY.json", 1 << 20)
        require(admission.digest(bundle_file.raw) == args.components_sha256, "explicit component summary differs")
        bundle = admission.document(bundle_file.raw)
        require(bundle["schema"] == "hia.current-G3-ordinary-pure-components.v1"
                and set(bundle["components"]) == {"sdk", "input_schema", "output_schema"}
                and bundle["baseline_report_sha256"] == args.baseline_report_sha256
                and bundle["generations_report_sha256"] == args.generations_report_sha256,
                "three complete current-source pure owners and exact lineage required")
        retained.append(bundle_file)
        projector = load("current_slot_word64_projection",
            runtime / "scripts/service_word64/project_word64_workspace.py", captures)
        base_projector = load("current_slot_word64_base",
            runtime / "scripts/service_word64/project_word64_v1.py", captures)
        from hepta.hia_agent_assembly import assemble_program, render_assembly

        class PureImage:
            def __init__(self, role, raw, source, custody):
                self.image = executor.SealedClassicImage(role, raw, source, custody)
            def call(self, source, out, work):
                return typed.FlatImage.call(self.image, source, out, work)
            def recheck(self):
                self.image.recheck()
            def close(self):
                self.image.close()

        for role, basename in (("sdk", "sdk_request"), ("input_schema", "input_schema"),
                               ("output_schema", "output_schema")):
            row = bundle["components"][role]
            source = context.selection.capture_file(runtime /
                ("native/public_hia_slot_service_" + basename + "_v1.hepta"), 1 << 20)
            if role in ("sdk", "input_schema"):
                lowered, proof = projector.project(assemble_program(source.raw), base_projector)
                chosen = render_assembly(lowered).encode()
                require(proof["complete_original_v9_inverse_exact"]
                        and proof["complete_generic_projection_inverse_exact"]
                        and proof["whole_eight_byte_precheck_order_preserved"],
                        "complete original source and word-memory inverse required")
            else:
                chosen, proof = source.raw, None
                assemble_program(chosen)
            require(row["original_source"] == pin(source.raw) and row["selected_source"] == pin(chosen),
                    "complete original or selected pure source differs: " + role)
            consumer, bridge = Path(row["consumer"]), Path(row["bridge"])
            require(consumer.parent == args.components.resolve(strict=True)
                    and bridge.parent == consumer.parent, "pure evidence escapes component directory")
            image, custody, bound = admission.admit_bridge(context, bridge, row["bridge_report_sha256"],
                consumer, row["consumer_report_sha256"], args.packer.resolve(strict=True), args.packer_report_sha256)
            target_source = context.selection.capture_file(consumer / "input.hepta", 1 << 20)
            require(target_source.raw == chosen and custody["source_sha256"] == pin(chosen)["sha256"]
                    and custody["classic_entry_offset"] == 0 and custody["all_160_predecessor_calls_admitted"]
                    and row["classic_image"] == pin(image), "actual current G3 source/image pair differs")
            images[role] = PureImage(role, image, chosen, custody)
            builds[role] = {"profile": "matching-current-recursive-bool-G3-and-HIA-source-packer",
                "source": pin(source.raw), "selected_source": pin(chosen), "image": pin(image),
                "projection": proof, "current_G3_custody": custody}
            retained.extend((source, target_source, *bound))
            print("CURRENT_G3_OWNER", role, flush=True)
        class CurrentOrdinaryFixture(ordinary.OrdinaryFixture):
            def pure(self, state, plan, label):
                role, at, size, dst, capacity, scratch, workspace = struct.unpack("<7Q", plan.read(56))
                names = {self.C["P_OUTPUT_SCHEMA"]: "output_schema", self.C["P_REPLY"]: "reply",
                    self.C["P_CANONICAL"]: "canonical", self.C["P_INPUT_SCHEMA"]: "input_schema",
                    self.C["P_ADMISSION"]: "admission"}
                require(role in names, "unexpected ordinary pure continuation")
                if names[role] == "input_schema":
                    require(capacity == 8389120 and workspace == 33554432,
                            "complete original input-schema buffer ABI differs")
                result = self.call(names[role], state.read(size, at), self.View(state, dst, capacity),
                    self.View(state, scratch, workspace), label + "-" + names[role])
                state.word(8, result)
                return result

        typed_fixture = typed.Fixture(runtime, images, output)
        typed_cases = typed_fixture.run()
        typed_fixture.recheck()
        fixture = CurrentOrdinaryFixture(runtime, images, output)
        audit = ordinary.Audit(fixture, output / "durable-audit")
        examples = fixture.examples.fixtures()
        cases = [fixture.run_case(audit, 0, examples[0]),
            fixture.run_case(audit, 1, {**examples[0], "authority": True}),
            fixture.run_case(audit, 2, examples[0], invalid_input=True)]
        audit.close()
        daemon = json.loads((output / "durable-audit/DAEMON.json").read_bytes())
        require(daemon["status"] == "EXIT" and daemon["exit_code"] == 0
                and os.waitstatus_to_exitcode(audit.wait_status) == 0, "native audit daemon exit differs")
        audit = None
        for capture in retained:
            capture.recheck()
        context.recheck()
        fixture.recheck()
        for image in images.values():
            if isinstance(image, PureImage):
                image.recheck()
            else:
                require(ctypes.string_at(image.address, len(image.raw)) == image.raw,
                        "complete B3-produced RX image changed")
        require(all(path.read_bytes() == raw for path, raw in captures.items()), "qualifier source changed")
        require((bootstrap / "B3.image.bin").read_bytes() == cold_files["compiler.image.bin"],
                "admitted compiler copy changed")
        report.update(status="CURRENT_SOURCE_NATIVE_ORDINARY_AUDIT_TYPED_PASS", ordinary_audit_composed=True,
            cases=cases, typed_cases=typed_cases,
            actual_parent_native_calls=len(fixture.rows) + len(typed_fixture.rows),
            actual_audit_native_calls=sum(daemon["native_calls"].values()), actual_audit_daemon=daemon,
            observations=typed_fixture.rows + fixture.rows, audit_acknowledgements_synthesized=False,
            durable_unknown_precedes_business=True,
            fixture_sources={**fixture.fixture_sources, **{str(path): pin(raw) for path, raw in captures.items()}})
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        cleanup = []
        if audit is not None:
            try:
                audit.close()
            except BaseException:
                cleanup.append(traceback.format_exc())
        for image in images.values():
            try:
                image.close()
            except BaseException:
                cleanup.append(traceback.format_exc())
        report.update(builds=builds, elapsed_seconds=time.monotonic() - started, cleanup_errors=cleanup)
        if cleanup:
            report["status"] = "INCOMPLETE"
        (output / "RESULT.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    require(report["status"] == "CURRENT_SOURCE_NATIVE_ORDINARY_AUDIT_TYPED_PASS",
            "complete current-source native composition required")
    print(json.dumps({key: report[key] for key in ("status", "actual_parent_native_calls",
        "actual_audit_native_calls", "compiler_current_cold_qualified", "ordinary_audit_composed")}), flush=True)


if __name__ == "__main__":
    main()
