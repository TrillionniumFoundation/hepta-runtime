#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Physically re-admit the process images and original retained-append source.

This reader runs in the service-compiler interpreter, independently of the
d3 linker/packer interpreter. It neither replaces the cold gate nor changes a
loader's compiler constant. No HIA source is compiled in this readback step.
"""
import argparse
import json
from pathlib import Path
import sys
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
import preflight_native_support as support
import build_observation_process_images as plan
import build_observation_config_validation as config_plan
from types import SimpleNamespace

P, T = support.P, support.T
ADMISSION_FIELDS = ("source_identity", "compiler", "profile", "source_inputs", "cold_receipt",
    "original_physical_phase_readback")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "images", "audit", "configuration", "configuration-qualification", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    for name in ("runtime", "hepta", "cold", "images", "audit", "configuration", "configuration_qualification"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    args.output.mkdir()
    guard = support.Guard()
    start = time.monotonic()
    report = dict(schema="hepta.runtime.observation-process-images-readback.v4", status="FAIL",
        new_hia_compilation=False, public_route_qualified=False, whole_runtime_qualified=False)
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode
        for path in (Path(__file__), Path(support.__file__), Path(plan.__file__), Path(config_plan.__file__)):
            guard.capture(path)
            assert guard.capture(path) == guard.capture(args.runtime / (T + path.name))
        closure = support.python_closure(args.runtime,
            [args.runtime / "scripts/public_hia_service_compiler.py", args.runtime / config_plan.AUTHOR], guard)
        sys.path.insert(0, str(args.runtime / "scripts"))
        from public_hia_service_compiler import CurrentServiceCompiler
        compiler = CurrentServiceCompiler(args.runtime, args.hepta, args.cold, args.output)
        config_receipt, config_manifests = config_plan.readback(SimpleNamespace(runtime=args.runtime,
            hepta=args.hepta, native=args.configuration), compiler, guard)
        config_qualification = json.loads(guard.capture(args.configuration_qualification / "RESULT.json"))
        assert config_qualification["schema"] == "hepta.runtime.observation-config-operator-qualification.v1"
        assert config_qualification["status"] == "PASS" and config_qualification["all_inputs_terminal_reread"]
        assert config_qualification["exact_current_host_predicates_and_original_diagnostics"] and config_qualification["complete_original_cold_admission"]
        assert config_qualification["construction"] == support.pin(guard.capture(args.configuration / "CONSTRUCTION.json"))
        for name, row in config_qualification["qualification_inputs"].items():
            guard.capture(Path(name), row)
        original = json.loads(guard.capture(args.images / "CONSTRUCTION.json"))
        audit = json.loads(guard.capture(args.audit / "CONSTRUCTION.json"))
        assert original["schema"] == "hepta.runtime.observation-process-images.v3"
        assert audit["schema"] == "hepta.runtime.observation-audit-worker-build.v2"
        for root, receipt in ((args.images, original), (args.audit, audit)):
            assert receipt["status"] == "PASS" and receipt["public_route_qualified"] is False
            previous = json.loads(guard.capture(root / "COMPILER_ADMISSION.json", receipt["compiler_admission"]))
            for field in ADMISSION_FIELDS:
                assert previous[field] == compiler.authority[field], field
        assert original["complete_original_cold_admission"] and original["all_inputs_terminal_reread"]
        assert original["process_image_entries"] == 82 and original["actual_compiled_images"] == len(plan.MODULES)
        assert set(original["components"]) == set(plan.MODULES)
        assert original["groups"] == [dict(name=n, start=s, members=list(m)) for n, s, m in plan.GROUPS]
        assert original["process_slots"] == [dict(slot=i, name=n, component=original["components"][n])
            for i, n in enumerate(plan.SLOTS)]
        assert original["routing_images"] == {n: original["components"][n] for n in ("frontend", "gateway")}
        for name, row in original["qualification_inputs"].items():
            actual = guard.capture(Path(name))
            assert support.pin(actual) == {k: row[k] for k in ("bytes", "sha256")}, name
        assert set(original["interfaces"]) == {P + n for n in plan.INTERFACES}
        for name, expected in original["interfaces"].items():
            guard.capture(args.runtime / name, expected)
        components = {}
        for name, relative in plan.MODULES.items():
            row = original["components"][name]
            assert row["source_path"] == relative
            source = args.hepta / relative[7:] if relative.startswith("@hepta/") else args.runtime / relative
            source_raw = guard.capture(source, row["source"])
            path = support.member(args.images, row["manifest"])
            metadata = json.loads(guard.capture(path, row["manifest_identity"]))
            image_path = support.member(path.parent, metadata["image"])
            assert image_path == support.member(args.images, row["image"])
            image = guard.capture(image_path, row["image_identity"])
            assert guard.capture(support.member(path.parent, metadata["source"])) == source_raw
            assert metadata["source_sha256"] == row["source"]["sha256"]
            assert metadata["image_sha256"] == row["image_identity"]["sha256"]
            assert metadata["compiler_commit"] == compiler.authority["source_identity"]["commit"]
            assert metadata["compiler_sha256"] == compiler.authority["compiler"]["sha256"]
            assert json.loads(guard.capture(path.parent / "build.json"))["compiler_dependency"] == compiler.identity
            components[name] = dict(source=str(source), image=str(image_path), identity=support.pin(image))
        config_manifest = json.loads(guard.capture(config_manifests["validation"]))
        config_image = support.member(config_manifests["validation"].parent, config_manifest["image"])
        components["configuration_validation"] = dict(source=str(args.runtime / config_plan.MODULES["validation"]),
            image=str(config_image), identity=support.pin(guard.capture(config_image)))
        for name, row in audit["sources"].items():
            guard.capture(args.runtime / name, row)
        assert support.pin(guard.capture(args.runtime / (T + "build_observation_audit_worker.py"))) == audit["builder"]
        old_assembly = guard.capture(support.member(args.audit, audit["assembly"]), audit["assembly_identity"])
        assert len(old_assembly) == 52250
        assert support.pin(old_assembly)["sha256"] == "3e7a1a770a0a5f375869c572ff288bdde73932e657ed360324179899cd298d27"
        guard.capture(support.member(args.audit, audit["original_assembly"]), audit["original_assembly_identity"])
        compiler._recheck()
        guard.recheck()
        report.update(status="PASS", components=components, original_images=original["components"],
            process_slots=list(plan.SLOTS), audit_assembly=str(support.member(args.audit, audit["assembly"])),
            audit_assembly_identity=support.pin(old_assembly),
            compiler_admission=support.pin(guard.capture(args.output / "COMPILER_ADMISSION.json")),
            original_inputs_readback=support.pin(guard.capture(args.images / "CONSTRUCTION.json")),
            original_audit_readback=support.pin(guard.capture(args.audit / "CONSTRUCTION.json")),
            configuration_readback=support.pin(guard.capture(args.configuration / "CONSTRUCTION.json")),
            configuration_qualification=support.pin(guard.capture(args.configuration_qualification / "RESULT.json")),
            configuration_replacement="validation", original_configuration_source_modified=False,
            python_import_sources=closure, actual_loaded_runtime_modules=support.check_loaded_modules(args.runtime, guard),
            qualification_inputs=guard.identities(), all_inputs_terminal_reread=True)
    except BaseException:
        report["traceback"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - start
        support.write(args.output / "RESULT.json", report)
        print(json.dumps(dict(status=report["status"], elapsed_seconds=report["elapsed_seconds"])), flush=True)


if __name__ == "__main__":
    main()
