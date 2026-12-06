#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Normally compile original/new configuration validation with cold admission."""
import argparse
import json
from pathlib import Path
import sys
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
import preflight_native_support as support

P, T = support.P, support.T
AUTHOR = P + "author_observation_config_validation.py"
MODULES = {
    "json": "native/config_json_span_native_jobs.hepta",
    "original": "native/config_validation_span_native_jobs_current_catalog.hepta",
    "validation": P + "staged/public_process_config_validation_operator_cwd_v1.hepta",
    "regex_syntax": "native/regex_syntax.hepta",
    "regex_unicode_data": "native/regex_unicode_data.hepta",
    "regex_hir": "native/regex_hir.hepta",
    "regex_nfa": "native/regex_nfa.hepta",
    "regex_match": "native/regex_match.hepta",
    "regex_controller": "native/regex_controller.hepta",
}
COMPOSITION = P + "staged/public_process_config_validation_operator_cwd_v1_composition.json"
ADMISSION_FIELDS = ("source_identity", "compiler", "profile", "source_inputs", "cold_receipt",
    "original_physical_phase_readback")


def readback(args, compiler, guard):
    root = args.native
    receipt = json.loads(guard.capture(root / "CONSTRUCTION.json"))
    assert receipt["schema"] == "hepta.runtime.observation-config-operator-build.v1"
    assert receipt["status"] == "PASS" and receipt["all_inputs_terminal_reread"]
    assert receipt["author_regeneration_byte_exact"] and receipt["exact_generated_file_set"]
    assert receipt["public_route_qualified"] is False
    assert set(receipt["components"]) == set(MODULES)
    expected = json.loads(guard.capture(root / "COMPILER_ADMISSION.json", receipt["compiler_admission"]))
    for field in ADMISSION_FIELDS:
        assert expected[field] == compiler.authority[field], field
    for name, row in receipt["qualification_inputs"].items():
        guard.capture(Path(name), row)
    assert guard.capture(args.runtime / (T + Path(__file__).name)) == guard.capture(Path(__file__))
    author = support.load(args.runtime / AUTHOR, "config_operator_readback_author", guard)
    regenerated = author.produce(args.runtime, args.hepta)
    expected_names = {Path(MODULES["validation"]).name, Path(COMPOSITION).name}
    assert set(regenerated) == expected_names
    for name, raw in regenerated.items():
        assert guard.capture(args.runtime / (P + "staged/" + name)) == raw
    manifests = {}
    for name, source in MODULES.items():
        row = receipt["components"][name]
        assert row["source_path"] == source
        actual = guard.capture(args.runtime / source, row["source"])
        path = support.member(root, row["manifest"])
        metadata = json.loads(guard.capture(path, row["manifest_identity"]))
        assert guard.capture(support.member(path.parent, metadata["source"])) == actual
        image = guard.capture(support.member(path.parent, metadata["image"]), row["image_identity"])
        assert metadata["source_sha256"] == support.pin(actual)["sha256"]
        assert metadata["image_sha256"] == support.pin(image)["sha256"]
        assert metadata["compiler_commit"] == compiler.authority["source_identity"]["commit"]
        assert metadata["compiler_sha256"] == compiler.authority["compiler"]["sha256"]
        assert json.loads(guard.capture(path.parent / "build.json"))["compiler_dependency"] == compiler.identity
        manifests[name] = path
    compiler._recheck()
    guard.recheck()
    return receipt, manifests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    for name in ("runtime", "hepta", "cold"):
        setattr(args, name, getattr(args, name).resolve(strict=True))
    args.output = args.output.absolute()
    args.output.mkdir()
    guard = support.Guard()
    started = time.monotonic()
    report = dict(schema="hepta.runtime.observation-config-operator-build.v1", status="FAIL",
        public_route_qualified=False, whole_runtime_qualified=False, semantic_qualification="NOT_RUN")
    try:
        assert sys.flags.isolated and sys.dont_write_bytecode
        for path in (Path(__file__), Path(support.__file__)):
            assert guard.capture(path) == guard.capture(args.runtime / (T + path.name))
        guard.capture(Path(sys.executable).resolve(strict=True))
        closure = support.python_closure(args.runtime,
            [args.runtime / AUTHOR, args.runtime / "scripts/public_hia_service_compiler.py"], guard)
        sys.path.insert(0, str(args.runtime / "scripts"))
        from public_hia_service_compiler import CurrentServiceCompiler
        compiler = CurrentServiceCompiler(args.runtime, args.hepta, args.cold, args.output)
        author = support.load(args.runtime / AUTHOR, "config_operator_builder_author", guard)
        sources = {name: support.pin(guard.capture(args.runtime / name)) for name in author.PINS}
        regenerated = author.produce(args.runtime, args.hepta)
        assert set(regenerated) == {Path(MODULES["validation"]).name, Path(COMPOSITION).name}
        for name, raw in regenerated.items():
            assert guard.capture(args.runtime / (P + "staged/" + name)) == raw
        proof = json.loads(guard.capture(args.runtime / COMPOSITION))
        assert proof["whole_original_program_inverse_exact"] and proof["input_pins"] == sources
        components = {}
        for name, relative in MODULES.items():
            raw = guard.capture(args.runtime / relative)
            manifest = compiler.compile("observation-config-operator-" + name, args.runtime / relative)
            metadata_raw = guard.capture(manifest)
            metadata = json.loads(metadata_raw)
            image = support.member(manifest.parent, metadata["image"])
            image_pin = support.pin(guard.capture(image))
            assert guard.capture(support.member(manifest.parent, metadata["source"])) == raw
            assert metadata["source_sha256"] == support.pin(raw)["sha256"]
            assert metadata["image_sha256"] == image_pin["sha256"]
            assert json.loads(guard.capture(manifest.parent / "build.json"))["compiler_dependency"] == compiler.identity
            components[name] = dict(source_path=relative, source=support.pin(raw),
                manifest=str(manifest.relative_to(args.output)), manifest_identity=support.pin(metadata_raw),
                image=str(image.relative_to(args.output)), image_identity=image_pin)
        compiler._recheck()
        loaded = support.check_loaded_modules(args.runtime, guard)
        admission = support.pin(guard.capture(args.output / "COMPILER_ADMISSION.json"))
        guard.recheck()
        report.update(status="PASS", components=components, compiler_admission=admission,
            original_current_rust_sources=sources, composition=support.pin(guard.capture(args.runtime / COMPOSITION)),
            author_regeneration_byte_exact=True, exact_generated_file_set=True,
            whole_original_program_inverse_exact=True, actual_compiled_images=len(MODULES),
            python_import_sources=closure, actual_loaded_runtime_modules=loaded,
            qualification_inputs=guard.identities(), all_inputs_terminal_reread=True)
    except BaseException:
        report["traceback"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        support.write(args.output / "CONSTRUCTION.json", report)
        print(json.dumps(dict(status=report["status"], elapsed_seconds=report["elapsed_seconds"])), flush=True)


if __name__ == "__main__":
    main()
