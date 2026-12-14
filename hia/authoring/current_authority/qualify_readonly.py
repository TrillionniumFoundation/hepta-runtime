#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Collect actual current authority products and execute the original readers.

All seven independently executed phase reports remain byte-for-byte intact.
The two new indices describe physical relocation and do not impersonate a past
build process. Reader controls keep the original 180/60/60 second deadlines.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import traceback

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import qualify_images as support
import qualify_clear as clear_gate
import read_evidence as verifier

HERE, REF, CASE = support.HERE, support.REFERENCE, support.CASE
pin, read, put, require, encode = (getattr(support, n) for n in ("pin", "read", "put", "require", "encode"))


def snapshot(root):
    result = {}
    for path in sorted(root.rglob("*")):
        require(path.resolve(strict=True) == path, "physical capture directory/file is aliased")
        if path.is_dir():
            continue
        result[path.relative_to(root).as_posix()] = {**pin(read(path)), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def qualify(args):
    author, producer = clear_gate.identity(args.producer_commit)
    runtime, hepta, output = args.runtime.resolve(strict=True), args.hepta.resolve(strict=True), args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(), "fresh reader qualification output required")
    require(shutil.disk_usage(output.parent).free >= 3 << 30, "insufficient actual space for independent physical reader copies")
    output.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-authority-readonly-qualification.v1", "status": "INCOMPLETE",
              "qualification_author": producer, "native_or_rust_executions": 0,
              "current_rust_middleware_qualified": False, "public_route_qualified": False,
              "whole_runtime_replaced": False, "production_activated": False,
              "old_stack_removal_qualified": False}
    original_paths = {}
    try:
        phases, phase_reports = {}, {}
        for name, expected in verifier.REPORTS.items():
            path = getattr(args, name).resolve(strict=True)
            raw = read(path / "QUALIFICATION.json")
            require(pin(raw) == expected, "actual independent qualification report differs: " + name)
            phases[name], phase_reports[name] = path, json.loads(raw)
            original_paths[str(path / "QUALIFICATION.json")] = {**pin(raw), "mode": stat.S_IMODE((path / "QUALIFICATION.json").stat().st_mode)}
        sys.path.insert(0, str(runtime / "scripts"))
        from public_current_member_compiler import CurrentPublicCompiler
        compiler = CurrentPublicCompiler(runtime, hepta, args.cold, output / "complete-current-admission",
            expected_runtime_commit=verifier.RUNTIME["commit"], expected_runtime_tree=verifier.RUNTIME["tree"],
            expected_hepta_commit=verifier.HEPTA["commit"], expected_hepta_tree=verifier.HEPTA["tree"],
            compiler_profile="native/current_hia_compiler_d5e29598.json")
        require(compiler.identity == phase_reports["cache"]["compiler"]
                and pin(read(compiler.compiler)) == verifier.COMPILER,
                "complete current cold admission differs from actual executed products")
        capture = output / "capture"
        capture.mkdir(mode=0o700)

        def copy_file(source, destination):
            source = source.absolute()
            require(source.resolve(strict=True) == source, "producer file path is aliased")
            raw = read(source)
            mode = stat.S_IMODE(source.stat().st_mode)
            original_paths[str(source)] = {**pin(raw), "mode": mode}
            if destination.exists():
                require(read(destination) == raw and stat.S_IMODE(destination.stat().st_mode) == mode,
                        "physical source/capture relocation collision: " + str(destination))
            else:
                put(destination, raw)
                destination.chmod(mode)
            require((source.stat().st_dev, source.stat().st_ino)
                    != (destination.stat().st_dev, destination.stat().st_ino),
                    "reader artifact copy shares a producer inode")

        def copy_tree(source, destination):
            for path in sorted(source.rglob("*")):
                require(path.resolve(strict=True) == path, "producer tree contains a linked path")
                if path.is_file():
                    copy_file(path, destination / path.relative_to(source))
                else:
                    require(path.is_dir(), "producer tree contains a special file")

        for name, path in phases.items():
            copy_file(path / "QUALIFICATION.json", capture / "reports" / (name + ".json"))
        inputs = json.loads(read(author / HERE / "READONLY_INPUTS.json"))
        for name, expected in inputs["files"].items():
            require(support.git_file(runtime, verifier.RUNTIME["commit"], name) == expected,
                    "complete original reader source Git binding differs")
            copy_file(runtime / name, capture / "reader-sources" / name)
        for name in producer["files"]:
            relative = Path(name).relative_to(HERE)
            copy_file(author / name, capture / "reader-author" / relative)

        serial = phases["serial"]
        serial_view = serial / "candidate-source-view"
        require({n: {k: row[k] for k in ("bytes", "sha256")} for n, row in snapshot(serial_view).items()}
                == phase_reports["serial"]["source_view"], "complete actual serial source view differs")
        copy_tree(serial_view, capture / "source")
        reference_capture = phases["reference"] / "capture"
        reference_index_raw = read(reference_capture / "CAPTURE.json")
        require(pin(reference_index_raw) == phase_reports["reference"]["complete_capture"],
                "actual complete Rust capture seal changed")
        reference_index = json.loads(reference_index_raw)
        reference_actual = snapshot(reference_capture); reference_actual.pop("CAPTURE.json")
        require(reference_actual == reference_index["files"], "actual complete Rust capture changed")
        for name in reference_index["files"]:
            source = reference_capture / name
            if name.startswith("source/"):
                relative = name.removeprefix("source/").removeprefix(REF + "/")
                target = capture / "source" / relative
                if target.exists() and read(target) != read(source):
                    require(relative == CASE + "/native_support.py",
                            "unreviewed current/retained source-view conflict")
                    copy_file(source, capture / "retained-reference-source" / relative)
                else:
                    copy_file(source, target)
            else:
                copy_file(source, capture / name)

        for name in ("native", "legacy"):
            copy_tree(serial / name, capture / name)
            for suffix in ("process.json", "stdout", "stderr"):
                destination = name + "-replay." + ("json" if suffix == "process.json" else suffix)
                copy_file(serial / (name + "." + suffix), capture / "processes" / destination)
        copy_tree(serial / "compiler/modules-build", capture / "serial-build/modules-build")
        copy_file(serial / "candidate-graph.json", capture / "serial-build/candidate-graph.json")
        packing = phases["packing"]
        copy_tree(packing / "kernel", capture / "kernel")
        for suffix in ("process.json", "stdout", "stderr"):
            destination = "kernel-replay." + ("json" if suffix == "process.json" else suffix)
            copy_file(packing / ("kernel." + suffix), capture / "processes" / destination)
        copy_tree(packing / "pack", capture / "packing-buffers")
        copy_file(packing / "PACKER_SOURCE_RELATION.json", capture / "PACKER_SOURCE_RELATION.json")

        cache = phases["cache"]
        copy_tree(cache / "cache", capture / "build")
        copy_tree(cache / "source-view", capture / "cache-source")
        copy_tree(cache / "scope-fixture", capture / "scope-fixture")
        copy_file(cache / "packer.json", capture / "packer.json")
        controller = phases["controller"]
        copy_tree(controller / "controller", capture / "controller")
        copy_tree(controller / "source-view", capture / "controller-source")
        for name in ("controller.process.json", "controller.stdout", "controller.stderr", "controller-report.json"):
            copy_file(controller / name, capture / "controller-process" / name)
        os_phase = phases["os"]
        copy_tree(os_phase / "source-view", capture / "os-source")
        copy_tree(os_phase / "compiler/modules-build", capture / "os-build/modules-build")
        for name in ("kernel", "transport", "loader-probe"):
            copy_tree(os_phase / name, capture / "os" / name)
        clear_phase = phases["clear"]
        for name in ("source", "capture", "reader-controls"):
            copy_tree(clear_phase / name, capture / "clear" / name)
        copy_file(clear_phase / "READONLY.json", capture / "clear/READONLY.json")

        copy_file(compiler.area / "COMPILER_ADMISSION.json", capture / "compiler/COMPILER_ADMISSION.json")
        copy_file(compiler.compiler, capture / "compiler/compiler.image.bin")
        admission = json.loads(read(compiler.area / "COMPILER_ADMISSION.json"))
        for name, expected in admission["source_inputs"].items():
            require(support.git_file(hepta, verifier.HEPTA["commit"], name) == expected,
                    "complete admitted current compiler source differs")
            copy_file(hepta / name, capture / "compiler-source" / name)
        source_contract = {"schema": "hepta.runtime.current-authority-reader-source.v1",
            "runtime": verifier.RUNTIME, "compiler": verifier.HEPTA,
            "files": snapshot(capture / "source"), "reader_author": snapshot(capture / "reader-author"),
            "qualification_author": producer, "actual_independent_reports": verifier.REPORTS,
            "historical_source_manifest_claimed": False}
        put(capture / "SOURCE.json", source_contract)
        source_sha = pin(read(capture / "SOURCE.json"))["sha256"]

        original_source = phase_reports["reference"]["original_source"]
        prefix = CASE + "/reference/"
        references = {name[len(prefix):]: row for name, row in original_source["source_inputs"]["files"].items()
                      if name.startswith(prefix)}
        binary = phase_reports["reference"]["actual_original_executable"]
        original_build = {"schema": "hepta.runtime.current-authority-original-build-index.v1",
            "derived_from_actual_qualification": verifier.REPORTS["reference"], "execution_receipt": False,
            "fresh_build": True, "locked": True, "binary_sha256": binary["sha256"], "binary_bytes": binary["bytes"],
            "binary_after_replay_sha256": binary["sha256"],
            "workspace_sources": {name: {k: row[k] for k in ("bytes", "sha256")}
                                  for name, row in snapshot(capture / "original/workspace").items()},
            "reference_sources": references, "original_function_substitution": False,
            "actual_request_context": True, "observed_stdio_fallback_input": True}
        put(capture / "original-build.json", original_build)
        manifests = sorted((capture / "build/composition").glob("*/manifest.json"))
        require(len(manifests) == 1 and pin(read(manifests[0])) == phase_reports["cache"]["manifest"],
                "actual complete cache composition is missing or ambiguous")
        profile = json.loads(read(capture / "source/native/caller_owner_export_profile.json"))
        modules = {row["source"]: "build/modules/composition-" + row["source_sha256"][:24] + "/manifest.json"
                   for row in profile["members"]}
        modules["native/caller_owner_export_packer.hepta"] = "build/modules/composition-" + verifier.PACKER_SHA[:24] + "/manifest.json"
        require(all((capture / name).is_file() for name in modules.values()), "derived native build index misses an actual module")
        put(capture / "native-build.json", {"schema": "hepta.runtime.current-authority-native-build-index.v1",
            "execution_receipt": False, "actual_cache_qualification": verifier.REPORTS["cache"],
            "actual_serial_qualification": verifier.REPORTS["serial"],
            "actual_kernel_qualification": verifier.REPORTS["packing"],
            "actual_kernel_manifest": str(packing / "candidate-graph.json"),
            "manifest": manifests[0].relative_to(capture).as_posix(), "modules": modules})
        put(capture / "PHYSICAL_ORIGINS.json", {"schema": "hepta.runtime.current-authority-relocation-origins.v1",
            "complete_original_paths": original_paths, "independent_copies": True,
            "native_execution_receipt": False})
        put(capture / "CAPTURE.json", {"schema": "hepta.runtime.current-authority-capture.v1",
            "source_contract_sha256": source_sha, "files": snapshot(capture)})
        compiler._recheck()
        require(clear_gate.identity(args.producer_commit)[1] == producer,
                "complete current reader author changed during capture")
        for name, expected in original_paths.items():
            path = Path(name)
            require({**pin(read(path)), "mode": stat.S_IMODE(path.stat().st_mode)} == expected,
                    "actual qualification source/product changed during relocation")
        report.update(capture=pin(read(capture / "CAPTURE.json")), source_contract=pin(read(capture / "SOURCE.json")),
                      complete_current_compiler_admission=pin(read(capture / "compiler/COMPILER_ADMISSION.json")),
                      actual_independent_reports=verifier.REPORTS, actual_copied_files=len(snapshot(capture)),
                      complete_original_reader_sources=inputs, source_binding=pin(compiler.binding_raw))
        put(output / "CAPTURE_COMPLETED.json", report)
        # Use the unchanged original durable subprocess owner and its limits.
        common = support.module("common", runtime / REF / CASE / "common.py", read(runtime / REF / CASE / "common.py"))
        execution = support.module("execution", runtime / REF / CASE / "execution.py", read(runtime / REF / CASE / "execution.py"))
        require([execution.LIMITS[n] for n in ("reader-controls", "readonly-one", "readonly-two")] == [180, 60, 60],
                "original complete reader control budgets differ")
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONHASHSEED="0")
        checks = output / "checks"; checks.mkdir()
        command = [sys.executable, "-I", "-B", capture / "reader-author/read_evidence.py", "--capture", capture,
                   "--source-sha256", source_sha, "--controls", output / "controls"]
        process_rows = [execution.execute(checks, "reader-controls", command, cwd=output, env=env)]
        for label, name in (("readonly-one", "relocated-one"), ("readonly-two", "relocated-two")):
            destination = output / name
            copy_tree(capture, destination)
            command = [sys.executable, "-I", "-B", destination / "reader-author/read_evidence.py", "--capture", destination,
                       "--source-sha256", source_sha, "--foreign-path", capture / "CAPTURE.json"]
            process_rows.append(execution.execute(checks, label, command, cwd=output, env=env))
        # A separate reader evaluates the entire original final qualification
        # body, including every mutation byte and both independent guard traces.
        final = output / "final-reader"
        final.mkdir()
        command = [sys.executable, "-I", "-B", capture / "reader-author/read_evidence.py", "--capture", capture,
                   "--source-sha256", source_sha, "--qualification-output", output,
                   "--foreign-path", runtime / "native/runtime_mcp_sources.json"]
        final_process = execution.execute(final, "reader-controls", command, cwd=output, env=env)
        final_result = json.loads(read(final / "processes/reader-controls.stdout"))
        result = final_result["complete_original_final_qualification"]
        require(result["evidence"]["status"] == "PASS" and result["evidence"]["reader_refusals"] == 16
                and len(result["evidence"]["independent_readers"]) == 2
                and len(result["probes"]) == 11 and result["native_or_rust_executions"] == 0,
                "complete original final reader qualification differs")
        compiler._recheck()
        require(clear_gate.identity(args.producer_commit)[1] == producer,
                "complete reader author changed before terminal publication")
        report.update(status="CURRENT_AUTHORITY_COMPLETE_ORIGINAL_READERS_PASS", processes=process_rows,
                      final_process=final_process, final_reader=pin(read(final / "processes/reader-controls.stdout")),
                      original_final_qualification=result["evidence"], source_relations=final_result["source_relations"],
                      original_semantic_reader_bodies_executed=True, original_16_physical_mutations_executed=True,
                      original_two_independent_11_probe_guards_executed=True,
                      source_and_products_unchanged=True)
        return report
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        put(output / "QUALIFICATION.json", report)


if __name__ == "__main__":
    os.umask(0o022)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "cold", "serial", "packing", "os", "clear", "cache", "controller", "reference", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--producer-commit", required=True)
    result = qualify(parser.parse_args())
    print(json.dumps({"status": result["status"], "native_or_rust_executions": 0,
                      "public_route_qualified": False, "whole_runtime_replaced": False}), flush=True)
