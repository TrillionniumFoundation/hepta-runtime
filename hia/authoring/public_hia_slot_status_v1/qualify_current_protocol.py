#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit eight complete current-G3 consumers, then execute actual slot transactions.

Compiler provenance, consumer products and all 25 source-packer outcomes are
reconciled before any business target entry is invoked. The ordinary dispatcher,
audit, installed worker and hosted SQL/object boundaries remain separate gates.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import traceback
import types

EXECUTOR_SHA = "38ccb9d72c3cbfe0e1a551307c9408b8d7018762f7019eda82de6b81426e7dab"
PROJECTOR_SHA = "0fb3fb0f9b8731a4b2f7fc4dbf4469f625980d3134f5079daa1f32b0ef605cbd"
ORIGINAL_PROJECTOR_SHA = "7a9e704796688ed148b8f5c300a7c093e57d8a8424e5b7ec050120f8a26858c4"
DRIVERS = {
    "test_current_consumer_bindings.py": {
        "bytes": 10764,
        "sha256": "ee17060ebf3b1dea0ace0ccf3b2f426f627b0899123ec78db4117bdd4160a9d9"
    },
    "run_current_source_slot_bridge.py": {
        "bytes": 18233,
        "sha256": "9ccc486bb2d337ed6f4512406e18cf484895ebeab10f6f7f7fa5b88963fbd4fd"
    },
    "run_current_consumer.py": {
        "bytes": 14091,
        "sha256": "2fdca898a661a7fc558046a5be56d449f14711a302ed63ce24b0b5529e7c7dcf"
    },
    "current_consumer_admission.py": {
        "bytes": 33647,
        "sha256": "a1ec638ac04cee5f13dd770be75409ca69ec14d9124be06359d8d96888a4c75c"
    }
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink, value.st_uid,
            value.st_gid, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def read_initial(path, limit):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True), "canonical absolute initial source path required")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and 0 <= before.st_size <= limit, "bounded regular single-link initial source required")
        chunks, total = [], 0
        while True:
            part = os.read(fd, min(65536, limit + 1 - total))
            if not part:
                break
            total += len(part)
            require(total <= limit, "initial source grew past its bound")
            chunks.append(part)
        raw = b"".join(chunks)
        require(len(raw) == before.st_size and identity(os.fstat(fd)) == identity(before)
                and identity(path.stat(follow_symlinks=False)) == identity(before),
                "initial source changed during capture")
        return raw, identity(before)
    finally:
        os.close(fd)


def from_verified(name, path, raw):
    require(name not in sys.modules, "private source module name already imported")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec"), module.__dict__)
    return module


def recheck_initial(captures):
    for path, raw, initial_identity in captures:
        current, current_identity = read_initial(path, len(raw))
        require(current == raw and current_identity == initial_identity, "initial source custody changed")


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("compiler-root", "baseline", "generations", "drivers", "runtime",
                 "source-selection", "components", "packer", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--components-sha256", required=True)
    parser.add_argument("--packer-report-sha256", required=True)
    parser.add_argument("--baseline-report-sha256", required=True)
    parser.add_argument("--generations-report-sha256", required=True)
    parser.add_argument("--source-selection-sha256", required=True)
    parser.add_argument("--compiler-commit", required=True)
    args = parser.parse_args(argv)
    for name in ("components_sha256", "packer_report_sha256", "baseline_report_sha256",
                 "generations_report_sha256", "source_selection_sha256"):
        require(re.fullmatch(r"[0-9a-f]{64}", getattr(args, name)) is not None,
                "explicit complete report digest required: " + name)
    require(re.fullmatch(r"[0-9a-f]{40}", args.compiler_commit) is not None,
            "explicit complete compiler commit required")
    return args


def check_compiler_revision(root, expected):
    """Bind the declared revision as well as the independently admitted source map."""
    root = Path(root).resolve(strict=True)
    require(re.fullmatch(r"[0-9a-f]{40}", expected) is not None,
            "complete compiler revision required")
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                       GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1", LC_ALL="C")
    prefix = ["git", "--no-optional-locks", "--no-replace-objects", "-c", "core.fsmonitor=false",
              "-C", str(root)]

    def run(arguments):
        result = subprocess.run([*prefix, *arguments], env=environment,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=False)
        require(result.returncode == 0, "compiler revision or tracked source differs")
        return result.stdout

    require(run(["rev-parse", "--show-toplevel"]).rstrip(b"\n") == os.fsencode(root),
            "compiler root is not the exact repository root")
    require(run(["rev-parse", "--verify", "HEAD^{commit}"]).strip().decode("ascii") == expected,
            "actual compiler commit differs from explicit selection")
    run(["diff", "--quiet", "--no-ext-diff", "--no-textconv", expected, "--"])
    run(["diff", "--cached", "--quiet", "--no-ext-diff", "--no-textconv", expected, "--"])


def main():
    args = parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "isolated nonoptimized interpreter without bytecode writes required")
    require(not any(key.startswith("HEPTA_HIA_") for key in os.environ), "ambient native selectors refused")
    paths = {name: getattr(args, name).resolve(strict=True) for name in
             ("compiler_root", "baseline", "generations", "drivers", "runtime",
              "source_selection", "components", "packer")}
    output = args.output.resolve()
    require(not output.exists() and output.is_absolute()
            and all(output != paths[key] and paths[key] not in output.parents
                    for key in ("compiler_root", "drivers", "runtime", "components", "packer")),
            "fresh protocol output outside admitted producer trees required")
    output.mkdir(mode=0o700, parents=True)
    initial = []
    driver_raw = {}
    for name, expected in DRIVERS.items():
        path = paths["drivers"] / name
        raw, ident = read_initial(path, 1 << 20)
        require(pin(raw) == expected, "selected current-G3 driver source differs: " + name)
        initial.append((path, raw, ident))
        driver_raw[name] = raw
    executor_path = Path(__file__).resolve().with_name("current_protocol_executor.py")
    raw, ident = read_initial(executor_path, 1 << 20)
    require(pin(raw)["sha256"] == EXECUTOR_SHA, "current protocol executor source differs")
    initial.append((executor_path, raw, ident))
    executor = from_verified("_current_g3_protocol_execution", executor_path, raw)
    admission = from_verified("_hia_current_g3_consumer_admission",
        paths["drivers"] / "current_consumer_admission.py", driver_raw["current_consumer_admission.py"])
    started = time.monotonic()
    images, retained = {}, []
    report = {"schema": "hepta.runtime.current-G3-complete-service-admission.v1", "status": "HOLD",
        "compiler_commit": args.compiler_commit,
        "baseline_chain_report_sha256": args.baseline_report_sha256,
        "generations_report_sha256": args.generations_report_sha256,
        "source_selection_sha256": args.source_selection_sha256, "components_summary_sha256": args.components_sha256,
        "current_driver_source_pins": DRIVERS, "protocol_executor_sha256": EXECUTOR_SHA,
        "components": {}, "targets_executed": False, "ordinary_service_qualified": False,
        "cold_qualified": False, "default_route_enabled": False}
    try:
        check_compiler_revision(paths["compiler_root"], args.compiler_commit)
        scratch = output / "compiler-custody"
        scratch.mkdir(mode=0o700)
        context = admission.CurrentG3(paths["compiler_root"], paths["baseline"], args.baseline_report_sha256,
                                      paths["generations"], args.generations_report_sha256, scratch)
        inputs = executor.Inputs(context.selection.capture_file)
        own = inputs.read(Path(__file__).resolve())
        report["source_author"] = pin(own)
        source_raw = inputs.read(paths["source_selection"])
        require(pin(source_raw)["sha256"] == args.source_selection_sha256, "complete original source selection differs")
        source_selection = admission.document(source_raw)
        require(source_selection["schema"] == "hia.current-g3-service-source-selection.v1"
                and source_selection["status"] == "COMPLETE_SOURCES_REPRODUCED_TARGETS_UNCOMPILED"
                and Path(source_selection["compiler_source"]) == paths["compiler_root"]
                and source_selection["compiler_commit"] == args.compiler_commit
                and set(source_selection["sources"]) == set(executor.ROLES),
                "complete eight-source preparation identity differs")
        for relative, expected in source_selection["author_files"].items():
            require(relative.startswith("hia/") and ".." not in Path(relative).parts, "retained author path differs")
            require(pin(inputs.read(paths["runtime"].parent / relative)) == expected,
                    "retained actual author source differs: " + relative)
        bundle_raw = inputs.read(paths["components"] / "SUMMARY.json")
        require(pin(bundle_raw)["sha256"] == args.components_sha256, "explicit complete component summary differs")
        bundle = admission.document(bundle_raw)
        require(bundle["schema"] == "hia.current-G3-complete-service-components.v1"
                and bundle["status"] == "ALL_EIGHT_COMPILED_AND_HIA_BRIDGED_UNEXECUTED"
                and set(bundle["components"]) == set(executor.ROLES)
                and bundle["source_selection"] == pin(source_raw)
                and bundle["complete_consumer_native_calls"] == 80 and bundle["complete_bridge_native_calls"] == 200
                and bundle["target_entries_executed"] is False,
                "all complete current consumers and source bridges required")
        packer_raw = inputs.read(paths["packer"] / "report.json")
        require(pin(packer_raw)["sha256"] == args.packer_report_sha256
                and bundle["packer_report"] == pin(packer_raw), "exact complete source-packer origin differs")
        helper = paths["runtime"] / "authoring/public_hia_slot_status_v1"
        projector_path, base_path = helper / "project_word64_workspace.py", helper / "project_word64_v1.py"
        projector_raw, base_raw = inputs.read(projector_path), inputs.read(base_path)
        require(pin(projector_raw)["sha256"] == PROJECTOR_SHA and pin(base_raw)["sha256"] == ORIGINAL_PROJECTOR_SHA,
                "complete explicit word64 lowering source differs")
        projector = from_verified("_current_protocol_word_profile", projector_path, projector_raw)
        base_projector = from_verified("_current_protocol_word_base", base_path, base_raw)
        from hepta.hia_agent_assembly import assemble_program, render_assembly
        from tools.build_hia_json_preflight import current_sources
        manifest = current_sources()
        lineage = {"baseline_chain_report_sha256": args.baseline_report_sha256,
            "generations_report_sha256": args.generations_report_sha256,
            "source_map_sha256": admission.digest(context.pins),
            "driver_source_map_sha256": admission.digest(context.driver_pins),
            "compiler_selection_sha256": admission.digest(context.selected),
            "all_160_original_predecessor_calls_admitted": True}
        report["lineage"] = lineage
        report["source_manifest"] = manifest
        for role in executor.ROLES:
            chosen = source_selection["sources"][role]
            original = inputs.read(Path(chosen["original_path"]))
            selected = inputs.read(Path(chosen["selected_path"]))
            expected = {"bytes": executor.SOURCE_PINS[role][0], "sha256": executor.SOURCE_PINS[role][1]}
            require(pin(original) == chosen["original"] and pin(selected) == chosen["selected"] == expected,
                    "complete original or selected HIA source differs: " + role)
            projection = None
            if role in ("sdk", "input_schema", "http_session"):
                lowered, proof = projector.project(assemble_program(original), base_projector)
                require(render_assembly(lowered).encode() == selected, "complete explicit lowering did not reproduce")
                projection_path = Path(chosen["selected_path"]).with_name("PROJECTION.json")
                projection_raw = inputs.read(projection_path)
                projection = admission.document(projection_raw)
                require(pin(projection_raw) == chosen["projection_report"]
                        and projection["source_manifest"] == manifest
                        and projection["source_author"] == pin(projector_raw)
                        and projection["original_source_author"] == pin(base_raw)
                        and projection["original_source"] == pin(original)
                        and projection["projected_source"] == pin(selected)
                        and all(projection[key] == proof[key] for key in (
                            "operation_mapping", "helper_functions", "helper_effect_changes", "helper_comparison_changes",
                            "projected_shape", "recursive_sccs", "complete_original_v9_inverse_exact",
                            "complete_generic_projection_inverse_exact", "whole_eight_byte_precheck_order_preserved")),
                        "complete lowering inverse, helper or operation mapping differs")
            else:
                require(original == selected, "nonprojected complete HIA source changed")
                assemble_program(selected)
            row = bundle["components"][role]
            require(row["status"] == "COMPLETE_CURRENT_G3_CLASSIC_IMAGE_UNEXECUTED"
                    and row["selected_source"] == expected and row["compile_native_calls"] == 10
                    and row["bridge_native_calls"] == 25 and row["compile"]["returncode"] == 0
                    and row["pack"]["returncode"] == 0, "complete selected component did not finish")
            consumer, bridge = Path(row["consumer"]), Path(row["bridge"])
            require(consumer.parent == paths["components"] and bridge.parent == paths["components"],
                    "selected evidence escapes the exact component directory")
            raw, metadata, captures = admission.admit_bridge(context, bridge, row["bridge_report"]["sha256"],
                consumer, row["consumer_report"]["sha256"], paths["packer"], args.packer_report_sha256)
            require(metadata["source_sha256"] == expected["sha256"]
                    and metadata["classic_entry_offset"] == 0 and metadata["all_160_predecessor_calls_admitted"] is True
                    and pin(raw) == row["classic_image"] and metadata["image_sha256"] == pin(raw)["sha256"]
                    and inputs.read(consumer / "input.hepta") == selected,
                    "actual classic image or whole HIA consumer source differs")
            retained.extend(captures)
            images[role] = executor.SealedClassicImage(role, raw, selected, metadata)
            report["components"][role] = {"original_source": pin(original), "selected_source": pin(selected),
                "projection": None if projection is None else chosen["projection_report"],
                "classic_image": pin(raw), "current_G3_custody": metadata}
            print(json.dumps({"component_admitted": role, "image": pin(raw)}), flush=True)

        def recheck_producers():
            seen = set()
            for capture in (context, *retained):
                if id(capture) not in seen:
                    capture.recheck()
                    seen.add(id(capture))
            recheck_initial(initial)
            inputs.recheck()
            check_compiler_revision(paths["compiler_root"], args.compiler_commit)
            require(current_sources() == manifest, "complete current business/author source inventory changed")

        recheck_producers()
        report["status"] = "ALL_EIGHT_CURRENT_G3_IMAGES_ADMITTED"
        report["target_execution_started"] = True
        result = executor.execute(runtime=paths["runtime"], hepta=paths["compiler_root"],
            output=output / "protocol", inputs=inputs, images=images,
            compiler_custody=lineage, recheck_producers=recheck_producers)
        require(result["status"] == "PASS" and result["native_calls"] == 415,
                "complete retained protocol did not pass through current images")
        recheck_producers()
        report.update(status="PASS", targets_executed=True, protocol_report=pin((output / "protocol/REPORT.json").read_bytes()),
                      native_calls=415, native_calls_by_component=result["native_calls_by_component"],
                      full_original_producer_custody_rechecked=True, strict_original_transaction_domain_passed=True)
    except BaseException as error:
        report.update(status="FAIL", error={"type": type(error).__name__, "message": str(error),
                                           "traceback": traceback.format_exc()})
        raise
    finally:
        for image in images.values():
            image.close()
        report["elapsed_seconds"] = time.monotonic() - started
        (output / "ADMISSION.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
        print(json.dumps({key: report.get(key) for key in ("status", "targets_executed", "native_calls",
            "elapsed_seconds", "protocol_report", "ordinary_service_qualified", "cold_qualified", "error")},
            sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
