#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit the complete current business sources and execute original slot transactions.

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

EXECUTOR_SHA = "acdcd29605fb5e1bd7dd3fd8caf83a8f7ef4685c2c87ff35f8e353aff3401a4f"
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
                 "source-selection", "components", "packer", "original-fixture", "output"):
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


def reproduce_current_sources(source_selection, inputs, hepta, runtime, manifest, executor, admission):
    """Replay the complete current 64-role closure before admitting any selected source."""
    from hepta.hia_agent_assembly import render_assembly, assemble_program
    from tools import hia_mcp_author_closure as closure
    from tools import generate_hia_agent_journal as journal
    from tools import generate_hia_slot_ledger as ledger
    from tools import generate_hia_slot_result as result_owner
    require(Path(closure.__file__).resolve() == hepta / "tools/hia_mcp_author_closure.py"
            and len(closure.SOURCE_FILES) == 217,
            "actual complete current author package required")
    require(pin(executor.canonical(manifest)) == source_selection["compiler_source_manifest"],
            "current author source inventory differs from source preparation")
    records = {}
    for key, item in source_selection["preparation_records"].items():
        path = Path(item["path"])
        raw = inputs.read(path)
        require(pin(raw) == {"bytes": item["bytes"], "sha256": item["sha256"]},
                "actual source-preparation origin differs: " + key)
        records[key] = admission.document(raw)
    required = {"current_source_manifest", "complete_64_authors", "additional_complete_authors",
                "adapter_relation", "source_copy"}
    require(set(records) == required, "closed original current preparation records required")
    prepared, authors = records["current_source_manifest"], records["complete_64_authors"]
    require(prepared["schema"] == "hepta.runtime.public-hia-service-external-sources.v2"
            and prepared["profile"] == "current-core-twelve-tool-v1"
            and prepared["current_source_status"] == "CURRENT_SOURCE_DOMAIN_AND_ADAPTERS_REPRODUCED"
            and prepared["reviewed_source"] == source_selection["compiler_commit"]
            and prepared["reviewed_source_tree"] == source_selection["compiler_tree"]
            and prepared["source_file_count"] == len(prepared["files"]) == 221
            and prepared["retained_prefix"] == "authoring/public_hia_service_current"
            and prepared["pending_upstream_correction"] == {},
            "complete current 221-member preparation identity differs")
    manifest_ref = source_selection["preparation_records"]["current_source_manifest"]
    require(authors["status"] == "COMPLETE_CURRENT_AUTHORS_REPRODUCED"
            and authors["source_profile"] == prepared["profile"]
            and authors["source_manifest"] == {"bytes": manifest_ref["bytes"], "sha256": manifest_ref["sha256"]}
            and authors["all_64_original_component_authors_exact"] is True
            and authors["all_three_original_packers_exact"] is True
            and authors["inherited_state_inverse_exact"] is True
            and authors["sealed_bootstrap_inverse_exact"] is True
            and authors["source_bytes_executed_directly"] is True
            and set(authors["opened_author_inputs"]) == set(prepared["files"])
            and authors["absent_author_inputs"] == prepared["absent_inputs"],
            "complete retained current author replay differs")
    stage = Path(manifest_ref["path"]).parent.parent
    upstream = stage / prepared["retained_prefix"]
    def relative_path(value):
        path = Path(value)
        require(type(value) is str and not path.is_absolute() and ".." not in path.parts
                and path.as_posix() == value and value != ".", "closed ordinary relative author path required")
        return path
    def exact_file(path, expected, check_mode=False):
        raw = inputs.read(path)
        require(pin(raw) == {"bytes": expected["bytes"], "sha256": expected["sha256"]},
                "complete actual author input differs: " + str(path))
        if check_mode:
            require(stat.S_IMODE(path.stat(follow_symlinks=False).st_mode) == expected["mode"],
                    "prepared POSIX author mode differs: " + str(path))
        return raw
    for relative, expected in prepared["files"].items():
        exact_file(upstream / relative_path(relative), expected, check_mode=True)
    for relative, expected in prepared["runtime_files"].items():
        relative = relative_path(relative)
        exact_file(stage / relative, expected, check_mode=True)
        exact_file(runtime / relative, expected)
    for relative in closure.SOURCE_FILES:
        require(relative in prepared["files"], "current author source absent from original preparation")
        exact_file(hepta / relative_path(relative), prepared["files"][relative])
    absent = []
    for relative in prepared["absent_inputs"]:
        for root in (hepta, upstream):
            path = root / relative_path(relative)
            require(not path.exists() and not path.is_symlink(), "originally absent author input exists")
            absent.append(path)
    components, roles = closure.current_component_sources()
    supplemental = closure.current_supplemental_sources()
    require(len(roles) == 64 and len(components) == 62
            and roles == authors["original_component_roles"] == prepared["author_closure"]["roles"]
            and set(components) == set(authors["original_components"])
            and set(supplemental) == {"examples/hia_bootstrap/mcp_service_http_session.hepta"},
            "complete current canonical/supplemental author domain differs")
    for relative, raw in {**components, **supplemental}.items():
        expected = authors["original_components"].get(relative, authors["supplemental_sources"].get(relative))
        require(type(raw) is bytes and pin(raw) == expected
                and inputs.read(hepta / relative_path(relative)) == raw
                and inputs.read(upstream / relative_path(relative)) == raw,
                "complete current source author did not reproduce original bytes: " + relative)
        assemble_program(raw)
    originals = {
        "sdk": components["examples/hia_bootstrap/mcp_sdk_request.hepta"],
        "http_session": supplemental["examples/hia_bootstrap/mcp_service_http_session.hepta"],
        "input_schema": components["examples/hia_bootstrap/mcp_input_diagnostic.hepta"],
        "output_schema": components["examples/hia_bootstrap/agent_response_schema.hepta"],
        "mcp_reply": components["examples/hia_bootstrap/mcp_service_reply.hepta"]}
    extra = records["additional_complete_authors"]
    require(extra["status"] == "COMPLETE_CURRENT_COMPONENT_SOURCES_REPRODUCED"
            and extra["compiler_commit"] == source_selection["compiler_commit"]
            and extra["source_manifest"] == manifest, "current additional author origin differs")
    for role, module, relative in (
            ("agent_journal", journal, "agent_journal.hepta"),
            ("slot_ledger", ledger, "slot_ledger.hepta"),
            ("slot_result", result_owner, "slot_status_result.hepta")):
        raw = render_assembly(module.document()).encode()
        require(inputs.read(hepta / "examples/hia_bootstrap" / relative) == raw
                and pin(raw) == extra["sources"][role]["source"]
                and extra["sources"][role]["checked_in_source_matches_exactly"] is True,
                "complete additional current source did not reproduce: " + role)
        assemble_program(raw)
        originals[role] = raw
    require(set(originals) == set(executor.ROLES), "exact eight complete current original sources required")
    inputs.recheck()
    proof = {"schema": "hia.current-complete-business-source-reproduction.v1",
        "complete_canonical_roles": 64, "complete_canonical_sources": 62,
        "complete_supplemental_sources": {name: pin(raw) for name, raw in supplemental.items()},
        "all_64_current_authors_replayed_exactly": True,
        "all_221_prepared_members_and_modes_admitted": True,
        "original_runtime_adapter_files_admitted": True,
        "all_eight_complete_original_sources_reproduced": {role: pin(raw) for role, raw in originals.items()},
        "original_author_replay": source_selection["preparation_records"]["complete_64_authors"],
        "source_manifest": source_selection["preparation_records"]["current_source_manifest"],
        "current_author_closure": pin(inputs.read(Path(closure.__file__).resolve())),
        "target_entries_executed_by_author_reproduction": False}
    return originals, proof, tuple(absent)


def main():
    args = parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "isolated nonoptimized interpreter without bytecode writes required")
    require(not any(key.startswith("HEPTA_HIA_") for key in os.environ), "ambient native selectors refused")
    paths = {name: getattr(args, name).resolve(strict=True) for name in
             ("compiler_root", "baseline", "generations", "drivers", "runtime",
              "source_selection", "components", "packer", "original_fixture")}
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
    report = {"schema": "hepta.runtime.current-G3-complete-service-admission.v2", "status": "HOLD",
        "compiler_commit": args.compiler_commit,
        "baseline_chain_report_sha256": args.baseline_report_sha256,
        "generations_report_sha256": args.generations_report_sha256,
        "source_selection_sha256": args.source_selection_sha256, "components_summary_sha256": args.components_sha256,
        "current_driver_source_pins": DRIVERS, "protocol_executor_sha256": EXECUTOR_SHA,
        "components": {}, "targets_executed": False, "ordinary_service_qualified": False,
        "cold_qualified": False, "default_route_enabled": False,
        "separate_current_output_schema_extension_gate_required": True,
        "current_output_schema_extension_cases_executed_by_this_gate": False}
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
        require(source_selection["schema"] == "hia.current-g3-service-source-selection.v2"
                and source_selection["status"] == "COMPLETE_CURRENT_SOURCES_REPRODUCED"
                and Path(source_selection["compiler_source"]) == paths["compiler_root"]
                and source_selection["compiler_commit"] == args.compiler_commit
                and set(source_selection["sources"]) == set(executor.ROLES),
                "complete eight-source preparation identity differs")
        require(Path(source_selection["runtime_source"]) == paths["runtime"].parent
                and source_selection["business_profile"] == "current-core-twelve-tool-v1"
                and source_selection["component_domain_count"] == 8
                and source_selection["native_business_execution_qualified"] is False
                and source_selection["ordinary_service_qualified"] is False
                and source_selection["default_route_enabled"] is False,
                "explicit current preparation profile required")
        check_compiler_revision(paths["runtime"].parent, source_selection["runtime_commit"])
        for relative, expected in source_selection["hepta_author_files"].items():
            require(not Path(relative).is_absolute() and ".." not in Path(relative).parts,
                    "current compiler author path differs")
            require(pin(inputs.read(paths["compiler_root"] / relative)) == expected,
                    "current compiler author source differs: " + relative)
        for relative, expected in source_selection["author_files"].items():
            require(relative.startswith("hia/") and ".." not in Path(relative).parts, "retained author path differs")
            require(pin(inputs.read(paths["runtime"].parent / relative)) == expected,
                    "retained actual author source differs: " + relative)
        bundle_raw = inputs.read(paths["components"] / "SUMMARY_CURRENT.json")
        require(pin(bundle_raw)["sha256"] == args.components_sha256, "explicit complete component summary differs")
        bundle = admission.document(bundle_raw)
        require(bundle["schema"] == "hia.current-G3-complete-service-components.v2"
                and bundle["status"] == "ALL_EIGHT_CURRENT_COMPONENTS_COMPILED_AND_HIA_BRIDGED_ADMITTED"
                and set(bundle["components"]) == set(executor.ROLES)
                and bundle["source_selection"] == {"path": str(paths["source_selection"]), **pin(source_raw)}
                and bundle["complete_consumer_native_calls"] == 80 and bundle["complete_bridge_native_calls"] == 200
                and bundle["target_entries_executed_by_this_producer"] is False
                and bundle["separate_verify_component_included"] is False
                and bundle["compiler_source"] == str(paths["compiler_root"])
                and bundle["compiler_commit"] == args.compiler_commit
                and bundle["baseline"] == str(paths["baseline"])
                and bundle["baseline_report_sha256"] == args.baseline_report_sha256
                and bundle["generations"] == str(paths["generations"])
                and bundle["generations_report_sha256"] == args.generations_report_sha256
                and bundle["original_budgets_per_owned_process"] == admission.BUDGETS
                and bundle["all_160_predecessor_calls_admitted"] is True
                and bundle["all_producer_captures_rechecked"] is True,
                "all complete current consumers and source bridges required")
        packer_raw = inputs.read(paths["packer"] / "report.json")
        require(pin(packer_raw)["sha256"] == args.packer_report_sha256
                and bundle["packer_report_sha256"] == args.packer_report_sha256
                and bundle["packer"] == str(paths["packer"]), "exact complete source-packer origin differs")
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
        complete_originals, author_proof, absent_author_inputs = reproduce_current_sources(
            source_selection, inputs, paths["compiler_root"], paths["runtime"], manifest, executor, admission)
        report["complete_current_author_reproduction"] = author_proof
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
            require(original == complete_originals[role]
                    and pin(original) == chosen["original"] and pin(selected) == chosen["selected"] == expected,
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
                    and row["classic_image"] == {"path": str(bridge / "consumer.classic.bin"), **pin(raw)}
                    and metadata["image_sha256"] == pin(raw)["sha256"]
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
            require(all(not path.exists() and not path.is_symlink() for path in absent_author_inputs),
                    "an originally absent author input appeared")
            check_compiler_revision(paths["runtime"].parent, source_selection["runtime_commit"])

        recheck_producers()
        report["status"] = "ALL_EIGHT_CURRENT_G3_IMAGES_ADMITTED"
        report["target_execution_started"] = True
        result = executor.execute(runtime=paths["runtime"], hepta=paths["compiler_root"],
            original_fixture=paths["original_fixture"], output=output / "protocol", inputs=inputs, images=images,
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
