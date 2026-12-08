# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Admit the nine independently qualified current authority images.

The historical profile stays unchanged. An explicit current selection must
match the complete qualified image domain, actual cold compiler, whole source
binding and this build's actual compilation registry. The qualification report
keeps its original Runtime tuple; a later composition does not inherit public
behavior, middleware, asynchronous ownership or installation qualification.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import re

from public_current_member_compiler import CurrentPublicCompiler, pin, read, require, unique

SELF = "scripts/public_current_authority_images.py"
HERE = "authoring/current_authority_profile"
ORIGINAL = "native/caller_owner_export_profile.json"
CANDIDATE = HERE + "/qualified_candidate.json"
EVIDENCE = HERE + "/readonly_qualification.json"
PROFILE = "native/current_authority_d5e29598.json"
ORIGINAL_PIN = {"bytes": 4817, "sha256": "d6e87ba3ed72a1cd00b3332875b05c3f2268e97e96f761e80177f42d4be3904c"}
CANDIDATE_PIN = {"bytes": 4817, "sha256": "e3a69707b5449acdaedeaeed0bf9d2b2a04e330c7e4f8afb915dca2a0c6f1212"}
EVIDENCE_PIN = {"bytes": 108376, "sha256": "0159c6958ab9e2f2108874e13877031d3bf29cf63f55cb8b391df4e1386a7d39"}
HEPTA = {"commit": "d5e29598a4834e65e283099c20b3cfb6cb69c0e2",
         "tree": "c676011df0d5e6edf312fffcc1f7d4927582d47e"}
COMPILER = {"bytes": 645560, "sha256": "0cd520f5960a879313d4f93c760b00db5ca73988d41b30b1cc4ee8c66014dad2"}
ADMISSION = {"bytes": 1383872, "sha256": "78e8a4121f5d2d44c094a8bd3982e2370ee72e824ab87bea5eb72aef8205a8e0"}
QUALIFIED_RUNTIME = {"commit": "d8275b3f254b7124118fec6c701e1814ff723456",
                     "tree": "2fab92e2497762c6eea538a31fc1200ae3791fd3"}
AUTHOR = {"commit": "7ecfe2ed26ad61318a0faf1423ada86cd2b14af3",
          "tree": "3c3fa7793d1cf13bd400e8a2e2fd820bc687a43d"}
NAMES = ("authority", "authority_record", "authority_kdf", "rf_sha", "authority_aead",
         "authority_nonce", "authority_scope", "authority_entropy", "authority_loader")
SCOPE = {"component": "linux-x86_64-caller-authority", "qualified_images": 9,
         "authority_image_domain_qualified": True, "current_rust_middleware_qualified": False,
         "public_async_integrated": False, "public_route_qualified": False,
         "whole_public_graph_current": False, "whole_runtime_replaced": False,
         "production_activated": False, "old_stack_removal_qualified": False}


def qualifications(report):
    """Keep all original qualification domains and their actual limits visible."""
    require(report.get("schema") == "hepta.runtime.current-authority-readonly-qualification.v1"
            and report.get("status") == "CURRENT_AUTHORITY_COMPLETE_ORIGINAL_READERS_PASS"
            and report.get("complete_current_compiler_admission") == ADMISSION
            and report.get("native_or_rust_executions") == 0,
            "complete current authority reader qualification required")
    require({key: report["qualification_author"][key] for key in AUTHOR} == AUTHOR
            and all(report.get(key) is True for key in (
                "original_semantic_reader_bodies_executed", "original_16_physical_mutations_executed",
                "original_two_independent_11_probe_guards_executed", "source_and_products_unchanged"))
            and all(report.get(key) is False for key in (
                "current_rust_middleware_qualified", "public_route_qualified", "whole_runtime_replaced",
                "production_activated", "old_stack_removal_qualified")),
            "current authority qualification author or scope differs")
    processes = report["processes"] + [report["final_process"]]
    require([row["label"] for row in processes] == ["reader-controls", "readonly-one", "readonly-two", "reader-controls"]
            and [row["timeout_seconds"] for row in processes] == [180, 60, 60, 180]
            and all(row["returncode"] == 0 and row["timed_out"] is False
                    and row["started"] is True and row["start_new_session"] is True
                    and row["pid"] == row["pgid"] > 0
                    and 0 < row["elapsed_ns"] <= row["timeout_seconds"] * 1_000_000_000
                    for row in processes), "original authority reader process domain or budget differs")
    final = report["original_final_qualification"]
    require(final["schema"] == "hepta.runtime.owner-export-final.v2" and final["status"] == "PASS"
            and final["reader_refusals"] == 16 and len(final["independent_readers"]) == 2
            and final["original_pending"] is False,
            "whole original final authority qualification differs")
    evidence = final["evidence"]
    require(evidence["status"] == "PASS" and evidence["native_or_rust_executions"] == 0
            and evidence["reader_writes"] == 0
            and evidence["native"] == {"abi_refusals": 15, "complete_buffer_bytes": 9993740350,
                "native_calls": 493, "original_rows": 105, "rows": 120}
            and evidence["legacy_groups"] == 8 and evidence["kernel_processes"] == 2
            and evidence["original"]["rows"] == 243
            and evidence["original"]["registry"] == {"packages": 132, "complete_source_bytes": 155635817},
            "complete serial or original Rust authority domain differs")
    require(evidence["packer"]["status"] == "PASS" and evidence["packer"]["counts"] == {
                "arbitrary_checkout_native_requests": 1, "arbitrary_checkout_processes": 2,
                "cached_build_checks": 8, "cached_build_refusals": 6, "capacity_refusals": 2,
                "image_pin_refusals": 11, "native_packer_calls": 30, "profile_refusals": 16,
                "valid_native_packs": 1}, "complete packer/cache/checkout domain differs")
    require(evidence["loader_kernel"]["status"] == "PASS"
            and evidence["loader_kernel"]["counts"] == {
                "actual_fixture_mutations": 5, "controlled_fault_processes": 23,
                "injected_errno_completions": 18, "injected_zero_completions": 2,
                "kernel_supervised_processes": 26, "native_owner_calls": 110,
                "original_owner_calls": 0, "owner_processes": 7, "processes": 110, "token_processes": 103}
            and evidence["transport"]["status"] == "PASS"
            and evidence["transport"]["counts"] == {
                "frames_sent": 144, "kernel_fault_processes": 14, "kernel_supervised_processes": 17,
                "known_private_binding_comparisons": 11, "new_original_rust_calls": 0,
                "original_wire_comparisons": 78, "processes": 48, "responses": 143}
            and evidence["loader_probe"]["status"] == "PASS",
            "complete loader/transport domain differs")
    cleared = evidence["current_clear"]
    require(cleared["status"] == "COMPLETE_CALLER_CLEAR_BUFFER_DIFFERENTIAL_PASS"
            and cleared["pairs"] == 35 and cleared["actual_native_calls_retained"] == 70
            and cleared["actual_trap_pairs"] == 7 and cleared["full_buffer_bytes"] == 671123370
            and evidence["controller"]["status"] == "PASS"
            and evidence["controller"]["raw_bytes"] == 16804536
            and evidence["controller"]["raw_sha256"] == "0fb2139e283d23c148a257c0967f93bc064a2ed2e3d8130455243ea7adf9886f",
            "complete clear-loop or original controller corpus differs")
    require(evidence["actual_independent_qualification_reports"] == report["actual_independent_reports"]
            and set(report["actual_independent_reports"]) == {
                "serial", "packing", "os", "clear", "cache", "controller", "reference"},
            "all seven actual independent authority phases required")
    return {"serial_rows": 120, "original_rust_rows": 243, "native_calls": 493,
            "complete_serial_buffer_bytes": 9993740350, "legacy_groups": 8,
            "kernel_processes": 2, "registry_packages": 132, "clear_pairs": 35,
            "clear_trap_pairs": 7, "complete_clear_buffer_bytes": 671123370,
            "original_controller_raw_sha256": evidence["controller"]["raw_sha256"],
            "original_reader_refusals": 16, "independent_readers": 2,
            "original_process_limits_seconds": [180, 60, 60, 180],
            "all_original_semantic_domains_executed": True,
            "actual_independent_reports": report["actual_independent_reports"]}


def qualified_profile(root):
    """Derive a profile only from the fixed complete actual qualification."""
    root = Path(root).resolve(strict=True)
    captured = {name: read(root / name) for name in (SELF, ORIGINAL, CANDIDATE, EVIDENCE)}
    for name, expected in ((ORIGINAL, ORIGINAL_PIN), (CANDIDATE, CANDIDATE_PIN), (EVIDENCE, EVIDENCE_PIN)):
        require(pin(captured[name]) == expected, "fixed complete authority input changed: " + name)
    original, candidate, report = (json.loads(captured[name], object_pairs_hook=unique)
                                   for name in (ORIGINAL, CANDIDATE, EVIDENCE))
    qualification = qualifications(report)
    require(len(original["members"]) == len(candidate["members"]) == 9
            and [row["id"] for row in candidate["members"]] == list(range(9)),
            "complete ordered nine-member authority domain required")
    inverse = copy.deepcopy(candidate)
    inverse["compiler_commit"], inverse["compiler_sha256"] = original["compiler_commit"], original["compiler_sha256"]
    for old, current, restored in zip(original["members"], candidate["members"], inverse["members"], strict=True):
        restored["image_bytes"], restored["image_sha256"] = old["image_bytes"], old["image_sha256"]
        source = read(root / current["source"])
        require(pin(source)["sha256"] == current["source_sha256"] == old["source_sha256"],
                "authority original source differs: " + current["source"])
        captured[current["source"]] = source
    require(inverse == original, "authority original capacities/call graph/scope changed")
    require(candidate["compiler_commit"] == HEPTA["commit"] and candidate["compiler_sha256"] == COMPILER["sha256"],
            "qualified actual authority compiler differs")
    built = report["original_final_qualification"]["evidence"]["build"]["actual_current_composition"]
    require(built["profile_sha256"] == CANDIDATE_PIN["sha256"]
            and built["compiler_commit"] == HEPTA["commit"]
            and built["compiler_image_sha256"] == COMPILER["sha256"]
            and built["profile"] == [{key: value for key, value in row.items()
                if key not in {"source", "image_bytes", "image_sha256"}} for row in candidate["members"]],
            "actual complete native qualification used another authority profile")
    layout = built["embedded_layout"]
    require(layout["all_actual_embedded_images_match"] is True and layout["member_count"] == 9
            and all({key: row[key] for key in ("id", "source_sha256", "image_bytes", "image_sha256")}
                == {key: expected[key] for key in ("id", "source_sha256", "image_bytes", "image_sha256")}
                for row, expected in zip(layout["members"], candidate["members"], strict=True)),
            "actual qualified ELF contains another authority image")
    require(all(read(root / name) == raw for name, raw in captured.items()),
            "authority profile inputs changed during derivation")
    return {"schema": "hepta.runtime.current-authority-image-profile.v1", "scope": SCOPE,
            "compiler": {"source": HEPTA, "image": COMPILER, "complete_cold_admission": ADMISSION},
            "qualification_runtime": QUALIFIED_RUNTIME, "qualification_author": AUTHOR,
            "qualification_evidence": {"path": EVIDENCE, **EVIDENCE_PIN},
            "qualified_candidate": {"path": CANDIDATE, **CANDIDATE_PIN},
            "original_profile": {"path": ORIGINAL, **ORIGINAL_PIN},
            "image_admission_source": pin(captured[SELF]),
            "source_inputs": {name: pin(raw) for name, raw in sorted(captured.items())},
            "members": candidate["members"], "qualification": qualification,
            "original_sources_capacities_call_graph_and_scope_unchanged": True,
            "historical_pass_relabelled": False}


def load_profile(root, compiler, name):
    root = Path(root).resolve(strict=True)
    require(type(compiler) is CurrentPublicCompiler and compiler.runtime == root,
            "actual current authority compiler required")
    require(type(name) is str and re.fullmatch(r"native/current_authority_[a-z0-9_]+\.json", name),
            "explicit named current authority profile required")
    compiler._recheck()
    require(compiler.expected_hepta == HEPTA and pin(read(compiler.compiler)) == COMPILER,
            "current authority compiler source or image differs")
    raw = read(root / name)
    profile = json.loads(raw, object_pairs_hook=unique)
    expected = qualified_profile(root)
    require(profile == expected, "complete qualified authority image profile differs")
    inputs = {name: pin(raw), **profile["source_inputs"]}
    require(all(compiler.binding["sources"].get(path) == value for path, value in inputs.items()),
            "complete authority profile input is not in the current source binding")
    compiler._recheck()
    require(read(root / name) == raw, "current authority image profile changed during admission")
    return profile, {"path": name, **pin(raw)}


def admit_members(root, compiler, name, members, images):
    """Reopen every actual current compile before admitting this nine-image set."""
    profile, identity = load_profile(root, compiler, name)
    admitted = {}
    for public_name, expected in zip(NAMES, profile["members"], strict=True):
        selected = [row for row in members if row["name"] == public_name]
        require(len(selected) == 1, "authority public member missing or duplicated: " + public_name)
        row = selected[0]
        require(row["source"] == expected["source"] and row["buffer_profile"] == "standard"
                and all(row[key] == expected[key] for key in ("source_sha256", "image_sha256", "image_bytes")),
                "actual authority member differs from qualified profile: " + public_name)
        manifest = Path(row["manifest"]).absolute()
        require(str(manifest) in compiler.manifests, "authority manifest lacks an actual current compilation")
        actual = compiler.manifests[str(manifest)]
        loaded = compiler.open_module(manifest)
        metadata = loaded.metadata
        image = manifest.parent / metadata["image"]
        require(metadata["buffer_profile"] == "standard" and image == images[public_name]
                and actual["native_compilation_executed"] is True
                and actual["runtime_source"] == compiler.runtime_tuple
                and actual["compiler_dependency"] == compiler.identity
                and actual["source"] == compiler.binding["sources"][expected["source"]]
                and actual["image"] == {"bytes": expected["image_bytes"], "sha256": expected["image_sha256"]}
                and pin(read(image)) == actual["image"]
                and pin(read(manifest))["sha256"] == row["manifest_sha256"],
                "actual authority compile, image or original loader admission differs: " + public_name)
        admitted[public_name] = {"source": actual["source"], "image": actual["image"],
            "manifest": actual["public_manifest"], "compile_receipt": actual["original_build_receipt"]}
    compiler._recheck()
    return {"schema": "hepta.runtime.current-authority-build-admission.v1", "profile": identity,
            "qualification_evidence": profile["qualification_evidence"],
            "qualification_runtime": profile["qualification_runtime"],
            "runtime_source": compiler.runtime_tuple, "compiler_dependency": compiler.identity,
            "actual_members": admitted, "all_nine_actual_images_reopened": True,
            "original_complete_loader_checks_executed": True, "public_route_qualified": False,
            "whole_public_graph_current": False, "historical_pass_relabelled": False}
