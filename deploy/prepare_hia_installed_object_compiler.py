#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited. Licensed under the Apache License, Version 2.0.
"""Bind the existing primitive object compiler to a new installed native directory.

This is a finite, inactive composition of existing public entries. Copying bytes
does not grant a machine proof, target execution, a lease, or MCP qualification.
"""
from __future__ import annotations

import copy
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_private_release as base
import package_hia_release_pair as pair
import hia_installed_worker_entry as entry
import qualify_hia_installed_mcp as installed

PROFILE = "installed-primitive-v8-object-v1"
SCHEMA = "hepta.runtime.installed-object-compiler-preparation.v1"
SELECTION = "hepta.runtime.installed-object-profile-candidate.v1"


def compiler_declaration():
    """Project the selected public producer; do not infer support from a label."""
    from hepta.hia_compiler_producer import SelfhostProducer
    from hepta.hia_program_selfhost import SCHEMA, PROFILE, TARGET, SOURCE_FILES
    return {"schema": SCHEMA, "profile": PROFILE, "target": TARGET,
            "source_files": list(SOURCE_FILES),
            "agent_core_schemas": list(SelfhostProducer.core_schemas)}


def inspect_compiler(directory, *, declaration, sources, installed_files,
                     cold_binding, cold_raw):
    directory = Path(directory).resolve(strict=True)
    raw, identity = base.capture(directory / "compiler-manifest.json", maximum=16384)
    manifest = base.document(raw)
    fields = {"schema", "profile", "target", "output_profile", "executable_path",
              "executable_sha256", "executable_bytes", "compiler_sha256",
              "frontend_sha256", "packer_sha256", "source_sha256", "cold_report_sha256"}
    base.require(type(manifest) is dict and set(manifest) == fields
        and all(manifest[name] == declaration[name] for name in ("schema", "profile", "target"))
        and manifest["output_profile"] == "elf"
        and declaration["agent_core_schemas"] == ["hepta.hia.program.v8"],
        "installed object compiler requires the exact original primitive v8 public declaration")
    name = base.relative(manifest["executable_path"])
    base.require("/" not in name, "compiler executable must be one manifest-local basename")
    executable = directory / name
    executable_raw, executable_identity = base.capture(executable, maximum=1 << 20)
    base.require(type(manifest["executable_bytes"]) is int
        and 176 < manifest["executable_bytes"] <= 1 << 20
        and manifest["executable_bytes"] == executable_identity["bytes"]
        and manifest["executable_sha256"] == executable_identity["sha256"]
        and bool(int(executable_identity["mode"], 8) & 0o111),
        "compiler executable bytes, length or execution mode differ")
    source_hashes = manifest["source_sha256"]
    base.require(type(source_hashes) is dict
        and set(source_hashes) == set(declaration["source_files"]),
        "compiler source inventory differs from its original public declaration")
    for name, digest in source_hashes.items():
        base.relative(name)
        base.require(type(digest) is str and len(digest) == 64
            and all(c in "0123456789abcdef" for c in digest)
            and sources["files"].get(name, {}).get("sha256") == digest
            and installed_files.get("hepta/_data/" + name, {}).get("sha256") == digest,
            "compiler source does not join the complete Git tree and installed resource bytes")
    base.require(manifest["compiler_sha256"] == cold_binding["compiler_sha256"]
        and manifest["cold_report_sha256"] == base.sha256(cold_raw),
        "compiler does not belong to the admitted original cold")
    build_raw = base.capture(directory / "build.json", maximum=4 << 20)[0]
    build = base.document(build_raw)
    base.require(build.get("schema") == "hepta.hia.core-json-cli-build.v1"
        and build.get("status") == "NATIVE_JSON_CLI_BUILT"
        and build.get("output_profile") == "elf"
        and all(build.get(name) == manifest[name] for name in (
            "compiler_sha256", "frontend_sha256", "packer_sha256", "cold_report_sha256"))
        and build.get("runtime_Python_or_host_payload_parser_required") is False
        and build.get("host_filesystem_build_and_evidence_driver") is True
        and all(build.get(name) is False for name in (
            "production_activated", "whole_production_cli_replaced", "whole_stack_rewritten_in_hia")),
        "native compiler build receipt is incomplete or widens its original scope")
    return {"manifest_raw": raw, "manifest_identity": identity, "manifest": manifest,
            "executable": executable, "executable_raw": executable_raw,
            "executable_identity": executable_identity, "build_raw": build_raw}


def prepare(native, compiler, output, *, source_report, wheel, sources,
            installed_files, cold_binding, cold_raw, declaration):
    """Copy unchanged bytes only after their original whole-source admission."""
    native, compiler = Path(native).resolve(strict=True), Path(compiler).resolve(strict=True)
    output = Path(output).absolute()
    base.require(output.resolve() == output and not output.exists(),
                 "object preparation requires a fresh canonical private output")
    original_files = entry.inventory(native)
    installed.relocated_components(native, source_report, wheel)
    original = inspect_compiler(compiler, declaration=declaration, sources=sources,
        installed_files=installed_files, cold_binding=cold_binding, cold_raw=cold_raw)
    output.mkdir(mode=0o700)
    destination = output / "native"
    destination.mkdir(mode=0o700)
    for name, expected in original_files.items():
        raw, actual = base.capture(native / name)
        base.require(actual == expected, "original helper changed during relocation")
        target = destination / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        base.write_new(target, raw, int(actual["mode"], 8))
    compiler_destination = destination / "compiler"
    base.require(not compiler_destination.exists(), "native helper payload occupied the compiler namespace")
    compiler_destination.mkdir(mode=0o700)
    manifest_path = compiler_destination / "compiler-manifest.json"
    executable_path = compiler_destination / original["manifest"]["executable_path"]
    base.write_new(manifest_path, original["manifest_raw"], int(original["manifest_identity"]["mode"], 8))
    base.write_new(executable_path, original["executable_raw"], int(original["executable_identity"]["mode"], 8))
    base.write_new(output / "original-compiler-build.json", original["build_raw"])
    # Check sources again before publishing. A partial output after refusal is
    # evidence, never a successfully selected or qualified profile.
    base.require(entry.inventory(native) == original_files,
                 "original helper inventory changed during object preparation")
    base.require(inspect_compiler(compiler, declaration=declaration, sources=sources,
        installed_files=installed_files, cold_binding=cold_binding, cold_raw=cold_raw) == original,
        "original compiler or build receipt changed during object preparation")
    copied = entry.inventory(destination)
    expected = dict(original_files)
    expected["compiler/compiler-manifest.json"] = original["manifest_identity"]
    expected["compiler/" + original["manifest"]["executable_path"]] = original["executable_identity"]
    base.require(copied == expected, "relocated object composition differs from admitted bytes")
    binding = {"profile": PROFILE, "manifest_path": str(manifest_path),
        "manifest_identity": original["manifest_identity"], "executable_path": str(executable_path),
        "executable_identity": original["executable_identity"],
        "source_commit": sources["commit"], "source_tree": sources["tree"],
        "source_sha256": dict(original["manifest"]["source_sha256"]),
        "cold_report_sha256": original["manifest"]["cold_report_sha256"]}
    report = {"schema": SCHEMA, "status": "PREPARED", "profile": PROFILE,
        "selection": "explicit_only", "default_selected": False, "available": False,
        "unavailable_reason": "this installation has not completed its own installed object MCP gate",
        "object_compiler": binding, "native_root": str(destination), "native_files": copied,
        "original_native_inventory_sha256": base.sha256(base.canonical(original_files)),
        "original_compiler_build_sha256": base.sha256(original["build_raw"]),
        "compiler_declaration": copy.deepcopy(declaration),
        "installed_MCP_verified": False, "target_program_executed": False,
        "complete_pipeline_verified": False, "whole_worker_native": False,
        "production_activated": False}
    base.write_json(output / "preparation.json", report)
    return report


def project_selected_capabilities(manifest, *, compiler, registry, target):
    """Return the actual Worker projection only after bounding every domain."""
    selected = copy.deepcopy(manifest["selected_capabilities"])
    frontend, backend = selected["frontend"], selected["backend"]
    produced = selected["compiler"]
    base.require(selected["schema"] == registry["capability_layers"]["schema"]
        and selected["registry_sha256"] == registry["registry_sha256"],
        "installed capability projection lost its public registry identity")
    formats = ["core-json", *registry["grammar"]["accepted_headers"]]
    base.require(frontend["source_formats"] == formats
        and frontend["core_schemas"] == ["hepta.hia.program.v8"]
        and frontend["assembly_core_schemas"] == [name for name in registry["grammar"]["core_schemas"]
                                                   if name == "hepta.hia.program.v8"]
        and frontend["native_assembly_core_selected"] is True
        and frontend["native_assembly_renderer_selected"] is True
        and frontend["assembly_parser_owner"] == "hia-native"
        and frontend["assembly_renderer_owner"] == "hia-native",
        "installed frontend projection is wider than the selected primitive producer")
    producer = produced["producer"]
    base.require(produced["backend"] == "hia-selfhost"
        and produced["core_schemas"] == ["hepta.hia.program.v8"]
        and producer["compiler_manifest_sha256"] == compiler["manifest_identity"]["sha256"]
        and producer["compiler_executable_sha256"] == compiler["executable_identity"]["sha256"]
        and producer["compiler_source_sha256"] == compiler["source_sha256"]
        and producer["compiler_cold_report_sha256"] == compiler["cold_report_sha256"],
        "actual installed producer differs from the admitted compiler")
    base.require(backend["target"] == target
        and backend["core_schemas"] == ["hepta.hia.program.v8"]
        and backend["output_kinds"] == ["object"] and backend["machine_plan_schemas"] == []
        and backend["machine_plan_target"] is None and backend["universal_refinement_proved"] is False,
        "installed backend gained a plan, another output domain or a universal proof")
    execution, proof = selected["execution"], selected["proof"]
    base.require(execution["selected_profile_permits_target_execution"] is False
        and execution["execution_authority_granted"] is False
        and execution["whole_native_delivery_qualified"] is False and produced["whole_worker_self_hosted"] is False
        and proof["validation"]["declaration"]["canonical_core_to_machine_refinement"] == "unsupported"
        and proof["validation"]["declaration"]["independent_native_refinement"]["available"] is False
        and proof["validation"]["declaration"]["sample_tests_are_proofs"] is False,
        "installed object discovery widened proof or execution authority")
    return selected


def inactive_candidate(profile, capabilities, *, qualification_sha256):
    base.require(type(qualification_sha256) is str and len(qualification_sha256) == 64
        and all(c in "0123456789abcdef" for c in qualification_sha256),
        "completed installed object qualification identity required")
    return {"schema": SELECTION, "profile": PROFILE, "default_selected": False,
        "available": True, "availability_scope": "same local paths, exact binary and completed qualification only",
        "qualification_sha256": qualification_sha256,
        "capabilities": copy.deepcopy(capabilities),
        "hia_worker": {name: copy.deepcopy(value) for name, value in profile.items() if name != "host"},
        "host_authority_included": False, "production_activated": False}
