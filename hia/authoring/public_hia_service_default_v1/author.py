#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the complete default builder with an exact whole-file inverse."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


PRIOR = {"bytes": 44684, "sha256":
         "d86a9ecfe1c5d343d367c1a41cb8128306b1fb7e057380908fd1cbf32597f337"}
HIA_TOOLS = ("hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
             "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback")


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def derive(raw):
    if identity(raw) != PRIOR:
        raise ValueError("complete retained public builder differs")
    original = raw.decode()
    current = original
    changes = []

    def replace(before, after):
        nonlocal current
        if current.count(before) != 1:
            raise ValueError("exact default builder anchor differs: " + before[:100])
        current = current.replace(before, after, 1)
        changes.append([before, after])

    anchor = "    build_prior_dependencies as build_prior_catalog_dependencies)\n"
    replace(anchor, anchor + "from hia_native_public_source import (source_paths as public_source_paths,\n"
            "    verify_current as verify_public_source, verify_prior as verify_prior_public_source,\n"
            "    build_prior_dependencies as build_prior_public_dependencies)\n"
            "from public_hia_service_build import (extend_adapter, build_dependencies as build_public_dependencies,\n"
            "    build_retained_fixture)\n")
    replace("    ('mcp', 'public_inode_frontend', 'history.v1'),\n",
            "    ('mcp', 'public_service_frontend', 'history.v1'),\n")
    anchor = "    ('rf_owner', 'effect_owner_fence', 'standard'),\n"
    replace(anchor, "    ('hia_gateway', 'public_hia_worker_gateway_v1', 'history.v1'),\n"
            "    ('hia_result', 'public_hia_worker_result_v1', 'history.v1'),\n"
            "    ('hia_config_digest', 'public_hia_raw_config_digest_v1', 'history.v1'),\n"
            "    ('service_gateway', 'public_service_gateway', 'history.v1'),\n"
            "    ('service_params', 'public_service_params', 'history.v1'),\n"
            "    ('service_wire', 'public_service_wire', 'history.v1'),\n"
            "    ('service_pretty', 'public_service_pretty', 'history.v1'),\n" + anchor)
    anchor = "EXTRA.extend(['binary_patch_inode_params', 'inode_gateway', 'inode_selector'])\n"
    replace(anchor, anchor + "if len(EXTRA) != 98:\n    raise ValueError('complete preceding global domain differs')\n"
            "EXTRA.extend(['hia_gateway', None, 'hia_result'])\n"
            "EXTRA.extend([None] * 19)  # 101..119 belong to separate process/request owners.\n"
            "EXTRA.extend(['service_gateway', 'read_ssh', 'service_params', 'service_wire',\n"
            "              'service_helpers', 'service_pretty', None, None])\n"
            "if len(EXTRA) != 128 or any(EXTRA[slot] is not None for slot in range(101, 120)):\n"
            "    raise ValueError('public HIA/service global domains overlap')\n")
    replace("    current_catalog = verify_current_catalog(root)\n    verify_prior_catalog_graph(root, verify_public_base)\n",
            "    public_source = verify_public_source(root)\n"
            "    current_catalog, _ = verify_prior_public_source(root, lambda old: (\n"
            "        verify_current_catalog(old), verify_prior_catalog_graph(old, verify_public_base)))\n")
    replace("*catalog_source_paths(root), *current_catalog_source_paths(),\n",
            "*catalog_source_paths(root), *current_catalog_source_paths(), *public_source_paths(root),\n")
    replace("            'current_hia_catalog': current_catalog}\n",
            "            'current_hia_catalog': current_catalog, 'public_hia_service_source': public_source}\n")
    replace("def adapter_source(root: Path, images=None, *, private_fixture=False,\n",
            "def _prior_adapter_source(root: Path, images=None, *, private_fixture=False,\n")
    anchor = "    return source\n\n\ndef checked_member(build, root, name, source, profile, manifest):\n"
    replace(anchor, "    return source\n\n\ndef adapter_source(root: Path, images=None, *, private_fixture=False,\n"
            "                   private_pump_fixture=False, private_pump_trace=False,\n"
            "                   private_publication_trace=False) -> str:\n"
            "    previous = verify_prior_public_source(root, lambda old: _prior_adapter_source(\n"
            "        old, images, private_fixture=private_fixture, private_pump_fixture=private_pump_fixture,\n"
            "        private_pump_trace=private_pump_trace, private_publication_trace=private_publication_trace))\n"
            "    if private_fixture or private_pump_fixture or private_pump_trace or private_publication_trace:\n"
            "        return previous\n"
            "    return extend_adapter(root, previous)\n\n\n"
            "def checked_member(build, root, name, source, profile, manifest):\n")
    anchor = "    binding = source_check(root)\n    build = NativeBuild(hepta, output)\n"
    replace("                      bellman_port_package: Path, bellman_worker_build: Path) -> Path:\n",
            "                      bellman_port_package: Path, bellman_worker_build: Path,\n"
            "                      service_hepta: Path | None = None, service_cold: Path | None = None) -> Path:\n")
    replace(anchor, "    binding = source_check(root)\n"
            "    if private_fixture or private_pump_fixture or private_pump_trace or private_publication_trace:\n"
            "        return build_retained_fixture(root, output, dict(hepta=hepta, name=name, manifests=manifests,\n"
            "            private_fixture=private_fixture, private_pump_fixture=private_pump_fixture,\n"
            "            private_pump_trace=private_pump_trace, private_publication_trace=private_publication_trace,\n"
            "            bellman_port_build=bellman_port_build, bellman_port_package=bellman_port_package,\n"
            "            bellman_worker_build=bellman_worker_build))\n"
            "    if service_hepta is None or service_cold is None:\n"
            "        raise ValueError('normal public builds require explicit service_hepta and service_cold inputs')\n"
            "    service_hepta = Path(service_hepta).resolve(strict=True)\n"
            "    service_cold = Path(service_cold).resolve(strict=True)\n"
            "    build = NativeBuild(hepta, output)\n")
    replace("    read_images, read_build = build_prior_catalog_dependencies(\n"
            "        root, build, folder, read_build_images, verify_public_base)\n",
            "    read_images, read_build = build_prior_public_dependencies(\n"
            "        root, build, folder, lambda old, native, area: build_prior_catalog_dependencies(\n"
            "            old, native, area, read_build_images, verify_public_base), verify_current_catalog)\n")
    anchor = "    images['catalog'], catalog_build = build_catalog_image(root, build, folder, images['catalog'])\n"
    replace(anchor, anchor + "    public_images, public_build = build_public_dependencies(\n"
            "        root, build, folder, service_hepta=service_hepta, service_cold=service_cold)\n"
            "    images.update(public_images)\n")
    anchor = "                         jobs_audit_errno=images['publisher_errno'])\n"
    replace(anchor, "                         jobs_audit_errno=images['publisher_errno'],\n"
            "                         hia_config_digest=images['hia_config_digest'],\n"
            "                         hia_service_image=images['hia_service_image'])\n")
    anchor = "        physical.setdefault(image, []).append('grow_image_' + str(slot))\n"
    replace(anchor, anchor + "    physical.setdefault(images['hia_service_image'], []).append('embedded_hia_service')\n")
    replace("    if (len(physical) != len(MEMBERS) + 4 or len(MEMBERS) != 144\n",
            "    if (len(physical) != len(MEMBERS) + 6 or len(MEMBERS) != 151\n")
    replace("              'runtime_hia_images': len(MEMBERS) + 8 + read_build['runtime_hia_image_instances'] + catalog_build['additional_runtime_hia_images'],\n",
            "              'runtime_hia_images': (len(MEMBERS) + 8 + read_build['runtime_hia_image_instances']\n"
            "                  + catalog_build['additional_runtime_hia_images'] + public_build['runtime_hia_image_instances']),\n"
            "              'public_hia_service_dependencies': public_build,\n"
            "              'hia_worker_public_selectors': list(range(23,34)), 'hia_worker_globals': [98,99,100],\n"
            "              'service_status_public_selector': 40, 'service_status_globals': list(range(120,126)),\n"
            "              'public_hia_service_source_registered': True, 'public_hia_service_qualified': False,\n"
            "              'darwin_service_qualified': False, 'arm64_service_native_qualified': False,\n")
    replace("'annotation_integrated': False, 'private_descriptor_base': 8192, 'private_engine_bytes': 16384,\n",
            "'annotation_integrated': False, 'private_descriptor_base': 16384, 'private_engine_bytes': 32768,\n")
    replace("              'private_slots': 98, 'private_work_high': 14464, 'private_output_high': 14472,\n",
            "              'private_slots': 128, 'private_work_high': 24576, 'private_output_high': 24584,\n"
            "              'service_process_cell_offset': 24592,\n")
    for key in ("implemented_tools", "source_registered_tools"):
        start = "              '" + key + "': ["
        line = next(line for line in current.splitlines(keepends=True) if line.startswith(start))
        import ast
        names = ast.literal_eval(line[len(start)-1:].strip().removesuffix(","))
        replacement = start + repr(sorted(names + list(HIA_TOOLS) + ["service_status"]))[1:] + ",\n"
        replace(line, replacement)
    replace("              'source_registered_route_count': 22,\n              'source_unregistered_route_count': 114,\n",
            "              'source_registered_route_count': 34,\n              'source_unregistered_route_count': 102,\n")
    anchor = "    parser.add_argument('--hepta', type=Path, required=True)\n"
    replace(anchor, anchor + "    parser.add_argument('--service-hepta', type=Path)\n"
            "    parser.add_argument('--service-cold', type=Path)\n")
    anchor = "    args = parser.parse_args()\n"
    replace(anchor, anchor + "    if not (args.private_filesystem_fixture or args.private_pump_fixture\n"
            "            or args.private_pump_trace or args.private_publication_trace):\n"
            "        if args.service_hepta is None or args.service_cold is None:\n"
            "            parser.error('normal public builds require --service-hepta and --service-cold')\n")
    replace("                            bellman_worker_build=args.bellman_worker_build))\n",
            "                            bellman_worker_build=args.bellman_worker_build,\n"
            "                            service_hepta=args.service_hepta, service_cold=args.service_cold))\n")
    inverse = current
    for before, after in reversed(changes):
        if inverse.count(after) != 1:
            raise ValueError("default builder inverse anchor differs")
        inverse = inverse.replace(after, before, 1)
    if inverse != original:
        raise ValueError("complete preceding default builder inverse differs")
    compile(current, "public_nine_build.py", "exec", dont_inherit=True)
    return current.encode(), {"schema": "hepta.runtime.public-hia-service.default-builder-author.v1",
        "prior_builder": PRIOR, "current_builder": identity(current.encode()),
        "builder_changes": changes, "whole_original_builder_inverse_exact": True,
        "prior_sources": 1554, "current_physical_images": 157,
        "retained_fixture_graph_and_checks_unchanged": True,
        "fresh_embedded_hia_service_required": True,
        "independent_current_service_compiler_and_cold_receipt_required": True,
        "prior_fixed_compiler_and_private_fixture_arguments_preserved": True,
        "whole_cold_qualified": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw, proof = derive(args.base.read_bytes())
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "public_nine_build.py").write_bytes(raw)
    (args.output / "default_builder_composition.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    print(json.dumps({key: proof[key] for key in ("current_builder", "whole_original_builder_inverse_exact")}, sort_keys=True))
