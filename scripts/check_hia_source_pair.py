#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check the selected source pair and, explicitly, its default Worker identity.

This reads the actual installed source bytes. It does not install a service,
select an optional producer, or transfer old qualification to a new source.
"""
from __future__ import annotations

import argparse
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sync_hia_catalog import synchronize, _unique_object, _invalid_constant

ROOT = Path(__file__).resolve().parents[1]
PAIR = Path("config/hia-source-pair.json")
PIN_FIELDS = {"worker_sha256", "backend_sha256", "catalog_sha256"}


def read_pair(path):
    value = json.loads(Path(path).read_bytes(), object_pairs_hook=_unique_object,
                       parse_constant=_invalid_constant)
    if (not isinstance(value, dict) or value.get("schema") != "hepta.runtime.source-pair.v1"
            or value.get("hepta_repository") != "TrillionniumFoundation/Hepta"
            or not isinstance(value.get("hepta_source_sha"), str)
            or re.fullmatch(r"[0-9a-f]{40}", value["hepta_source_sha"]) is None
            or type(value.get("tool_count")) is not int or value["tool_count"] != 12
            or type(value.get("catalog_bytes")) is not int or value["catalog_bytes"] <= 0
            or value.get("production_activated") is not False):
        raise ValueError("invalid current HIA source-pair identity or scope")
    for field in ("catalog_sha256", "selfhost_support_sha256", "language_registry_sha256"):
        if not isinstance(value.get(field), str) or re.fullmatch(r"[0-9a-f]{64}", value[field]) is None:
            raise ValueError("invalid source-pair digest: " + field)
    identities = value.get("default_worker_installation")
    if (not isinstance(identities, dict) or set(identities) != PIN_FIELDS
            or any(not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None
                   for pin in identities.values())
            or identities["catalog_sha256"] != value["catalog_sha256"]):
        raise ValueError("default Worker identity is not bound to the selected catalog")
    return value


def validate_worker_identity(raw, pair):
    observed = json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    if observed != pair["default_worker_installation"]:
        raise ValueError("actual default Worker/backend/catalog identity differs from the selected source pair")
    return observed


def _wire(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _decode(raw):
    return json.loads(raw, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)


def _discovery_call(root, state, pins, tool, arguments):
    """Only query the source-paired local default Worker, never a deployed owner."""
    if tool not in ("hia_describe", "hia_read"):
        raise ValueError("discovery accepts only hia_describe and hia_read")
    # This label correlates the local probe. It is not an installed Rust profile.
    profile = {"schema": "hepta.runtime.source-pair-discovery.v1", "installation": pins}
    request = {"schema": "hia-agent-worker-request-v1", "tool": tool, "arguments": arguments,
               "profile_sha256": hashlib.sha256(_wire(profile)).hexdigest(),
               "catalog_sha256": pins["catalog_sha256"]}
    request["request_sha256"] = hashlib.sha256(_wire(request)).hexdigest()
    command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
               "--state-root", state, "--request-json-stdin"]
    for key in ("worker", "backend", "catalog"):
        command.extend(["--expected-" + key + "-sha256", pins[key + "_sha256"]])
    worker = subprocess.run(command, cwd=root, input=_wire(request),
                            capture_output=True, check=False, timeout=45)
    if worker.returncode:
        raise ValueError(tool + " failed: " + worker.stderr.decode("utf-8", "replace")[:4096])
    report = _decode(worker.stdout)
    expected = {"schema": "hia-agent-worker-report-v1", "tool": tool, "complete": True,
                "request_sha256": request["request_sha256"],
                "profile_sha256": request["profile_sha256"], **pins}
    response = report.pop("response", None) if isinstance(report, dict) else None
    if _wire(report) != _wire(expected):
        raise ValueError(tool + " report differs from its original request or installation")
    if (not isinstance(response, dict) or response.get("status") != "completed"
            or response.get("contract_version") != "hepta.hia.agent-native.v1"
            or not isinstance(response.get("result"), dict)):
        raise ValueError(tool + " did not complete under the expected contract")
    return response["result"]


def _read_discovery_json(call, catalog, ref):
    """Verify the exact issued bytes before interpreting the document."""
    if (not isinstance(ref, dict) or set(ref) != {"id", "sha256", "uri"}
            or not all(isinstance(v, str) and v for v in ref.values())):
        raise ValueError("missing issued discovery artifact reference")
    arguments = {"catalog_sha256": catalog, "artifact": ref, "max_bytes": 65536}
    data, cursors = bytearray(), set()
    for _ in range(16):
        page = call("hia_read", arguments.copy())
        if (page.get("artifact") != ref or page.get("encoding") != "utf8"
                or not isinstance(page.get("content"), str) or "next_cursor" not in page):
            raise ValueError("incomplete or mismatched UTF-8 discovery page")
        payload = page["content"].encode("utf-8")
        if not 1 <= len(payload) <= arguments["max_bytes"]:
            raise ValueError("empty or oversized discovery page")
        data.extend(payload)
        cursor = page["next_cursor"]
        if cursor is None:
            if hashlib.sha256(data).hexdigest() != ref["sha256"]:
                raise ValueError("discovery artifact bytes differ from the issued digest")
            value = _decode(data.decode("utf-8"))
            if not isinstance(value, dict):
                raise ValueError("expected a discovery JSON object")
            return value
        if not isinstance(cursor, str) or not 1 <= len(cursor) <= 512 or cursor in cursors:
            raise ValueError("invalid discovery cursor")
        cursors.add(cursor)
        arguments["cursor"] = cursor
    raise ValueError("discovery document exceeds the local page budget")


def _observe_discovery(call, pins):
    catalog = pins["catalog_sha256"]
    description = call("hia_describe", {"section": "manifest"})
    if description.get("catalog_sha256") != catalog or description["next_cursor"] is not None:
        raise ValueError("incomplete discovery or unexpected catalog")
    manifest = _read_discovery_json(call, catalog, description["manifest"])
    if (manifest["schema"] != "hepta.hia.agent.manifest.v1" or manifest["installation"] != pins
            or manifest["catalog_sha256"] != catalog
            or description["backend_profiles"] != [manifest["profiles"]["backend"]]):
        raise ValueError("manifest differs from the selected default Worker")
    capabilities = manifest["selected_capabilities"]
    if (capabilities["schema"] != "hepta.hia.capability-layers.v1"
            or capabilities["execution"]["execution_authority_granted"] is not False
            or capabilities["execution"]["discovery_executed_target"] is not False):
        raise ValueError("discovery may not grant or exercise execution authority")
    documents = {}
    for key in ("target", "compiler", "backend", "plan", "validation"):
        profile, ref = manifest["profiles"][key], manifest["profile_manifests"][key]
        body = _read_discovery_json(call, catalog, ref)
        if (profile["sha256"] != ref["sha256"]
                or body["schema"] != "hepta.hia.agent." + key + "-profile.v1"
                or key != "target" and (body["catalog_sha256"] != catalog or body["implementation"] != pins)):
            raise ValueError("unexpected discovery profile identity: " + key)
        if key in ("backend", "compiler", "validation"):
            layer = capabilities["proof"][key] if key == "validation" else capabilities[key]
            if layer["profile"] != profile or layer["manifest"] != ref:
                raise ValueError("capability reference differs from issued profile: " + key)
        documents[key] = body
    target, backend, compiler = (documents[k] for k in ("target", "backend", "compiler"))
    plan, validation = documents["plan"], documents["validation"]
    layers = capabilities["backend"]
    declaration = {k: v for k, v in validation.items() if k not in {"implementation", "catalog_sha256"}}
    if (target["triple"] != backend["target"] or layers["target"] != backend["target"]
            or _wire(capabilities["proof"]["validation"]["declaration"]) != _wire(declaration)
            or layers["universal_refinement_proved"] is not backend["universal_backend_refinement_proved"]
            or layers["machine_plan_schemas"] != plan["supported_schemas"]
            or layers["core_schemas"] != backend["core_schemas"]
            or capabilities["compiler"]["backend"] != compiler["backend"]):
        raise ValueError("manifest capability layers disagree with the issued profiles")
    examples = _read_discovery_json(call, catalog, manifest["resources"]["examples"])
    frontend = capabilities["frontend"]
    if (examples["schema"] != "hepta.hia.agent.examples.v1"
            or not isinstance(examples["assembly"], str)
            or not examples["assembly"].startswith(frontend["canonical_assembly_format"] + " ")):
        raise ValueError("discovery example differs from the selected assembly format")
    return {"scope": "local_default_worker_discovery", "execution_authority_granted": False,
            "target_executed": False, "manifest_sha256": description["manifest"]["sha256"],
            "profile_sha256": {k: manifest["profiles"][k]["sha256"] for k in documents},
            "source_formats": frontend["source_formats"], "assembly_core_schemas": frontend["assembly_core_schemas"],
            "assembly_parser_owner": frontend["assembly_parser_owner"], "example_assembly": examples["assembly"],
            "target": target["triple"], "backend": compiler["backend"], "output_kinds": layers["output_kinds"],
            "whole_worker_self_hosted": capabilities["compiler"]["whole_worker_self_hosted"],
            "external_assembler": compiler["external_assembler"], "llvm_codegen": compiler["llvm_codegen"],
            "shared_linker": backend["shared_linker"], "machine_plan_schemas": plan["supported_schemas"],
            "implicit_profitability_optimizer": compiler["implicit_profitability_optimizer"],
            "automatic_layout_search": plan["automatic_layout_search"],
            "behavior_equivalence": validation["behavior_equivalence"],
            "independent_native_refinement": validation["independent_native_refinement"],
            "machine_plan_refinement": validation["machine_plan_refinement"],
            "canonical_core_to_machine_refinement": validation["canonical_core_to_machine_refinement"],
            "universal_backend_refinement_proved": backend["universal_backend_refinement_proved"]}


def check_pair(hepta_root, *, runtime_root=ROOT, observe_default_worker=False, observe_agent_discovery=False):
    runtime_root, hepta_root = Path(runtime_root).resolve(), Path(hepta_root).resolve()
    pair = read_pair(runtime_root / PAIR)
    result = synchronize(runtime_root, hepta_root=hepta_root,
                         expected_hepta_sha=pair["hepta_source_sha"])
    if result["catalog_sha256"] != pair["catalog_sha256"]:
        raise ValueError("selected source-pair catalog differs from the exact cross-repository catalog")
    if (hepta_root / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").stat().st_size != pair["catalog_bytes"]:
        raise ValueError("selected source-pair catalog length differs")
    for field, name in (("selfhost_support_sha256", "HIA_SELFHOST_CORE_SUPPORT.json"),
                        ("language_registry_sha256", "HIA_LANGUAGE_REGISTRY.json")):
        if hashlib.sha256((hepta_root / "docs" / name).read_bytes()).hexdigest() != pair[field]:
            raise ValueError("selected source-pair document differs: " + name)
    observed = None
    observe_default_worker = observe_default_worker or observe_agent_discovery
    if observe_default_worker:
        if any(key.startswith("HEPTA_HIA_") for key in os.environ):
            raise ValueError("default Worker observation refuses inherited HIA selections")
        command = [sys.executable, "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
                   "--installation-manifest"]
        worker = subprocess.run(command, cwd=hepta_root, capture_output=True,
                                check=False, timeout=45)
        if worker.returncode != 0:
            raise ValueError("actual default Worker discovery failed: " + worker.stderr.decode("utf-8", "replace"))
        observed = validate_worker_identity(worker.stdout, pair)
    discovery = {}
    if observe_agent_discovery:
        with tempfile.TemporaryDirectory(prefix="hia-local-discovery-") as state:
            call = partial(_discovery_call, hepta_root, state, observed)
            discovery["agent_discovery"] = _observe_discovery(call, observed)
    return {**discovery, "schema": "hepta.runtime.source-pair-check.v1", "status": "SOURCE_PAIR_CHECKED",
            **result, "default_worker_observed": observe_default_worker,
            "default_worker_installation": observed, "native_or_mcp_qualified": False,
            "production_activated": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta-root", type=Path, required=True)
    parser.add_argument("--observe-default-worker", action="store_true")
    parser.add_argument("--observe-agent-discovery", action="store_true",
                        help="Also read the default local Worker manifest, profiles and assembly example")
    args = parser.parse_args(argv)
    try:
        result = check_pair(args.hepta_root, observe_default_worker=args.observe_default_worker,
                            observe_agent_discovery=args.observe_agent_discovery)
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        print("HIA source pair refused: " + str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
