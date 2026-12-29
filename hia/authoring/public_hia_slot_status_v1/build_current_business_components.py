#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile complete explicitly selected owners with the official adapter.

The explicit profile must already have passed the official matching-current
cold/G3 author. Original source selection, compiler limits and native producer
budgets remain in public_hia_service_g3. This stage executes no business target
and does not install or activate a service.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
import traceback
import types

BUSINESS_ROLES = ("agent_journal", "slot_ledger", "slot_result")
ROLES = ("sdk", "http_session", "input_schema", *BUSINESS_ROLES, "output_schema", "mcp_reply")


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler-root", "cold-report", "profile", "baseline", "generations", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--profile-sha256", required=True)
    parser.add_argument("--roles", choices=ROLES, nargs="+", default=list(BUSINESS_ROLES),
                        help="complete official compiler modules; default is all three business owners")
    args = parser.parse_args()
    require(len(args.roles) == len(set(args.roles)), "each selected complete owner occurs once")
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "isolated nonoptimized Python without bytecode writes required")
    require(not any(name.startswith("HEPTA_HIA_") for name in os.environ),
            "ambient native selection refused")
    paths = {name: getattr(args, name).resolve(strict=True) for name in
             ("runtime", "compiler_root", "cold_report", "profile", "baseline", "generations")}
    output = args.output.resolve()
    require(all(output != path and path not in output.parents for path in paths.values()),
            "fresh evidence outside original input trees required")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    runtime, root = paths["runtime"], paths["compiler_root"]
    captures = {}

    def capture(path):
        path = path.resolve(strict=True)
        raw = path.read_bytes()
        require(path not in captures or captures[path] == raw, "captured driver changed")
        captures[path] = raw
        return raw

    def recheck():
        require(all(path.read_bytes() == raw for path, raw in captures.items()),
                "business owner source or official adapter changed")

    capture(Path(__file__).resolve())
    profile_raw = capture(paths["profile"])
    require(pin(profile_raw)["sha256"] == args.profile_sha256,
            "explicit officially authored current profile digest required")
    api_path = runtime / "scripts/public_hia_service_compiler.py"
    api = types.ModuleType("current_business_official_compiler")
    api.__file__ = str(api_path)
    exec(compile(capture(api_path), str(api_path), "exec", dont_inherit=True), api.__dict__)
    g3_path = runtime / "scripts/public_hia_service_g3.py"
    capture(g3_path)
    g3 = api.current_g3_module(runtime)
    require(Path(g3.__file__).resolve() == g3_path, "official G3 adapter path differs")
    recheck()
    started = time.monotonic()
    report = {
        "schema": "hia.current-official-business-owner-components.v1", "status": "HOLD",
        "profile": {"path": str(paths["profile"]), **pin(profile_raw)},
        "components": {}, "target_entries_executed": False,
        "requested_complete_roles": args.roles,
        "SQL_business_transactions_qualified": False, "installed_worker_qualified": False,
        "whole_service_native_complete": False, "production_activated": False,
        "direct_native_backend_selected": False,
    }
    compiler = None
    try:
        area = output / "official-compiler"
        area.mkdir(mode=0o700)
        # This is the adapter's explicit profile input, already authored by its
        # complete admission entry. The clean Runtime source tree stays intact.
        compiler = g3.compiler_type(api.compiler_api())(
            runtime, root, paths["cold_report"], area,
            g3_baseline=paths["baseline"], g3_generations=paths["generations"],
            _profile_input=paths["profile"])
        source_admission_path = Path(__file__).resolve().with_name("current_business_products.py")
        source_admission = types.ModuleType("current_business_complete_source_binding")
        source_admission.__file__ = str(source_admission_path)
        exec(compile(capture(source_admission_path), str(source_admission_path), "exec", dont_inherit=True),
             source_admission.__dict__)
        sources = {
            "sdk": runtime / "native/public_hia_slot_service_sdk_request_v1.hepta",
            "http_session": runtime / "native/public_hia_slot_service_http_session_v1.hepta",
            "input_schema": root / "examples/hia_bootstrap/mcp_input_diagnostic.hepta",
            "agent_journal": root / "examples/hia_bootstrap/agent_journal.hepta",
            "slot_ledger": root / "examples/hia_bootstrap/slot_ledger.hepta",
            "slot_result": root / "examples/hia_bootstrap/slot_status_result.hepta",
            "output_schema": root / "examples/hia_bootstrap/agent_response_schema.hepta",
            "mcp_reply": runtime / "authoring/public_hia_service_upstream/examples/hia_bootstrap/mcp_service_reply.hepta",
        }
        if "slot_result" in args.roles:
            report["current_slot_result_source_binding"] = source_admission.current_slot_result_source(
                capture(runtime / "native/public_hia_slot_status_result_v1.hepta"),
                capture(sources["slot_result"]), capture(root / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"))
        for role in args.roles:
            source = sources[role]
            raw = capture(source)
            if role in ("input_schema", "output_schema"):
                report.setdefault("current_schema_source_bindings", {})[role] = source_admission.current_schema_source(
                    role, raw, capture(root / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"),
                    root=root, capture=capture)
            manifest_path = compiler.compile(role, source)
            manifest_raw = api.read_regular(manifest_path)
            manifest = g3.read_json(manifest_raw)
            image_path = manifest_path.parent / manifest["image"]
            image = api.read_regular(image_path)
            require(manifest["name"] == role and manifest["source_sha256"] == pin(raw)["sha256"]
                    and manifest["image_sha256"] == pin(image)["sha256"]
                    and manifest["entry_offset"] == 0
                    and manifest["compiler_custody_sha256"] == compiler.custody.pin["sha256"],
                    "complete official owner source, image or compiler binding differs")
            row = {"source": {"path": str(source), **pin(raw)},
                "manifest": {"path": str(manifest_path), **pin(manifest_raw)},
                "image": {"path": str(image_path), **pin(image)},
                "producer_path": manifest["producer_path"],
                "producer_receipts": manifest["producer_receipts"],
                "compiler_custody_sha256": manifest["compiler_custody_sha256"],
                "target_executed": False}
            report["components"][role] = row
            compiler._recheck()
            recheck()
            print(json.dumps({"role": role, **row}, sort_keys=True), flush=True)
        require(set(report["components"]) == set(args.roles), "requested complete owner inventory differs")
        compiler._recheck()
        recheck()
        report.update(status=("THREE_CURRENT_OFFICIAL_BUSINESS_OWNERS_COMPILED_UNEXECUTED"
                              if tuple(args.roles) == BUSINESS_ROLES else
                              "CURRENT_OFFICIAL_ROLE_COMPONENTS_COMPILED_UNEXECUTED"),
            compiler_custody=compiler.bootstrap(), compiler_source_identity=compiler.source_identity,
            native_owner_budgets=dict(compiler.admission.BUDGETS))
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        report["captured_source_inputs"] = {str(path): pin(raw) for path, raw in captures.items()}
        (output / "COMPONENTS.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "components": list(report["components"]),
        "report": pin((output / "COMPONENTS.json").read_bytes()),
        "elapsed_seconds": report["elapsed_seconds"]}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
