#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Capture a qualified compiler profile and admit it with the original reader.

This writes an independent evidence directory. It reads the actual Git source,
original cold receipt and B3; the unmodified CurrentServiceCompiler then reads
the complete source and every original phase archive/journal. No cold run or
new qualification is performed and no runtime checkout is changed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import types


READER = {"bytes": 19868,
          "sha256": "9855d8deb83301fd6486addfd21469c30e7af268048ad5610a69c9c6c8910576"}


def require(value, detail):
    if not value:
        raise ValueError(detail)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "cold", "reader", "reference-profile", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    paths = [args.source, args.cold, args.reader, args.reference_profile]
    require(all(path.is_absolute() and path.resolve(strict=True) == path for path in paths),
            "capture inputs must retain their actual canonical paths")
    reader_raw = args.reader.read_bytes()
    require(pin(reader_raw) == READER, "original complete compiler admission reader differs")
    reference_raw = args.reference_profile.read_bytes()
    reference = json.loads(reference_raw)
    require(reference["schema"] == "hepta.runtime.public-hia-service-compiler.v1"
            and reference["compile_entry"] == "tools.qualify_hia_selfhost.compile_stage"
            and [reference[key] for key in ("source_capacity", "output_capacity", "workspace_capacity")]
                == [1048576] * 3
            and reference["legacy_runtime_compiler_changed"] is False
            and reference["service_runtime_python_required"] is False,
            "original compile entry, capacities or scope policy differ")
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(args.source))
    from tools.hia_cold_compiler import read_cold_build_inputs
    inputs = read_cold_build_inputs(args.cold)
    cold_raw = args.cold.read_bytes()
    contract_path = args.source / "docs/HIA_SELFHOST_CORE_SUPPORT.json"
    contract_raw = contract_path.read_bytes()
    contract = json.loads(contract_raw)["native_cold_qualification"]
    environment = dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_OPTIONAL_LOCKS="0")
    def git(*argv):
        return subprocess.check_output(["/usr/bin/git", "--no-replace-objects", "-C",
            str(args.source), *argv], env=environment, timeout=30)
    head, tree = (git("rev-parse", expression).decode().strip() for expression in ("HEAD", "HEAD^{tree}"))
    require(inputs.native and inputs.source_head == head, "actual cold/source Git identities differ")
    require(git("status", "--porcelain=v1", "--untracked-files=no") == b"",
            "compiler source has tracked working-tree changes")
    require(inputs.report["qualification_wall_limit_seconds"] == contract["qualification_wall_limit_seconds"] == 180
            and inputs.report["cleanup_wall_limit_seconds"] == contract["cleanup_wall_limit_seconds"] == 3,
            "original cold qualification or cleanup budget differs")
    compiler = inputs.compiler
    compiler_raw = compiler.read_bytes()
    profile = {
        "schema": reference["schema"], "source_commit": head, "source_tree": tree,
        "compiler": pin(compiler_raw),
        "native_cold": {
            "source_count": len(inputs.sources), "phase_count": len(inputs.report["phases"]),
            "node_count": sum(row["node_count"] for row in inputs.report["phases"]),
            "qualification_wall_limit_seconds": inputs.report["qualification_wall_limit_seconds"],
            "cleanup_wall_limit_seconds": inputs.report["cleanup_wall_limit_seconds"],
        },
        **{key: reference[key] for key in ("compile_entry", "source_capacity", "output_capacity",
            "workspace_capacity", "legacy_runtime_compiler_changed", "service_runtime_python_required")},
    }
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists(),
            "fresh independent profile capture output required")
    output.mkdir(mode=0o700)
    runtime = output / "reader-input"
    (runtime / "native").mkdir(mode=0o700, parents=True)
    profile_path = runtime / "native/public_hia_service_compiler.json"
    profile_raw = encoded(profile)
    profile_path.write_bytes(profile_raw)
    profile_path.chmod(0o644)
    original_reader = output / "public_hia_service_compiler.py"
    original_reader.write_bytes(reader_raw)
    original_reader.chmod(0o644)
    module = types.ModuleType("captured_original_current_service_compiler")
    module.__file__ = str(original_reader)
    exec(compile(reader_raw, str(original_reader), "exec", dont_inherit=True), module.__dict__)
    area = output / "admission"
    area.mkdir(mode=0o700)
    admitted = module.CurrentServiceCompiler(runtime, args.source, args.cold, area)
    admitted._recheck()
    require(admitted.profile_raw == profile_raw and admitted.source_identity["commit"] == head
            and admitted.source_identity["tree"] == tree,
            "original complete reader admitted a different physical profile")
    require(len(admitted.authority["original_physical_phase_readback"]) == profile["native_cold"]["phase_count"]
            and admitted.authority["original_complete_admission_executed"] is True,
            "original complete phase readback did not execute")
    inputs.unchanged()
    require(args.reader.read_bytes() == reader_raw and args.reference_profile.read_bytes() == reference_raw
            and args.cold.read_bytes() == cold_raw and contract_path.read_bytes() == contract_raw
            and compiler.read_bytes() == compiler_raw and profile_path.read_bytes() == profile_raw
            and git("rev-parse", "HEAD").decode().strip() == head
            and git("rev-parse", "HEAD^{tree}").decode().strip() == tree,
            "capture input or output changed during original admission")
    report = {
        "schema": "hepta.runtime.current-service-profile.physical-capture.v1",
        "status": "ORIGINAL_COMPLETE_COMPILER_ADMISSION_PASS",
        "source": {"path": str(args.source), "commit": head, "tree": tree},
        "cold": {"path": str(args.cold), **pin(cold_raw)},
        "compiler": {"path": str(compiler), **pin(compiler_raw)},
        "contract": {"path": str(contract_path), **pin(contract_raw)},
        "reference_policy": {"path": str(args.reference_profile), **pin(reference_raw)},
        "unmodified_reader": {"path": str(original_reader), **pin(reader_raw)},
        "capture_author": {"path": str(Path(__file__).resolve()), **pin(Path(__file__).read_bytes())},
        "profile": {"path": str(profile_path), **pin(profile_raw)},
        "admission": {"path": str(area / "COMPILER_ADMISSION.json"),
                      **pin((area / "COMPILER_ADMISSION.json").read_bytes())},
        "field_sources": {"source_commit": "actual Git HEAD and original cold source_head",
            "source_tree": "actual Git HEAD^{tree}", "compiler": "original admitted complete B3 bytes",
            "native_cold": "actual original read_cold_build_inputs sources and complete phase rows",
            "capacities_and_entry": "unchanged captured reference policy and original reader checks"},
        "source_count": len(inputs.sources),
        "physical_phase_count": len(admitted.authority["original_physical_phase_readback"]),
        "new_cold_executed": False, "new_qualification_granted": False,
        "whole_runtime_qualified": False, "source_checkout_modified": False,
        "all_original_qualification_and_cleanup_budgets_retained": True,
    }
    (output / "CAPTURE.json").write_bytes(encoded(report))
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
