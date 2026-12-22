#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Adapt the independent job to the common original M3/Core evidence authority.

All manifest, generation, source, owner and physical custody checks are delegated
to the shared main consumer. This adapter never runs a product or substitutes a
second identity policy. Its only extra outcome requirement is its own completed
raw control-file consumption stage.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_current_module_core_ci as previous

PROFILE = previous.PROFILES["generation_core"]
INSTALLATION_PROFILE = previous.BUILD_STATUSES["generation_core"][1]
_common_stages = previous.required_stages("generation_core")
_control_position = _common_stages.index("generation_core_controls") + 1
STAGES = (_common_stages[:_control_position] + ("generation_core_controls_pin",)
          + _common_stages[_control_position:])
select_interruption = previous.select_generation_core_interruption
select_controls = previous.select_generation_core_controls
checked_manifest = previous.generation_core_manifest_selection_from_file


def select_manifest(path, m3_path, interruption_path):
    path = Path(path)
    return previous.select_generation_core_manifest(path, path.parent.parent / "installation-result.json",
                                                    m3_path, interruption_path)


def select_objects(manifest_path, worker_root):
    return previous.select_objects("generation_core", manifest_path, worker_root)


def outcomes(steps, path, runtime_sha, hepta_sha):
    value = previous.generation_core_stage_outcomes(steps, path, runtime_sha, hepta_sha)
    required = {name: steps.get(name, {}).get("outcome", "missing") for name in STAGES}
    passed = value["runtime_mcp_qualified"] and all(item == "success" for item in required.values())
    value.update(status="PASS" if passed else "HOLD", required_stage_outcomes=required,
                 runtime_mcp_qualified=bool(passed), new_profile_independent_job=True,
                 original_main_workflow_replaced=False, existing_main_gate_limits_changed=False)
    value["profile_outcome"].update(status=value["status"], required_stage_outcomes=required,
                                    runtime_mcp_qualified=bool(passed))
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    interrupt = sub.add_parser("interruption")
    interrupt.add_argument("--root", type=Path, required=True)
    interrupt.add_argument("--m3-selection", type=Path, required=True)
    interrupt.add_argument("--observed-exit-code", type=int, required=True)
    manifest = sub.add_parser("manifest")
    manifest.add_argument("--path", type=Path, required=True)
    manifest.add_argument("--m3-selection", type=Path, required=True)
    manifest.add_argument("--interruption-selection", type=Path, required=True)
    controls = sub.add_parser("controls")
    controls.add_argument("--root", type=Path, required=True)
    controls.add_argument("--manifest-selection", type=Path, required=True)
    objects = sub.add_parser("objects")
    objects.add_argument("--manifest", type=Path, required=True)
    objects.add_argument("--worker-root", type=Path, required=True)
    outcome = sub.add_parser("outcomes")
    outcome.add_argument("--mcp-report", type=Path, required=True)
    outcome.add_argument("--runtime-sha", required=True)
    outcome.add_argument("--hepta-sha", required=True)
    for command in (interrupt, manifest, controls, objects, outcome):
        command.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    outputs = {}
    if args.command == "interruption":
        value = select_interruption(args.root, args.m3_selection, args.observed_exit_code)
    elif args.command == "manifest":
        value = select_manifest(args.path, args.m3_selection, args.interruption_selection)
        outputs = {"manifest_sha256": value["manifest"]["sha256"]}
    elif args.command == "controls":
        value = select_controls(args.root, args.manifest_selection)
    elif args.command == "objects":
        value = select_objects(args.manifest, args.worker_root)
        outputs = {name + "_object_" + field: row[field]
                   for name, row in value["objects"].items() for field in ("sha256", "bytes")}
    else:
        error = None
        try:
            steps = json.loads(os.environ["HIA_CI_STEPS_JSON"])
            previous.require(type(steps) is dict, "stage outcomes must be an object")
        except (KeyError, ValueError) as exc:
            steps, error = {}, {"type": type(exc).__name__, "message": str(exc)}
        value = outcomes(steps, args.mcp_report, args.runtime_sha, args.hepta_sha)
        value["stage_input_error"] = error
    previous.write_result(args.output, value, outputs)
    print(json.dumps(value, sort_keys=True, allow_nan=False))
    return 1 if value.get("status") == "HOLD" else 0


if __name__ == "__main__":
    raise SystemExit(main())
