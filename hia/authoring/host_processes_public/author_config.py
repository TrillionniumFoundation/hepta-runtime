#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive a v8 host policy image with an exact whole-program inverse."""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
from pathlib import Path
import sys


def derive(root: Path, hepta: Path):
    support_path = root / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("host_public_config_support", support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(hepta)
    source = root / "native/host_processes_config_native_jobs.hepta"
    composition = source.with_name("host_processes_config_native_jobs_composition.json")
    raw, proof_raw = source.read_bytes(), composition.read_bytes()
    prior = json.loads(proof_raw)
    support.require(support.identity(raw) == prior["source"], "original host policy differs")
    support.require(prior["allow_execute_required"] is True
                    and prior["operator_required"] is True
                    and prior["config_operation"] == 16,
                    "original authority and snapshot domain differs")
    before = api[3](raw).as_dict()
    support.require(before["schema"] == "hepta.hia.program.v9", "original schema differs")
    current = copy.deepcopy(before)
    current["schema"] = "hepta.hia.program.v8"
    current["module"] = "runtime_public_host_processes_config_v1"
    generated, stats = support.checked_program(api, current)
    after = api[3](generated).as_dict()
    support.require(after["functions"] == before["functions"], "policy function changed")
    after["schema"], after["module"] = before["schema"], before["module"]
    support.require(api[4](after).encode() == raw, "complete original policy inverse differs")
    proof = dict(schema="hepta.runtime.public-host-processes.config.v1",
                 source=support.identity(generated), baseline=support.identity(raw),
                 baseline_composition=support.identity(proof_raw),
                 author=support.identity(Path(__file__).read_bytes()),
                 source_support=support.identity(support_path.read_bytes()),
                 original_schema=before["schema"], selected_schema=current["schema"],
                 every_original_function_ast_identical=True,
                 whole_original_source_inverse_exact=True,
                 allow_execute_required=True, operator_required=True,
                 config_operation=16, public_registered=False,
                 native_executed=False, public_route_qualified=False, **stats)
    return {"public_host_processes_config_v1.hepta": generated,
            "public_host_processes_config_v1_composition.json": support.ENCODE(proof)}


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    files = derive(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in files.items():
        (args.output / name).write_bytes(raw)
    print(json.dumps({"generated": sorted(files), "original_policy_ast_unchanged": True}))
