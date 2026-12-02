#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# Licensed under the Apache License, Version 2.0.
"""Format, conservatively resolve the root lock and refresh source projection only."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time
import tomllib

ROOT = Path(__file__).resolve().parents[2]
BASE = Path("qualification/renewal_fixed_b_registration_20261130")
CRATES = (
    "qualification/renewal_fixed_b_source_bridge_20261130",
    "qualification/renewal_fixed_b_proposal_20261130",
    "qualification/renewal_fixed_b_cell_20261130",
    "qualification/renewal_exact_envelope_20261129",
)
PRODUCTION = (
    "src/mcp/weight_renewal_fixed_b_compile.rs",
    "src/mcp/weight_artifact_renewal_fixed_b.rs",
    "src/mcp/weight_artifact_renewal_fixed_b_model.rs",
    "src/mcp/rea_model_session_renewal_fixed_b.rs",
    "src/mcp/rea_model_session_renewal_source.rs",
    "src/mcp/weight_artifact_renewal_q147_model.rs",
    "src/mcp/weight_artifact_renewal_q147.rs",
    "src/mcp/rea_model_session_weight.rs",
    "src/mcp/weight_artifact_cohort.rs",
    "src/mcp/mod.rs",
    "src/mcp/server.rs",
)
TESTS = (
    "src/mcp/weight_renewal_fixed_b_compile_tests.rs",
    "src/mcp/weight_artifact_renewal_fixed_b_tests.rs",
    "src/mcp/weight_artifact_renewal_fixed_b_model_tests.rs",
    "src/mcp/rea_model_session_renewal_fixed_b_tests.rs",
)
EXTRA = (
    "Cargo.toml", "Cargo.lock",
    "qualification/renewal_q147_active_20261129/src/solver.rs",
    "qualification/renewal_q147_active_20261129/src/dependency.rs",
    "docs/weight-runtime/RENEWAL_FIXED_B_NATIVE_TRIAL_20261130.md",
)
SCOPE = (
    " A distinct renewal_gen0_fixed_b147_native_trial_v1 route reauthenticates the "
    "same owner-retained original protocol, checkpoint gzip and GEN0 graph before "
    "deriving its own native H/scores, complete graph, exact fixed-B envelope, "
    "canonical-support 147-row cell, one numerical proposal, exact stored checker "
    "and opaque initial-value attainment certificate. It accepts no caller model "
    "internals, candidate, objective, proof or executable. A separate private typed "
    "candidate joins the existing complete-original mandatory-inverse byte core. "
    "Claim-before-computation, current owner/policy, cancellation retention and "
    "no replay after UNKNOWN remain mandatory. The new root Cargo/path dependency "
    "has a distinct source/lock identity. This source projection is not evidence "
    "that root compilation, new-route controls or a private checkpoint execution "
    "passed. The certificate is only same-native-profile one-world initial-value "
    "attainment; no all-state A>=0 requirement, full147 minimum-cost optimum, "
    "original NumPy parity, independent quality, global financial NDU optimum, "
    "production adoption or permission to modify a live source is claimed."
)


def raw_json(value):
    return (json.dumps(value, indent=2, allow_nan=False) + "\n").encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def registry_packages(data):
    return {
        (p["name"], p["version"], p["source"]): p.get("checksum")
        for p in tomllib.loads(data.decode())["package"]
        if p.get("source", "").startswith("registry+")
    }


def main(output):
    started = time.monotonic()
    cpu = time.process_time()
    output.mkdir(parents=True, exist_ok=False)
    commands = []
    result = {"schema": "hepta.fixed-b.registration-preparation.v1", "complete": False,
              "model_calls": 0, "tests_executed": 0, "compiler_calls": 0,
              "raw_upstream_reauthenticated": False, "operation_qualification_added": False}
    before_lock = (ROOT / "Cargo.lock").read_bytes()
    (output / "ORIGINAL_Cargo.lock").write_bytes(before_lock)
    source_paths = list(PRODUCTION + TESTS + EXTRA)
    for crate in CRATES:
        source_paths.append(crate + "/Cargo.toml")
        source_paths.extend(str(p.relative_to(ROOT)) for p in sorted((ROOT / crate / "src").rglob("*.rs")))
    source_paths = sorted(set(source_paths))
    original_sources = {p: (ROOT / p).read_bytes() for p in source_paths}

    def command(argv, name):
        at = time.monotonic()
        old = resource.getrusage(resource.RUSAGE_CHILDREN)
        with (output / (name + ".stdout")).open("wb") as out, (output / (name + ".stderr")).open("wb") as err:
            status = subprocess.call(argv, cwd=ROOT, stdout=out, stderr=err)
        now = resource.getrusage(resource.RUSAGE_CHILDREN)
        commands.append({"argv": argv, "returncode": status, "wall_seconds": time.monotonic()-at,
                         "waited_child_cpu_seconds": now.ru_utime+now.ru_stime-old.ru_utime-old.ru_stime})
        if status:
            raise RuntimeError("preparation command failed: " + name)

    try:
        command(["cargo", "+1.95.0", "update", "--workspace"], "resolve")
        before, after = registry_packages(before_lock), registry_packages((ROOT / "Cargo.lock").read_bytes())
        changed = [k for k, value in before.items() if after.get(k) != value]
        if changed:
            raise ValueError("existing registry lock entries changed: " + repr(changed))
        result["old_registry_packages_preserved"] = len(before)
        result["new_registry_packages"] = [list(k) for k in sorted(after.keys()-before.keys())]
        command(["cargo", "+1.95.0", "fmt", "--all"], "format")
        for path, original in original_sources.items():
            if path.endswith(".rs") and (ROOT / path).read_bytes().split() != original.split():
                # rustfmt may add/reorder syntax such as trailing commas. The
                # complete raw diff is retained; this is never a semantic PASS.
                result.setdefault("formatter_token_changes_for_review", []).append(path)
        modified = subprocess.check_output(["git", "diff", "--name-only", "-z"], cwd=ROOT).decode().split("\0")
        if set(filter(None, modified))-set(source_paths):
            raise ValueError("formatter/resolver changed an unmapped path")

        spec = importlib.util.spec_from_file_location("rea_compatibility_ledger", ROOT / "scripts/rea_compatibility_ledger.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        paths = [module.INPUTS_PATH, module.MAP_PATH, module.ENVIRONMENT_PATH, module.LEDGER_PATH]
        inputs, mapping, environment, old = [json.loads((ROOT / p).read_bytes()) for p in paths]
        interface = mapping["interfaces"]["rea_model_session_weight"]
        for path in source_paths:
            group = "tests" if path in TESTS or path.endswith("_tests.rs") or path.endswith("/tests.rs") else "source_paths"
            if path not in interface.setdefault(group, []):
                interface[group].append(path)
        if "renewal_gen0_fixed_b147_native_trial_v1" in interface["scope"]:
            raise ValueError("preparation must not be replayed on already projected mapping")
        interface["scope"] += SCOPE
        projected = module.assemble_ledger(ROOT, module.published_pin(ROOT, inputs), inputs, mapping,
                                          environment, module.snapshot_rows(old["tools"]))
        for key in old.keys() | projected.keys():
            if key not in {"runtime", "mapping_sha256"} and old.get(key) != projected.get(key):
                raise ValueError("non-source ledger evidence changed: " + key)
        (ROOT / module.MAP_PATH).write_bytes(raw_json(mapping))
        (ROOT / module.LEDGER_PATH).write_bytes(raw_json(projected))
        module.check_mapping(ROOT, inputs, mapping, environment, projected)
        result["source_projection_consistent"] = True
        result["all_prior_qualification_fields_preserved"] = True
        result["root_lock_sha256"] = sha((ROOT / "Cargo.lock").read_bytes())
        result["source_manifest_sha256"] = projected["runtime"]["source_manifest_sha256"]
        source_paths += [module.MAP_PATH, module.LEDGER_PATH]
        inventory = {}
        for path in sorted(set(source_paths)):
            target = output / "files" / path
            target.parent.mkdir(parents=True, exist_ok=True)
            data = (ROOT / path).read_bytes()
            target.write_bytes(data)
            inventory[path] = {"bytes": len(data), "sha256": sha(data)}
        (output / "FILES.json").write_bytes(raw_json(inventory))
        result["complete"] = True
    except BaseException as error:
        result["error"] = {"type": type(error).__name__, "message": str(error)}
    finally:
        # This workspace is disposable; retain current lock and full diff even
        # when no formatted source bundle can be declared complete.
        (output / "RESULT_Cargo.lock").write_bytes((ROOT / "Cargo.lock").read_bytes())
        (output / "workspace.diff").write_bytes(subprocess.check_output(["git", "diff", "--no-ext-diff"], cwd=ROOT))
        result["commands"] = commands
        result["driver_cpu_seconds"] = time.process_time()-cpu
        result["wall_seconds_before_final_receipt"] = time.monotonic()-started
        (output / "RESULT.json").write_bytes(raw_json(result))
    print(json.dumps(result, allow_nan=False))
    return 0 if result["complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1]).resolve()))
