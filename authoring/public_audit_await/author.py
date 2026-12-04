#!/usr/bin/env python3
"""Project the held-inode audit continuation without activating a mixed rollout."""

import argparse
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OWNER = "native/jobs_audit_inode_append.hepta"
COMPOSITION = "native/jobs_audit_inode_append_composition.json"
ORIGINAL = "authoring/jobs_audit_event/append.pseudo"
SUPPORT = "authoring/public_publication_v1/source_support.py"
CHANGED = ("mkdir_advance", "validate_step", "append_step")


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def checked(path, expected):
    raw = path.read_bytes()
    if pin(raw) != expected:
        raise ValueError(f"candidate input identity differs: {path}")
    return raw


def functions(text):
    return {node.name: ast.get_source_segment(text, node) for node in ast.parse(text).body}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    out = args.output.absolute()
    out.mkdir(mode=0o700)
    profile = json.loads((HERE / "PROFILE.json").read_bytes())
    if profile.get("schema") != "hepta.runtime.public-slot82-await-candidate.v1":
        raise ValueError("candidate profile schema differs")
    inputs = {path: checked(ROOT / path, profile["sources"][path])
              for path in (OWNER, COMPOSITION, ORIGINAL, SUPPORT)}
    spec = importlib.util.spec_from_file_location("audit_source_support", ROOT / SUPPORT)
    support = importlib.util.module_from_spec(spec)
    exec(compile(inputs[SUPPORT], str(ROOT / SUPPORT), "exec"), support.__dict__)
    api = support.tools(args.hepta.resolve(strict=True))
    composition = json.loads(inputs[COMPOSITION])
    names = composition["names"]
    operations = composition["admitted_operations"]
    constants = {**composition["constants"], "STAT": 384, "STAMP": 1024,
                 "TEMP_STAMP": 1440, "TOKEN": 1536}
    base = api[3](inputs[OWNER]).as_dict()
    delta = checked(HERE / "append.pseudo", profile["append_source"]).decode()
    source, authored, proof = support.compile_delta(
        api, inputs[OWNER], names, delta, constants, base["module"])
    if pin(source) != profile["append_result"]:
        raise ValueError("HIA audit continuation did not reproduce the exact qualified image input")
    affected = {*CHANGED, "audit_error_literal", "error_literal_9"}
    if set(proof["generated_functions"]) != {authored[name] for name in affected}:
        raise ValueError("HIA source changed outside the reviewed append policy")
    if names["operation_admitted"] not in proof["retained_exact_functions"]:
        raise ValueError("audit tool admission was not retained unchanged")
    original = functions(inputs[ORIGINAL].decode())
    inverse, _, _ = support.compile_delta(api, source, authored,
        "\n\n".join(original[name] for name in CHANGED), constants, base["module"])
    recovered = api[3](inverse).as_dict()
    old_literal = names["audit_error_literal"]
    old_ast = next(item for item in base["functions"] if item["name"] == old_literal)
    recovered["functions"] = [old_ast if item["name"] == old_literal else item
                              for item in recovered["functions"]
                              if item["name"] != authored["error_literal_9"]]
    prior_bytes, _ = support.checked_program(api, recovered)
    if prior_bytes != inputs[OWNER]:
        raise ValueError("inverse audit author does not reproduce the entire original source")

    projected = profile["assembly_projection"]
    expected_paths = {"asm/jobs_audit_pump.S", "scripts/jobs_audit_public_bridge.S",
                      "scripts/runtime_mcp_extra_engine.S", "scripts/runtime_mcp_task_policy.S",
                      "scripts/runtime_mcp_task_read.S", "scripts/runtime_mcp_task_send.S",
                      "scripts/runtime_mcp_task_storage.S"}
    if projected.keys() != expected_paths:
        raise ValueError("scheduler path allowlist differs")
    for path, identity in projected.items():
        item = out / path
        item.parent.mkdir(parents=True, exist_ok=True)
        item.write_bytes(checked(ROOT / path, identity["before"]))
    patch = checked(HERE / "scheduler.patch", profile["scheduler_patch"])
    subprocess.run(["git", "apply", "--unidiff-zero", "--check", "-"], cwd=out, input=patch, check=True)
    subprocess.run(["git", "apply", "--unidiff-zero", "-"], cwd=out, input=patch, check=True)
    if {str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()} != expected_paths:
        raise ValueError("unexpected scheduler projection paths")
    for path, identity in projected.items():
        checked(out / path, identity["after"])
    guard_path = HERE / "node_layout.py"
    guard_bytes = checked(guard_path, profile["node_layout_guard"])
    guard_spec = importlib.util.spec_from_file_location("audit_node_layout", guard_path)
    guard = importlib.util.module_from_spec(guard_spec)
    exec(compile(guard_bytes, str(guard_path), "exec"), guard.__dict__)
    node_layout = guard.validate((out / "scripts/runtime_mcp_task_storage.S").read_text())
    (out / OWNER).parent.mkdir()
    (out / OWNER).write_bytes(source)
    report = {"schema": profile["schema"], "status": "PASS", "product_activation": False,
              "runtime_base": profile["runtime_base"], "base_tree": profile["base_tree"],
              "admitted_operations": operations, "installed_candidate": pin(source),
              "original_source_inverse": True, "retained_functions": proof["retained_exact_functions"],
              "projected_mechanical_sources": projected,
              "projected_storage_layout": node_layout,
              "final_combined_layout_required": True}
    (out / "REPRODUCTION.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
