#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Refresh only the actual fixed-head source projection using the canonical module."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

SPEC = json.loads("{\"source_base\":\"17ee16b2e8565b70d198ba4b8f8366e20c4eef98\",\"branch\":\"research/wsp-avtext-head-map-20261129-cd3d\",\"script_path\":\"qualification/avtext_head_mapping_prepare_20261129/prepare_mapping.py\",\"workflow_path\":\".github/workflows/avtext-head-mapping-prepare.yml\",\"old_files\":[{\"path\":\"scripts/rea_compatibility_ledger.py\",\"bytes\":35925,\"sha256\":\"3e6ccb06e7a41f39e7a5ce1d27adff62e37fc3302ee585f514de350d7113478a\"},{\"path\":\"docs/rea-native/compatibility/REA_6_8_0_CAPABILITY_MAP.json\",\"bytes\":167097,\"sha256\":\"407821fd445cd1520036e10c7bc785969276cb54b54d65d44b89ccb9d91641da\"},{\"path\":\"docs/rea-native/compatibility/REA_6_8_0_LEDGER.json\",\"bytes\":811427,\"sha256\":\"0c2bf49c73e7d17632170c11f1aabf9e295a50d86366ef3cc132d4a66fee78b8\"}],\"new_source_paths\":[\"src/mcp/rea_model_session_avtext_head.rs\",\"src/mcp/weight_artifact_avtext_head.rs\",\"src/mcp/weight_artifact_avtext_head_model.rs\",\"src/mcp/weight_artifact_avtext_head_profile.rs\",\"src/mcp/weight_artifact_avtext_head_metrics.rs\",\"src/mcp/weight_artifact_avtext_head_kernel.rs\",\"src/mcp/weight_artifact_avtext_head_journal.rs\",\"src/mcp/weight_artifact_avtext_head_store.rs\",\"src/mcp/weight_artifact_avtext_head_execution.rs\",\"qualification/avtext_projection_head_20261129/Cargo.lock\",\"qualification/avtext_projection_head_20261129/Cargo.toml\",\"qualification/avtext_projection_head_20261129/README.md\",\"qualification/avtext_projection_head_20261129/ci_build.py\"],\"new_tests\":[\"src/mcp/weight_artifact_avtext_head_tests.rs\",\"src/mcp/weight_artifact_avtext_head_kernel_tests.rs\",\".github/workflows/avtext-head-qualification.yml\"],\"changed_preexisting_sources\":[\"src/mcp/rea_model_session_weight.rs\",\"src/mcp/server.rs\",\"src/mcp/server_tests.rs\",\"src/mcp/weight_artifact_cohort.rs\",\"src/mcp/weight_norm.rs\"],\"scope_suffix\":\" A separate fixed AVTEXT projection-head research lane binds the complete canonical parent, its exact out.1.weight [256,96] extent, the historically selected seed137/stage4 gain 7/32 and an immutable original-feature/label/reference-score packet. Preparation copies only the fixed 24576 head words after exact original-W0 layout binding. The dedicated bound does not change the generic 1024-word or existing TEXT19008 profiles. Original-window parent/candidate/restored phases use the bound native frozen-feature head evaluator, retained complete score streams and a complete inverse; unknown publication remains recoverable and cannot authorize phase replay. Original current/past/protected DEV and historically exposed held policies remain fixed. This source mapping does not establish new native numerical parity, a completed lifecycle or crash qualification, fresh held generalization, encoder execution, live deployment, unrestricted checkpoint editing, calibrated/global NDU optimality, or upstream operation parity.\"}")
BEGAN = time.monotonic()

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def encode(value):
    return (json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode()

def create(path, raw):
    with path.open("xb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())

def command(root, argv, timeout=45):
    begun = time.monotonic()
    result = subprocess.run(argv, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout, check=False)
    return result, {"argv": argv, "exit_code": result.returncode,
                    "wall_seconds": time.monotonic()-begun,
                    "stdout_bytes": len(result.stdout), "stdout_sha256": digest(result.stdout),
                    "stderr_bytes": len(result.stderr), "stderr_sha256": digest(result.stderr)}

def git_text(root, args):
    result, process = command(root, ["git", "-c", "core.preloadIndex=false"] + args)
    require(result.returncode == 0 and result.stderr == b"", "Git metadata command failed")
    return result.stdout.decode("utf-8").strip(), process

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-preparation-commit", required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    output = args.output.resolve()
    require(output.is_absolute() and not output.exists(), "fresh external output directory required")
    require(not output.is_relative_to(root), "artifacts must be outside the source checkout")
    output.mkdir(parents=True, exist_ok=False)
    records = []
    head, info = git_text(root, ["rev-parse", "HEAD"]); records.append(info)
    tree, info = git_text(root, ["rev-parse", "HEAD^{tree}"]); records.append(info)
    parent, info = git_text(root, ["rev-parse", "HEAD^"]); records.append(info)
    base_tree, info = git_text(root, ["rev-parse", SPEC["source_base"] + "^{tree}"]); records.append(info)
    require(head == args.expected_preparation_commit and parent == SPEC["source_base"],
            "one exact preparation child of the frozen source is required")
    delta, info = git_text(root, ["diff", "--name-only", parent, head]); records.append(info)
    require(sorted(delta.splitlines()) == sorted([SPEC["script_path"], SPEC["workflow_path"]]),
            "preparation commit may add only its two source files")
    clean, info = git_text(root, ["status", "--porcelain", "--untracked-files=all"]); records.append(info)
    require(clean == "", "source checkout is not clean")
    for pin in SPEC["old_files"]:
        raw = (root / pin["path"]).read_bytes()
        require(len(raw) == pin["bytes"] and digest(raw) == pin["sha256"], "original source pin differs")
    module_path = root / "scripts/rea_compatibility_ledger.py"
    module_spec = importlib.util.spec_from_file_location("canonical_rea_compatibility_ledger", module_path)
    canonical = importlib.util.module_from_spec(module_spec)
    module_spec.loader.exec_module(canonical)
    original_map = canonical.read_json(root / canonical.MAP_PATH)
    original_ledger = canonical.read_json(root / canonical.LEDGER_PATH)
    mapping = json.loads(json.dumps(original_map))
    interface = mapping["interfaces"]["rea_model_session_weight"]
    require(not set(SPEC["new_source_paths"]) & set(interface["source_paths"]), "new source already mapped")
    require(not set(SPEC["new_tests"]) & set(interface.get("tests", [])), "new test already mapped")
    interface["source_paths"].extend(SPEC["new_source_paths"])
    interface["tests"].extend(SPEC["new_tests"])
    interface["scope"] += SPEC["scope_suffix"]
    inputs = canonical.read_json(root / canonical.INPUTS_PATH)
    environment = canonical.read_json(root / canonical.ENVIRONMENT_PATH)
    pin = canonical.published_pin(root, inputs)
    snapshots = canonical.snapshot_rows(original_ledger["tools"])
    rebuilt = canonical.assemble_ledger(root, pin, inputs, mapping, environment, snapshots)
    require(rebuilt["tools"] == original_ledger["tools"], "old 229 tool rows changed")
    require(rebuilt["summary"] == original_ledger["summary"], "qualification summary changed")
    require(rebuilt["summary"]["published_tools"] == 229 and rebuilt["summary"]["qualified_tools"] == 0,
            "frozen published inventory qualification changed")
    for key in ("schema", "qualification_scope", "upstream", "environment_observations_sha256",
                "dependency_assessments", "inputs_sha256", "behavior_gates"):
        require(rebuilt[key] == original_ledger[key], "unrelated ledger section changed: " + key)
    before = {row["path"]: row for row in original_ledger["runtime"]["source_files"]}
    after = {row["path"]: row for row in rebuilt["runtime"]["source_files"]}
    additions = sorted(set(after) - set(before))
    removals = sorted(set(before) - set(after))
    changes = sorted(path for path in set(before) & set(after) if before[path] != after[path])
    require(additions == sorted(SPEC["new_source_paths"] + SPEC["new_tests"]) and not removals,
            "source projection addition/removal differs")
    require(changes == SPEC["changed_preexisting_sources"], "preexisting source changes differ")
    before_runtime = {k:v for k,v in original_ledger["runtime"].items()
                      if k not in ("source_files", "source_manifest_sha256")}
    after_runtime = {k:v for k,v in rebuilt["runtime"].items()
                     if k not in ("source_files", "source_manifest_sha256")}
    require(before_runtime == after_runtime, "runtime interface/auxiliary qualification changed")
    canonical.write_json(root / canonical.MAP_PATH, mapping)
    canonical.write_json(root / canonical.LEDGER_PATH, rebuilt)
    cli = [sys.executable, "-B", "scripts/rea_compatibility_ledger.py", "check-mapping"]
    result, process = command(root, cli, timeout=60)
    records.append(process)
    create(output / "CHECK_MAPPING.stdout", result.stdout)
    create(output / "CHECK_MAPPING.stderr", result.stderr)
    create(output / "CHECK_MAPPING_PROCESS.json", encode(process))
    require(result.returncode == 0 and result.stderr == b"", "canonical check-mapping failed")
    checked = json.loads(result.stdout)
    require(checked["mapping_check"] == "PASS" and checked["raw_reference_authenticity"] == "NOT_REVERIFIED",
            "unexpected canonical consistency-check scope")
    require(checked["qualified_tools"] == 0 and checked["open_tools"] == 229, "qualification drift")
    diff, diff_process = command(root, ["git", "diff", "--", canonical.MAP_PATH, canonical.LEDGER_PATH])
    records.append(diff_process)
    require(diff.returncode == 0 and diff.stderr == b"", "complete source projection diff failed")
    create(output / "COMPLETE_MAPPING_LEDGER.diff", diff.stdout)
    diff_check, diff_check_process = command(root, ["git", "diff", "--check", "--",
                                                  canonical.MAP_PATH, canonical.LEDGER_PATH])
    records.append(diff_check_process)
    create(output / "DIFF_CHECK.stdout", diff_check.stdout)
    create(output / "DIFF_CHECK.stderr", diff_check.stderr)
    require(diff_check.returncode == 0, "canonical generated diff whitespace check failed")
    outputs = []
    for path in (canonical.MAP_PATH, canonical.LEDGER_PATH):
        raw = (root / path).read_bytes()
        create(output / Path(path).name, raw)
        outputs.append({"path": path, "artifact_basename": Path(path).name,
                        "bytes": len(raw), "sha256": digest(raw)})
    receipt = {
        "schema": "hepta.avtext-head.canonical-mapping-refresh.v1",
        "status": "PASS_NORMAL_ASSEMBLY_AND_CANONICAL_CLI",
        "source_base_commit": SPEC["source_base"], "source_base_tree": base_tree,
        "preparation_commit": head, "preparation_tree": tree,
        "github_run_id": os.environ.get("GITHUB_RUN_ID"),
        "github_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
        "python_version": sys.version, "python_executable": sys.executable,
        "platform": platform.platform(), "source_script_sha256": digest(Path(__file__).read_bytes()),
        "original_pins": SPEC["old_files"], "outputs": outputs,
        "normal_canonical_function": "assemble_ledger",
        "normal_cli": process, "raw_reference_authenticity": "NOT_REVERIFIED",
        "catalog_snapshot": "Original repository-pinned 229 rows; no raw upstream restoration",
        "source_additions": [after[p] for p in additions],
        "source_changes": [{"path":p, "before":before[p], "after":after[p]} for p in changes],
        "source_removals": removals,
        "old_tool_rows_identical": True, "old_summary_identical": True,
        "before_source_manifest_sha256": original_ledger["runtime"]["source_manifest_sha256"],
        "after_source_manifest_sha256": rebuilt["runtime"]["source_manifest_sha256"],
        "published_tools":229, "qualified_tools":0, "open_tools":229,
        "source_presence_is_execution_qualification":False,
        "compilations":0, "tests":0, "model_forwards":0, "array_values_decoded":0,
        "metadata_and_canonical_cli_processes": records,
        "wall_seconds":time.monotonic()-BEGAN
    }
    create(output / "REFRESH_RECEIPT_V1.json", encode(receipt))
    manifest = []
    for path in sorted(output.iterdir()):
        require(path.is_file(), "unexpected artifact directory")
        raw = path.read_bytes()
        manifest.append({"path":path.name, "bytes":len(raw), "sha256":digest(raw)})
    create(output / "ARTIFACT_MANIFEST.json", encode({"schema":"hepta.source-artifact-manifest.v1",
                                                    "files":manifest}))
    print(json.dumps({"status":receipt["status"], "outputs":outputs, "source_additions":len(additions),
                      "preexisting_source_changes":len(changes), "qualified_tools":0,
                      "model_forwards":0}, sort_keys=True))

if __name__ == "__main__":
    main()
