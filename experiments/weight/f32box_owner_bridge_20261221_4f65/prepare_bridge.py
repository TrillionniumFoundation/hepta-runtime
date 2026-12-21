#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Freeze synthetic bridge inputs; does not load a native image or run a model."""
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "source"))
import cohort_episode_fixture as provider
from independent_wire_reference import expected_output

REMOTE = Path("/home/qian-qi/.local/state/hepta-research/wsp4f65-f32box-owner-bridge-20261221-v1")
KEY = "wsp-f32box-owner-bridge-synthetic-20261221-4f65-v1"
BASE = "e3a24edaad72815f5d3e940d4f83590c85373d30"
BINARY = "/home/qian-qi/.local/state/hepta-research/wsp4f65-complete-subject-20261221-v1/target/debug/hepta-runtime"
BINARY_SHA = "b1132f8442f0aa67090390ec38098f0c0677d12c54e60fdbd8770a0a28e2f43e"


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    root = Path(sys.argv[1]).resolve()
    assert (root / "installation").is_dir()
    inputs = root / "inputs"
    inputs.mkdir(exist_ok=False)
    (root / "source").mkdir(exist_ok=False)
    for path in (HERE / "source").iterdir():
        if path.suffix == ".py":
            shutil.copyfile(path, root / "source" / path.name)
    for name in ["bridge_worker.py", "launch_bridge_once.py", "MATH_AND_PROTOCOL_ZH.md", "prepare_bridge.py"]:
        shutil.copyfile(HERE / name, root / name)

    def write(name, value):
        raw = value if isinstance(value, bytes) else canonical(value)
        path = inputs / name
        with path.open("xb") as stream:
            stream.write(raw)
        return sha(raw)

    header = json.dumps(provider.TENSOR_MAP, sort_keys=True, separators=(",", ":")).encode()
    header += b" " * (-len(header) % 8)
    prefix = struct.pack("<Q", len(header)) + header
    parent = prefix + struct.pack("<6f", 0, 0, 0, 0, -.25, .25)
    candidate = prefix + struct.pack("<6f", .5, 0, -.5, 0, .25, -.25)
    parent_sha = write("PARENT.safetensors", parent)
    candidate_sha = write("CANDIDATE_EXPECTED.safetensors", candidate)
    fixture_sha = write("EPISODE_FIXTURE.json", provider.FIXTURE)
    tensor_map_sha = write("TENSOR_MAP.json", provider.TENSOR_MAP)
    objective_sha = write("OBJECTIVE.json", provider.OBJECTIVE)
    dependencies = {
        "schema": "hepta.weight.synthetic-bridge-dependencies.v1", "runtime_commit": BASE,
        "binary_build_commit": "36bc4b35d24ecd324e8cb9392bed89af12832e8f",
        "runtime_binary_sha256": BINARY_SHA,
        "production_source_diff_build_to_base": [],
        "planner_commit": "258afbf8f6df0c2b2a073989154e1eec468e7f82",
        "planner_elf_sha256": sha((root / "installation/planner.so").read_bytes()),
        "patch_elf_sha256": sha((root / "installation/patch.so").read_bytes()),
        "patch_profile_sha256": sha((root / "installation/patch.profile.json").read_bytes()),
        "provider_sha256": sha((root / "source/cohort_episode_fixture.py").read_bytes()),
        "mcp_client_sha256": sha((root / "source/mcp_fixture_client.py").read_bytes()),
        "reference_source_sha256": {p.name: sha(p.read_bytes()) for p in sorted((root / "source").glob("independent*.py"))},
        "production_source_sha256": {n: sha((HERE.parents[2] / n).read_bytes()) for n in [
            "src/mcp/weight_artifact_cohort.rs", "src/mcp/weight_artifact_evaluation.rs",
            "src/mcp/weight_artifact_hia_patch.rs", "src/mcp/weight_tensor.rs"]},
    }
    assert dependencies["planner_elf_sha256"] == "10b02a53d666973e9237f918848e4e2a24e307dfd44bc07f66756272208cf472"
    assert dependencies["patch_elf_sha256"] == "3328b2689f05799479ad4f46ca501cf2d65038ce2d0747432cda6d7f2264420b"
    dependency_sha = write("DEPENDENCIES.json", dependencies)
    identity = {"code_sha256": dependencies["provider_sha256"], "tensor_map_sha256": tensor_map_sha,
                "data_manifest_sha256": fixture_sha, "objective_sha256": objective_sha,
                "dependency_manifest_sha256": dependency_sha}
    rows = [{"tensor_name": name, "index": index, "parent_word": struct.unpack("<I", struct.pack("<f", p))[0],
             "eta_word": struct.unpack("<Q", struct.pack("<d", .5))[0],
             "query_word": struct.unpack("<Q", struct.pack("<d", q))[0]}
            for name, index, p, q in [("weight", 0, 0, .75), ("weight", 2, 0, -.75),
                                      ("bias", 0, -.25, .5), ("bias", 1, .25, -.5)]]
    rows_sha = write("PLAN_ROWS.json", rows)
    body = b"".join(struct.pack("<4Q", i, r["parent_word"], r["eta_word"], r["query_word"]) for i, r in enumerate(rows))
    scope = {"kind": "synthetic_six_parameter_storage_bridge", "coordinates": 4,
             "member_radius": .75, "parent_global_radius": 1.0, "scientific_model": False}
    scope_sha = write("SCOPE.json", scope)
    method_sha = sha((root / "MATH_AND_PROTOCOL_ZH.md").read_bytes())
    words = [int.from_bytes(b"HBXP0001", "little"), 1, 4, 32, 101312, 1, 1, 0]
    for digest in [method_sha, parent_sha, rows_sha, scope_sha, dependency_sha, sha(body)]:
        words.extend(struct.unpack("<4Q", bytes.fromhex(digest)))
    wire = struct.pack("<32Q", *words) + body
    write("PLANNER_INPUT.bin", wire)
    write("PLANNER_EXPECTED_HEADER.bin", wire[:256])
    status, expected, binding = expected_output(wire, wire[:256])
    assert status == 0 and binding["valid_case_body_sha_matches_header"]
    write("PLANNER_EXPECTED_OUTPUT.bin", expected)
    stored = [struct.unpack_from("<Q", expected, 3008 + 96*i + 40)[0] for i in range(4)]
    assert stored == [0x3f000000, 0xbf000000, 0x3e800000, 0xbe800000]
    by_name = {}
    for row, word in zip(rows, stored):
        by_name.setdefault(row["tensor_name"], []).append({"index": row["index"],
            "expected_hex": struct.pack("<I", row["parent_word"]).hex(),
            "replacement_hex": struct.pack("<I", word).hex()})
    patch = {"request_id": sha((KEY + ":patch").encode()),
             "path": str(REMOTE / "frozen/inputs/PARENT.safetensors"), "expected_sha256": parent_sha,
             "identity": identity, "members": [{"tensor_name": name, "edits": sorted(edits, key=lambda e:e["index"]),
                "maximum_update_l2_norm": .75} for name, edits in sorted(by_name.items())],
             "maximum_update_l2_norm": 1.0, "training": {"policy": "inference_only"}}
    write("PATCH_EXPECTED.json", patch)
    config = {"state_dir": str(REMOTE / "execution/state"),
              "controller_workspace_roots": [str(REMOTE / "frozen/inputs")],
              "hosts": {"fixture": {"ssh_target": "unused-never-contacted",
                  "remote_state_dir": str(REMOTE / "unused-host-state"), "allow_execute": False, "allow_write": False}},
              "weight_cohort_hia": {"profile_path": str(REMOTE / "frozen/installation/patch.profile.json"),
                  "profile_sha256": dependencies["patch_profile_sha256"],
                  "kernel_path": str(REMOTE / "frozen/installation/patch.so")}}
    write("RUNTIME_CONFIG.json", config)
    write("EXPECTED_SUMMARY.json", {"parent_sha256": parent_sha, "candidate_sha256": candidate_sha,
          "parent_utility": [1, 1], "candidate_utility": [0, 0], "restored_utility": [1, 1],
          "parent_global_l2_squared": "1", "member_l2_squared": {"bias": "1/2", "weight": "1/2"},
          "planner_coordinates": 4, "planner_clipped": 4, "planner_search_steps": binding["expected_search_steps"],
          "changed_storage_bytes": sum(a != b for a, b in zip(parent, candidate)),
          "synthetic_episodes": 6, "synthetic_forwards": 10, "synthetic_checkpoint_parses": 6,
          "quality_rule": "Reject if any parity utility decreases or exact mean gain is negative; no statistical admission."})
    protocol = {"schema": "hepta.weight.f32box-owner-bridge-qualification.v1", "execution_key": KEY,
        "remote_root": str(REMOTE), "runtime_binary_source": BINARY, "runtime_binary_sha256": BINARY_SHA,
        "runtime_binary_bytes": 122724544, "runtime_commit": BASE, "cpu_affinity": [47], "nice": 19,
        "per_process_cpu_seconds": 30, "per_process_address_space_bytes": 2*1024**3,
        "process_group_wall_seconds": 60, "outer_runtime_timeout_seconds": 90,
        "native_planner_call_cap": 1, "mcp_tool_order": ["weight_cohort_patch", "weight_cohort_complete_subject",
            "weight_cohort_restore", "weight_cohort_complete_subject"],
        "hia_kernel_calls_expected": 3,
        "descriptor_parser_workers_success_path_source_derived": 8,
        "descriptor_parser_observability": "2 per two-member patch/complete/restore/complete; source-derived and receipt-implied, not instrumented",
        "python_provider_checkpoint_parses_expected": 6,
        "maximum_new_artifacts": 2, "maximum_new_owner_journals": 2,
        "seed_parities": [0, 1], "restore_request_id": sha((KEY + ":quality-reject-restore").encode()),
        "scientific_model_calls": 0, "training_calls": 0, "new_holdout": 0,
        "native_compile_calls": 0, "rust_build_calls": 0,
        "assertions": ["full native output matches frozen independent reference including exact step count",
            "request replacement words are decoded from actual native output, then compared to frozen request",
            "exact parent and member L2 admission is separate from box projection",
            "owner executes configured HIA patch and original norm/descriptor/fence/journal",
            "complete_subject verifies all members and inverse source; all quality eligibility flags remain false",
            "quality computes both parity episodes from complete actual candidate bytes",
            "quality rejection causes original MCP restore with same HIA identity",
            "restored bytes equal full original; candidate and parent remain unchanged",
            "normal stdin EOF closes sole MCP; no retry or fallback creates another run"],
        "files": []}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            protocol["files"].append({"path": str(path.relative_to(root)), "bytes": path.stat().st_size,
                                      "sha256": sha(path.read_bytes())})
    raw = canonical(protocol)
    (root / "PROTOCOL_FROZEN.json").write_bytes(raw)
    shutil.copyfile(root / "PROTOCOL_FROZEN.json", HERE / "PROTOCOL_FROZEN.json")
    assert provider.COUNTERS == {"episodes": 0, "forwards": 0, "checkpoint_parses": 0}
    print(json.dumps({"protocol_sha256": sha(raw), "pinned_files": len(protocol["files"]),
                      "expected_search_steps": binding["expected_search_steps"], "model_calls": 0, "native_calls": 0}))


if __name__ == "__main__":
    main()
