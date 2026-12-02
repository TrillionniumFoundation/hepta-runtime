#!/usr/bin/env python3
"""Validate the published 39ad executable on fixed actual B49 inputs in isolated MCP sessions."""
import gzip
import hashlib
import json
import os
from pathlib import Path
import struct

BASE = Path("/home/qian-qi/hepta-runtime-wsp-b49-actual-20261201-3fa")
INPUT = BASE / "input-v3-owner39ad"
PACKAGE = BASE / "release-package-v1-owner39ad"
OUTPUT = BASE / "actual-v5-owner39ad-release"
REPOSITORY = Path("/home/qian-qi/hepta-runtime-wsp-f64-20261201-3fa")
COMMIT = "39ad6a9e3fad899e11999c18c8a32fe23fb2961d"
TREE = "04316c9419847b4936b5b491c712d21e485c20a5"
BINARY_SHA = "c94007b3e65a37ea0e599bb0741a77cdfc49d3fdbd05634f1de5a08f6a0103b7"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def main():
    helper = (INPUT / "actual_b49_guard_owner_v3.py").read_bytes()
    assert sha(helper) == "f5ad5490b23d50e686dc9cce1336dbd77a6ef2d5507081d602277c76263f5c72"
    namespace = {"__name__": "frozen_actual_b49_helper", "__file__": str(INPUT / "actual_b49_guard_owner_v3.py")}
    exec(compile(helper, namespace["__file__"], "exec"), namespace)
    encode, write_new, parameters, packed = [namespace[x] for x in ("encode", "write_new", "parameters", "packed")]
    Mcp = namespace["Mcp"]
    manifest_raw = (INPUT / "INPUT_MANIFEST.json").read_bytes()
    assert sha(manifest_raw) == "52e905674372f384cad797e1b38c77eb49ae843c4d3bd144b20c7feb8c7d43ee"
    manifest = json.loads(manifest_raw)
    files = {}
    for name, pin in manifest["files"].items():
        raw = (INPUT / name).read_bytes()
        assert len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]
        files[name] = raw
    tree, source_count = namespace["source_tree"](REPOSITORY, json.loads(files["OVERLAY_MANIFEST.json"]))
    assert tree == TREE and source_count == 5563
    implementation = hashlib.sha256(b"hepta.b49-guard-source.v1\0")
    for pin in manifest["implementation_files"]:
        path = pin["path"].encode()
        raw = (REPOSITORY / pin["path"]).read_bytes()
        assert sha(raw) == pin["sha256"]
        implementation.update(struct.pack("<Q", len(path)) + path + struct.pack("<Q", len(raw)) + raw)
    assert implementation.hexdigest() == manifest["implementation_sha256"]
    package_raw = (PACKAGE / "manifest.json").read_bytes()
    assert sha(package_raw) == "f18cb7c4a57b2a929c697fc4d11e84a810aec390499a472e5f5522a8952f285d"
    package = json.loads(package_raw)
    assert package["source_commit"] == COMMIT and package["source_tree"] == TREE
    assert sha((PACKAGE / "source-bound.zip").read_bytes()) == "b97108e8a10809e77c67f8e3fb0f50dcea9c72aa4d59db1ea6d4b70659c7750e"
    binary = PACKAGE / "bin/hepta-runtime"
    assert sha(binary.read_bytes()) == BINARY_SHA
    old_raw = gzip.decompress(files["KEEP.MODEL.json.gz"])
    new_raw = gzip.decompress(files["B49_ACTION_REPAIR.MODEL.json.gz"])
    assert sha(old_raw) == manifest["baseline_json_sha256"] and sha(new_raw) == manifest["candidate_json_sha256"]
    before, after = parameters(json.loads(old_raw)), parameters(json.loads(new_raw))
    assert len(before) == len(after) == 4324
    changed = [i for i, (a, b) in enumerate(zip(before, after)) if packed([a]) != packed([b])]
    assert changed == list(range(4272, 4320)) + [4323]
    body = packed(before)
    header = encode({"__metadata__": {"schema": "hepta.fit53.lossless-network-overlay.v1",
        "original_checkpoint_sha256": sha(old_raw), "original_checkpoint_json": old_raw.decode()},
        "network.f64": {"dtype": "F64", "shape": [4324], "data_offsets": [0, len(body)]}})
    header += b" " * ((-len(header)) % 8)
    source = struct.pack("<Q", len(header)) + header + body
    candidate = struct.pack("<Q", len(header)) + header + packed(after)
    assert sha(source) == "79d0c469c92ee0e06ed2a079b7c4db248071aad49531223ff45f7e93ba19ac71"
    assert sha(candidate) == "926604dc1568b783044915e6d5439ad2e88393cda886f29021f1770b7a881c4d"
    schedules = json.loads(files["PUBLIC_SCHEDULES.json"])
    OUTPUT.mkdir(mode=0o700)
    identity = {"schema": "hepta.actual-b49-published-release-validation.v1",
        "source_commit": COMMIT, "source_tree": TREE, "source_files_read": source_count,
        "binary_sha256": BINARY_SHA, "implementation_sha256": implementation.hexdigest(),
        "package_manifest_sha256": sha(package_raw), "artifact_id": 15512318509,
        "ci_run_id": 46674015740, "driver_sha256": sha(Path(__file__).read_bytes()),
        "build_kind": "published GitHub source-bound Rust 1.95 release executable",
        "new_independent_scientific_domain": False, "production_eligible": False,
        "production_configuration_used": False}
    write_new(OUTPUT / "PRE_EXECUTION_PROTOCOL.json", encode({**identity,
        "input_manifest_sha256": sha(manifest_raw), "expected_source_sha256": sha(source),
        "expected_candidate_sha256": sha(candidate), "changed_indices": changed,
        "sessions": "separate fresh controller state for original980 and bad_transfer",
        "value_input": "public schedule and full checkpoints only; no external graph, score or PASS input",
        "scope": "repeat fixed disclosed mechanism fixtures under the published executable, not new quality evidence"}))
    results = {}
    for label, expected in (("original980", True), ("bad_transfer", False)):
        root = OUTPUT / label
        root.mkdir(mode=0o700)
        path = root / "KEEP.lossless.safetensors"
        write_new(path, source)
        args = {"operation": "roundtrip", "profile": "hepta.joint-renewal.b49-full-state-guard.v1",
            "expected_implementation_sha256": implementation.hexdigest(), "path": str(path),
            "expected_sha256": sha(source), "checkpoint_json": old_raw.decode(),
            "expected_checkpoint_sha256": sha(old_raw), "candidate_checkpoint_json": new_raw.decode(),
            "expected_candidate_checkpoint_sha256": sha(new_raw), "worlds": schedules[label],
            "maximum_update_l2_norm": 0.5, "declared_edit_cost": 0.0, "minimum_net_gain": 0.0}
        server = Mcp(binary, root, identity)
        try:
            if expected:
                catalog = server.request("tools/list", {})
                write_new(root / "CATALOG.json", encode(catalog))
                assert any(t["name"] == "weight_belief_semantic_roundtrip" for t in catalog["tools"])
                server.call("rea_inspect_model", {"path": str(path), "hash": "full"})
                server.call("rea_model_session_open", {"path": str(path), "expected_sha256": sha(source)})
                plan = server.call("weight_belief_semantic_roundtrip", dict(args, operation="plan"))
                write_new(root / "PLAN.json", encode(plan))
                assert plan["accepted"] is True and plan["artifacts_published"] is False
            result = server.call("weight_belief_semantic_roundtrip", args)
            write_new(root / "ROUNDTRIP_RESULT.json", encode(result))
            assert result["accepted"] is expected
            assert result["restored_original_bytes"] is True
            assert result["candidate"]["reused"] is False and result["restoration"]["reused"] is False
            assert Path(result["candidate"]["artifact_path"]).read_bytes() == candidate
            assert Path(result["restoration"]["artifact_path"]).read_bytes() == source
            assert path.read_bytes() == source
            results[label] = {"quality": result["quality"], "wall_seconds": result["wall_seconds"],
                "fresh_candidate": True, "fresh_inverse": True, "all_4324_candidate_words_verified": True,
                "inverse_and_source_all_bytes_verified": True}
        finally:
            server.close()
        assert server.proc.returncode == 0
    result = {**identity, "status": "PUBLISHED_RELEASE_ACTUAL_NATIVE_GUARD_PASS",
        "results": results, "market_noninferiority_claimed": False,
        "deployment_performed": False, "process_crash_compensation_claimed": False}
    write_new(OUTPUT / "RESULT.json", encode(result))
    print(json.dumps(result), flush=True)

if __name__ == "__main__":
    main()
