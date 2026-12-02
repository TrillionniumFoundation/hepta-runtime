#!/usr/bin/env python3
"""Actual full-policy delta qualification using public schedules and checkpoint bytes only.

Run only after source-bound CI artifact capture. This driver does no optimization,
policy forward pass, state enumeration or value certification; the compiled
Rust MCP tool supplies them. Every isolated roundtrip restores even an accepted
candidate. This repeats fixed disclosed mechanism fixtures, not fresh quality data.
"""
import argparse
from fractions import Fraction
import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import struct

COMMIT = "c3cda06837b4976ed3da567fda20da88bd082aad"
TREE = "725a7a8885563f8f38afdddbe8bc7885c8948052"
IMPLEMENTATION = "eb4993814e8dcb2f3fcca9906593c6889e3c71427ff3bd33c550d8a778dc8d48"
INPUT_PIN = "7cc585e4bdbad0d085499db6607b28904e9d88b20b165ebadfe18eb8206be492"
TOOL = "weight_policy_semantic_roundtrip"
PROFILE = "hepta.joint-renewal.normalized-policy-delta-guard.v1"
INPUT = Path("/home/qian-qi/hepta-runtime-wsp-policy-delta-actual-20261201-3fa/input-v4-normalized")
REPOSITORY = Path("/home/qian-qi/hepta-runtime-wsp-policy-normalized-20261201-3fa")
OUTPUT = Path("/home/qian-qi/hepta-runtime-wsp-policy-delta-actual-20261201-3fa/actual-v4-normalized-published-release")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def capture(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        raw = stream.read()
        after = os.fstat(stream.fileno())
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert all(getattr(before, k) == getattr(after, k) for k in fields)
    assert len(raw) == before.st_size
    return raw

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--package", type=Path, required=True)
    parser.add_argument("--package-manifest-sha256", required=True)
    parser.add_argument("--package-archive-sha256", required=True)
    parser.add_argument("--binary-sha256", required=True)
    parser.add_argument("--artifact-id", type=int, required=True)
    parser.add_argument("--driver-commit", required=True)
    args = parser.parse_args()
    for pin in (args.package_manifest_sha256, args.package_archive_sha256, args.binary_sha256):
        assert len(pin) == 64 and all(x in "0123456789abcdef" for x in pin)
    assert len(args.driver_commit) == 40
    manifest_raw = capture(INPUT / "INPUT_MANIFEST.json")
    assert sha(manifest_raw) == INPUT_PIN
    manifest = json.loads(manifest_raw)
    assert (manifest["source_commit"], manifest["source_tree"]) == (COMMIT, TREE)
    assert manifest["implementation_sha256"] == IMPLEMENTATION
    files = {}
    for name, pin in manifest["files"].items():
        path = Path(name)
        assert len(path.parts) == 1
        raw = capture(INPUT / name)
        assert sha(raw) == pin["sha256"] and len(raw) == pin["bytes"]
        files[name] = raw
    helper = files["pinned_mcp_helper.py"]
    assert sha(helper) == "f5ad5490b23d50e686dc9cce1336dbd77a6ef2d5507081d602277c76263f5c72"
    ns = {"__name__": "frozen_mcp_transport", "__file__": str(INPUT / "pinned_mcp_helper.py")}
    exec(compile(helper, ns["__file__"], "exec"), ns)
    encode, write_new, parameters, packed = [ns[x] for x in ("encode", "write_new", "parameters", "packed")]
    tree, source_count = ns["source_tree"](REPOSITORY, json.loads(files["SOURCE_OVERLAY.json"]))
    assert (tree, source_count) == (TREE, 5571)
    identity = hashlib.sha256(b"hepta.policy-delta-guard-source.v1\0")
    for pin in manifest["implementation_files"]:
        path = pin["path"].encode()
        raw = capture(REPOSITORY / pin["path"])
        assert sha(raw) == pin["sha256"] and len(raw) == pin["bytes"]
        identity.update(struct.pack("<Q", len(path)) + path + struct.pack("<Q", len(raw)) + raw)
    assert identity.hexdigest() == IMPLEMENTATION
    package_raw = capture(args.package / "manifest.json")
    assert sha(package_raw) == args.package_manifest_sha256
    package = json.loads(package_raw)
    assert (package["source_commit"], package["source_tree"]) == (COMMIT, TREE)
    assert package["schema"] == "hepta.weight.research-executable-package.v1"
    assert str(package["run_id"]) == "46729770086"
    assert package["production_eligible"] is False and package["deployment_performed"] is False
    assert package["cargo_lock_sha256"] == manifest["implementation_files"][-1]["sha256"]
    members = {x["path"]: x for x in package["files"]}
    assert len(members) == len(package["files"]) == 4
    assert set(members) == {"bin/hepta-runtime", "bin/weight-source-bound-research",
        "bin/weight-smallhcsn-research", "bin/weight-smallhcsn-hidden-research"}
    for name, pin in members.items():
        member = capture(args.package / name)
        assert len(member) == pin["bytes"] and sha(member) == pin["sha256"]
        assert stat.S_IMODE(os.stat(args.package / name, follow_symlinks=False).st_mode) == int(pin["mode"], 8)
    assert members["bin/hepta-runtime"]["sha256"] == args.binary_sha256
    assert sha(capture(args.package / "source-bound.zip")) == args.package_archive_sha256
    binary = args.package / "bin/hepta-runtime"
    assert sha(capture(binary)) == args.binary_sha256
    old_raw = gzip.decompress(files["KEEP.MODEL.json.gz"])
    assert sha(old_raw) == "56f1440b6ac62ed8c35edbeabfff7503e8aab4c5d739f9dc1487f6845890e437"
    old_model = json.loads(old_raw)
    before = parameters(old_model)
    payload = packed(before)
    assert len(before) == 4324
    header = encode({"__metadata__": {"schema": "hepta.fit53.lossless-network-overlay.v1",
        "original_checkpoint_sha256": sha(old_raw), "original_checkpoint_json": old_raw.decode()},
        "network.f64": {"dtype": "F64", "shape": [4324], "data_offsets": [0, len(payload)]}})
    header += b" " * ((-len(header)) % 8)
    source = struct.pack("<Q", len(header)) + header + payload
    assert sha(source) == "79d0c469c92ee0e06ed2a079b7c4db248071aad49531223ff45f7e93ba19ac71"
    gd_public = files["WORLD112_PUBLIC.json"].decode()
    old_schedules = json.loads(files["PUBLIC_SCHEDULES.json"])
    cases = [
        ("gd128_world112", "GD128_FULL.MODEL.json.gz",
            [{"public_json": gd_public, "expected_public_sha256": sha(files["WORLD112_PUBLIC.json"])}], True),
        ("b49_bad_transfer", "B49_ACTION_REPAIR.MODEL.json.gz",
            old_schedules["bad_transfer"], False),
    ]
    prepared = []
    for label, name, worlds, expected in cases:
        raw = gzip.decompress(files[name])
        model = json.loads(raw)
        assert {k: v for k, v in model.items() if k != "network"} == {
            k: v for k, v in old_model.items() if k != "network"}
        after = parameters(model)
        changed = [i for i, (a, b) in enumerate(zip(before, after)) if packed([a]) != packed([b])]
        assert len(after) == 4324
        square = sum(((Fraction(b) - Fraction(a)) ** 2 for a, b in zip(before, after)), Fraction())
        assert square <= Fraction(1, 4)
        assert len(changed) == (147 if expected else 49)
        if expected:
            assert set(changed) == set(range(4128, 4272)) | {4320, 4321, 4322}
        else:
            assert set(changed) == set(range(4272, 4320)) | {4323}
        candidate = struct.pack("<Q", len(header)) + header + packed(after)
        prepared.append((label, raw, worlds, expected, candidate, changed, square))
    OUTPUT.mkdir(mode=0o700, exist_ok=False)
    common = {"schema": "hepta.actual-full-policy-native-validation.v1",
        "source_commit": COMMIT, "source_tree": TREE, "source_files_read": source_count,
        "implementation_sha256": IMPLEMENTATION, "binary_sha256": args.binary_sha256,
        "package_manifest_sha256": args.package_manifest_sha256,
        "package_archive_sha256": args.package_archive_sha256,
        "artifact_id": args.artifact_id, "ci_run_id": 46729770086,
        "driver_sha256": sha(capture(Path(__file__))), "driver_git_commit": args.driver_commit,
        "input_manifest_sha256": INPUT_PIN, "profile": PROFILE,
        "production_configuration_used": False, "production_eligible": False,
        "independent_holdout_claimed": False, "caller_graph_features_scores_or_PASS_supplied": False}
    write_new(OUTPUT / "PRE_EXECUTION_PROTOCOL.json", encode({**common,
        "exact_binary64_radius": 0.5, "declared_edit_cost": 0.0, "minimum_net_gain": 0.0,
        "law": "exact row-normalized stored T/C law; unchanged native raw feature/action program; represented fee words",
        "coverage": "all native positive-support full causal States, including charge and observation-tick words",
        "repeat_domain": "old disclosed world112 GD128 Q147 and old world63 B49; no fresh512 input",
        "gradient_origin": "GD128 is an existing gradient-trained Q147 proposal; B49 an existing direct edit",
        "expected_cases": [{"label": label, "candidate_json_sha256": sha(raw),
            "candidate_container_sha256": sha(candidate), "expected_acceptance": expected,
            "changed_indices": changed, "square_exact": [str(square.numerator), str(square.denominator)],
            "public_sha256": [x["expected_public_sha256"] for x in worlds]}
            for label, raw, worlds, expected, candidate, changed, square in prepared],
        "process_crash_compensation_claimed": False}))
    results = {}
    try:
        for label, new_raw, worlds, expected, candidate, changed, square in prepared:
            root = OUTPUT / label
            root.mkdir(mode=0o700)
            path = root / "KEEP.lossless.safetensors"
            write_new(path, source)
            params = {"operation": "plan", "profile": PROFILE,
                "expected_implementation_sha256": IMPLEMENTATION,
                "path": str(path), "expected_sha256": sha(source),
                "checkpoint_json": old_raw.decode(), "expected_checkpoint_sha256": sha(old_raw),
                "candidate_checkpoint_json": new_raw.decode(),
                "expected_candidate_checkpoint_sha256": sha(new_raw), "worlds": worlds,
                "maximum_update_l2_norm": 0.5, "declared_edit_cost": 0.0, "minimum_net_gain": 0.0}
            server = ns["Mcp"](binary, root, common)
            try:
                catalog = server.request("tools/list", {})
                write_new(root / "CATALOG.json", encode(catalog))
                assert any(x["name"] == TOOL for x in catalog["tools"])
                server.call("rea_inspect_model", {"path": str(path), "hash": "full"})
                server.call("rea_model_session_open", {"path": str(path), "expected_sha256": sha(source)})
                plan = server.call(TOOL, params)
                write_new(root / "PLAN.json", encode(plan))
                assert plan["accepted"] is expected and plan["artifacts_published"] is False
                assert capture(path) == source
                roundtrip = server.call(TOOL, dict(params, operation="roundtrip"))
                write_new(root / "ROUNDTRIP_RESULT.json", encode(roundtrip))
                assert roundtrip["accepted"] is expected
                assert roundtrip["quality"] == plan["quality"]
                assert roundtrip["implementation_sha256"] == IMPLEMENTATION
                assert roundtrip["derived_patch"]["changed_words"] == len(changed)
                assert roundtrip["restored_original_bytes"] is True
                assert roundtrip["candidate"]["kind"] == "fixed_network_patch"
                assert roundtrip["restoration"]["kind"] == "fixed_network_restore"
                assert roundtrip["candidate"]["reused"] is False and roundtrip["restoration"]["reused"] is False
                assert capture(Path(roundtrip["candidate"]["artifact_path"])) == candidate
                assert capture(Path(roundtrip["restoration"]["artifact_path"])) == source
                assert capture(path) == source
                q = roundtrip["quality"]
                assert q["zero_support_extended"] is False
                assert q["external_environment_authenticated"] is False
                assert q["market_noninferiority"] is False
                assert q["branch_absolute_error_bound"] == 2.0 ** -39
                assert q["policy_feature_law"] == "unchanged native raw-table physical encoder and actual baseline/candidate networks"
                for evaluated in q["worlds"]:
                    law = evaluated["evaluated_law"]
                    assert law["law"] == "exact row-normalized stored T and C; exact complements of reliability and failure"
                    assert law["posterior_absolute_error_bound"] == 2.0 ** -41
                    assert law["branch_absolute_error_bound"] == 2.0 ** -39
                    assert law["zero_support_extended"] is False
                    assert law["market_law_authenticated"] is False
                    assert law["epistemic_uncertainty_claimed"] is False
                assert q["complete_requested_cohort_evaluated"] is True
                if expected:
                    assert q["all_state_gross_noninferiority"] is True
                    assert q["uniform_cohort_mean_net_gain"]["lo"] > 0
                    assert q["worlds"][0]["changed_stop_or_continuation_actions"] > 0
                else:
                    assert q["verdict"] == "POLICY_VALUE_NOT_QUALIFIED"
                    w = q["worlds"][0]
                    assert w["reason"] == "CERTIFIED_NEGATIVE_POLICY_VALUE"
                    assert w["root_gross_gain"]["hi"] < 0
                    assert w["counterexample_or_unresolved_state"]["joint_delta"]["hi"] < 0
                results[label] = {"quality": q, "plan_wall_seconds": plan["wall_seconds"],
                    "roundtrip_wall_seconds": roundtrip["wall_seconds"], "changed_words": len(changed),
                    "fresh_candidate": True, "fresh_inverse": True, "all_4324_words_verified": True,
                    "inverse_complete_source_bytes_verified": True, "source_copy_unchanged": True,
                    "plan_matches_roundtrip_quality": True}
            finally:
                server.close()
            assert server.proc.returncode == 0
        assert sha(capture(binary)) == args.binary_sha256
        result = {**common, "status": "ACTUAL_FULL_POLICY_ACCEPT_REFUSE_RESTORE_PASS",
            "results": results, "no_candidate_activated": True,
            "new_independent_scientific_worlds": 0, "market_noninferiority_claimed": False,
            "process_crash_compensation_claimed": False}
        write_new(OUTPUT / "RESULT.json", encode(result))
        print(json.dumps(result), flush=True)
    except BaseException as error:
        write_new(OUTPUT / "FAILURE.json", encode({**common,
            "error_type": type(error).__name__, "error": str(error),
            "completed_results": list(results), "mutation_replay_allowed": False}))
        raise

if __name__ == "__main__":
    main()
