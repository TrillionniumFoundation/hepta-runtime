"""Actual registered MCP, owner F64 bytes, independent law and native inverse.

This reuses six frozen models and two previously disclosed schedules. It is a
mechanism regression, not a new model-quality holdout or population-law claim.
The client never issues a separate patch/restore operation or runs training.
Private inputs and complete wire transcripts stay outside the source checkout.
"""

import argparse
import hashlib
import json
import math
import os
from fractions import Fraction
from pathlib import Path
import re
import stat
import struct
import time
import traceback

from mcp_transport import Client, digest, encoded
from owned_cleanup import cleanup_owned

TOOL = "weight_policy_semantic_roundtrip"
PROFILE = "hepta.joint-renewal.fit53-fixed-reference-policy-delta-guard.v1"
PACKET_SHA = "776d8403bf00e8ed36c9b9d64a4826818e8f37c455b6f364b40ecdc87edcb6b7"
MODEL_SET_SHA = "8e890e88c64a2051f0b9960a34952386d677bd58eb5ba1cca188df44f77996b6"
BASELINE_SHA = "608e4f54ebf89d85f9778a26034144c6c7cc3f5f8e0b988cbcd9a5ac57dcb937"
WORLD_PINS = [
    ("world_0000_PUBLIC.json", "1b51c51f450a0c4acea6c8b20750aa0a9dbf89762d505b797952dc96c160caab"),
    ("world_0032_PUBLIC.json", "16cf08ada19c85c54116326ec6492119b8e9704a67852dd6c14e31ee04c1ef2d"),
]


def read_bound(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        assert before.st_uid == os.getuid() and before.st_size <= maximum
        raw = bytearray()
        while len(raw) <= maximum:
            part = os.read(fd, min(65536, maximum + 1 - len(raw)))
            if not part:
                break
            raw.extend(part)
        after = os.fstat(fd)
        stamp = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_uid,
                           s.st_gid, s.st_nlink, s.st_mtime_ns, s.st_ctime_ns)
        assert stamp(before) == stamp(after) and len(raw) == before.st_size
        return bytes(raw)
    finally:
        os.close(fd)


def source_identity(source):
    raw = read_bound(source / "src/mcp/weight_policy.rs", 1024 * 1024).decode()
    declaration = raw.split("const SOURCES:", 1)[1].split("fn sha(", 1)[0]
    names = re.findall(r'\(\s*"([^"]+)"\s*,\s*include_bytes!\(', declaration)
    assert len(names) >= 25 and len(set(names)) == len(names)
    assert "src/mcp/runtime/effect_owner_fence.rs" in names
    identity = hashlib.sha256(b"hepta.policy-delta-guard-source.v1\0")
    files = {}
    for name in names:
        path = Path(name)
        assert not path.is_absolute() and ".." not in path.parts
        raw = read_bound(source / name, 1024 * 1024)
        files[name] = {"bytes": len(raw), "sha256": digest(raw)}
        identity.update(len(name.encode()).to_bytes(8, "little") + name.encode())
        identity.update(len(raw).to_bytes(8, "little") + raw)
    return identity.hexdigest(), files


def words(raw):
    n = json.loads(raw)["network"]
    result = [v for row in n["w1"] for v in row] + n["b1"]
    result += [v for row in n["w2"] for v in row] + n["b2"]
    assert len(result) == 4324 and all(math.isfinite(v) for v in result)
    return result


def payload(values):
    return b"".join(struct.pack("<d", v) for v in values)


def overlay(original):
    body = payload(words(original))
    header = encoded({"__metadata__": {
        "schema": "hepta.fit53.lossless-network-overlay.v1",
        "original_checkpoint_json": original.decode(),
        "original_checkpoint_sha256": digest(original)},
        "network.f64": {"dtype": "F64", "shape": [4324], "data_offsets": [0, len(body)]}})
    header += b" " * (-len(header) % 8)
    return struct.pack("<Q", len(header)) + header + body


def exact_radius(before, after):
    square = sum((Fraction(a) - Fraction(b)) ** 2 for a, b in zip(before, after))
    radius = math.sqrt(float(square))
    while Fraction(radius) ** 2 < square:
        radius = math.nextafter(radius, math.inf)
    return radius


def private_write(path, raw):
    with path.open("xb") as f:
        f.write(raw)
    path.chmod(0o600)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--expected-binary-sha256", required=True)
    parser.add_argument("--frozen-input-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    started = time.monotonic()
    source, binary = args.source.resolve(strict=True), args.binary.resolve(strict=True)
    frozen = args.frozen_input_root.resolve(strict=True)
    output = args.output.absolute()
    output.mkdir(mode=0o700, exist_ok=False)
    fixtures, state, authority = [output / x for x in ("fixtures", "state", "authority")]
    for path in (fixtures, state, authority):
        path.mkdir(mode=0o700)
    client, transcript, cases = None, [], []
    report = {"schema": "hepta.fit53-reference-owner.actual-mcp.v1", "status": "RUNNING",
              "mechanism_regression_only": True, "independent_holdout_verified": False,
              "new_models_fit": 0, "new_worlds_drawn": 0, "optimizer_calls": 0,
              "gpu_used": False, "production_eligible": False, "incumbent_adoption": False,
              "live_service_modified": False, "separate_client_patch_or_restore": False,
              "cases": cases}

    def save():
        (output / "RESULT.json").write_bytes(encoded(report) + b"\n")

    try:
        assert digest(read_bound(binary, 256 * 1024 * 1024)) == args.expected_binary_sha256
        implementation, source_files = source_identity(source)
        q = frozen / "qualification/fit53-fixed-reference-20261204"
        packet = read_bound(q / "ENVIRONMENT_REFERENCE.json", 1024 * 1024)
        assert digest(packet) == PACKET_SHA
        assert read_bound(source / "qualification/fit53-fixed-reference-20261204/ENVIRONMENT_REFERENCE.json", 1024 * 1024) == packet
        model_set = read_bound(q / "MODEL_SET.private.json", 65536)
        assert digest(model_set) == MODEL_SET_SHA
        models = json.loads(model_set)["models"]
        assert len(models) == 6
        originals = {}
        for model in models:
            raw = read_bound(frozen / "inputs" / (model["label"] + ".json"), 1024 * 1024)
            assert len(raw) == model["bytes"] and digest(raw) == model["sha256"]
            originals[model["label"]] = raw
        baseline = originals["trained_q_trained_b"]
        assert digest(baseline) == BASELINE_SHA
        old_result_raw = read_bound(frozen / "actual-v1/RESULT.json", 1024 * 1024)
        old_result = json.loads(old_result_raw)
        assert old_result["status"] == "PASS" and old_result["model_set_sha256"] == MODEL_SET_SHA
        worlds = []
        for name, pin in WORLD_PINS:
            raw = read_bound(frozen / "inputs" / name, 65536)
            assert digest(raw) == pin
            worlds.append({"public_json": raw.decode(), "expected_public_sha256": pin})
        original = overlay(baseline)
        path = fixtures / "trained-baseline.safetensors"
        private_write(path, original)
        offset = 8 + struct.unpack("<Q", original[:8])[0]
        policy = {"state_dir": str(state), "controller_workspace_roots": [str(fixtures)],
                  "hosts": {"disabled": {"ssh_target": "never-connect.invalid", "platform": "linux",
                      "remote_state_dir": str(output / "never-launch"), "allow_execute": False,
                      "allow_pty": False, "allow_write": False, "allow_job_network": False,
                      "allow_detached_fallback": False}}, "weight_workers": {}}
        config = output / "runtime.json"
        private_write(config, encoded(policy))
        private_write(authority / ".owner.lock", b"")
        private_write(authority / ".owner.json", encoded({"schema": "hepta-effect-owner-fence-v1",
            "owner": "v4", "epoch": 1, "phase": "admitting", "state_root": str(state)}))
        # This process and its one owned stdio child use a new private fence;
        # no installed controller environment or policy is changed.
        os.environ.update(HEPTA_EFFECT_OWNER_FENCE_DIR=str(authority), HEPTA_EFFECT_OWNER_SELF="v4",
                          HEPTA_EFFECT_OWNER_FENCE_REQUIRED="1")
        report.update(runtime_sha256=args.expected_binary_sha256, implementation_sha256=implementation,
                      named_source_files=source_files, packet_sha256=PACKET_SHA, model_set_sha256=MODEL_SET_SHA,
                      frozen_reader_result_sha256=digest(old_result_raw), original_container_sha256=digest(original),
                      original_container_bytes=len(original), source_checkpoint_sha256=BASELINE_SHA,
                      world_sha256=[w["expected_public_sha256"] for w in worlds], real_private_effect_fence=True)

        def artifacts():
            return sorted(p.name for p in (state / "weight-artifacts-v1").glob("wa1_*"))

        def request_for(label, source_path=path, cost=0.0):
            candidate = originals[label]
            return {"operation": "roundtrip", "profile": PROFILE,
                "environment_reference": {"packet_json": packet.decode(), "expected_packet_sha256": PACKET_SHA},
                "expected_implementation_sha256": implementation, "path": str(source_path),
                "expected_sha256": digest(original), "checkpoint_json": baseline.decode(),
                "expected_checkpoint_sha256": BASELINE_SHA, "candidate_checkpoint_json": candidate.decode(),
                "expected_candidate_checkpoint_sha256": digest(candidate), "worlds": worlds,
                "maximum_update_l2_norm": exact_radius(words(baseline), words(candidate)),
                "declared_edit_cost": cost, "minimum_net_gain": 0.0}

        def inspect_completed(result, request, label, expected_acceptance):
            assert result["accepted"] is expected_acceptance, result
            assert result["current_durable_completion"] and result["restored_original_bytes"]
            assert result["source_revalidated"] and not result["active_model_modified"]
            assert not result["production_eligible"] and not result["independent_holdout_verified"]
            assert result["quality"]["environment_reference_sha256"] == PACKET_SHA
            assert not result["quality"]["environment_changed_by_candidate"]
            assert result["quality"]["states_enumerated"] == 792
            for kind in ("candidate", "restoration"):
                receipt = result[kind]
                owned = Path(receipt["artifact_path"])
                owned.relative_to(state)
                raw = read_bound(owned, 3 * 1024 * 1024)
                assert len(raw) == len(original) and digest(raw) == receipt["sha256"]
                expected = original if kind == "restoration" else original[:offset] + payload(words(originals[label]))
                assert raw == expected and receipt["observed_from_owner_descriptor"]
            assert read_bound(Path(request["path"]), 3 * 1024 * 1024) == original

        client = Client(binary, config, fixtures, output, 1, transcript)
        registered = {t["name"]: t for t in client.rpc("tools/list", {})["result"]["tools"]}
        assert TOOL in registered and "environment_reference" in registered[TOOL]["inputSchema"]["properties"]
        report.update(tool_count=len(registered), tool_schema=registered[TOOL], server_info=client.server)
        requests = {}
        for model in models:
            label = model["label"]
            request = request_for(label)
            requests[label] = request
            row = {"name": label, "request_sha256": digest(encoded(request)),
                   "request_bytes": len(encoded(request)), "candidate_checkpoint_sha256": model["sha256"]}
            cases.append(row)
            if label == "trained_q_trained_b":
                row["response"] = client.call(TOOL, request, expect_error=True)
                row["no_op_edit_refused_without_artifact"] = True
                assert not artifacts()
                continue
            planned = client.call(TOOL, dict(request, operation="plan"))
            assert planned["artifacts_published"] is False
            expected_quality = old_result["models"][label]["quality"]
            assert planned["quality"] == expected_quality
            before = artifacts()
            result = client.call(TOOL, request)
            inspect_completed(result, request, label, expected_quality["accepted"])
            assert result["quality"] == expected_quality and len(artifacts()) == len(before) + 2
            entry = state / "weight-guard-journal-v1" / result["journal_id"]
            intent_raw = read_bound(entry / "intent.json", 1024 * 1024)
            intent = json.loads(intent_raw)
            assert len(intent_raw) < 65536 and intent["canonical_request_bytes"] > 1024 * 1024
            assert not intent["full_request_retained_in_journal"]
            completion = read_bound(entry / "completion.json", 1024 * 1024)
            again = client.call(TOOL, request)
            inspect_completed(again, request, label, expected_quality["accepted"])
            assert again["completed_request_revalidated"] and again["result"] == result["result"]
            assert read_bound(entry / "completion.json", 1024 * 1024) == completion
            row.update(response=result, quality_matches_frozen_standalone_reader=True,
                       actual_candidate_and_inverse_complete_bytes_verified=True,
                       exact_same_request_revalidated=True, intent_bytes=len(intent_raw))
            save()

        label = "compiled_q_compiled_b"
        passing = requests[label]
        cost_request = request_for(label, cost=10.0)
        cost_result = client.call(TOOL, cost_request)
        inspect_completed(cost_result, cost_request, label, False)
        cases.append({"name": "excessive_declared_cost", "response": cost_result})
        before = artifacts()
        for fault in ("reference_rebound", "physical_edit", "implementation", "unknown_field"):
            bad = json.loads(json.dumps(passing))
            if fault == "reference_rebound":
                raw = packet + b" "
                bad["environment_reference"] = {"packet_json": raw.decode(), "expected_packet_sha256": digest(raw)}
            elif fault == "physical_edit":
                candidate = json.loads(bad["candidate_checkpoint_json"])
                candidate["confusion"][0][0] = 0.75
                bad["candidate_checkpoint_json"] = encoded(candidate).decode()
                bad["expected_candidate_checkpoint_sha256"] = digest(bad["candidate_checkpoint_json"].encode())
            elif fault == "implementation":
                bad["expected_implementation_sha256"] = "0" * 64
            else:
                bad["caller_graph"] = {"verdict": "PASS"}
            refusal = client.call(TOOL, bad, expect_error=True)
            cases.append({"name": fault, "explicit_refusal": refusal})
            assert artifacts() == before
        client.close()
        client = None
        client = Client(binary, config, fixtures, output, 2, transcript)
        repeated = client.call(TOOL, passing)
        inspect_completed(repeated, passing, label, True)
        assert repeated["completed_request_revalidated"]
        cases.append({"name": "fresh_runtime_revalidation", "response": repeated})

        # Retain a real existing-quota inverse failure and reconcile it with the
        # identical request. Empty quota fillers are exclusively test-owned.
        quota_source = fixtures / "quota-baseline.safetensors"
        private_write(quota_source, original)
        quota_request = request_for(label, source_path=quota_source)
        store = state / "weight-artifacts-v1"
        current = list(store.iterdir())
        assert len(current) < 127 and all(p.is_dir() and not p.is_symlink() for p in current)
        fillers = [store / f".pending-reference-qualification-{i}" for i in range(127 - len(current))]
        for p in fillers:
            p.mkdir(mode=0o700)
        try:
            refused = client.call(TOOL, quota_request)
            assert not refused["accepted"] and not refused["restored_original_bytes"]
            assert not refused["current_durable_completion"] and refused["quality"]["accepted"]
            assert "count budget exhausted" in refused["result"]["restoration_error"]
            directory = state / "weight-guard-journal-v1" / refused["journal_id"]
            first_failure = read_bound(directory / "first_failure.json", 65536)
        finally:
            for p in fillers:
                p.rmdir()
        recovered = client.call(TOOL, quota_request)
        inspect_completed(recovered, quota_request, label, False)
        assert recovered["interruption_recovery_verified"] and recovered["explicit_same_request_reconcile"]
        assert read_bound(directory / "first_failure.json", 65536) == first_failure
        cases.append({"name": "inverse_quota_refusal_then_identical_reconcile", "first_refusal": refused,
                      "recovered": recovered, "first_failure_preserved": True, "quota_unchanged": True})
        client.close()
        client = None
        assert source_identity(source) == (implementation, source_files)
        assert digest(read_bound(binary, 256 * 1024 * 1024)) == args.expected_binary_sha256
        for model in models:
            assert digest(read_bound(frozen / "inputs" / (model["label"] + ".json"), 1024 * 1024)) == model["sha256"]
        report.update(status="PASS", source_inputs_and_binary_unchanged=True,
                      actual_model_comparisons=5, baseline_no_op_refused=True,
                      changed_model_states_per_comparison=792, all_candidate_inverses_verified=True)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
    finally:
        if client is not None:
            report["owned_cleanup_after_original_failure"] = cleanup_owned(client)
        report["wall_seconds"] = time.monotonic() - started
        wire = encoded(transcript) + b"\n"
        private_write(output / "wire.private.json", wire)
        report.update(wire_sha256=digest(wire), wire_bytes=len(wire), rpc_count=len(transcript))
        save()
        print(json.dumps({"status": report["status"], "cases": len(cases), "rpc_count": len(transcript),
                          "wall_seconds": report["wall_seconds"], "error": report.get("error")}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
