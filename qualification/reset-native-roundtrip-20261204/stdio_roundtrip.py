"""Registered native edit/proof/inverse qualification on private fixed fixtures.

The harness never invokes a separate patch or restore MCP operation. Deliberate
tampering affects only a fixture already restored by its first native call.
SIGKILL qualification is separately bound to the actual Runtime test binary.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import time

from mcp_transport import Client, digest, encoded
from owned_cleanup import cleanup_owned

GUARD_NAMES = ["Cargo.toml", "Cargo.lock", "rustfmt.toml", "src/mcp/mod.rs",
               "src/mcp/server.rs", "src/mcp/weight_reset.rs",
               "src/mcp/weight_reset/rational.rs", "src/mcp/weight_reset/schema.rs",
               "src/mcp/weight_reset/verifier.rs", "src/mcp/weight_reset/identity.rs",
               "src/mcp/weight_reset/contract.json", "src/mcp/weight_artifact.rs",
               "src/mcp/weight_artifact_reset.rs", "src/mcp/weight_tensor.rs",
               "src/mcp/rea_files.rs", "src/mcp/rea_evidence.rs"]
OWNER_NAMES = GUARD_NAMES + ["src/mcp/weight_reset_roundtrip.rs",
                            "src/mcp/weight_reset_transaction.rs",
                            "src/mcp/weight_reset_transaction_records.rs",
                            "src/mcp/weight_artifact_reset_roundtrip.rs",
                            "src/mcp/weight_guard_journal.rs",
                            "src/mcp/runtime/effect_owner_fence.rs"]
BASELINE_SHA = "19f70a6ed8602783aa620b32aa52a8b284e39cb6580d35c455869c0d9afaa74b"
CERTIFICATE_SHA = "c1ceb52331b086d438691ebc7c02c70070424908a29819ae9b0fa5466c2b4a55"
TOOL = "weight_reset_scalar_roundtrip"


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


def source_identity(source, names, domain):
    h = hashlib.sha256(domain)
    files = {}
    for name in names:
        raw = read_bound(source / name, 1024 * 1024)
        files[name] = {"bytes": len(raw), "sha256": digest(raw)}
        h.update(name.encode() + b"\0" + len(raw).to_bytes(8, "big") + raw)
    return h.hexdigest(), files


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--expected-binary-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    started = time.perf_counter()
    source = args.source.resolve(strict=True)
    binary = args.binary.resolve(strict=True)
    assert digest(read_bound(binary, 128 * 1024 * 1024)) == args.expected_binary_sha256
    guard_sha, _ = source_identity(source, GUARD_NAMES, b"hepta-reset-native-owner-named-source-v1\0")
    owner_sha, frozen = source_identity(source, OWNER_NAMES, b"hepta-reset-roundtrip-owner-named-source-v1\0")
    data = source / "src/mcp/weight_reset/fixtures"
    plan = read_bound(data / "plan.json", 32768).decode()
    certificate = read_bound(data / "certificate.json", 256 * 1024).decode()
    assert digest(certificate.encode()) == CERTIFICATE_SHA
    inputs = [{"path": name, "utf8_contents": read_bound(data / filename, 65536).decode()}
              for name, filename in [("generate.py", "generate.py.txt"), ("THEOREM.md", "theorem.md.txt")]]
    output = args.output.absolute()
    output.mkdir(mode=0o700, exist_ok=False)
    fixtures, state = output / "fixtures", output / "state"
    fixtures.mkdir(mode=0o700)
    state.mkdir(mode=0o700)
    policy = {"state_dir": str(state), "controller_workspace_roots": [str(fixtures)],
              "hosts": {"disabled_fixture": {"ssh_target": "never-connect.invalid", "platform": "linux",
                        "remote_state_dir": str(output / "never-launch"), "allow_execute": False,
                        "allow_pty": False, "allow_write": False, "allow_job_network": False,
                        "allow_detached_fallback": False}}, "weight_workers": {}}
    config = output / "runtime.json"
    config.write_bytes(encoded(policy))
    config.chmod(0o600)
    header = encoded({"reset_r": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}})
    header += b" " * (-len(header) % 8)
    original = struct.pack("<Q", len(header)) + header + bytes.fromhex("0000003f")
    assert len(original) == 76 and digest(original) == BASELINE_SHA
    transcript, cases, client = [], [], None
    report = {"schema": "hepta.reset-native-roundtrip.mcp-qualification.v1", "status": "running",
              "runtime_sha256": args.expected_binary_sha256, "native_roundtrip_implementation_sha256": owner_sha,
              "native_guard_implementation_sha256": guard_sha, "named_source_files": frozen,
              "certificate_sha256": CERTIFICATE_SHA, "baseline_sha256": BASELINE_SHA, "policy": policy,
              "cases": cases, "production_admission": False, "incumbent_adoption": False,
              "live_service_modified": False, "active_pointer_modified": False,
              "separate_client_patch_or_restore": False, "model_forward_or_training": False,
              "sigkill_result_is_separate_test_binary_qualification": True}

    def artifacts():
        return sorted(p.name for p in (state / "weight-artifacts-v1").glob("wa1_*"))

    def actual_file(receipt):
        path = Path(receipt["artifact_path"])
        path.relative_to(state)
        raw = read_bound(path, 76)
        assert len(raw) == 76 and digest(raw) == receipt["sha256"]
        return raw

    def request_for(name, word="3767bd3f"):
        baseline = fixtures / (name + ".safetensors")
        baseline.write_bytes(original)
        baseline.chmod(0o600)
        request = {"patch": {"path": str(baseline), "expected_sha256": BASELINE_SHA,
                   "tensor_name": "reset_r", "edits": [{"index": 0, "expected_hex": "0000003f", "replacement_hex": word}]},
                   "proof": {"profile": "hepta.reset-linear-reward.scalar-envelope.v1",
                   "expected_guard_implementation_sha256": guard_sha, "plan_json": plan,
                   "expected_plan_sha256": digest(plan.encode()), "certificate_json": certificate,
                   "expected_certificate_sha256": CERTIFICATE_SHA, "source_files": inputs},
                   "expected_implementation_sha256": owner_sha}
        return baseline, request

    def require_completed(row, result, baseline, accepted, word):
        assert result["accepted"] is accepted, result
        assert result["current_durable_completion"] is True
        assert result["result"]["restored_original_bytes"] is True
        assert actual_file(result["result"]["restoration"]) == original
        assert actual_file(result["result"]["candidate"])[72:].hex() == word
        assert read_bound(baseline, 76) == original
        assert result["single_retained_reset_worker_and_effect_fence"] is True
        for key in ["active_model_modified", "incumbent_adoption", "production_eligible", "background_recovery"]:
            assert result[key] is False
        row["automatic_inverse_all_76_bytes_verified"] = True
        row["roundtrip_response"] = result
        row["current_artifact_count"] = len(artifacts())

    try:
        client = Client(binary, config, fixtures, output, 1, transcript)
        tools = client.rpc("tools/list", {})["result"]["tools"]
        registered = {t["name"]: t for t in tools}
        assert TOOL in registered and "weight_reset_scalar_certificate" in registered
        assert "weight_open" not in registered and "shell" not in registered
        assert set(registered[TOOL]["inputSchema"]["properties"]) == {"patch", "proof", "expected_implementation_sha256"}
        report.update(tool_count=len(tools), registered_roundtrip_schema=registered[TOOL], server_info=client.server)
        for name, word, error in [("correct", "3767bd3f", None),
                                  ("bad_gap", "3767bd3f", "global gap upper differs"),
                                  ("wrong_word", "00004040", "certificate parameter differs")]:
            baseline, request = request_for(name, word)
            if name == "bad_gap":
                bad = json.loads(certificate)
                bad["global_gap_upper"] = ["0", "1"]
                request["proof"]["certificate_json"] = encoded(bad).decode()
                request["proof"]["expected_certificate_sha256"] = digest(request["proof"]["certificate_json"].encode())
            row = {"name": name, "request_sha256": digest(encoded(request)), "artifact_count_before": len(artifacts())}
            cases.append(row)
            result = client.call(TOOL, request)
            require_completed(row, result, baseline, error is None, word)
            assert len(artifacts()) == row["artifact_count_before"] + 2
            if error:
                assert error in result["result"]["proof_error"]
                assert result["result"]["proof_verified"] is False
            else:
                assert result["result"]["proof"]["owner"]["candidate_f32_le_hex"] == word
                assert result["result"]["proof"]["proof"]["leaf_count"] == 108
            entry = state / "weight-guard-journal-v1" / result["journal_id"]
            completion = read_bound(entry / "completion.json", 1024 * 1024)
            again = client.call(TOOL, request)
            assert again["completed_request_revalidated"] is True
            assert again["result"] == result["result"] and again["current_durable_completion"] is True
            assert read_bound(entry / "completion.json", 1024 * 1024) == completion
            assert len(artifacts()) == row["artifact_count_before"] + 2
            row["repeat_semantics_identical_and_no_new_artifact"] = True

        prepared = []
        for failure in ["candidate_bytes", "candidate_manifest", "missing_inverse", "completion_record"]:
            baseline, request = request_for(failure)
            row = {"name": "completed_" + failure, "request_sha256": digest(encoded(request))}
            cases.append(row)
            first = client.call(TOOL, request)
            require_completed(row, first, baseline, True, "3767bd3f")
            prepared.append((failure, baseline, request, row, first))

        # Exercise an actual inverse-publication failure without production
        # failpoints. Only empty directories owned by this test consume quota;
        # the existing 128-directory publisher limit is never modified.
        baseline, request = request_for("inverse_quota")
        row = {"name": "inverse_quota_refusal_then_identical_reconcile",
               "request_sha256": digest(encoded(request))}
        cases.append(row)
        store = state / "weight-artifacts-v1"
        current = list(store.iterdir())
        assert all(p.is_dir() and not p.is_symlink() for p in current) and len(current) < 127
        fillers = [store / f".pending-reset-qualification-{i}" for i in range(127 - len(current))]
        for path in fillers:
            path.mkdir(mode=0o700)
        before = artifacts()
        try:
            refused = client.call(TOOL, request)
            assert refused["accepted"] is False and refused["current_durable_completion"] is False
            assert refused["result"]["proof_verified"] is True
            assert refused["result"]["restored_original_bytes"] is False
            assert "count budget exhausted" in refused["result"]["restoration_error"]
            assert len(artifacts()) == len(before) + 1
            entry = state / "weight-guard-journal-v1" / refused["journal_id"]
            original_failure = read_bound(entry / "first_failure.json", 65536)
            row["first_native_unverified_inverse_response"] = refused
        finally:
            for path in fillers:
                path.rmdir()
        recovered = client.call(TOOL, request)
        require_completed(row, recovered, baseline, False, "3767bd3f")
        assert recovered["explicit_same_request_reconcile"] is True
        assert recovered["interruption_recovery_verified"] is True
        assert recovered["result"]["outcome"] == "interrupted_rejected_and_restored"
        assert read_bound(entry / "first_failure.json", 65536) == original_failure
        row.update(existing_quota_unmodified=True, test_owned_empty_quota_fillers_removed=len(fillers),
                   first_failure_retained_byte_for_byte=True, no_acceptance_after_interrupted_recovery=True)

        # All new publications precede deliberate corruption. Retained completed
        # requests only authenticate their own existing artifacts; no harness
        # repair or separate restore RPC can mask a rejection.
        for failure, baseline, request, row, first in prepared:
            candidate = Path(first["result"]["candidate"]["artifact_path"])
            inverse = Path(first["result"]["restoration"]["artifact_path"])
            entry = state / "weight-guard-journal-v1" / first["journal_id"]
            if failure == "candidate_bytes":
                raw = read_bound(candidate, 76)
                candidate.write_bytes(raw[:75] + bytes([raw[75] ^ 1]))
                mutated = candidate
            elif failure == "candidate_manifest":
                mutated = candidate.parent / "manifest.json"
                mutated.write_bytes(b"{}")
            elif failure == "missing_inverse":
                inverse.parent.relative_to(state)
                shutil.rmtree(inverse.parent)
                mutated = None
            else:
                mutated = entry / "completion.json"
                mutated.write_bytes(b"{}")
            mutation_sha = digest(read_bound(mutated, 1024 * 1024)) if mutated else None
            before = artifacts()
            refused = client.call(TOOL, request, expect_error=failure == "completion_record")
            if failure != "completion_record":
                assert refused["accepted"] is False and refused["current_durable_completion"] is False
            assert artifacts() == before
            if mutated:
                assert digest(read_bound(mutated, 1024 * 1024)) == mutation_sha
            else:
                assert not inverse.exists()
            assert read_bound(baseline, 76) == original
            row.update(replay_response=refused, corrupted_fixture_not_silently_repaired=True,
                       no_republication=True, current_recovery_verified=False,
                       deliberate_mutation_sha256=mutation_sha)

        baseline, request = request_for("wire_word_forbidden")
        request["proof"]["candidate_f32_le_hex"] = "3767bd3f"
        before = artifacts()
        refused = client.call(TOOL, request, expect_error=True)
        assert "unknown field" in json.dumps(refused) and artifacts() == before
        cases.append({"name": "wire_parameter_word_forbidden", "native_response": refused,
                      "no_artifact_published": True})
        assert all(event.get("request", {}).get("params", {}).get("name") not in
                   {"weight_artifact_patch", "weight_artifact_restore"} for event in transcript)
        for name, pin in frozen.items():
            assert digest(read_bound(source / name, 1024 * 1024)) == pin["sha256"]
        assert digest(read_bound(binary, 128 * 1024 * 1024)) == args.expected_binary_sha256
        client.close()
        report.update(status="PASS", rpc_count=len(transcript), case_count=len(cases),
                      elapsed_seconds=time.perf_counter() - started, source_and_binary_unchanged=True)
    except BaseException as error:
        report.update(status="FAIL", error=f"{type(error).__name__}: {error}")
        raise
    finally:
        if client is not None:
            report["owned_process_cleanup"] = cleanup_owned(client)
        (output / "rpc-transcript.json").write_text(json.dumps(transcript, indent=2) + "\n")
        report["transcript_sha256"] = digest((output / "rpc-transcript.json").read_bytes())
        (output / "RESULT.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({"status": report["status"], "cases": len(cases), "rpc_count": len(transcript),
                      "result_sha256": digest((output / "RESULT.json").read_bytes())}))


if __name__ == "__main__":
    main()
