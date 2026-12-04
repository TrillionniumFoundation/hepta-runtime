"""Actual registered Rust Reset certificate and immutable artifact qualification.

No producer search, model inference, live service or incumbent adoption occurs.
Only this fresh private fixture is intentionally corrupted for negative controls.
"""

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import time

from mcp_transport import Client, digest, encoded
from owned_cleanup import cleanup_owned


NAMES = ["Cargo.toml", "Cargo.lock", "rustfmt.toml", "src/mcp/mod.rs",
         "src/mcp/server.rs", "src/mcp/weight_reset.rs",
         "src/mcp/weight_reset/rational.rs", "src/mcp/weight_reset/schema.rs",
         "src/mcp/weight_reset/verifier.rs", "src/mcp/weight_reset/identity.rs",
         "src/mcp/weight_reset/contract.json", "src/mcp/weight_artifact.rs",
         "src/mcp/weight_artifact_reset.rs", "src/mcp/weight_tensor.rs",
         "src/mcp/rea_files.rs", "src/mcp/rea_evidence.rs"]
BASELINE_SHA = "19f70a6ed8602783aa620b32aa52a8b284e39cb6580d35c455869c0d9afaa74b"
CERTIFICATE_SHA = "c1ceb52331b086d438691ebc7c02c70070424908a29819ae9b0fa5466c2b4a55"
OLD_CHECKER = "d6f25b3298f3871aaaa3bd2d83148d06e8a685a11f2e2ba574fda95fa9a52589"
TOOL = "weight_reset_scalar_certificate"


def read_bound(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1
        assert before.st_uid == os.getuid() and before.st_size <= maximum
        raw = bytearray()
        while len(raw) <= maximum:
            chunk = os.read(fd, min(65536, maximum + 1 - len(raw)))
            if not chunk:
                break
            raw.extend(chunk)
        after = os.fstat(fd)
        stamp = lambda x: (x.st_dev, x.st_ino, x.st_size, x.st_mode, x.st_uid,
                           x.st_gid, x.st_nlink, x.st_mtime_ns, x.st_ctime_ns)
        assert stamp(before) == stamp(after) and len(raw) == before.st_size
        return bytes(raw)
    finally:
        os.close(fd)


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
    implementation = hashlib.sha256(b"hepta-reset-native-owner-named-source-v1\0")
    frozen = {}
    for name in NAMES:
        raw = read_bound(source / name, 1024 * 1024)
        frozen[name] = {"bytes": len(raw), "sha256": digest(raw)}
        implementation.update(name.encode() + b"\0" + len(raw).to_bytes(8, "big") + raw)
    implementation_sha = implementation.hexdigest()
    data = source / "src/mcp/weight_reset/fixtures"
    plan = read_bound(data / "plan.json", 32768).decode()
    certificate = read_bound(data / "certificate.json", 4 * 1024 * 1024).decode()
    assert digest(certificate.encode()) == CERTIFICATE_SHA
    inputs = [{"path": name, "utf8_contents": read_bound(data / filename, 65536).decode()}
              for name, filename in [("generate.py", "generate.py.txt"),
                                     ("THEOREM.md", "theorem.md.txt")]]
    output = args.output.absolute()
    output.mkdir(mode=0o700, exist_ok=False)
    fixtures, state = output / "fixtures", output / "state"
    fixtures.mkdir(mode=0o700); state.mkdir(mode=0o700)
    policy = {"state_dir": str(state), "controller_workspace_roots": [str(fixtures)],
              "hosts": {"disabled_fixture": {"ssh_target": "never-connect.invalid",
                        "platform": "linux", "remote_state_dir": str(output / "never-launch"),
                        "allow_execute": False, "allow_pty": False, "allow_write": False,
                        "allow_job_network": False, "allow_detached_fallback": False}},
              "weight_workers": {}}
    config = output / "runtime.json"
    config.write_bytes(encoded(policy)); config.chmod(0o600)
    header = encoded({"reset_r": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}})
    header += b" " * (-len(header) % 8)
    prefix = struct.pack("<Q", len(header)) + header
    original = prefix + bytes.fromhex("0000003f")
    assert len(original) == 76 and digest(original) == BASELINE_SHA
    baseline = fixtures / "baseline.safetensors"
    baseline.write_bytes(original); baseline.chmod(0o600)
    transcript, client, cases = [], None, []
    report = {"schema": "hepta.reset-native-registered-mcp.qualification.v1", "status": "running",
              "runtime_sha256": args.expected_binary_sha256,
              "native_implementation_sha256": implementation_sha, "native_source_files": frozen,
              "original_standalone_v2_source_sha256": OLD_CHECKER,
              "certificate_sha256": CERTIFICATE_SHA, "baseline_safetensors_sha256": BASELINE_SHA,
              "policy": policy, "cases": cases, "production_admission": False,
              "effect_authority": False, "incumbent_adoption": False,
              "model_forward_or_training": False, "live_service_modified": False,
              "whole_process_crash_compensation_qualified": False}

    def owner_file(receipt):
        path = Path(receipt["artifact_path"])
        path.relative_to(state)
        raw = read_bound(path, 76)
        assert digest(raw) == receipt["sha256"] and raw[:72] == prefix
        return raw

    try:
        client = Client(binary, config, fixtures, output, 1, transcript)
        tools = client.rpc("tools/list", {})["result"]["tools"]
        registered = {t["name"]: t for t in tools}
        assert TOOL in registered and "weight_artifact_patch" in registered and "weight_artifact_restore" in registered
        assert "weight_open" not in registered and "shell" not in registered
        schema = registered[TOOL]["inputSchema"]
        assert not {"candidate_f32_le_hex", "baseline_f32_le_hex", "path"} & set(schema["properties"])
        report.update(tool_count=len(tools), registered_guard_schema=registered[TOOL], server_info=client.server)
        scenarios = [
            ("correct_owner_parameter_and_proof", "3767bd3f", None),
            ("rebound_certificate_bad_gap", "3767bd3f", "global gap upper differs"),
            ("wrong_actual_owner_word", "00004040", "certificate parameter differs"),
            ("corrupt_owner_manifest", "3767bd3f", "manifest identity is inconsistent"),
            ("corrupt_owner_candidate_bytes", "3767bd3f", "candidate bytes differ"),
            ("wire_parameter_word_forbidden", "3767bd3f", "unknown field"),
            ("old_standalone_identity_forbidden", "3767bd3f", "implementation identity differs"),
        ]
        for name, word, expected_error in scenarios:
            row = {"name": name, "word": word}
            artifact = None
            corruption = None
            primary_failure = None
            try:
                artifact = client.call("weight_artifact_patch", {
                    "path": str(baseline), "expected_sha256": BASELINE_SHA, "tensor_name": "reset_r",
                    "edits": [{"index": 0, "expected_hex": "0000003f", "replacement_hex": word}]})
                row["artifact"] = artifact
                assert owner_file(artifact)[72:].hex() == word
                request = {"profile": "hepta.reset-linear-reward.scalar-envelope.v1",
                           "artifact_id": artifact["artifact_id"],
                           "expected_candidate_sha256": artifact["sha256"],
                           "expected_baseline_sha256": BASELINE_SHA,
                           "expected_implementation_sha256": implementation_sha,
                           "plan_json": plan, "expected_plan_sha256": digest(plan.encode()),
                           "certificate_json": certificate, "expected_certificate_sha256": CERTIFICATE_SHA,
                           "source_files": inputs}
                if name == "rebound_certificate_bad_gap":
                    changed = json.loads(certificate); changed["global_gap_upper"] = ["0", "1"]
                    request["certificate_json"] = encoded(changed).decode()
                    request["expected_certificate_sha256"] = digest(request["certificate_json"].encode())
                if name.startswith("corrupt_owner_"):
                    path = Path(artifact["manifest_path"] if name.endswith("manifest") else artifact["artifact_path"])
                    path.relative_to(state)
                    saved = read_bound(path, 512 * 1024)
                    if name.endswith("manifest"):
                        value = json.loads(saved); value["source_sha256"] = "0" * 64
                        corrupt = encoded(value)
                    else:
                        corrupt = saved[:72] + bytes([saved[72] ^ 1]) + saved[73:]
                    corruption = (path, saved, corrupt)
                    path.write_bytes(corrupt)
                    row["deliberately_corrupted_owned_fixture_sha256"] = digest(corrupt)
                if name == "wire_parameter_word_forbidden":
                    request["candidate_f32_le_hex"] = "3767bd3f"
                if name == "old_standalone_identity_forbidden":
                    request["expected_implementation_sha256"] = OLD_CHECKER
                row["native_request_sha256"] = digest(encoded(request))
                verdict = client.call(TOOL, request, expect_error=expected_error is not None)
                row["native_response"] = verdict
                if expected_error:
                    assert expected_error in json.dumps(verdict), verdict
                    row["verdict"] = "rejected"
                else:
                    assert verdict["native_implementation"]["checker_source_sha256"] == implementation_sha
                    assert verdict["owner"]["candidate_f32_le_hex"] == word
                    assert verdict["owner"]["baseline_f32_le_hex"] == "0000003f"
                    assert verdict["proof"]["leaf_count"] == 108
                    assert verdict["proof"]["complete_original_domain_coverage"]
                    for key in ["effect_authority", "production_admission", "incumbent_adoption", "artifact_written"]:
                        assert verdict[key] is False
                    row["verdict"] = "fixed_fixture_verified_only"
                if corruption:
                    assert read_bound(corruption[0], 512 * 1024) == corruption[2]
                    row["guard_left_corrupted_fixture_unchanged"] = True
            except BaseException as error:
                primary_failure = error
                row["primary_failure"] = f"{type(error).__name__}: {error}"
                raise
            finally:
                try:
                    if corruption:
                        path, saved, corrupt = corruption
                        path.write_bytes(saved)
                        assert read_bound(path, 512 * 1024) == saved
                        row["test_harness_repaired_only_its_deliberate_corruption"] = True
                    if artifact:
                        restored = client.call("weight_artifact_restore", {"artifact_id": artifact["artifact_id"]})
                        assert restored["sha256"] == BASELINE_SHA and owner_file(restored) == original
                        row["restoration"] = restored
                        row["all_original_bytes_restored"] = True
                except BaseException as error:
                    row["restoration_failure"] = f"{type(error).__name__}: {error}"
                    if primary_failure is None:
                        raise
                finally:
                    cases.append(row)
            assert read_bound(baseline, 76) == original
        for name, pin in frozen.items():
            assert digest(read_bound(source / name, 1024 * 1024)) == pin["sha256"]
        assert digest(read_bound(binary, 128 * 1024 * 1024)) == args.expected_binary_sha256
        client.close()
        report.update(status="PASS", case_count=len(cases), rpc_count=len(transcript),
                      elapsed_seconds=time.perf_counter()-started, compiled_sources_and_binary_unchanged=True)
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
