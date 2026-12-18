"""One fixed synthetic HIA patch -> Campaign -> HIA gate -> HIA restore.

This qualification uses one original Campaign and one reserved slot. It does
not sample scientific entropy or claim model quality/statistical admission.
"""
from pathlib import Path
import argparse
import copy
import hashlib
import json
import os
import struct
import sys
import time


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write(path, value):
    raw = value if isinstance(value, bytes) else canonical(value)
    path.parent.mkdir(parents=True, exist_ok=True)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw)}


class FixedTape:
    def __init__(self):
        self.position = 0

    def draw(self, bits):
        assert bits == 128 and self.position < 128
        value = self.position
        self.position += 1
        return value


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--owner", type=Path, required=True)
    parser.add_argument("--owner-sha256", required=True)
    parser.add_argument("--kernel-output", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    sys.dont_write_bytecode = True
    began = time.monotonic()
    source = Path(__file__).resolve().parent
    frozen_bytes = (source / "SOURCE_FREEZE.json").read_bytes()
    freeze = json.loads(frozen_bytes)
    for relative, expected in freeze["source_sha256"].items():
        assert sha((source / relative).read_bytes()) == expected, relative
    sys.path.insert(0, str(source))
    from weight_runtime.cohort_campaign import CohortCampaign, HandoffError
    import weight_runtime.cohort_campaign as handoff
    from weight_runtime import cohort_episode_fixture as provider
    owner = args.owner.resolve(strict=True)
    assert sha(owner.read_bytes()) == args.owner_sha256
    kernels = args.kernel_output.resolve(strict=True)
    kernel_pins = {}
    for name, expected in freeze["qualified_kernel_files"].items():
        path = kernels / name
        assert sha(path.read_bytes()) == expected, name
        kernel_pins[name] = {"path": str(path), "sha256": expected}
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    inputs = output / "inputs"
    inputs.mkdir(mode=0o700)
    header = json.dumps(provider.TENSOR_MAP, sort_keys=True, separators=(",", ":")).encode()
    header += b" " * ((-len(header)) % 8)
    baseline = struct.pack("<Q", len(header)) + header + struct.pack("<6f", *([0.0] * 6))
    baseline_ref = write(inputs / "baseline.safetensors", baseline)
    fixture = write(inputs / "episode-fixture.json", provider.FIXTURE)
    config = write(output / "runtime-config.json", {
        "state_dir": str(output / "owner-state"), "controller_workspace_roots": [str(inputs)],
        "hosts": {"fixture": {"ssh_target": "unused-never-contacted",
                             "remote_state_dir": str(output / "unused-host-state"),
                             "allow_execute": False, "allow_write": False}}})
    gate = source / "gate-install"
    profile = {
        "schema": "hepta.weight.cohort-campaign-handoff.v1.profile",
        "provider": "synthetic_two_step_f32_v1", "evaluation_mode": "synthetic_fixed_seed_qualification",
        "owner": {"binary": str(owner), "binary_sha256": args.owner_sha256,
                  "config": config["path"], "config_sha256": config["sha256"],
                  "hia_patch": {"schema": "hepta.weight.hia-f32-owner-installation.v1",
                                "profile": str(kernels / "f32_patch_batch.profile.json"),
                                "profile_sha256": kernel_pins["f32_patch_batch.profile.json"]["sha256"],
                                "artifact": str(kernels / "f32_patch_batch.so"),
                                "artifact_sha256": kernel_pins["f32_patch_batch.so"]["sha256"]}},
        "gate": {"reference": str(gate / "paired_ndu.py"),
                 "reference_sha256": sha((gate / "paired_ndu.py").read_bytes()),
                 "artifact": str(gate / "ndu_gate.so"),
                 "artifact_sha256": sha((gate / "ndu_gate.so").read_bytes()),
                 "qualification": str(gate / "qualification.json"),
                 "qualification_sha256": sha((gate / "qualification.json").read_bytes())},
        "baseline": {"path": baseline_ref["path"], "sha256": baseline_ref["sha256"]},
        "objective": provider.OBJECTIVE,
        "fixture": {"path": fixture["path"], "sha256": fixture["sha256"]},
        "provider_source_sha256": sha(Path(provider.__file__).read_bytes()),
        "tensor_map_sha256": provider.digest(provider.TENSOR_MAP),
        "spec": {"mode": "fresh_simulator_episodes", "objective": provider.OBJECTIVE,
                 "episodes": 128, "utility_min": "-1", "utility_max": "1", "minimum_gain": "0",
                 "quantization_scale": 1, "family_alpha_bits": 4, "max_candidates": 1,
                 "soft_wall_seconds": 60}}
    profile_ref = write(output / "profile.json", profile)
    protocol = write(output / "QUALIFICATION_PROTOCOL_FROZEN.json", {
        "schema": "hepta.hia.f32.typed-campaign-qualification.v1",
        "source_freeze_sha256": sha(frozen_bytes), "owner_sha256": args.owner_sha256,
        "profile_sha256": profile_ref["sha256"], "kernel_files": kernel_pins,
        "fixed_tape": list(range(128)), "paired_episodes": 128,
        "source_checkpoint_sha256": sha(baseline), "objective": provider.OBJECTIVE,
        "candidate_words": {"weight_index_3": "0000803f", "bias_index_1": "000080be"},
        "expected_native_gate_return": 0, "expected_statistical_admission": False,
        "maximum_owner_calls": 8, "maximum_gate_calls": 1, "maximum_campaign_slots": 1,
        "outer_wall_seconds": 180, "no_scientific_entropy": True,
        "case_order": ["unexpected-owner-argv", "unexpected-hia-argv", "wrong-owner-pin",
                       "wrong-profile-pin", "wrong-artifact-pin", "cross-kernel-binding",
                       "in-memory-profile-change", "native-apply-campaign-reject-native-restore"]})
    calls = []
    adapter = CohortCampaign(profile_ref["path"], profile_ref["sha256"], transcript=calls)
    expected_command = [str(owner), config["path"], profile["owner"]["hia_patch"]["profile"],
                        profile["owner"]["hia_patch"]["profile_sha256"],
                        profile["owner"]["hia_patch"]["artifact"]]
    assert adapter._verify_owner() == expected_command
    rejections = []
    cases = [
        ("unexpected-owner-argv", lambda p: p["owner"].update(argv=["unaccepted"]), "OWNER_INSTALLATION_FIELDS"),
        ("unexpected-hia-argv", lambda p: p["owner"]["hia_patch"].update(argv=["unaccepted"]), "HIA_OWNER_INSTALLATION_FIELDS"),
        ("wrong-owner-pin", lambda p: p["owner"].update(binary_sha256="0" * 64), "INSTALLATION_CHANGED"),
        ("wrong-profile-pin", lambda p: p["owner"]["hia_patch"].update(profile_sha256="0" * 64), "INSTALLATION_CHANGED"),
        ("wrong-artifact-pin", lambda p: p["owner"]["hia_patch"].update(artifact_sha256="0" * 64), "INSTALLATION_CHANGED"),
        ("cross-kernel-binding", lambda p: p["owner"]["hia_patch"].update(
            artifact=str(kernels / "f32_patch_batch_alternate.so"),
            artifact_sha256=kernel_pins["f32_patch_batch_alternate.so"]["sha256"]), "HIA_OWNER_ARTIFACT_BINDING")]
    for label, change, expected in cases:
        malformed = copy.deepcopy(profile)
        change(malformed)
        ref = write(output / "refusals" / (label + ".profile.json"), malformed)
        try:
            CohortCampaign(ref["path"], ref["sha256"], transcript=calls)
        except HandoffError as error:
            assert str(error) == expected, (label, str(error))
            rejections.append({"case": label, "error": str(error), "profile_sha256": ref["sha256"]})
        else:
            raise AssertionError("invalid installation was accepted: " + label)
    adapter.profile["owner"]["hia_patch"]["artifact_sha256"] = "0" * 64
    try:
        adapter._verify_owner()
    except HandoffError as error:
        assert str(error) == "PROFILE_IN_MEMORY_CHANGED"
        rejections.append({"case": "in-memory-profile-change", "error": str(error)})
    else:
        raise AssertionError("in-memory installation mutation was accepted")
    adapter.profile = copy.deepcopy(profile)
    assert not calls and provider.COUNTERS == {"episodes": 0, "forwards": 0, "checkpoint_parses": 0}
    write(output / "INSTALLATION_REFUSALS.json", rejections)
    native_calls = []
    def observe(result, function, arguments):
        native_calls.append({"arguments": list(arguments), "result": int(result)})
        assert len(native_calls) <= 1
        return result
    adapter.native_gate.function.errcheck = observe
    campaign_root = output / "campaign"
    adapter.create(campaign_root)
    identity = {"code_sha256": profile["provider_source_sha256"],
                "tensor_map_sha256": profile["tensor_map_sha256"],
                "data_manifest_sha256": profile["fixture"]["sha256"],
                "objective_sha256": sha(canonical(profile["objective"])),
                "dependency_manifest_sha256": profile_ref["sha256"]}
    def member(name, index, value):
        return {"tensor_name": name,
                "edits": [{"index": index, "expected_hex": "00000000",
                           "replacement_hex": struct.pack("<f", value).hex()}],
                "maximum_update_l2_norm": 2.0}
    request = {"op": "patch", "params": {
        "request_id": sha(b"fixed-hia-campaign-bad-candidate-v1"),
        "path": baseline_ref["path"], "expected_sha256": sha(baseline), "identity": identity,
        "members": [member("weight", 3, 1.0), member("bias", 1, -0.25)],
        "maximum_update_l2_norm": 3.0, "training": {"policy": "inference_only"}}}
    write(output / "PATCH_REQUEST.json", request)
    tape = FixedTape()
    module = adapter.gate_module
    original_randbits = module.secrets.randbits
    try:
        patch = adapter.owner_call(request)
        write(output / "PATCH_RECEIPT.json", patch)
        assert patch["hia_patch"]["ffi_return_word"] == 0
        assert patch["hia_patch"]["identity"]["kernel_sha256"] == kernel_pins["f32_patch_batch.so"]["sha256"]
        expected = bytearray(baseline)
        start = 8 + len(header)
        expected[start + 12:start + 16] = struct.pack("<f", 1.0)
        expected[start + 20:start + 24] = struct.pack("<f", -0.25)
        assert Path(patch["artifact_path"]).read_bytes() == bytes(expected)
        module.secrets.randbits = tape.draw
        result = adapter.run(campaign_root, "frozen-negative", patch["artifact_id"])
    finally:
        module.secrets.randbits = original_randbits
        write(output / "OWNER_CALLS.json", calls)
        write(output / "NATIVE_GATE_CALLS.json", native_calls)
    assert result["native_gate_passed"] is False and result["statistical_admission_passed"] is False
    assert result["conditional_statistical_gate_passed"] is False and result["production_eligible"] is False
    assert result["new_alpha_ledger_created"] is False
    assert result["restoration"]["full_readback_verified"] is True
    assert result["restoration"]["sha256"] == sha(baseline)
    assert len(native_calls) == 1 and native_calls[0]["result"] == 0
    assert len(calls) <= 8 and tape.position == 128
    assert provider.COUNTERS == {"episodes": 256, "forwards": 320, "checkpoint_parses": 257}
    assert [p.name for p in (campaign_root / "slots").iterdir() if p.is_dir()] == ["0001"]
    restores = [json.loads(row["stdout"])["result"] for row in calls if row["request"]["op"] == "restore"]
    assert len(restores) == 1 and restores[0]["hia_patch"]["ffi_return_word"] == 0
    assert restores[0]["hia_patch"]["identity"] == patch["hia_patch"]["identity"]
    assert Path(restores[0]["artifact_path"]).read_bytes() == baseline
    assert Path(baseline_ref["path"]).read_bytes() == baseline
    assert sha(owner.read_bytes()) == args.owner_sha256
    write(output / "CAMPAIGN_HANDOFF_RESULT.json", result)
    summary = {
        "schema": "hepta.hia.f32.typed-campaign-qualification-result.v1", "passed": True,
        "protocol_sha256": protocol["sha256"], "source_freeze_sha256": sha(frozen_bytes),
        "owner_sha256": args.owner_sha256, "kernel_sha256": kernel_pins["f32_patch_batch.so"]["sha256"],
        "installation_refusals": len(rejections), "owner_calls": len(calls), "native_gate_calls": len(native_calls),
        "native_gate_results": [row["result"] for row in native_calls], "alpha_slots": 1,
        "fixed_tape_draws": tape.position, "provider_counters": dict(provider.COUNTERS),
        "native_apply_output_verified": True, "native_restore_output_verified": True,
        "original_single_campaign_used": True, "statistical_admission_passed": False,
        "scientific_entropy_draws": 0, "real_model_or_market_evaluations": 0,
        "production_changed": False, "full_dev_gates_run": False, "wall_seconds": time.monotonic() - began,
        "scope": "One predeclared synthetic negative candidate; exact HIA byte edits and original Campaign rejection/restore. No crash/timeout rollback or model-quality claim."}
    write(output / "QUALIFICATION_RESULT.json", summary)
    print(json.dumps(summary, sort_keys=True))


if __name__ == "__main__":
    main()
