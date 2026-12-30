"""Read-only audit of the completed bridge result, block log and host file receipts."""
import hashlib
import json
from pathlib import Path
import re


HERE = Path(__file__).resolve().parent
BASE = HERE.parent.parent
RESULT_SHA = "830efc7bb9fba93ba14fdbf382e9cc29639c4e0167ea1388bdcd194aac48abb3"


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def main():
    raw = (HERE / "RESULT.original.json").read_bytes()
    assert pin(raw) == {"bytes": 14222, "sha256": RESULT_SHA}
    result = json.loads(raw)
    protocol_raw = (HERE / "PROTOCOL.declared.public.json").read_bytes()
    protocol = json.loads(protocol_raw)
    stage_c_raw = (BASE / "speech_stage_c/RESULT.original.json").read_bytes()
    stage_c = json.loads(stage_c_raw)
    assert result["status"] == "COMPLETED_ALL_NATIVE_ARTIFACTS"
    assert all(result[key] is True for key in ("execution_completed", "matrix_completed", "all_before_after_identities_pass"))
    assert result["protocol_sha256"] == pin(protocol_raw)["sha256"]
    assert result["stage_C_result"] == pin(stage_c_raw)
    for name, expected in protocol["local_inputs"].items():
        assert pin((HERE / name).read_bytes()) == expected
    assert result["counts"] == {"checkpoint_loads": 4, "admission_dispatched": 12, "admission_returned": 12,
                               "scale_dispatched": 3194880, "scale_returned": 3194880, "candidates": 12}
    assert all(result[key] == 0 for key in ("model_forward_calls", "gradient_calls", "original_checkpoint_files_written",
                                           "scientific_quality_evaluations"))
    assert result["production_eligible"] is False and result["all_input_machine_proof"] is False
    readbacks = json.loads((HERE / "CANDIDATE_READBACK.private.json").read_bytes())
    candidate_list = []
    assert [a["arm"] for a in result["arms"]] == [a["arm"] for a in stage_c["arms"]]
    for arm, c_arm in zip(result["arms"], stage_c["arms"]):
        assert arm["original_generation"] == c_arm["original_generation"]
        assert arm["all_original_CURRENT_tensors_unchanged"] and arm["all_methods_complete"]
        for method, c_method in zip(arm["methods"], c_arm["methods"][1:]):
            assert method["method"] == c_method["method"]
            assert method["k_hex"] == c_method["k_hex"] and method["k_ratio"] == c_method["k_ratio"]
            assert method["generation"] == c_method["generation"]
            assert method["private_weights"] == method["source_C_private_weights"] == c_method["private_weights"]
            assert method["all_bytes_equal_C"] and method["native_scale_calls"] == 266240
            assert method["tensor_layout"] == c_method["weight_layout"]
            candidate_list.append(method["private_weights"])
    assert len(candidate_list) == len(readbacks) == 12
    for candidate, receipt in zip(candidate_list, readbacks):
        assert candidate["file"] == receipt["file"]
        assert candidate["sha256"] == receipt["sha256"] and candidate["bytes"] == receipt["size"] == 2129920
        assert receipt["mode"] == 0o600 and receipt["metadata"]["link_count"] == 1
    log_raw = (HERE / "PROGRESS.original.ndjson").read_bytes()
    assert pin(log_raw) == result["progress_log"]
    log = [json.loads(line) for line in log_raw.splitlines()]
    assert len(log) == result["public_block_events"] == 1560
    index, calls = 0, 0
    for candidate in candidate_list:
        for start in range(0, 266240, 4096):
            dispatch, returned = log[index:index + 2]
            assert dispatch["index"] == index and returned["index"] == index + 1
            assert dispatch["phase"] == "native_block_dispatch" and returned["phase"] == "native_block_return"
            common = {"file": candidate["file"], "start": start, "stop": start + 4096}
            assert dispatch["payload"] == {**common, "scale_calls_before": calls}
            calls += 4096
            payload = returned["payload"]
            assert {key: payload[key] for key in common} == common and payload["scale_calls_after"] == calls
            assert re.fullmatch(r"[0-9a-f]{64}", payload["block_sha256"])
            index += 2
    assert calls == 3194880 and index == len(log)
    assert result["private_output_bytes"] == sum(row["bytes"] for row in candidate_list) == 25559040
    terminal = result["cgroup_terminal"]
    assert terminal["memory.max"] == "2147483648" and terminal["cpu.max"] == "100000 100000"
    assert terminal["affinity"] == [0] and terminal["nice"] == 15
    events = dict(line.split() for line in terminal["memory.events"].splitlines())
    assert events["oom"] == events["oom_kill"] == "0"
    review = {
        "schema": "hepta.speech-native-scale-bridge.completed-review.v1", "status": "PASSED",
        "result": pin(raw), "protocol": pin(protocol_raw), "source_C_result": pin(stage_c_raw),
        "block_log": pin(log_raw), "block_events_checked": len(log), "contiguous_scale_calls_covered": calls,
        "independent_host_candidate_identity_checks": 12, "candidate_files_equal_C_by_bound_identity": True,
        "native_word_generation_source_review": "independent root review recorded before frozen dispatch",
        "per_call_native_receipts_claimed": False, "block_payload_hashes_recomputed_locally": False,
        "no_new_ABI_or_model_calls": True, "new_checkpoint_loads": 0,
        "wall_seconds": result["wall_seconds"], "CPU_seconds": result["CPU_seconds"],
        "memory_peak_bytes": int(terminal["memory.peak"]), "quality_claim": "none; Stage D separately evaluates generated weights",
    }
    encoded = (json.dumps(review, indent=2, sort_keys=True) + "\n").encode()
    with (HERE / "COMPLETED_READBACK_REVIEW.json").open("xb") as stream:
        stream.write(encoded)
    print(json.dumps(review, sort_keys=True))


if __name__ == "__main__":
    main()
