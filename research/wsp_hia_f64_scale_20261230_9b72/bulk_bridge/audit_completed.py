"""Independent saved-log/file-identity review; no native/model calls."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = Path("/workspace/scratch/9b72e7570ca3")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    raw = (HERE/"RESULT.original.json").read_bytes()
    assert len(raw) == 51710 and digest(raw) == "1ef3cbdecdbc2e22bc5e666d105dd1223e437939e25d25342b68e93f64828165"
    result = json.loads(raw)
    protocol_raw = (HERE/"PROTOCOL.declared.public.json").read_bytes()
    protocol = json.loads(protocol_raw)
    assert digest(protocol_raw) == result["protocol_sha256"] == "7f509f0b7865a8be73d840f0dfdd1def74edde311eddb6f7a7cefaec915f50f7"
    assert result["status"] == "COMPLETED_TWELVE_BULK_NATIVE_ARTIFACTS"
    assert result["execution_completed"] and result["matrix_completed"] and result["all_before_after_identities_pass"]
    assert result["Torch_RNG_unchanged"] and result["model_forward_calls"] == result["gradient_calls"] == result["native_scalar_calls"] == 0
    assert result["counts"] == {"checkpoint_loads":4,"native_dispatched":60,"native_returned":60,"generated_words":3194880,
                               "candidate_files":12,"source_unchanged_calls":60,"canary_pass_calls":60}
    for name,expected in protocol["local_inputs"].items():
        data = (HERE/name).read_bytes()
        assert len(data) == expected["bytes"] and digest(data) == expected["sha256"]
    custody = result["loader_observation"]
    assert all(custody[k] for k in ["actual_mapping_verified","cleanup_completed","descriptor_close_completed","dlclose_completed","sealed_file_readback"])
    assert custody["seals"] == custody["mapping"]["seals"] == 15
    assert custody["mapping"]["file_bytes"] == 22264
    assert set(custody["mapping"]["symbols"]) == {"weight_f64_scale_buffer"}
    symbol = custody["mapping"]["symbols"]["weight_f64_scale_buffer"]
    assert symbol["permissions"] == "r-xp" and 0 <= symbol["file_offset"] < 22264
    assert custody["mapping"]["serialized_evidence_is_authority"] is False
    log = (HERE/"PROGRESS.original.ndjson").read_bytes()
    assert len(log) == result["progress_log"]["bytes"] and digest(log) == result["progress_log"]["sha256"]
    events = [json.loads(line) for line in log.splitlines()]
    assert len(events) == result["public_call_events"] == 120
    assert [e["index"] for e in events] == list(range(120))
    c_raw = (BASE/"speech_stage_c/RESULT.original.json").read_bytes()
    s_raw = (BASE/"native_scale/bridge/RESULT.original.json").read_bytes()
    assert digest(c_raw) == result["referenced_input_identities"]["stage_C_result"]["sha256"]
    assert digest(s_raw) == result["referenced_input_identities"]["scalar_result"]["sha256"]
    original_c, original_scalar = json.loads(c_raw),json.loads(s_raw)
    readback = json.loads((HERE/"OUTPUT_READBACK.private.json").read_bytes())
    indexed = {x["file"]:x for x in readback["files"]}
    intervals = protocol["matrix"]["block_word_intervals"]
    counter,words,files,native_seconds,native_cpu = 0,0,0,0.,0.
    for arm,c_arm,s_arm in zip(result["arms"],original_c["arms"],original_scalar["arms"]):
        assert arm["arm"] == c_arm["arm"] == s_arm["arm"]
        assert arm["original_generation"] == c_arm["original_generation"] == s_arm["original_generation"]
        assert arm["all_original_CURRENT_tensors_unchanged"] and arm["all_methods_complete"]
        for method,cm,sm in zip(arm["methods"],c_arm["methods"][1:],s_arm["methods"]):
            assert method["method"] == cm["method"] == sm["method"]
            assert method["private_weights"] == cm["private_weights"] == sm["private_weights"]
            assert method["k_hex"] == cm["k_hex"] == sm["k_hex"]
            assert method["k_ratio"] == cm["k_ratio"] == sm["k_ratio"]
            assert method["generation"] == cm["generation"] == sm["generation"]
            assert method["all_bytes_equal_C"] and method["all_bytes_equal_scalar_bridge"]
            assert method["native_buffer_calls"] == len(method["calls"]) == 5
            for observation,(start,stop) in zip(method["calls"],intervals):
                dispatch,returned = events[counter*2:counter*2+2]
                counter += 1
                assert dispatch["phase"] == "native_buffer_dispatch" and returned["phase"] == "native_buffer_return"
                assert returned["payload"] == observation
                assert all(observation[k] == v for k,v in dispatch["payload"].items())
                assert observation["call_index"] == counter
                assert [observation["word_start"],observation["word_stop"]] == [start,stop]
                assert observation["byte_length"] == (stop-start)*8 <= 524288
                assert observation["candidate"] == method["private_weights"]["file"]
                assert observation["k_word_hex"] == method["k_word_hex"]
                assert observation["abi_status"] == 0 and observation["core_status"] == 1
                assert all(observation[k] for k in ["source_allocation_unchanged","destination_canaries_unchanged",
                                                   "all_bytes_equal_C","all_bytes_equal_scalar_bridge"])
                words += stop-start
                native_seconds += observation["native_seconds"]
                native_cpu += observation["native_CPU_seconds"]
            row = indexed[method["private_weights"]["file"]]
            assert row["verified"] and row["expected"] == method["private_weights"]
            receipt = row["receipt"]
            info = receipt.get("structuredContent") or json.loads(next(x["text"] for x in receipt["content"] if x["type"] == "text"))
            assert info["size"] == method["private_weights"]["bytes"] == 2129920
            assert info["sha256"] == method["private_weights"]["sha256"]
            files += 1
    assert counter == 60 and words == 3194880 and files == 12
    assert result["private_output_bytes"] == files*2129920 == 25559040
    review = {"schema":"hepta.speech-native-bulk-bridge.saved-evidence-review.v1","status":"PASSED",
        "result_sha256":digest(raw),"progress_sha256":digest(log),"durable_events_verified":120,
        "native_returns_verified":60,"complete_output_file_info_verified":12,"generated_word_count_verified":3194880,
        "whole_file_identities_equal_C_and_scalar_bridge":True,"actual_mapping_and_cleanup_records_pass":True,
        "new_native_calls":0,"new_model_calls":0,"new_gradient_calls":0,
        "native_scalar_calls_field_meaning":"zero additional scalar FFI invocations; bulk internally invokes scalar RNE once for each of 3194880 words",
        "full_payloads_downloaded_locally":False,"block_payload_hashes_recomputed_locally":False,
        "byte_equality_basis":"frozen actual native run compares every block and complete file against both originals; independent remote file_info verifies all twelve full SHA/lengths",
        "native_call_wall_seconds":native_seconds,"native_call_CPU_seconds":native_cpu,
        "cross_host_or_controlled_speedup_claimed":False}
    with (HERE/"COMPLETED_REVIEW.json").open("x") as stream:
        json.dump(review,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps(review,sort_keys=True))


if __name__ == "__main__":
    main()
