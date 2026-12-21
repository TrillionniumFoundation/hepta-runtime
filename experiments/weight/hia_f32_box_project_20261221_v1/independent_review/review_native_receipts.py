"""Read-only post-run verification of retained native bytes; never calls native."""
from pathlib import Path
import json
import struct
import time
from review_frozen_inputs import BASE, HERE, PROTOCOL_SHA, parse, sha, verified


def main():
    started = time.perf_counter()
    p_raw = (BASE / "PROTOCOL_FROZEN.json").read_bytes()
    assert sha(p_raw) == PROTOCOL_SHA
    p = parse(p_raw)
    run = Path(p["execution_root"])
    launch_raw = (run / "LAUNCH_RESULT.json").read_bytes()
    launch = parse(launch_raw)
    worker_raw = verified(run, launch["worker_result"])
    worker = parse(worker_raw)
    assert sha(worker_raw) == "67738893adafdc2aca7ea66ab83a06b89c462267b76c51972389cc462b837d7e"
    assert launch["passed"] and worker["passed"]
    assert launch["child_returncode"] == launch["raw_wait_status"] == 0 and launch["unique_fork_started"] == 1
    assert launch["protocol_sha256"] == PROTOCOL_SHA and launch["execution_key"] == p["execution_key"]
    assert launch["failure"] is None and launch["stop_reason"] is None and worker["failure"] is None
    assert launch["immutable_inputs_verified_after_terminal"] and launch["actual_observed_CPU_within_30s"]
    assert launch["wait4_usage"]["CPU_seconds"] <= 30 and launch["child_group_wall_seconds"] <= 45
    assert launch["worker_reported_self_plus_reaped_children_CPU_seconds"] <= 30
    for obj in (launch, worker):
        assert obj["NDU_quality_admission"] is False and obj["production_admission"] is False
        assert obj["automatic_retry"] is False
    expected_counts = {"assembly_calls": 1, "emission_calls": 1, "compile_wrapper_calls": 1,
        "target_ELF_load_intents": 1, "target_ELF_loads_returned": 1,
        "target_call_intents": 39, "target_calls_returned": 39,
        "valid_target_calls": 3, "invalid_target_calls": 36,
        "fegetenv_call_intents": 117, "fegetenv_calls_returned": 117,
        "fesetenv_call_intents": 39, "fesetenv_calls_returned": 39,
        "native_cases_passed": 39, "native_coordinate_outputs": 1183,
        "source_defined_machine_emissions": 2, "shared_links": 1, "linker_identity_queries": 1}
    for key, value in expected_counts.items():
        assert worker[key] == value, key
    for key in ("model_calls", "training_steps", "Actor_calls", "DP_calls", "NDU_calls",
                "checkpoint_candidates", "weight_edits", "candidate_search_calls",
                "reference_projection_evaluations", "fixture_constructor_calls"):
        assert worker[key] == 0, key
    assert worker["same_previously_rejected_candidate"] and worker["existing_candidate_quality_admitted"] is False
    pinned_after = 0
    for key, base in (("driver_files", BASE), ("source_files", BASE / "source"),
                      ("compiler_files", Path(p["compiler_root"])), ("input_files", Path(p["input_root"]))):
        for item in p[key]:
            verified(base, item)
            pinned_after += 1
    request = parse((BASE / "REQUEST_FROZEN.json").read_bytes())
    approval = verified(BASE, request["independent_review"])
    assert approval == (HERE / "INDEPENDENT_REVIEW.json").read_bytes()
    assert sha(approval) == "52387afb3cd56c9e1e3662b68182cde1cfa0a2569088b38e9711a7e8e951e26b"
    assert request["protocol_sha256"] == PROTOCOL_SHA and request["execution_key"] == p["execution_key"]
    inputs_review = parse((HERE / "FROZEN_INPUT_REVIEW.json").read_bytes())
    calls = parse((run / "worker/CALL_RESULTS.json").read_bytes())
    assert len(calls) == len(inputs_review["cases"]) == 39
    details, step_total, full_fenv_equal = [], 0, 0
    for i, (actual, expected) in enumerate(zip(calls, inputs_review["cases"])):
        assert actual["ordinal"] == expected["ordinal"] == i
        assert actual["name"] == expected["name"]
        assert actual["return_word"] == actual["expected_return"] == expected["expected_core_return"]
        for key in ("passed", "complete_expected_output_equal", "input_and_binding_unchanged",
                    "all_canaries_unchanged", "controls_unchanged", "search_steps_bounded"):
            assert actual[key] is True, (i, key)
        raw = verified(run / "worker", actual["output"])
        if actual["expected_return"]:
            assert actual["complete_output_unchanged"] and raw == b"\xa5" * len(raw)
            assert sha(raw) == expected["frozen_output_sha256"]
        else:
            frozen = (HERE / expected["independent_expected_path"]).read_bytes()
            assert sha(frozen) == expected["complete_independent_expected_sha256"]
            assert raw == frozen, (i, "all bytes including exact search count")
            steps = struct.unpack_from("<Q", raw, 29*8)[0]
            assert steps == expected["expected_search_steps"] == actual["search_steps"]
            step_total += steps
        snapshots = [bytes.fromhex(actual[k]) for k in ("fenv_before_hex", "fenv_after_hex", "fenv_restored_hex")]
        assert all(len(x) == 32 for x in snapshots)
        controls = [{"mxcsr": struct.unpack_from("<I", x, 28)[0],
                     "x87_control_word": struct.unpack_from("<H", x, 0)[0]} for x in snapshots]
        assert controls == actual["control_states"] and controls[0] == controls[1] == controls[2]
        full_fenv_equal += snapshots[0] == snapshots[1] == snapshots[2]
        details.append({"ordinal": i, "name": actual["name"], "core_return": actual["return_word"],
                        "bytes": len(raw), "sha256": sha(raw), "search_steps": actual["search_steps"]})
    assert step_total == worker["native_search_steps"] == 112489
    assert worker["existing49_stored_words_sha256"] == p["existing49_stored_words_sha256"]
    commands = parse((run / "worker/COMMAND_LOG.json").read_bytes())
    assert len(commands) == 2 and commands[0]["argv"][-1] == "--version" and "-shared" in commands[1]["argv"]
    for command in commands:
        assert command["returncode"] == 0 and command["status"] == "completed"
        assert command["stdout_complete"] and command["stderr_complete"]
        assert len(bytes.fromhex(command["stdout_hex"])) == command["stdout_total_bytes"]
        assert len(bytes.fromhex(command["stderr_hex"])) == command["stderr_total_bytes"] == 0
    emission = parse((run / "worker/EMISSION_RECEIPT.json").read_bytes())
    build = parse((run / "worker/BUILD_RECEIPT.json").read_bytes())
    assert emission["source_sha256"] == p["generated_source"]["sha256"]
    assert emission["exports"] == [p["native_export"]]
    assert emission["implementation_sha256"] == build["implementation_sha256"] == p["compiler_implementation_sha256"]
    assert set(build["binary_inventory"]["unresolved_imports"]) <= {"abort", "memset"}
    kernel = (run / "worker/f32_box_project.so").read_bytes()
    assert len(kernel) == worker["kernel_bytes"] and sha(kernel) == worker["kernel_sha256"]
    assert parse((run / "worker.stdout").read_bytes()) == worker and (run / "worker.stderr").read_bytes() == b""
    result = {"review_status": "PASS_OBSERVED_NATIVE_FUNCTIONAL_EXECUTION", "protocol_sha256": PROTOCOL_SHA,
              "reviewer": "/root/pocket4_checkpoint", "review_script_sha256": sha(Path(__file__).read_bytes()),
              "launch_result_sha256": sha(launch_raw), "worker_result_sha256": sha(worker_raw),
              "kernel_sha256": sha(kernel), "kernel_bytes": len(kernel), "pinned_files_unchanged_after": pinned_after,
              "complete_raw_native_outputs_independently_equal": 39, "valid_coordinate_outputs": 1183,
              "rejection_outputs_all_sentinel": 36, "exact_search_step_total": step_total,
              "full_fenv_snapshot_equal_observed_cases": full_fenv_equal, "fenv_control_cases_verified": 39,
              "canary_scope": "All39 driver measurements checked; raw retained output excludes canary margins.",
              "wait4_CPU_seconds": launch["wait4_usage"]["CPU_seconds"],
              "group_wall_seconds": launch["child_group_wall_seconds"],
              "scope": "Box projection function only; external full196 independent-R geometry retained; same B49 candidate stays quality-rejected.",
              "new_native_calls_by_reviewer": 0, "new_model_calls": 0, "new_training_calls": 0,
              "new_checkpoint_artifacts": 0, "cases": details, "wall_seconds": time.perf_counter()-started}
    (HERE / "INDEPENDENT_EXECUTION_REVIEW.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "cases"}))


if __name__ == "__main__":
    main()
