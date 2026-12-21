"""One exact head-domain bound. No features, labels, forward, fit or test input."""
import time
STARTED = time.monotonic()
import hashlib
import json
from pathlib import Path
import resource
import signal
import sys
import traceback
sys.dont_write_bytecode = True


def main():
    if len(sys.argv) != 3:
        raise ValueError("protocol path and SHA required")
    with Path(sys.argv[1]).open("rb") as f:
        protocol_raw = f.read(2097153)
    if len(protocol_raw) > 2097152 or hashlib.sha256(protocol_raw).hexdigest() != sys.argv[2]:
        raise ValueError("protocol SHA before imports")
    p = json.loads(protocol_raw)
    source_dir = Path(__file__).resolve().parent
    for name in ("bounded_support.py", "head_box_core.py", "head_input_contract.py"):
        pin = next(x for x in p["source_pins"] if Path(x["path"]).name == name)
        with (source_dir / name).open("rb") as f:
            raw = f.read(131073)
        if len(raw) > 131072 or str(source_dir / name) != pin["path"] or len(raw) != pin["bytes"] or hashlib.sha256(raw).hexdigest() != pin["sha256"]:
            raise ValueError("local module identity before import")
    sys.path.insert(0, str(source_dir))
    import bounded_support as support
    import head_box_core
    import head_input_contract
    support.validate_protocol(p)
    support.lower(resource.RLIMIT_CPU, 9, 10)
    support.lower(resource.RLIMIT_AS, 268435456, 268435456)
    support.lower(resource.RLIMIT_FSIZE, 2097152, 2097152)
    support.lower(resource.RLIMIT_CORE, 0, 0)
    def stop(signum, frame):
        raise TimeoutError("worker resource signal %d" % signum)
    signal.signal(signal.SIGXCPU, stop)
    out = Path(p["output_root"])
    support.need(out.is_dir() and out.resolve() == out, "owner-created output root")
    counters = {"full_model_forwards": 0, "head_forwards": 0, "law_or_value_DP": 0,
                "optimizers": 0, "gradient_steps": 0, "random_draws": 0, "test_file_reads": 0,
                "raw_feature_logit_label_file_reads": 0, "candidate_files_written": 0,
                "checkpoint_header_validation_attempts": 0, "head_parameter_words_decode_attempts": 0,
                "checkpoint_heads_decoded": 0, "body_parameter_words_decoded": 0,
                "ordered_pair_bound_attempts": 0, "ordered_pair_bounds_completed": 0,
                "absolute_weight_difference_terms": 0, "class_domain_certificates_evaluated": 0,
                "head_combinations_completed": 0, "bound_analysis_attempts": 0,
                "bound_analysis_completed": 0}
    terminal = {"schema": "hcsn.head_box.worker.v1", "event_key": support.EVENT,
                "status": "RUNNING", "counters": counters, "automatic_retry": False}
    outcome = 1
    try:
        support.check_sources(p)
        runtime_before = support.check_runtime(p)
        inputs = support.check_inputs(p)
        heads, projection = head_input_contract.decode_heads(inputs, counters)
        counters["bound_analysis_attempts"] = 1
        analysis = head_box_core.analyze(heads, counters)
        counters["bound_analysis_completed"] = 1
        support.need(counters["checkpoint_header_validation_attempts"] == 2 and
                     counters["head_parameter_words_decode_attempts"] == 180 and
                     counters["checkpoint_heads_decoded"] == 2, "exact two original head decodes")
        inputs_after = support.check_inputs(p)
        support.need(inputs_after == inputs, "two original complete model byte strings unchanged after exact arithmetic")
        sources_after = support.check_sources(p)
        runtime_after = support.check_runtime(p)
        report = {"schema": "hcsn.head_box.result.v1", "event_key": support.EVENT,
                  "qualified": True, "protocol_sha256": sys.argv[2],
                  "input_identities": {k: support.identity(v) for k, v in inputs.items()},
                  "projection": projection, "analysis": analysis, "counters": dict(counters),
                  "final_source_identities": sources_after, "runtime_before": runtime_before,
                  "runtime_after": runtime_after, "new_scientific_samples": 0,
                  "actual_data_rows_evaluated": 0, "F64_execution_certificate": False,
                  "quality_admission": False, "candidate_selection": False,
                  "uncertainty_interval": None, "p_value": None}
        terminal["result"] = support.put(out, "RESULT.json", report)
        terminal["status"] = "COMPLETE"
        outcome = 0
    except BaseException as error:
        terminal.update(status="FAILED", error=repr(error), traceback=traceback.format_exc())
    terminal["process_CPU_seconds_before_terminal_serialization"] = time.process_time()
    terminal["wall_seconds_worker_module_entry_to_terminal"] = time.monotonic() - STARTED
    terminal["cost_scope"] = "Worker prefix only; owner reaped-child CPU and spawn-to-reap wall govern final acceptance."
    support.put(out, "WORKER_TERMINAL.json", terminal, 65536)
    return outcome


if __name__ == "__main__":
    raise SystemExit(main())
