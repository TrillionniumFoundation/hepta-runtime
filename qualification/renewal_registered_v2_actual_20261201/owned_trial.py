# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One source-owned fixed-B147 child under the separately qualified exact P_ALL Linux process owner."""
import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import resource
import stat
import sys
import time

PROCESS_SHA = "1d7f22368b547c8bdf573502e53c019b8f64453de64394904d87de87dbfd9e1a"
GATES = {
    'actual_certificate_and_complete_execution_bytes_bound',
    'actual_same_native_initial_attainment',
    'actual_source_generated_fixed_b_candidate_and_certificate',
    'actual_stored_gate_consumed',
    'all_original_inputs_unchanged',
    'belief49_exact_bytes_unchanged',
    'both_actual_mcp_owners_reaped',
    'changed_semantic_attempt_rejected_before_claim',
    'complete_source_receipt_matches_inspection',
    'completed_recovery_is_immutable_without_source',
    'decoded_original_binds_graph_cell_candidate',
    'final196_words_bind_all_internal_stages',
    'final_complete_gzip_relation',
    'final_native_numeric_environment_observed',
    'fixed_source_prepared_without_compute',
    'foreign_owner_refused_without_evidence_leak',
    'graph_envelope_cell_are_same_source',
    'independent_exact_q147_half_radius',
    'mandatory_full_inverse_completed',
    'no_external_or_global_claim',
    'no_quality_or_compatibility_or_production_promotion',
    'nonhead_representation_unchanged',
    'nonzero_q147_edit',
    'original_inverse_complete_byte_exact',
    'original_source_and_circuit_inspected',
    'frozen_v2_prior_receipts_admitted_before_original_inputs',
    'v2_prepared_math_and_method_bound_without_compute',
    'v2_numeric_binding_matches_all_returned_stages',
    'v2_generated_graph_matches_independently_qualified_identity',
    'v2_tanh_and_raw4_work_completely_accounted',
    'v2_completed_recovery_preserves_original_numeric_identity',
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, expected=None, cap=128 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= cap:
            raise ValueError("bounded regular complete input")
        raw = stream.read(cap + 1)
        after = os.fstat(stream.fileno())
    identity = lambda row: (row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
    if len(raw) != before.st_size or identity(before) != identity(after) or (expected is not None and sha(raw) != expected):
        raise ValueError("complete input identity")
    return raw


def load(path, name, expected):
    read(path, expected)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if Path(module.__file__).resolve() != Path(path).resolve():
        raise ValueError("bound module origin")
    return module


def process_wall_upper():
    # Linux starttime is truncated to clock ticks. Add one tick conservatively.
    fields = Path("/proc/self/stat").read_text().rsplit(")", 1)[1].split()
    ticks = os.sysconf("SC_CLK_TCK")
    start_ticks = int(fields[19])
    if type(ticks) is not int or not 0 < ticks <= 1000000 or start_ticks < 0:
        raise ValueError("kernel process start clock")
    value = time.clock_gettime(time.CLOCK_BOOTTIME) - start_ticks / ticks + 1 / ticks
    if not math.isfinite(value) or value < 0:
        raise ValueError("observed complete process wall")
    return value


def qualified(process, result, admission):
    finite = lambda value: type(value) in (int, float) and math.isfinite(value) and value >= 0
    valid_owner = (process.get("terminal") == "SUCCEEDED" and process.get("child_exit_code") == 0
        and process.get("child_signal") is None and process.get("child_reaped") is True
        and process.get("cleanup_certain") is True and process.get("process_group_terminated") is True
        and process.get("scientific_cost_complete") is True
        and finite(process.get("scientific_cpu_seconds")) and process["scientific_cpu_seconds"] <= 90)
    if type(result) is not dict:
        return False
    gates, native = result.get("gates", {}), result.get("native_execution")
    valid_native = False
    if type(native) is dict:
        counts, graph, generated = (native.get(name) for name in ("work_counts", "graph_work", "generated"))
        count_keys = ("complete_graph_calls_attempted", "complete_graph_calls_returned",
            "exact_envelope_calls_attempted", "exact_envelope_calls_returned",
            "cell_derivations_attempted", "cell_derivations_returned", "proposal_calls_attempted",
            "proposal_calls_returned", "attainment_checks_attempted", "attainment_checks_returned")
        valid_native = (native.get("complete") is True and native.get("method") ==
            "renewal-gen0-fixed-b147-fused-tanh-exp235-certified-candidate-v2" and type(counts) is dict
            and all(type(counts.get(k)) is int and counts[k] == 1 for k in count_keys)
            and type(graph) is dict and all(type(graph.get(k)) is int and graph[k] == 306
                for k in ("decision_nodes", "hidden_forwards", "head_forwards"))
            and type(generated) is dict and type(generated.get("solver_calls")) is int
            and generated["solver_calls"] == 1 and admission.qualified_native(native))
    valid_result = (result.get("schema") == "hepta.renewal.fixed-b.actual-owned-trial.v2"
        and result.get("all_pass") is True and type(gates) is dict and set(gates) == GATES
        and all(value is True for value in gates.values())
        and type(result.get("actual_roundtrip_submissions")) is int and result["actual_roundtrip_submissions"] == 1
        and valid_native
        and type(result.get("controller_startup_attempts")) is int and result["controller_startup_attempts"] == 2
        and type(result.get("controller_instances_tracked")) is int and result["controller_instances_tracked"] == 2
        and result.get("original_inputs_unchanged") is True
        and result.get("caller_candidate_or_proof_used") is False
        and result.get("independent_python_dp_replay") is False
        and result.get("scientific_quality_remeasured") is False
        and result.get("production_promotion") is False
        and result.get("full_q147_optimum") is False
        and result.get("full32world_optimum") is False
        and result.get("release_cold_sigkill_exercised") is False
        and result.get("all_state_nonnegative_advantage_required") is False
        and result.get("original_five_parent_numeric_gate") == "0/5_UNCHANGED")
    return valid_owner and valid_result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("request"); parser.add_argument("request_sha256"); parser.add_argument("owner_protocol_sha256")
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    protocol = json.loads(read(here / "OWNER_PROTOCOL.json", args.owner_protocol_sha256, 65536))
    if protocol["status"] != "SEALED_FOR_ONE_REGISTERED_FIXED_B_TRIAL":
        raise ValueError("unsealed registered-fixed-b owner")
    for name, expected in protocol["local_sources"].items():
        read(here / name, expected, 131072)
    request = json.loads(read(args.request, args.request_sha256, 65536))
    required = {"schema", "owned_root", "original_root", "base_io", "base_source_bytes",
        "process", "program", "protocol", "mcp_helper", "runtime", "profile"}
    if set(request) != required or request["schema"] != "hepta.renewal.registered-fixed-b-owned-request.v2":
        raise ValueError("fixed registered-fixed-b request")
    for name in ("process", "program", "protocol", "mcp_helper", "runtime", "profile", "base_io", "base_source_bytes"):
        item = request[name]
        if set(item) != {"path", "sha256"} or item["sha256"] != protocol["pins"][name]:
            raise ValueError("fixed request pin " + name)
        read(item["path"], item["sha256"])
    if request["process"]["sha256"] != PROCESS_SHA:
        raise ValueError("unchanged qualified process implementation")
    profile = json.loads(read(request["profile"]["path"], request["profile"]["sha256"], 65536))
    if Path("/proc/sys/kernel/random/boot_id").read_text().strip() != profile["boot_id"]:
        raise ValueError("qualified boot changed")
    executable = Path(sys.executable)
    if not executable.is_absolute():
        raise ValueError("absolute interpreter invocation")
    read(executable.resolve(strict=True), profile["numeric_capsule"]["python_executable_sha256"])
    # Preserve invocation through the original venv; resolving is only for the ELF check.
    inherited = resource.getrlimit(resource.RLIMIT_CPU)
    if inherited[1] != resource.RLIM_INFINITY and inherited[1] < 485:
        raise ValueError("qualified supervisor requires inherited hard CPU >=485 before entry lowers to90/95")
    if process_wall_upper() >= 10:
        raise TimeoutError("no fresh owned-entry reserve")
    module = load(request["process"]["path"], "_q147_qualified_process", PROCESS_SHA)
    archive = load(here / "trial_artifacts.py", "_q147_byte_artifacts",
                   protocol["local_sources"]["trial_artifacts.py"])
    admission = load(here / "numeric_admission.py", "_registered_v2_admission",
                     protocol["local_sources"]["numeric_admission.py"])
    provenance = dict(schema="hepta.renewal.registered-fixed-b-owned-launch.v2", request_sha256=args.request_sha256,
        owner_protocol_sha256=args.owner_protocol_sha256, trial_protocol_sha256=request["protocol"]["sha256"],
        runtime_elf_sha256=request["runtime"]["sha256"], original_source_read_only=True,
        helper_cpu_envelope="Unchanged480/485 supervisor; entry lowers90/95; complete actual CPU gate90",
        actual_scope=protocol["scope"])
    launch, process = module.supervise(
        [str(executable), "-B", str(here / "trial_entry.py"), args.request,
         args.request_sha256, args.owner_protocol_sha256],
        request["owned_root"], provenance, environment=dict(os.environ),
        run_wall=215, cleanup_wall=15)
    result = result_pin = summary_pin = archive_check = whole = None
    error = None

    def budget():
        own = resource.getrusage(resource.RUSAGE_SELF)
        child = process.get("scientific_cpu_seconds")
        total = None if child is None else own.ru_utime + own.ru_stime + child
        wall = process_wall_upper()
        if total is None or total > 90 or wall > 240:
            raise TimeoutError("complete registered-fixed-b owner CPU/wall gate")
        return dict(cpu_seconds=total, wall_seconds_upper=wall,
            scope="Cumulative owner CPU plus actually waited complete child group; kernel process-start ticks include interpreter and imports, plus one conservative tick.")

    try:
        if process.get("child_reaped") is not True or process.get("cleanup_certain") is not True:
            raise ValueError("unknown child group: no artifact readback")
        raw = read(Path(request["owned_root"]) / "attempt/RESULT.json", cap=65536)
        result = json.loads(raw); result_pin = dict(bytes=len(raw), sha256=sha(raw))
        if result["protocol_sha256"] != request["protocol"]["sha256"] or result["runtime_sha256"] != request["runtime"]["sha256"]:
            raise ValueError("actual result source binding")
        summary_raw = read(Path(request["owned_root"]) / "SUMMARY.json", cap=65536)
        summary = json.loads(summary_raw); summary_pin = dict(bytes=len(summary_raw), sha256=sha(summary_raw))
        if summary["protocol_sha256"] != request["protocol"]["sha256"] or summary["members"]["attempt/RESULT.json"] != result_pin:
            raise ValueError("archived actual result identity")
        archive_check = archive.verify(request["owned_root"], summary, budget)
        whole = budget()
    except BaseException as exc:
        error = dict(type=type(exc).__name__, message_sha256=sha(str(exc).encode()))
    passed = qualified(process, result, admission) and archive_check is not None and error is None and whole is not None
    own = resource.getrusage(resource.RUSAGE_SELF)
    final = dict(schema="hepta.renewal.registered-fixed-b-owner-final.v2", request_sha256=args.request_sha256,
        owner_protocol_sha256=args.owner_protocol_sha256, trial_protocol_sha256=request["protocol"]["sha256"],
        runtime_elf_sha256=request["runtime"]["sha256"], original_process_result=process,
        actual_result=result_pin, private_summary=summary_pin, archive_crosscheck=archive_check,
        owned_chain_qualified=passed, original_checkpoint_trial_qualified=passed and protocol["scope"] == "ORIGINAL_FROZEN_FIT53_GEN0_COMBINED_V2",
        error=error, whole_cost=whole, owner_cpu_cumulative=own.ru_utime + own.ru_stime,
        private_root_preserved=True, no_automatic_retry=True, live_model_mutations=0,
        native_verified_plan_consumed=False,
        native_fixed_b_certificate_consumed=passed and protocol["scope"] == "ORIGINAL_FROZEN_FIT53_GEN0_COMBINED_V2",
        quality_verified=False, production_promotion=False,
        qualification_requires="Observed external terminal exit0, immutable request/source and complete private archive under the new P_ALL owner; this Boolean alone does not qualify a trial.")
    module.write(Path(request["owned_root"]) / "FIXED_B_OWNER_FINAL.json", final)
    if passed:
        budget()
    print(json.dumps(dict(owned_chain_qualified=passed,
        original_checkpoint_trial_qualified=final["original_checkpoint_trial_qualified"],
        actual_result=result_pin), sort_keys=True))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())

