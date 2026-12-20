"""Freeze byte identities and a pending one-shot request; never evaluate scientific code."""
from pathlib import Path
import ast
import hashlib
import json
import os
import shutil

BASE = Path("/workspace/scratch/601614ff46a5/research_resume21/hia_common")
ROOT = BASE / "execution_preparation_v2"
ORIGIN = BASE / "source_preparation_v1"
KEY = "wsp601614-hia-terminal-common-interval-20261220-v1"
RUN = BASE / "native_run_v1"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(path, relative_to):
    before = path.stat()
    assert path.resolve() == path and before.st_nlink == 1
    raw = path.read_bytes()
    after = path.stat()
    assert (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) == (
        after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns
    )
    return {"path": str(path.relative_to(relative_to)), "bytes": len(raw), "sha256": sha(raw)}


def save(name, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()
    with (ROOT / name).open("xb") as handle:
        handle.write(raw)
    return pin(ROOT / name, ROOT)


origin_protocol = json.loads((ORIGIN / "PREPARATION_PROTOCOL.json").read_bytes())
compiler_receipt = json.loads((ROOT / "COMPILER_RESTORATION_RECEIPT.json").read_bytes())
host_observation = json.loads((ROOT / "HOST_READONLY_OBSERVATION.json").read_bytes())
source_pins = []
for wanted in origin_protocol["source"]["source_files"]:
    actual = pin(ROOT / "source" / wanted["path"], ROOT / "source")
    assert actual == wanted
    source_pins.append(actual)
compiler_pins = []
for wanted in compiler_receipt["compiler_files"]:
    actual = pin(ROOT / "compiler" / wanted["path"], ROOT / "compiler")
    assert all(actual[field] == wanted[field] for field in ("path", "bytes", "sha256"))
    compiler_pins.append(actual)
assert len(source_pins) == 15 and len(compiler_pins) == 52
assert sum(x["bytes"] for x in compiler_pins) == 695781
for source_name, copy_name in (
    ("PREPARATION_PROTOCOL.json", "SOURCE_PREPARATION_PROTOCOL.original.json"),
    ("SOURCE_FROZEN_MANIFEST.json", "SOURCE_FROZEN_MANIFEST.original.json"),
):
    raw = (ORIGIN / source_name).read_bytes()
    with (ROOT / copy_name).open("xb") as handle:
        handle.write(raw)
driver_pins = []
for name in ("qualify_common_interval.py", "launch_once.py", "io_support.py"):
    raw = (ROOT / name).read_bytes()
    ast.parse(raw, filename=name)
    driver_pins.append(pin(ROOT / name, ROOT))
compiler_manifest = save("COMPILER_FROZEN_MANIFEST.json", {
    "schema": "hepta-common-retained-compiler-manifest-v1",
    "files": compiler_pins, "bytes": sum(x["bytes"] for x in compiler_pins),
    "expected_implementation_sha256": "1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275",
    "original_archive_sha256": "2163dc3347e2511edd8bc69a92bf6adc5988b414fc171dd96400bb79a7e42f97",
    "compiler_imports_during_freeze": 0,
})
supporting_names = [
    "SOURCE_PREPARATION_PROTOCOL.original.json",
    "SOURCE_FROZEN_MANIFEST.original.json",
    "COMPILER_RESTORATION_RECEIPT.json", "COMPILER_FROZEN_MANIFEST.json",
    "HOST_READONLY_OBSERVATION.json", "FENV_LAYOUT_READONLY.json", "EXECUTION_METHOD_ZH.md",
    "freeze_execution_preparation.py", "PREEXECUTION_REVISION_RECEIPT.json",
    "PRIOR_REVISION_STATIC_REVIEW.md",
]
supporting_pins = [pin(ROOT / name, ROOT) for name in supporting_names]
p = {
    "schema": "hepta.hia.common-terminal-interval.native-gate.v1",
    "state_at_freeze": "prepared_pending_root_review_not_executed",
    "preparation_revision": 2,
    "execution_key": KEY,
    "preparation_root": str(ROOT),
    "execution_root": str(RUN),
    "source_commit": "65137cbd9709cf0bdfb6d4ab65edd4539a48ee10",
    "source_manifest_sha256": sha((ORIGIN / "SOURCE_FROZEN_MANIFEST.json").read_bytes()),
    "source_preparation_protocol_sha256": sha((ORIGIN / "PREPARATION_PROTOCOL.json").read_bytes()),
    "generated_source_sha256": "fbef73cd431a93547b81621374f562a7daa6a9c3188b5bf559bb986f4aafc0ed",
    "compiler_implementation_sha256": "1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275",
    "source_files": source_pins,
    "compiler_files": compiler_pins,
    "driver_files": driver_pins,
    "supporting_metadata_files": supporting_pins,
    "supporting_metadata_scope": "freeze provenance; behavior is bound by protocol, driver, source, compiler and host pins",
    "host_files": host_observation["host_files"],
    "host_observation": {
        "python_version": host_observation["python_version"],
        "platform": host_observation["platform"],
        "affinity_before_child_binding": host_observation["affinity"],
        "post_reconnection": True,
    },
    "cpu": 8,
    "minimum_free_bytes": 33554432,
    "native_export": "hia_terminal_common_interval_v1",
    "native_ABI": {
        "program_schema": "hepta.hia.program.v9",
        "foreign_buffer_export_bound": 1048576,
        "entry_arguments": ["g pointer", "g u64 bytes", "expected pointer", "expected u64 bytes", "out pointer", "out u64 bytes"],
        "return": "u64: high32 wrapper admission status; low32 Core u32",
        "input_bytes": "256+160*n", "input_max_bytes": 366336,
        "expected_header_bytes": 256, "output_bytes": 21312,
        "kernel_max_states": 2288, "kernel_max_comparisons": 11440,
        "output_completion_magic": "CTC_DONE",
    },
    "scope": {
        "structure": "q_prime_a=q_a-terminal_indicator_a*c; terminal actions4,5",
        "saved_scores_scope": "synthetic fixtures only",
        "checkpoint_commitment": "explicitly synthetic identifier, not an actual checkpoint",
        "old_196_parameter_layout_modified": False,
        "qualified_Q147_kernel_modified": False,
        "candidate_parameter_created": False,
        "score_replay_or_Actor_qualification": False,
        "NDU_quality_admission": False, "production_admission": False,
    },
    "call_budgets": {
        "fixture_constructor_calls": 1,
        "top_level_wire_encoder_calls": 24,
        "extra_projection_row_encodings": 24,
        "row_encoding_detail": "pack_wire also calls pack_rows internally; total row serializations48",
        "positive_reference_evaluations": 19,
        "negative_reference_evaluations": 0,
        "top_level_assembly_calls": 1,
        "top_level_emission_calls": 1,
        "retained_compile_wrapper_reemissions": 1,
        "total_source_defined_machine_emissions": 2,
        "compile_wrapper_calls": 1,
        "linker_identity_queries": 1,
        "actual_shared_links": 1,
        "target_ELF_loads": 1,
        "target_entry_calls": 24,
        "valid_semantic_target_calls": 19,
        "invalid_input_target_calls": 5,
        "new_probe_ELF_compiles_or_loads": 0,
        "process_global_fenv_handle_acquisitions": 1,
        "fegetenv_calls": 72,
        "fesetenv_calls": 24,
        "launcher_prctl_calls": 1,
        "retained_link_guard_prctl_calls": 2,
        "target_counts_exclude_but_disclose_existing_libc_diagnostic_and_process_guard_calls": True,
        "counter_emission_calls_scope": "driver top-level only; retained wrapper internally emits once again",
        "symbolic_source_regeneration": 0,
        "old_59_KKT_reruns": 0, "old_684_source_builds": 0,
        "new_models": 0, "real_checkpoint_reads": 0, "Actor_calls": 0,
        "DP_calls": 0, "optimizer_calls": 0, "weight_edits": 0,
    },
    "fixture_limits": {
        "fixed_cases": 24, "fixed_physical_rows": 26,
        "max_rows_each": 2, "max_total_physical_rows": 32,
        "max_total_valid_reference_comparisons": 160,
        "sole_oversized_header": {"name": "reject-state-budget-before-row-read", "declared_n": 2289, "physical_rows": 0},
        "scores_and_all_bindings_frozen_before_assembly": True,
        "expected_header_mismatch": "only reviewed one-bit negative binding control; separate full-byte pin",
        "adaptation_from_native_result": False,
    },
    "acceptance": {
        "return_words": "all64 bits match the fixed case value",
        "guarded_inputs_and_expected": "complete bytes unchanged plus32-byte prefix/suffix canaries",
        "valid_output": "all21312 bytes match exact reference after normalizing only search-counter word29",
        "search_steps": "at most32 per present endpoint; zero allowed only when no search or source result permits",
        "invalid_output": "complete initial bytes unchanged; all are pre-output validation refusals",
        "f32_reference": "bit_length/exponent rounding and sign symmetry, independent of rank bisection",
        "f32_scope": "finite representability of interval only; no real-parameter or NDU selection",
        "fenv": "before/after/restored32-bit MXCSR equal; full32-byte snapshots retained",
        "all_claims": "fixed synthetic functional cases only; no exhaustive ABI or backend refinement proof",
    },
    "resource_limits": {
        "worker_RLIMIT_CPU_seconds": 30, "worker_CPU_scope": "per process, inherited by linker child",
        "worker_RLIMIT_AS_bytes": 1073741824, "worker_AS_scope": "per process; no aggregate cgroup cap",
        "worker_RLIMIT_FSIZE_bytes": 8388608, "worker_RLIMIT_CORE_bytes": 0,
        "launcher_RLIMIT_CPU_seconds": 10, "launcher_RLIMIT_AS_bytes": 268435456,
        "launcher_limit_scope": "soft10/256MiB before fork with child-compatible hard limits; own hard limits lowered after fork",
        "group_wall_seconds_from_fork": 45,
        "group_CPU_sampled_stop_threshold_seconds": 30,
        "group_CPU_sampling_interval_seconds": 0.05,
        "group_CPU_measurement": "non-atomic PPID closure plus saved PID/start identities across sessions; own and reaped-child ticks may conservatively double count",
        "hard_aggregate_CPU_quota": False,
        "final_CPU_pass_condition": "worker self+reaped-child and wait4 completed usage each<=30s",
        "max_live_worker_tree_processes": 2,
        "max_observed_process_identities": 3,
        "maximum_proc_inventory_entries": 4096,
        "link_wrapper_wall_seconds": 20,
        "termination_collection_seconds": 5,
        "outer_timeout_seconds": 55, "outer_timeout_signal": "SIGKILL",
        "worker_parent_death_guard": "existing libc prctl SIGKILL before exec",
        "linker_parent_death_guard": "retained hepta.hia_agent_exec in same PID before exec",
        "memory_reporting": "separate process rusage maxima and sampled RSS sum, never cgroup peak",
    },
    "route_choice": {
        "backend": "local executor bounded functional fallback",
        "user_preference": ["HeptaCompute Colab", "HeptaCompute Kaggle"],
        "readiness_source": "root's already completed standard route evidence; no new probe",
        "kaggle_observed_utc": "2026-12-20T15:00:48Z",
        "kaggle": {"qiqian": "HTTP_ERROR ready=false", "sunfo": "HTTP_ERROR ready=false", "tomas": "HTTP_ERROR ready=false"},
        "colab_original_joint": {"stage": "ConnectionError", "collect": "unknown", "normal_reconcile": "FIXED_RUNTIME_NOT_FOUND"},
        "host_alias_absence_used_as_no_route_evidence": False,
    },
    "trust_and_binding": {
        "all_behavioral_sources_and_host_images_checked_before_after": True,
        "Python_standard_library_and_OS_trusted": True,
        "whole_toolchain_provenance_attestation": False,
        "native_kernel_hashes_body": False,
        "host_verifies_full_wire_body_and_projection_SHA": True,
        "immutable_private_buffers": True,
        "kernel_compares_complete256_expected_header": True,
    },
    "termination_policy": {
        "create_only_run_root": True, "unique_fork_only": True,
        "stop_first_failure": True, "automatic_retry": False,
        "unknown_result": "read-only reconcile same key, logs, output and counters; no new key or whole-cohort rerun",
        "preserve": ["stdout", "stderr", "launch events", "attempt intents and returns", "fixture wires and references", "native outputs", "link command log", "all receipts", "resource observations"],
    },
    "prior_and_current_execution_counts": {
        "prior_symbolic_generation": 1,
        "restoration_symbolic_generation": 0,
        "current_HIA_assembly": 0, "current_emissions": 0, "current_links": 0,
        "current_fixtures": 0, "current_reference_evaluations": 0,
        "current_target_loads": 0, "current_target_calls": 0,
        "state": "source preparation only; a future successful run must replace this claim with actual receipts",
    },
}
protocol_pin = save("PROTOCOL_FROZEN.json", p)
argv = [
    p["host_files"]["timeout"]["path"], "--signal=KILL", "55s",
    p["host_files"]["python"]["path"], "-I", "-S", str(ROOT / "launch_once.py"),
    str(ROOT / "PROTOCOL_FROZEN.json"), protocol_pin["sha256"], str(RUN),
]
request = {
    "schema": "hepta-common-interval-native-request-v1",
    "execution_key": KEY, "protocol_sha256": protocol_pin["sha256"],
    "argv": argv, "cwd": str(ROOT),
    "authorization_state_at_freeze": "pending explicit root review; not executed",
    "one_shot": True, "automatic_retry": False,
    "scientific_scope": "24 synthetic functional target calls; no models, Actor, DP, weights or NDU",
}
request_pin = save("REQUEST_FROZEN.json", request)
execution_inputs = save("EXECUTION_INPUT_MANIFEST.json", {
    "schema": "hepta-common-execution-inputs-v1",
    "source_files": source_pins, "driver_files": driver_pins, "compiler_files": compiler_pins,
    "supporting_metadata_files": supporting_pins,
    "protocol": protocol_pin, "request": request_pin,
})
ready = save("READY_FOR_ROOT_EXECUTION_REVIEW.json", {
    "schema": "hepta-common-native-gate-ready-v1",
    "status": "complete source/closure/request, zero target execution",
    "protocol": protocol_pin, "request": request_pin, "drivers": driver_pins,
    "compiler_manifest": compiler_manifest, "execution_inputs": execution_inputs,
    "source_commit": p["source_commit"], "unique_key": KEY,
    "source_files": 15, "compiler_files": 52, "compiler_bytes": 695781,
    "actual_preparation": {"AST_syntax_files": 3, "compiler_imports": 0, "fixtures": 0, "reference_evaluations": 0, "native_calls": 0},
    "root_review_required": "read complete new driver, launcher, protocol/request and actual compiler/host pins",
})
print(json.dumps({"protocol": protocol_pin, "request": request_pin, "drivers": driver_pins, "ready": ready}, sort_keys=True))
