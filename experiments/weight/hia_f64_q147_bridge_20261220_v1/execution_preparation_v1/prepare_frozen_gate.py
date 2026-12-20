"""Source/metadata preparation only; never imports a scientific module/driver."""
from pathlib import Path
import ast
import datetime
import difflib
import hashlib
import json
import os
import stat

ROOT = Path(__file__).resolve().parent
SOURCE_PREP = ROOT.parent / "f64_bridge_preparation_v1"
SOURCE_ROOT = SOURCE_PREP / "source"
COMPILER_ROOT = ROOT.parent / "execution_preparation_v2/compiler"
RUN_ROOT = Path("/tmp/wsp601614-f64-native-bridge-run-20261220-v1")
CLAIM_ROOT = ROOT.parent / "f64_bridge_execution_claim_v1"
KEY = "wsp601614-f64-native-bridge-functional-20261220-v1"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def read(path):
    path = Path(path)
    assert path.is_absolute() and path.resolve() == path and not path.is_symlink()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size <= 32 << 20
        chunks = []
        while True:
            value = os.read(fd, 65536)
            if not value:
                break
            chunks.append(value)
        after = os.fstat(fd)
        assert all(getattr(before, key) == getattr(after, key) for key in
                   ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_nlink"))
        raw = b"".join(chunks)
        assert len(raw) == before.st_size
        return raw
    finally:
        os.close(fd)

def pin(path, relative=None):
    raw = read(path)
    return {"path": str(path) if relative is None else relative, "bytes": len(raw), "sha256": sha(raw)}

def write(name, value):
    raw = (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()
    with (ROOT / name).open("xb") as stream:
        stream.write(raw)
    return {"path": name, "bytes": len(raw), "sha256": sha(raw)}

def main():
    assert not RUN_ROOT.exists() and not RUN_ROOT.is_symlink()
    assert not CLAIM_ROOT.exists() and not CLAIM_ROOT.is_symlink()
    names = ("PROTOCOL_FROZEN.json", "REQUEST_FROZEN.json", "PREPARATION_BINDING_RESULT.json",
             "READY_FOR_ROOT_EXECUTION_REVIEW.json")
    assert not any((ROOT / name).exists() for name in names)
    source_protocol_path = SOURCE_PREP / "SOURCE_ONLY_PROTOCOL.json"
    source_raw = read(source_protocol_path)
    assert sha(source_raw) == "392c4f8841c8d2f6e8560a22de6c2287a328a65308be6186e9afce946aea1116"
    source_protocol = json.loads(source_raw)
    source_pins = []
    for row in source_protocol["source_files"]:
        assert row["path"].startswith("source/")
        relative = row["path"].removeprefix("source/")
        raw = read(SOURCE_ROOT / relative)
        assert (len(raw), sha(raw)) == (row["bytes"], row["sha256"])
        source_pins.append(dict(row, path=relative))
        if relative.endswith(".py"):
            ast.parse(raw, filename=str(SOURCE_ROOT / relative))
    assert len(source_pins) == 14
    compiler_pins = source_protocol["compiler_files"]
    assert len(compiler_pins) == 52 and sum(x["bytes"] for x in compiler_pins) == 695781
    for row in compiler_pins:
        raw = read(COMPILER_ROOT / row["path"])
        assert (len(raw), sha(raw)) == (row["bytes"], row["sha256"])
    host_observation = json.loads(read(ROOT / "HOST_READONLY_AND_COMPILER_SCOPE.json"))
    host_pins = {}
    for key, row in host_observation["host_files"].items():
        actual = pin(Path(row["path"]))
        assert all(actual[k] == row[k] for k in ("path", "bytes", "sha256"))
        host_pins[key] = dict(actual, nlink=1)
    assert os.getpriority(os.PRIO_PROCESS, 0) <= 15 and 8 in os.sched_getaffinity(0)
    drivers = [pin(ROOT / name, name) for name in
               ("qualify_f64_bridge.py", "launch_f64_once.py", "io_support.py")]
    parsed = {}
    for row in drivers:
        parsed[row["path"]] = ast.parse(read(ROOT / row["path"]), filename=str(ROOT / row["path"]))
    function = next(x for x in parsed["qualify_f64_bridge.py"].body
                    if isinstance(x, ast.FunctionDef) and x.name == "install_entry_observer")
    specs = next(x.value for x in function.body if isinstance(x, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == "specs" for t in x.targets))
    assert isinstance(specs, ast.List)
    caps = {ast.literal_eval(x.elts[2]): ast.literal_eval(x.elts[3]) for x in specs.elts}
    assert len(caps) == 21 and caps["compiler.emit_total"] == 2 and caps["budget.exact_Q_step"] == 6
    case_names = source_protocol["planned_finite_native_cases"]
    assert len(case_names) == 27 and len(set(case_names)) == 27
    limit = source_protocol["planned_limits"]
    original_io = read(ROOT.parent / "execution_preparation_v2/io_support.py")
    assert read(ROOT / "io_support.py") == original_io
    protocol = {
        "schema": "hepta.Q147-F64-functional-native.protocol.v1",
        "execution_key": KEY, "preparation_root": str(ROOT),
        "execution_root": str(RUN_ROOT), "durable_claim_root": str(CLAIM_ROOT),
        "source_root": str(SOURCE_ROOT), "compiler_root": str(COMPILER_ROOT),
        "source_only_protocol": pin(source_protocol_path),
        "source_commit": "a9eac32d759048370d84f298e88865252ab2199e",
        "source_preparation_Library_file_id": "libfile_fde3_f-f71a0dafc47c8191b4e991505c83790e_8da960a3c0b48191a74898256d846263",
        "source_preparation_archive": {"bytes": 333707,
            "sha256": "4c144d208320e2099cf53282d184363e023179a71e157b6c394ecc918c77e2ca",
            "old_temporary_copy_survival_assumed": False},
        "driver_files": drivers, "source_files": source_pins, "compiler_files": compiler_pins,
        "host_files": host_pins,
        "compiler_implementation_sha256": host_observation["compiler_implementation_sha256"],
        "generated_source_sha256": "2a6fce5012f48d286cc1d5ae09f193c66b9f93e17ac5d058a95c88f5e1357fdc",
        "case_names": case_names, "source_entry_caps": caps,
        "native_exports": ["hia_saved_head_f64_seq48_v1", "hia_f64_q147_patch_v1"],
        "native_foreign_buffer_cap_bytes": 1048576,
        "native_count": 27, "head_native_count": 13, "patch_native_count": 14,
        "positive_native_count": 6, "refusal_native_count": 21,
        "head_reference_count": 4, "patch_reference_count": 2,
        "reference_F64_mul_count": 864, "reference_F64_add_count": 882,
        "exact_Q_step_helper_entry_count": 6, "synthetic_transport_gzip_artifacts": 2,
        "synthetic_gzip_JSON_reads": 4, "synthetic_head_projections": 4,
        "transaction_core_checks": 8, "transaction_core_actual_native_outputs_reused": 2,
        "transaction_core_additional_native_calls": 0, "owner_mock_calls": 1,
        "actual_owner_publications": 0, "MCP_calls": 0,
        "assembly_calls": 1, "compile_wrapper_calls": 1,
        "total_actual_emit_entries_including_wrapper": 2,
        "linker_identity_query_count": 1, "actual_link_count": 1,
        "compile_wrapper_wall_seconds": 20, "target_ELF_load_count": 1,
        "process_global_fenv_handle_count": 1, "glibc_fegetenv_calls": 81, "glibc_fesetenv_calls": 27,
        "launcher_prctl_parent_death_guard_calls": 1,
        "linker_parent_death_guards": "retained helper, each of two completed command launches",
        "fenv_qualification_scope": "MXCSR equality before/after/restored; full raw fenv retained separately",
        "python_entry_observer": "sys.setprofile with frozen path/function keys; no function replacement",
        "CPU_hard_seconds_per_process": 30, "CPU_complete_child_tree_pass_seconds": 30,
        "CPU_watchdog": "nominal50ms PPID closure plus retained PID/start identities, sampled threshold",
        "wall_seconds": 45, "outer_seconds": 55, "termination_collection_seconds": 5,
        "AS_bytes_per_worker_and_linker": 536870912, "FSIZE_bytes_per_file": 8388608,
        "launcher_own_CPU_hard_seconds": 10, "launcher_AS_bytes": 268435456,
        "cpu": 8, "nice": 15, "minimum_output_free_bytes": 33554432,
        "minimum_durable_free_bytes": 1048576, "maximum_observed_live_tree_members": 2,
        "maximum_distinct_worker_and_linker_identities": 3,
        "preparation_library_retention_required_before_fork": True,
        "terminal_mirror_separate_from_numerical_result": True,
        "source_generations_in_this_event": 0, "old_24_cases_repeated": 0,
        "old_59_cases_repeated": 0, "old_684_builds_repeated": 0,
        "real_checkpoint_reads": 0, "H_body_capture_calls": 0, "Actor_calls": 0,
        "new_argmax_calls": 0, "DP_calls": 0, "optimizer_calls": 0, "training_steps": 0,
        "new_scientific_candidates": 0, "actual_saved_H_mapping_is_not_input_to_this_gate": True,
        "actual_native_action_transfer_qualified_by_this_gate": False,
        "F64_Rust_MCP_owner_route_qualified_by_this_gate": False,
        "NDU_quality_admission": False, "production_admission": False,
        "failure_policy": "same persistent key, original artifacts and full cost; read-only reconcile; no automatic retry",
    }
    protocol_pin = write("PROTOCOL_FROZEN.json", protocol)
    argv = [host_pins["timeout"]["path"], "--signal=KILL", "55s",
            host_pins["python"]["path"], "-I", "-S", str(ROOT / "launch_f64_once.py"),
            str(ROOT / "PROTOCOL_FROZEN.json"), protocol_pin["sha256"], str(RUN_ROOT)]
    request = {"schema": "hepta.Q147-F64-functional-native.request.v1", "execution_key": KEY,
               "protocol_sha256": protocol_pin["sha256"], "argv": argv,
               "working_directory": str(ROOT), "automatic_retry": False,
               "root_execution_review_required": True}
    request_pin = write("REQUEST_FROZEN.json", request)
    binding = write("PREPARATION_BINDING_RESULT.json", {
        "source_files_verified": 14, "source_bytes_verified": sum(x["bytes"] for x in source_pins),
        "compiler_files_verified": 52, "compiler_bytes_verified": 695781,
        "driver_files_syntax_parsed_without_import": 3, "host_files_verified": len(host_pins),
        "original_io_helper_identical": True, "protocol": protocol_pin, "request": request_pin,
        "case_ids_and_entry_caps_read_statically": True,
        "persistent_claim_exists": False, "temporary_execution_root_exists": False,
        "preparation_CPU_affinity_observed": sorted(os.sched_getaffinity(0)),
        "preparation_parent_nice_observed": os.getpriority(os.PRIO_PROCESS, 0),
        "source_or_fixture_imports": 0, "native_compiler_calls": 0, "reference_calls": 0,
        "native_calls": 0, "model_calls": 0, "DP_calls": 0,
        "completed_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    })
    ready = write("READY_FOR_ROOT_EXECUTION_REVIEW.json", {
        "schema": "hepta.Q147-F64-functional-native.ready.v1",
        "status": "FROZEN_AWAITING_LIBRARY_CUSTODY_AND_ROOT_EXECUTION_REVIEW",
        "protocol": protocol_pin, "request": request_pin, "drivers": drivers,
        "method": pin(ROOT / "EXECUTION_METHOD_ZH.md"), "binding": binding,
        "source_count": 14, "compiler_count": 52,
        "actual_build_native_reference_calls": 0,
        "permitted_after_root_review_only": "one frozen argv, 27 fixed targets, unchanged source and compiler",
        "original_source_archive_Library": protocol["source_preparation_Library_file_id"],
    })
    print(json.dumps({"protocol": protocol_pin, "request": request_pin, "ready": ready,
                      "all_preparation_source_imports": 0, "compiler_native_reference_calls": 0}))

if __name__ == "__main__":
    main()
