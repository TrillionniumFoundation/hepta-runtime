"""Create-only raw-data/old-result serialization and request freeze, never science.

This script may serialize already saved words and already proved endpoints.
It never imports common_reference, loads the target, compiles, or runs a model.
"""
from pathlib import Path
import ast
import hashlib
import json
import os
import resource
import signal
import sys
import time
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
BASE = ROOT.parent
RESEARCH = BASE.parent
sys.path.insert(0, str(ROOT / "source"))
from io_support import canonical, need, parse, sha, stable_read, write_new
from common_codec import pack_rows, pack_wire, projection_sha256
from data_binding import load_inputs, primary_bytes, read_pin, retained_rows_and_reference, verify_wire_against_rows
KEY = "wsp601614-hia-common-actual50-20261220-v1"


def pin(path):
    path = Path(path)
    raw = stable_read(path, 32 << 20)
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw)}


def checked(path, size, digest):
    item = pin(path)
    need((item["bytes"], item["sha256"]) == (size, digest), "retained original " + str(path))
    return item


def save(name, value):
    write_new(ROOT / name, canonical(value) + b"\n")
    return pin(ROOT / name)


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CPU, (5, 6))
    resource.setrlimit(resource.RLIMIT_AS, (256 << 20, 256 << 20))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    signal.alarm(15)
    started = time.monotonic()
    need(not (BASE / "actual50_run_v1").exists(), "no existing target execution")
    save("SERIALIZATION_INTENT.json", {"key": KEY, "operation": "raw serialization only", "automatic_retry": False,
         "target_ELF_loads": 0, "target_calls": 0, "F32_reference_calls": 0, "full_interval_reference_calls": 0})
    old_protocol_pin = checked(RESEARCH / "commonc50_preparation_v2/PROTOCOL_FROZEN.json", 4850,
                               "288559fcf3a31537d9314f9df9a3b2dd0c7200aced1b66d6b54ad26c3cee112d")
    old_result_pin = checked(RESEARCH / "commonc50_execution_v2/scientific/RESULT.json", 168097,
                             "2ffea49864e1e9cf504eafb31706b88ce7362609509cff1d23a7842a49aeead6")
    oldp = parse(read_pin(old_protocol_pin))
    old = parse(read_pin(old_result_pin))
    inputs = dict(oldp["inputs"])
    need(len(inputs) == 7 and sum(x["bytes"] for x in inputs.values()) == 279035, "all seven originals")
    for item in inputs.values():
        read_pin(item)
    inputs["PRIOR_MATH_PROTOCOL"] = old_protocol_pin
    inputs["PRIOR_MATH_RESULT"] = old_result_pin
    expected = {"schema": "hepta.actual50-primary-expectation-from-retained-result.v1", "execution_key": KEY,
                "prior_result_sha256": old_result_pin["sha256"], "prior_counts": old["counts"],
                "global_interval": old["global_interval"], "score_family": "q_a - int(a>=4)*c",
                "domain": "signed real c", "tie_ranks": [0, 1, 2, 3, 4, 5], "all_margins": "positive zero",
                "F32_reference_not_evaluated_during_preparation": True, "quality_admission": False}
    inputs["EXPECTED_CONTRACT"] = save("EXPECTED_CONTRACT_FROM_PRIOR.json", expected)
    owner = {"schema": "hepta.actual50-original-row-owner-custody.v1", "execution_key": KEY,
             "original_row_count": 2288, "selected_positions_in_original_order": oldp["frozen_state_positions"],
             "wire_state_id": "u128(original state_position); ordinal is separate 0..49",
             "full_identity_digest": inputs["STATE_ROWS"]["sha256"], "HEAD_ROWS_sha256": inputs["HEAD_ROWS"]["sha256"],
             "HEAD_PROTOCOL_sha256": inputs["HEAD_PROTOCOL"]["sha256"], "prior_exact_result_sha256": old_result_pin["sha256"],
             "scope": "owner-frozen byte commitments, not an authentication or model-quality certificate"}
    inputs["OWNER_DESCRIPTOR"] = save("OWNER_DESCRIPTOR.json", owner)
    bindings = {"contract_sha256": inputs["EXPECTED_CONTRACT"]["sha256"],
                "owner_schema_sha256": inputs["OWNER_DESCRIPTOR"]["sha256"],
                "checkpoint_sha256": "1bdaf05d66424bf5659a4f3fe9bad4a185aec1ae4bb38b5bee97bca8fe05b134"}
    partial = {"inputs": inputs, "bindings": bindings, "frozen_state_positions": oldp["frozen_state_positions"]}
    rows, reference = retained_rows_and_reference(partial, load_inputs(partial))
    body = pack_rows(rows)
    bindings.update(projection_sha256(body))
    wire, header, wire_receipt = pack_wire(rows, bindings, nonnegative=False)
    need(len(wire) == 8256 and len(header) == 256 and wire[256:] == body, "fixed immutable wire size")
    primary = primary_bytes(reference, header)
    need(len(primary) == 21312, "fixed primary output size")
    verify_wire_against_rows(wire, header, sha(wire), rows)
    fixtures = {}
    for role, name, raw in (("WIRE", "WIRE.bin", wire), ("EXPECTED_HEADER", "EXPECTED_HEADER.bin", header),
                            ("PRIMARY_EXPECTED", "PRIMARY_EXPECTED.bin", primary)):
        write_new(ROOT / name, raw)
        fixtures[role] = pin(ROOT / name)
    fixture_receipt = save("SERIALIZATION_RESULT.json", {"schema": "hepta.actual50-byte-serialization-result.v1",
        "execution_key": KEY, "wire": wire_receipt, "fixtures": fixtures, "frozen_positions": oldp["frozen_state_positions"],
        "source_defined_counts": {"pack_wire": 1, "extra_projection_pack_rows": 1, "total_pack_rows": 2,
        "primary_expected_serializations": 1, "F32_reference": 0, "full_interval_reference": 0,
        "target_loads": 0, "target_calls": 0, "score_gap_arithmetic": 0, "argmax": 0,
        "compiler": 0, "model": 0, "Actor": 0, "DP": 0},
        "scope": "old saved u64 words and old exact endpoint serialization only", "quality_admission": False})
    fixtures["SERIALIZATION_RESULT"] = fixture_receipt
    artifacts = {}
    for role, relative, size, digest in (
        ("QUALIFIED_ELF", "native_run_v1/worker/terminal_common_interval.so", 129576, "89add1cd5096646e00d2ec6a3b6ea22de3c463c36478e73623fa7bdfe2e34786"),
        ("QUALIFIED_WORKER_RESULT", "native_run_v1/worker/RESULT.json", 13199, "8d2e3a2add1ef3a47928a64194371b9ccc3be61a50bc6ce8b56a2a5c7720a916"),
        ("QUALIFIED_LAUNCH_RESULT", "native_run_v1/LAUNCH_RESULT.json", 2589, "e76966abc7302e8f107d083a27ab7c8f43dbfb0f9cf62fc843c1b51d68e5538a"),
        ("QUALIFIED_BUILD_RECEIPT", "native_run_v1/worker/BUILD_RECEIPT.json", 5105, "51cf9bd9658b70e37d44c9096578405392c93e9b6cdce8d4c9a1200e4e31ce82"),
        ("QUALIFIED_PROTOCOL", "execution_preparation_v2/PROTOCOL_FROZEN.json", 23387, "50e8f3729bf67213e552183438b2cb6dd6c508e857cab12fac2a40647bfd1f76"),
        ("QUALIFIED_DRIVER", "execution_preparation_v2/qualify_common_interval.py", 29342, "a8e078eaf7e51eaaf6561dd8695cdb45b5ab17d4901c199c2497d162c3fe52a3"),
        ("GENERATED_HIA", "execution_preparation_v2/source/terminal_common_interval.hepta", 106063, "fbef73cd431a93547b81621374f562a7daa6a9c3188b5bf559bb986f4aafc0ed"),
    ):
        artifacts[role] = checked(BASE / relative, size, digest)
    artifacts["FENV_LAYOUT_READONLY"] = pin(BASE / "execution_preparation_v2/FENV_LAYOUT_READONLY.json")
    host = parse(stable_read(BASE / "execution_preparation_v2/HOST_READONLY_OBSERVATION.json", 65536))["host_files"]
    host_files = {name: {k: host[name][k] for k in ("path", "bytes", "sha256")}
                  for name in ("python", "libc", "libm", "fenv_header", "timeout")}
    for item in host_files.values():
        read_pin(item)
    source_files = {}
    for path in sorted(ROOT.rglob("*.py")):
        ast.parse(path.read_bytes(), filename=str(path))
        source_files[path.name] = pin(path)
    for name in ("METHOD_ZH.md", "REUSE_IDENTITY.json"):
        source_files[name] = pin(ROOT / name)
    need("common_reference" not in sys.modules, "preparation imported no F32/full reference")
    limits = {"CPU": [5, 6], "AS": [268435456, 268435456], "FSIZE": [4194304, 4194304],
              "NOFILE": [64, 64], "CORE": [0, 0]}
    protocol = {"schema": "hepta.hia.actual50-common-interval-protocol.v1", "execution_key": KEY,
        "preparation_root": str(ROOT), "execution_root": str(BASE / "actual50_run_v1"),
        "protocol_path": str(ROOT / "PROTOCOL_FROZEN.json"), "inputs": inputs, "source_files": source_files,
        "artifacts": artifacts, "fixtures": fixtures, "host_files": host_files, "bindings": bindings,
        "frozen_state_positions": oldp["frozen_state_positions"], "states": 50, "comparisons": 190,
        "lower_constraints": 48, "upper_constraints": 70, "independent_comparisons": 72,
        "worker_limits": limits, "launcher_limits": limits, "worker_wall_seconds": 15, "outer_wall_seconds": 20,
        "CPU": 8, "nice": 15, "maximum_workers": 1, "maximum_native_calls": 1,
        "maximum_F32_only_reference_calls": 1, "maximum_full_interval_reference_calls": 0,
        "maximum_fegetenv_calls": 3, "maximum_fesetenv_calls": 1, "maximum_worker_process_global_handles": 1,
        "maximum_launcher_process_global_handles": 1, "maximum_child_guard_prctl_calls": 1,
        "native_abi_scalar_arguments": ["pointer", "u64", "pointer", "u64", "pointer", "u64"],
        "native_return": "u64; expected 0 means handled, with real_feasible=false expected",
        "normalization_only_word": 29, "runtime_primary_output_check_serializations": 1,
        "runtime_wire_encodings": 0, "preparation_serialization_counts": {"pack_wire": 1, "pack_rows": 2},
        "new_compilation": False, "new_head_or_Actor_or_DP": 0, "weight_edits": 0,
        "automatic_retry": False, "unknown_outcome_rule": "read-only same-key reconciliation, never a new run",
        "quality_admission": False, "production_admission": False,
        "retained_qualified_archive_library_id": "libfile_fde3_f-18604dca50548191b2a50dbca3b88bde_8da960a3c0b48191a74898256d846263",
        "retained_prior_exact_archive_library_id": "libfile_fde3_f-4b4377afe45481918fa59811f20de6e5_8da960a3c0b48191a74898256d846263"}
    protocol_pin = save("PROTOCOL_FROZEN.json", protocol)
    argv = [host_files["timeout"]["path"], "--signal=KILL", "20s", host_files["python"]["path"], "-I", "-S",
            str(ROOT / "launch_actual50_once.py"), protocol_pin["path"], protocol_pin["sha256"]]
    request_pin = save("REQUEST_FROZEN.json", {"schema": "hepta.hia.actual50-native-request.v1", "execution_key": KEY,
        "argv": argv, "cwd": str(ROOT), "protocol": protocol_pin, "requires_root_review_before_dispatch": True,
        "automatic_retry": False, "target_calls_cap": 1, "F32_only_reference_cap": 1})
    for group in (inputs, artifacts, source_files, fixtures, host_files):
        for item in group.values():
            read_pin(item)
    need(not (BASE / "actual50_run_v1").exists(), "still zero target execution")
    ready = {"schema": "hepta.hia.actual50-source-and-serialization-ready.v1", "execution_key": KEY,
             "protocol": protocol_pin, "request": request_pin, "source_files": source_files,
             "fixtures": fixtures, "source_and_serialization_only": True, "native_loads": 0, "native_calls": 0,
             "F32_reference_calls": 0, "full_interval_reference_calls": 0, "target_execution_root_absent": True,
             "preparation_own_CPU_seconds": time.process_time(), "preparation_wall_seconds": time.monotonic() - started,
             "awaits_separate_root_review": True}
    save("READY_FOR_REVIEW.json", ready)
    signal.alarm(0)
    print(json.dumps({"protocol": protocol_pin, "request": request_pin, "fixtures": fixtures,
                      "source_count": len(source_files), "native_calls": 0, "F32_reference_calls": 0}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
