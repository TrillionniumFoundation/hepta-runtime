"""One bounded after-only integer oracle over immutable completed native frames."""
import hashlib
import json
import os
from pathlib import Path
import signal
import struct
import sys
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
from support import need, read_pin, digest, decode, encode, create_bytes, bind_prior, OLD_PROTOCOL

COUNTS = (2048, 2048, 2048, 2048, 901)
REF_RECORD_BYTES = 1648
REF_CAPS = {f"REFERENCE{i:02d}.bin": 64 + n * REF_RECORD_BYTES for i, n in enumerate(COUNTS)}
FILE_CAPS = dict(REF_CAPS, **{"RESULT.json": 262144, "INPUT_BINDING.json": 131072,
                             "INPUT_AFTER.json": 131072, "IMPORTED_MODULES.json": 32768})
FRAME_MAGIC = 0x31524747414D5248
AXIS = tuple(i for i in range(98) if i not in (25, 29, 78))
FORBIDDEN_IMPORTS = {"ctypes", "numpy", "scipy", "torch", "subprocess", "socket",
                     "independent_reference", "real_inputs", "saved_actual_check",
                     "generate_midpoint_cut", "generate_program", "saved_projection_adapter"}


def source_and_host_check(p):
    for pin in p["sources"].values():
        read_pin(pin)
    for pin in p["host_files"].values():
        read_pin(pin)
    need(sys.version == p["host_version"] and str(Path(sys.executable).resolve()) == p["python"],
         "frozen Python runtime, distinct from old native host profile")


def main(protocol_path, expected_sha, output):
    started_cpu, started_wall = time.process_time_ns(), time.monotonic_ns()
    p_raw = Path(protocol_path).read_bytes()
    need(digest(p_raw) == expected_sha, "exact new frozen after-only protocol")
    p = decode(p_raw)
    root = Path(output)
    need(str(root) == p["worker_root"] and not root.exists(), "fresh output identity")
    root.mkdir(mode=0o700)
    files, finalization_errors, timings = {}, [], {}
    progress = {"frames_read": 0, "reference_parts_saved": 0, "full_output_matches": 0,
                "full_workspace_matches": 0, "M_matches": 0, "T_matches": 0,
                "C_matches": 0, "N_matches": 0, "D_matches": 0,
                "saved_call_and_MXCSR_records": 0, "mismatch_ordinals": []}
    counts = None
    pending = None
    error = None
    active_part_name = None
    active_part_buffer = None
    partial_part_saved = None
    arithmetic_complete = False
    source_binding_passed = input_after_passed = False

    def put(name, raw):
        need(name in FILE_CAPS and name not in files, "one declared create-only artifact")
        need(sum(v["bytes"] for v in files.values()) + len(raw) <= p["worker_output_cap"],
             "fixed complete output budget")
        pin = create_bytes(root / name, raw, FILE_CAPS[name])
        files[name] = pin

    def alarm_handler(signum, frame):
        raise TimeoutError("ordinary fixed worker wall limit")

    signal.signal(signal.SIGALRM, alarm_handler)
    signal.alarm(p["limits"]["child_alarm_seconds"])
    try:
        source_and_host_check(p)
        source_binding_passed = True
        bind_cpu, bind_wall = time.process_time_ns(), time.monotonic_ns()
        raw = bind_prior(p)
        put("INPUT_BINDING.json", encode({"passed": True, "old_protocol_sha256": OLD_PROTOCOL,
            "inputs": {k: {"bytes": len(v), "sha256": digest(v)} for k, v in raw.items()},
            "native_ELF_imports_or_loads": 0, "original_checker_calls": 0}))
        timings["input_binding_CPU_ns"] = time.process_time_ns() - bind_cpu
        timings["input_binding_wall_ns"] = time.monotonic_ns() - bind_wall
        # The independently written oracle is loaded only after its complete source pin.
        import independent_dyadic as oracle
        need(str(Path(oracle.__file__).resolve()) == p["sources"]["independent_dyadic"]["resolved_path"],
             "only frozen independent oracle source")
        counts = oracle.new_counts()
        calls = raw["calls"]
        need(len(calls) == 64 + 9188 * 256 and calls[:64] == struct.pack(
            "<8sIIII32s8x", b"MR9CALL1", 1, 256, 9188, 0, bytes.fromhex(OLD_PROTOCOL)),
            "complete original call stream, no reconstructed or fresh target")
        loop_cpu, loop_wall = time.process_time_ns(), time.monotonic_ns()
        ordinal = 0
        for part, count in enumerate(COUNTS):
            frame_data = raw[f"frames_{part:02d}"]
            first = part * 2048
            need(len(frame_data) == 64 + count * 1776 and frame_data[:64] == struct.pack(
                "<8sIIII32s8x", b"MR9PART1", 1, 1776, first, count, bytes.fromhex(OLD_PROTOCOL)),
                "complete pinned original cut frame page")
            output_records = bytearray(struct.pack("<8sIIII32s8x", b"MTCREF01", 1,
                REF_RECORD_BYTES, first, count, bytes.fromhex(expected_sha)))
            active_part_name = f"REFERENCE{part:02d}.bin"
            active_part_buffer = output_records
            for j in range(count):
                if ordinal % 128 == 0:
                    need(time.process_time_ns() - started_cpu < p["limits"]["cooperative_CPU_ns"],
                         "fixed cooperative CPU limit")
                pending = {"ordinal": ordinal, "phase": "saved_frame_binding"}
                offset = 64 + j * 1776
                frame = frame_data[offset:offset + 1776]
                h = struct.unpack_from("<16Q", frame)
                state, coordinate = h[11:13]
                need(h[:11] == (FRAME_MAGIC, 1, ordinal, 0, 64, 544, 1040,
                                4096, 4096, 4096, 64) and h[13:] == (0, 1, 0)
                     and 0 <= state < 319 and coordinate in AXIS,
                     "exact saved native frame axis, full u64 return and buffer extents")
                call = calls[64 + ordinal * 256:64 + (ordinal + 1) * 256]
                cv = struct.unpack_from("<16Q", call)
                need(cv[:5] == (ordinal, 0, state, coordinate, 0)
                     and cv[11:] == (1, 1, part, offset, 1776), "actual call/frame association")
                mx = tuple(struct.unpack_from("<I", call, 128 + k * 32 + 28)[0] for k in range(4))
                need(mx == cv[5:9] and mx[0] == mx[1] and mx[2] == mx[3]
                     and (mx[0] & 0xFFC0) == 0x1F80, "saved target preserve/caller restore profile")
                progress["saved_call_and_MXCSR_records"] += 1
                wire, actual_output, actual_work = frame[128:192], frame[192:736], frame[736:1776]
                progress["frames_read"] += 1
                pending = {"ordinal": ordinal, "state": state, "coordinate": coordinate,
                           "phase": "independent_integer_reference"}
                expected_output, expected_work = oracle.derive_expected(wire, counts)
                matches = [actual_work[208 * k:208 * (k + 1)] == expected_work[208 * k:208 * (k + 1)]
                           for k in range(5)]
                matches += [actual_output == expected_output, actual_work == expected_work]
                for name, matched in zip(("M", "T", "C", "N", "D"), matches[:5]):
                    progress[name + "_matches"] += int(matched)
                progress["full_output_matches"] += int(matches[5])
                progress["full_workspace_matches"] += int(matches[6])
                mask = sum(int(m) << k for k, m in enumerate(matches))
                if mask != 127:
                    progress["mismatch_ordinals"].append(ordinal)
                mode = struct.unpack_from("<Q", wire, 24)[0]
                control, nbits, dbits = struct.unpack_from("<3Q", expected_output, 40)
                record = (struct.pack("<8Q", ordinal, state, coordinate, mode, mask, control, nbits, dbits)
                          + expected_output + expected_work)
                need(len(record) == REF_RECORD_BYTES, "all independent expected bytes retained")
                output_records.extend(record)
                ordinal += 1
                pending = None
            # Whole page is written once with exact full readback.  If writing fails,
            # no retry is made; an unindexed partial file is retained by the parent.
            put(f"REFERENCE{part:02d}.bin", bytes(output_records))
            progress["reference_parts_saved"] += 1
            active_part_name = active_part_buffer = None
        timings["arithmetic_framing_comparison_and_retention_CPU_ns"] = time.process_time_ns() - loop_cpu
        timings["arithmetic_framing_comparison_and_retention_wall_ns"] = time.monotonic_ns() - loop_wall
        need(ordinal == 9093 and counts["reference_intents"] == counts["reference_returns"] == 9093
             and counts["product_rows"] == 8901 and counts["bias_rows"] == 192
             and counts["finite_word_decodes"] == 27279 and counts["signed_midpoint_additions"] == 9093
             and counts["numeric_predecessor_steps"] == 9093 and counts["exact_doublings"] == 9093
             and counts["bias_signed_subtractions"] == 192 and counts["slot_serializations"] == 45465,
             "complete original fixed branch/operation counts")
        arithmetic_complete = True
    except BaseException:
        error = traceback.format_exc()[-12000:]
        if active_part_name is not None and active_part_buffer is not None:
            if not (root / active_part_name).exists():
                try:
                    put(active_part_name, bytes(active_part_buffer))
                    partial_part_saved = {"name": active_part_name,
                        "complete_reference_records": (len(active_part_buffer) - 64) // REF_RECORD_BYTES,
                        "declared_full_page_not_completed": True}
                except BaseException:
                    finalization_errors.append(traceback.format_exc()[-6000:])
            else:
                finalization_errors.append("An existing failed/partial page is retained without rewrite: "
                                           + active_part_name)
    finally:
        signal.alarm(0)
        try:
            after = {k: {"bytes": len(read_pin(v)), "sha256": v["sha256"]} for k, v in p["inputs"].items()}
            source_and_host_check(p)
            put("INPUT_AFTER.json", encode({"passed": True, "inputs": after,
                                          "sources_and_host_unchanged": True}))
            input_after_passed = True
        except BaseException:
            finalization_errors.append(traceback.format_exc()[-6000:])
        try:
            modules = {k: getattr(v, "__file__", None) for k, v in sorted(sys.modules.items())}
            bad = sorted(k for k in modules if k.split(".")[0] in FORBIDDEN_IMPORTS)
            need(not bad, "no target, legacy checker, FP library, native loader or process imports")
            put("IMPORTED_MODULES.json", encode({"modules": modules, "forbidden_loaded": bad}))
        except BaseException:
            finalization_errors.append(traceback.format_exc()[-6000:])
        result = {"schema": "hepta.saved-cut-independent-dyadic.after-only.v1", "key": p["key"],
            "protocol_sha256": expected_sha, "old_protocol_sha256": OLD_PROTOCOL,
            "arithmetic_complete": arithmetic_complete, "pending": pending, "error": error,
            "passed": bool(arithmetic_complete and not error and not progress["mismatch_ordinals"]
                           and input_after_passed and source_binding_passed and not finalization_errors),
            "progress": progress, "arithmetic_counts": counts, "operation_times": timings,
            "finalization_errors": finalization_errors, "files_before_result": files,
            "partial_part_saved": partial_part_saved,
            "worker_CPU_ns_before_result": time.process_time_ns() - started_cpu,
            "worker_wall_ns_before_result": time.monotonic_ns() - started_wall,
            "new_native_ELF_load_compile_projection_aggregate_inverse_Actor_DP_solver_training": 0,
            "original_checker_reference_decoder_calls": 0, "new_integer_reference_rows_limit": 9093,
            "new_synthetic_cases": 0, "host_float_numerical_operations": 0,
            "actual_original_M_T_C_preserved_unmodified": True,
            "same_saved_input_independent_semantics_only": True,
            "full_planner_quality_NDU_production_general_machine_proof": False,
            "partial_file_is_not_a_complete_reference_record": True,
            "timing_scope": "new checker only; old native cost and full project costs excluded"}
        put("RESULT.json", encode(result))
    print(json.dumps({"passed": result["passed"], "reference_returns": 0 if counts is None else counts["reference_returns"],
                      "reference_parts_saved": progress["reference_parts_saved"]}, sort_keys=True))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main(*sys.argv[1:]))
