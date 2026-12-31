# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""New independent ROG qualification after loss of the former /tmp outputs.

This does not restore, replace, or relabel the historical native result. The
installed HIA v9 operation remains UNKNOWN. No model execution or training.
"""

import argparse
from collections import Counter
import ctypes
from hashlib import sha256
import json
from pathlib import Path
import platform
import struct
import subprocess
import sys
import time
import traceback

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
COMMIT = "f33d8da316de8fdf27b504371f1a5310997ff548"
ENTRY = "ndu128_q16_buffers"
EXPORTS = ((ENTRY, 2049),)


def write_json(path, data, *, compact=False):
    raw = (json.dumps(data, sort_keys=True, indent=None if compact else 2,
                      separators=(",", ":") if compact else None,
                      allow_nan=False) + "\n").encode()
    with path.open("xb") as stream:
        stream.write(raw)
    return sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--toolchain", type=Path, required=True)
    parser.add_argument("--laws", type=Path, required=True)
    args = parser.parse_args()
    started = time.monotonic()
    out = ROOT / "rog_r1"
    out.mkdir(exist_ok=False)
    report = {"schema": "hepta.ndu128.requalification.v1", "run_id": "rog-bd7197-20261231-r1",
              "status": "started", "scope": "new independent ROG offline v8 qualification",
              "historical_raw_report_recovered": False,
              "historical_report_sha256": "358efd4e7caa2ccaf40526e55d1d761b3225fe5523a895869aad87baf04e21a6",
              "installed_v9_source_operation_status": "unknown", "installed_native_calls": 0,
              "new_model_candidates": 0, "model_forward_calls": 0, "training_steps": 0,
              "model_adoptions": 0, "changed_profiles": False, "changed_permissions": False,
              "changed_environment_selectors": False,
              "universal_lowering_refinement_proved": False,
              "cpu_quota_percent_requested": 25, "memory_max_bytes_requested": 536870912,
              "nice_requested": 19, "host": platform.node(), "comparisons": []}
    try:
        import q16_gate as gate
        import ndu128_reference as exact
        import qualify_q16 as preparation
        from qualify_offline_native import invoke
        toolchain = args.toolchain.resolve()
        head = subprocess.check_output(["git", "-C", str(toolchain), "rev-parse", "HEAD"], text=True).strip()
        assert head == COMMIT
        assert not subprocess.check_output(["git", "-C", str(toolchain), "status", "--porcelain", "--untracked-files=no"], text=True)
        meta = {Path(row["path"]).name: row for row in json.loads((ROOT / "ORIGINAL_FILE_META.json").read_text())}
        for name in ("q16_gate.py", "ndu128_reference.py", "qualify_q16.py", "qualify_offline_native.py",
                     "ndu128_q16_buffers_v8.hepta", "ndu128_q16_buffers_v9.hepta"):
            assert sha256((ROOT / name).read_bytes()).hexdigest() == meta[name]["sha256"]
        laws_raw = args.laws.read_bytes()
        assert sha256(laws_raw).hexdigest() == preparation.LAW_SHA256
        laws = json.loads(laws_raw)
        mapping = {row["case_id"]: row for row in laws["cases"]}
        assert len(mapping) == 36
        cases, host_rows = [], []
        for row in laws["cases"]:
            baseline = mapping[row["parent_case_id"]]
            before = exact.encode_law(baseline["values"])
            after = exact.encode_law(row["values"])
            assert sha256(before).hexdigest() == baseline["f64le_sha256"]
            assert sha256(after).hexdigest() == row["f64le_sha256"]
            answer = gate.reference(before + after)
            order = exact.compare_exact(baseline["values"], row["values"])
            assert answer["status"] in (0, 1, 2)
            if answer["status"]: assert order == (1 if answer["status"] == 1 else -1)
            decimal_delta = preparation.assert_interval(baseline["values"], row["values"], answer)
            f_error = abs(exact.evaluate_f64(row["values"])["F"] - row["expected_f"])
            assert f_error <= 2e-16
            du = row["expected_u"] - baseline["expected_u"]
            assert ((du > 0) - (du < 0)) == order
            host_rows.append({"case_id": row["case_id"], "exact_order": order,
                              "decimal100_delta_F": decimal_delta,
                              "F64_difference_from_source": f_error, "expected_delta_U": du, **answer})
            cases.append((row["case_id"], before + after, answer))
        cases.extend(("control/" + name, raw, answer) for name, raw, answer in preparation.make_controls())
        report["host_checks"] = preparation.quantization_checks()
        report["host_comparisons"] = host_rows
        report["gate_counts"] = dict(Counter(row["status"] for row in host_rows))
        report["exact_order_counts"] = dict(Counter(row["exact_order"] for row in host_rows))
        report["law_input_sha256"] = sha256(laws_raw).hexdigest()

        # Restore deterministic workload bytes and admit only original-hash matches.
        recovered_workloads = []
        for index in range(0, len(cases), 6):
            subset = cases[index:index + 6]
            logical = {"schema": "hepta.hia.agent.workload.v2",
                       "foreign_buffer_exports": [{"function": gate.TARGET, "max_buffer_bytes": 2049}],
                       "cases": [preparation.native_case(raw, answer["packed"]) for _, raw, answer in subset],
                       "warmup_iterations": 0, "repetitions": 1}
            buffered = json.loads(json.dumps(logical))
            buffered["foreign_buffer_exports"][0]["function"] = ENTRY
            for case in buffered["cases"]:
                case["function"] = ENTRY
                raw = bytes.fromhex(case["arguments"][0]["bytes_hex"])
                packed = case["expected"]["values"][0]
                case["arguments"].append({"byte_length": 8, "fill_byte": 204})
                case["expected"] = {"status": "returned", "values": [packed & 3], "buffers": [
                    {"argument": 0, "kind": "readbuf", "byte_length": len(raw), "sha256": sha256(raw).hexdigest()},
                    {"argument": 1, "kind": "mutbuf", "byte_length": 8,
                     "sha256": sha256(struct.pack("<Q", packed)).hexdigest()}]}
            for prefix, document in (("", logical), ("BUFFER_", buffered)):
                name = f"{prefix}WORKLOAD_{index // 6:02d}.json"
                data = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()
                assert sha256(data).hexdigest() == meta[name]["sha256"], name
                target = ROOT / name
                if target.exists(): assert target.read_bytes() == data
                else:
                    with target.open("xb") as stream: stream.write(data)
                recovered_workloads.append({"file": name, "sha256": sha256(data).hexdigest()})
        report["exact_recovered_workloads"] = recovered_workloads

        sys.path.insert(0, str(toolchain))
        from hepta.hia_agent_assembly import assemble_program
        from hepta.hia_program_native import emit_program_machine, compile_program_machine
        from hepta.hia_agent_buffers import reference_observation
        from hepta.hia_agent_contract import validate, WORKLOAD_SCHEMA
        for item in recovered_workloads:
            if item["file"].startswith("BUFFER_"):
                validate(json.loads((ROOT / item["file"]).read_text()), WORKLOAD_SCHEMA)
        source = (ROOT / "ndu128_q16_buffers_v8.hepta").read_bytes()
        program = assemble_program(source)
        image = emit_program_machine(program, foreign_buffer_exports=EXPORTS)
        commands = []
        artifact = out / "ndu128_q16_buffers_v8_rog_r1.so"
        build = compile_program_machine(image, program=program, output=artifact, kind="shared",
                                        command_log=commands, timeout_seconds=30)
        (out / "ndu128_q16_buffers_v8_rog_r1.o").write_bytes(image.object_bytes)
        (out / "ndu128_q16_buffers_v8_rog_r1.core.json").write_bytes(program.canonical_bytes)
        write_json(out / "ROG_REQUALIFICATION_BUILD.json", {"toolchain_commit": head,
            "toolchain_root": str(toolchain), "source_sha256": sha256(source).hexdigest(),
            "build": build, "commands": commands})
        report.update(toolchain_commit=head, toolchain_root=str(toolchain), source_sha256=sha256(source).hexdigest(),
                      core_sha256=program.sha256, object_sha256=image.sha256,
                      artifact_sha256=build["artifact_sha256"])
        library = ctypes.CDLL(str(artifact))
        function = getattr(library, ENTRY)
        function.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
        function.restype = ctypes.c_uint64
        for name, raw, answer in cases:
            case = {"function": ENTRY, "arguments": [{"bytes_hex": raw.hex()},
                                                      {"byte_length": 8, "fill_byte": 204}]}
            vm = reference_observation(program, case, EXPORTS, steps=1000000, heap=0)
            assert vm["status"] == "returned" and vm["values"] == [answer["status"]]
            native = invoke(function, raw)
            assert native["abi_status"] == 0 and native["core_status"] == answer["status"]
            assert struct.unpack("<Q", bytes.fromhex(native["output_hex"]))[0] == answer["packed"]
            assert vm["buffers"][0]["sha256"] == native["input_sha256"]
            assert vm["buffers"][1]["sha256"] == native["output_sha256"]
            report["comparisons"].append({"case_id": name, "expected_packed": answer["packed"],
                                          "native": native, "core_vm": vm})
        rejections = []
        for size in (0, 7, 9):
            observed = invoke(function, struct.pack("<256d", *([-1.0] * 256)), output_size=size)
            assert observed["abi_status"] == 0 and observed["core_status"] == 3
            assert observed["output_hex"] == (b"\xcc" * size).hex()
            rejections.append({"output_bytes": size, **observed})
        report["output_length_rejections"] = rejections
        report.update(status="passed", native_calls=55, core_vm_calls=52, actual_model_law_cases=36)
        report["imported_module_sha256"] = {
            str(Path(module.__file__).relative_to(toolchain)): sha256(Path(module.__file__).read_bytes()).hexdigest()
            for name, module in list(sys.modules.items())
            if name.startswith("hepta.") and getattr(module, "__file__", None) and Path(module.__file__).is_file()}
        assert sha256(artifact.read_bytes()).hexdigest() == report["artifact_sha256"]
        assert subprocess.check_output(["git", "-C", str(toolchain), "rev-parse", "HEAD"], text=True).strip() == head
    except Exception as exc:
        report.update(status="failed", error_type=type(exc).__name__, error=str(exc), traceback=traceback.format_exc())
        raise
    finally:
        report["elapsed_seconds"] = time.monotonic() - started
        report["source_files_sha256"] = {f.name: sha256(f.read_bytes()).hexdigest() for f in ROOT.glob("*.py")}
        digest = write_json(out / "ROG_REQUALIFICATION_RESULT.json", report)
        print(json.dumps({k: report.get(k) for k in ("status", "scope", "native_calls", "core_vm_calls",
              "actual_model_law_cases", "gate_counts", "artifact_sha256", "elapsed_seconds")}
              | {"result_sha256": digest}, sort_keys=True))


if __name__ == "__main__":
    main()
