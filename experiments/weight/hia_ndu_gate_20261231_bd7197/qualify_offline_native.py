# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute an independently built v8 compatibility kernel, never an MCP job.

Run in a disposable process. The shared object is bound to OFFLINE_V8_BUILD;
the installed v9 request remains UNKNOWN regardless of this result.
"""

import argparse
import ctypes
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess
import sys
import time

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent
TOOLCHAIN_COMMIT = "f33d8da316de8fdf27b504371f1a5310997ff548"
ENTRY = "ndu128_q16_buffers"
EXPORTS = ((ENTRY, 2049),)


def invoke(function, raw, *, output_size=8):
    # Distinct live allocations with visible guards, passed synchronously.
    source_image = b"\xa5" * 16 + raw + b"\xa5" * 16
    dest_image = b"\x5a" * 16 + b"\xcc" * output_size + b"\x5a" * 16
    source = ctypes.create_string_buffer(source_image, len(source_image))
    dest = ctypes.create_string_buffer(dest_image, len(dest_image))
    started = time.perf_counter_ns()
    returned = function(ctypes.addressof(source) + 16, len(raw),
                        ctypes.addressof(dest) + 16, output_size)
    elapsed = time.perf_counter_ns() - started
    output = bytes(dest)[16:16 + output_size]
    assert bytes(source) == source_image
    assert bytes(dest)[:16] == b"\x5a" * 16
    assert bytes(dest)[16 + output_size:] == b"\x5a" * 16
    return {"abi_status": returned >> 32, "core_status": returned & 0xffffffff,
            "output_hex": output.hex(), "output_sha256": sha256(output).hexdigest(),
            "input_sha256": sha256(raw).hexdigest(), "source_unchanged": True,
            "destination_canaries_unchanged": True, "native_nanoseconds": elapsed}


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--toolchain", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    started = time.monotonic()
    toolchain = args.toolchain.resolve()
    actual_head = subprocess.check_output(["git", "-C", str(toolchain), "rev-parse", "HEAD"], text=True).strip()
    assert actual_head == TOOLCHAIN_COMMIT
    assert not subprocess.check_output(["git", "-C", str(toolchain), "status", "--porcelain", "--untracked-files=no"], text=True)
    sys.path.insert(0, str(toolchain))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_agent_buffers import reference_observation
    from q16_gate import reference

    source = (ROOT / "ndu128_q16_buffers_v8.hepta").read_bytes()
    build = json.loads((ROOT / "OFFLINE_V8_BUILD.json").read_text())
    assert sha256(source).hexdigest() == build["source_sha256"]
    artifact = ROOT / "ndu128_q16_buffers_v8.so"
    assert sha256(artifact.read_bytes()).hexdigest() == build["build"]["artifact_sha256"]
    program = assemble_program(source)
    assert program.sha256 == build["core_sha256"]
    library = ctypes.CDLL(str(artifact))
    function = getattr(library, ENTRY)
    function.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
    function.restype = ctypes.c_uint64
    planned = json.loads((ROOT / "Q16_ACTUAL_LAWS_RESULT.json").read_text())["native_workloads_prepared"]
    comparisons = []
    for batch in planned:
        raw_workload = (ROOT / batch["file"]).read_bytes()
        assert sha256(raw_workload).hexdigest() == batch["sha256"]
        workload = json.loads(raw_workload)
        for name, old_case in zip(batch["case_ids"], workload["cases"]):
            raw = bytes.fromhex(old_case["arguments"][0]["bytes_hex"])
            expected = old_case["expected"]["values"][0]
            assert expected == reference(raw)["packed"]
            case = {"function": ENTRY, "arguments": [old_case["arguments"][0],
                                                      {"byte_length": 8, "fill_byte": 204}]}
            vm = reference_observation(program, case, EXPORTS, steps=1000000, heap=0)
            assert vm["status"] == "returned", (name, vm)
            assert vm["values"] == [expected & 3]
            observed = invoke(function, raw)
            output_word, = struct.unpack("<Q", bytes.fromhex(observed["output_hex"]))
            assert observed["abi_status"] == 0 and observed["core_status"] == (expected & 3)
            assert output_word == expected
            assert vm["buffers"][0]["sha256"] == observed["input_sha256"]
            assert vm["buffers"][1]["sha256"] == observed["output_sha256"]
            comparisons.append({"case_id": name, "expected_packed": expected,
                                "observed_packed": output_word, "native": observed,
                                "core_vm": vm})
    output_rejections = []
    law = struct.pack("<256d", *([-1.0] * 256))
    for size in (0, 7, 9):
        result = invoke(function, law, output_size=size)
        assert result["abi_status"] == 0 and result["core_status"] == 3
        assert result["output_hex"] == (b"\xcc" * size).hex()
        output_rejections.append({"output_bytes": size, **result})
    module_hashes = {}
    for name, module in list(sys.modules.items()):
        path = getattr(module, "__file__", None)
        if name.startswith("hepta.") and path and Path(path).is_file():
            module_hashes[str(Path(path).relative_to(toolchain))] = sha256(Path(path).read_bytes()).hexdigest()
    assert subprocess.check_output(["git", "-C", str(toolchain), "rev-parse", "HEAD"], text=True).strip() == actual_head
    assert sha256(artifact.read_bytes()).hexdigest() == build["build"]["artifact_sha256"]
    report = {"schema": "hepta.ndu128.offline-native-qualification.v1", "status": "passed",
              "scope": "independent local v8 byte compatibility native execution; not installed-worker v9 evidence",
              "toolchain_commit": actual_head, "source_sha256": sha256(source).hexdigest(),
              "core_sha256": program.sha256, "artifact_sha256": build["build"]["artifact_sha256"],
              "object_sha256": build["object_sha256"], "imported_module_sha256": module_hashes,
              "planned_case_count": len(comparisons), "actual_model_law_cases": 36,
              "native_calls": len(comparisons) + len(output_rejections),
              "core_vm_calls": len(comparisons), "comparisons": comparisons,
              "output_length_rejections": output_rejections,
              "installed_v9_source_operation_status": "unknown", "installed_native_calls": 0,
              "changed_profiles": False, "changed_permissions": False,
              "changed_environment_selectors": False, "new_model_candidates": 0,
              "model_forward_calls": 0, "training_steps": 0, "model_adoptions": 0,
              "universal_lowering_refinement_proved": False,
              "elapsed_seconds": time.monotonic() - started}
    with args.out.open("x") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
        stream.write("\n")
    print(json.dumps({k: report[k] for k in ("status", "scope", "planned_case_count",
          "actual_model_law_cases", "native_calls", "core_vm_calls", "elapsed_seconds",
          "source_sha256", "artifact_sha256", "installed_native_calls")}))


if __name__ == "__main__":
    main()
