#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One frozen public unary batch, with fused and unfused native conditions."""
import ctypes
import hashlib
import json
import math
import os
from pathlib import Path
import re
import resource
import signal
import struct
import subprocess
import sys
import time
import traceback
from prefix_io import retain_timeout

START = time.monotonic()
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
OUT = Path(os.environ["RUNNER_TEMP"]) / "renewal-numpy-tanh-compat"
OUT.mkdir(mode=0o700, exist_ok=True)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def save(name, raw):
    with (OUT / name).open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return {"bytes": len(raw), "sha256": digest(raw)}


def save_json(name, value):
    return save(name, (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode())


def verify_source():
    raw = (HERE / "PROTOCOL.json").read_bytes()
    protocol = json.loads(raw)
    for relative, expected in protocol["source_sha256"].items():
        if digest((REPO / relative).read_bytes()) != expected:
            raise ValueError("source identity: " + relative)
    source = (HERE / "vendor/loops_hyperbolic.dispatch.cpp.src").read_text()
    original = {}
    for name in ("lut18x16", "lut16x18"):
        block = source.split(name + "[] = {", 1)[1].split("};", 1)[0]
        original[name] = [int(word, 16) for word in re.findall(r"0x([0-9a-fA-F]+)ull", block)]
        if len(original[name]) != 288:
            raise ValueError("complete original coefficient table")
    rust = (HERE / "src/coefficients.rs").read_text().split("= [", 1)[1]
    port = [int(word.replace("_", ""), 16) for word in re.findall(r"0x([0-9a-fA-F_]+)", rust)]
    if port != original["lut16x18"]:
        raise ValueError("all 288 derived coefficient words")
    if any(original["lut18x16"][i * 18 + j] != port[j * 16 + i] for i in range(16) for j in range(18)):
        raise ValueError("original interval-major and coefficient-major tables differ")
    coefficient_bytes = b"".join(struct.pack("<Q", word) for word in port)
    if digest(coefficient_bytes) != protocol["coefficient_le_u64_sha256"]:
        raise ValueError("coefficient byte identity")
    return protocol, digest(raw)


def difference(left, right):
    if len(left) != len(right) or len(left) % 8:
        raise ValueError("complete comparison extent")
    mismatch, maximum, absolute, first = 0, 0, 0.0, []
    for offset in range(0, len(left), 8):
        a, b = left[offset:offset + 8], right[offset:offset + 8]
        if a == b:
            continue
        mismatch += 1
        wa, wb = int.from_bytes(a, "little"), int.from_bytes(b, "little")
        oa = (~wa & ((1 << 64) - 1)) if wa >> 63 else wa ^ (1 << 63)
        ob = (~wb & ((1 << 64) - 1)) if wb >> 63 else wb ^ (1 << 63)
        maximum = max(maximum, abs(oa - ob))
        absolute = max(absolute, abs(struct.unpack("<d", a)[0] - struct.unpack("<d", b)[0]))
        if len(first) < 12:
            first.append({"row": offset // 8, "left_f64_le_hex": a.hex(), "right_f64_le_hex": b.hex()})
    return {"compared_words": len(left) // 8, "mismatched_words": mismatch,
            "bit_equal": mismatch == 0, "max_ulp_distance_decimal": str(maximum),
            "max_absolute_difference": absolute, "first_differences": first}


def run():
    work = {"numpy_vector_calls_attempted": 0, "numpy_vector_calls_completed": 0,
            "numpy_words_completed": 0, "native_children_attempted": 0,
            "native_fused_words_completed": None, "native_unfused_words_completed": None,
            "original_libc_words_recomputed": 0, "new_hidden_forwards": 0,
            "model_head_forwards": 0, "graph_calls": 0, "neural_gradients": 0,
            "optimizer_calls": 0, "checkpoint_calls": 0}
    result = {"schema": "hepta.renewal.numpy-tanh-cross-dispatch.v2", "complete": False,
              "compatibility_gate_pass": False, "work": work,
              "old_checkpoint_mismatch_cause_identified": False,
              "original_five_parent_gate_changed": False,
              "all_finite_f64_equivalence_proven": False,
              "production_kernel_changed": False, "old_libc_result_recomputed": False,
              "native_timeout_observations": []}
    before_child = resource.getrusage(resource.RUSAGE_CHILDREN)
    child, reaped, returned, stderr, error = None, False, b"", b"", None
    try:
        protocol, protocol_sha = verify_source()
        result["protocol_sha256"] = protocol_sha
        for name in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"):
            if os.environ.get(name) != "1":
                raise ValueError("single numerical thread required")
        if any(os.environ.get(name) for name in ("NPY_DISABLE_CPU_FEATURES", "NPY_ENABLE_CPU_FEATURES", "NPY_CPU_DISPATCH")):
            raise ValueError("NumPy dispatch override prohibited")
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
        import numpy as np
        if np.__version__ != "2.3.5":
            raise ValueError("frozen NumPy version")
        extension_sha = digest(Path(np._core._multiarray_umath.__file__).read_bytes())
        dispatch = np.lib.introspect.opt_func_info(func_name="^tanh$", signature="float64")
        result["numeric_environment"] = {"numpy": np.__version__, "python": sys.version,
            "numpy_extension_sha256": extension_sha, "tanh_dispatch": dispatch,
            "cpu_affinity": sorted(os.sched_getaffinity(0)),
            "python_executable_sha256": digest(Path(sys.executable).resolve().read_bytes()),
            "compiler_source_closure_attested": False}
        if extension_sha != protocol["historical_numpy_extension_sha256"]:
            raise ValueError("NumPy extension differs from original public diagnostic")
        current = dispatch.get("tanh", {}).get("dd", {}).get("current")
        if protocol["allowed_fma_dispatches"] != ["AVX2", "AVX512_SKX"]:
            raise ValueError("exact predeclared two-dispatch family required")
        result["historical_same_dispatch_satisfied"] = current == "AVX512_SKX"
        if current not in protocol["allowed_fma_dispatches"]:
            raise ValueError("predeclared native-FMA dispatch unavailable")
        reader = ctypes.CDLL(str((OUT / "mxcsr.so").resolve()))
        reader.hepta_read_mxcsr.argtypes = []
        reader.hepta_read_mxcsr.restype = ctypes.c_uint
        csr = lambda: int(reader.hepta_read_mxcsr())
        result["numeric_environment"].update(mxcsr_reader_sha256=digest((OUT / "mxcsr.so").read_bytes()),
                                              mxcsr_before_hex=hex(csr()))
        if csr() & 0xe040:
            raise ValueError("RN and gradual underflow required")
        words = (HERE / "INPUT_WORDS.txt").read_text().split()
        if len(words) != 3164 or any(re.fullmatch(r"[0-9a-f]{16}", word) is None for word in words):
            raise ValueError("original complete input words")
        raw = b"".join(bytes.fromhex(word) for word in words)
        values = np.frombuffer(raw, dtype="<f8").copy()
        if not np.isfinite(values).all():
            raise ValueError("finite inputs required")
        result["input_words"] = save("INPUT_WORDS.bin", raw)
        frame = b"HTACMP1\0" + struct.pack("<I", len(words)) + raw
        result["input_frame"] = save("INPUT_FRAME.bin", frame)
        work["numpy_vector_calls_attempted"] += 1
        numpy_output = np.asarray(np.tanh(values), dtype="<f8").tobytes()
        work["numpy_vector_calls_completed"] += 1
        work["numpy_words_completed"] = len(words)
        result["numpy_output"] = save("NUMPY_OUTPUT.bin", numpy_output)
        result["historical_numpy_output_exact"] = digest(numpy_output) == protocol["historical_numpy_output_sha256"]
        if not result["historical_numpy_output_exact"]:
            raise ValueError("original NumPy reference bytes not reproduced")
        binary = HERE / "target/release/hepta-numpy-tanh-compat"
        result["native_elf_sha256"] = digest(binary.read_bytes())
        work["native_children_attempted"] += 1
        child = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True)
        try:
            returned, stderr = child.communicate(frame, timeout=10)
            reaped = True
        except subprocess.TimeoutExpired as expired:
            returned, stderr = retain_timeout(expired, "FIRST_TIMEOUT",
                result["native_timeout_observations"], save, returned, stderr)
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                returned, stderr = child.communicate(timeout=5)
                reaped = True
            except subprocess.TimeoutExpired as cleanup_expired:
                returned, stderr = retain_timeout(cleanup_expired, "CLEANUP_TIMEOUT",
                    result["native_timeout_observations"], save, returned, stderr)
                raise
            raise TimeoutError("native unary child exceeded 10 seconds")
        result["native_response"] = save("NATIVE_RESPONSE.bin", returned)
        result["native_stderr"] = save("NATIVE_STDERR.bin", stderr)
        if child.returncode != 0 or stderr or len(returned) != 20 + 32 * len(words):
            raise ValueError("complete bounded native response")
        if returned[:12] != b"HTACMR1\0" + struct.pack("<I", len(words)):
            raise ValueError("response magic and count")
        native_before, native_after = struct.unpack("<II", returned[12:20])
        result["numeric_environment"].update(native_mxcsr_before_hex=hex(native_before),
                                              native_mxcsr_after_hex=hex(native_after))
        if (native_before | native_after) & 0xe040:
            raise ValueError("native numeric mode mismatch")
        fused, unfused, indices = bytearray(), bytearray(), bytearray()
        for row, word in enumerate(words):
            record = returned[20 + 32 * row:52 + 32 * row]
            if record[:8] != bytes.fromhex(word):
                raise ValueError("input word echo differs")
            if int.from_bytes(record[24:32], "little") > 15:
                raise ValueError("native interval out of bounds")
            fused.extend(record[8:16])
            unfused.extend(record[16:24])
            indices.extend(record[24:32])
        fused, unfused = bytes(fused), bytes(unfused)
        result["fused_output"] = save("FUSED_OUTPUT.bin", fused)
        result["unfused_output"] = save("UNFUSED_OUTPUT.bin", unfused)
        result["interval_indices"] = save("INTERVAL_INDICES.bin", bytes(indices))
        if not np.isfinite(np.frombuffer(fused, dtype="<f8")).all() or not np.isfinite(np.frombuffer(unfused, dtype="<f8")).all():
            raise ValueError("nonfinite native output")
        work["native_fused_words_completed"] = len(words)
        work["native_unfused_words_completed"] = len(words)
        work["fused_mul_add_calls_completed"] = 16 * len(words)
        work["unfused_multiply_add_pairs_completed"] = 16 * len(words)
        result["fused_vs_numpy"] = difference(fused, numpy_output)
        result["unfused_vs_numpy"] = difference(unfused, numpy_output)
        result["fused_vs_unfused"] = difference(fused, unfused)
        result["numeric_environment"]["mxcsr_after_hex"] = hex(csr())
        if csr() & 0xe040:
            raise ValueError("Python numeric mode changed")
        if any(output[:16] != raw[:16] for output in (fused, unfused, numpy_output)):
            raise ValueError("signed-zero output words differ")
        _, final_protocol_sha = verify_source()
        if final_protocol_sha != protocol_sha or digest(binary.read_bytes()) != result["native_elf_sha256"]:
            raise ValueError("source or ELF changed during execution")
        result["complete"] = True
        result["compatibility_gate_pass"] = result["fused_vs_numpy"]["bit_equal"]
        result["scope"] = "Exactly the original 3164 public input words, unchanged original full NumPy output SHA, and the observed member of the predeclared AVX2/AVX512_SKX family. No universal f64, original same-dispatch qualification or checkpoint-cause claim."
        if not result["compatibility_gate_pass"]:
            raise ValueError("strict fused-vs-NumPy byte gate failed")
    except BaseException:
        error = traceback.format_exc()
    finally:
        if child is not None and not reaped:
            try:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                returned, stderr = child.communicate(timeout=5)
                reaped = True
            except BaseException as cleanup_error:
                if isinstance(cleanup_error, subprocess.TimeoutExpired):
                    returned, stderr = retain_timeout(cleanup_error, "FINAL_CLEANUP_TIMEOUT",
                        result["native_timeout_observations"], save, returned, stderr)
                error = (error or "") + traceback.format_exc()
        if child is not None:
            for name, raw_output in (("NATIVE_RESPONSE.bin", returned), ("NATIVE_STDERR.bin", stderr)):
                if not (OUT / name).exists():
                    save(name, raw_output)
        after_child = resource.getrusage(resource.RUSAGE_CHILDREN)
        child_cpu = after_child.ru_utime + after_child.ru_stime - before_child.ru_utime - before_child.ru_stime
        own = resource.getrusage(resource.RUSAGE_SELF)
        cpu = own.ru_utime + own.ru_stime + child_cpu
        wall = time.monotonic() - START
        costs_pass = cpu <= 10 and wall <= 20
        result.update(error=error, child_reaped=reaped, child_exit_code=None if child is None else child.returncode,
                      waited_child_cpu_seconds_prefix=child_cpu,
                      complete_child_cpu_seconds=child_cpu if reaped else None,
                      driver_and_waited_cpu_seconds_prefinal=cpu, entry_wall_seconds_prefinal=wall,
                      cost_limits_pass=costs_pass, science_cpu_limit=10, science_wall_limit=20,
                      failed_partial_native_work_unknown=child is not None and work["native_fused_words_completed"] is None,
                      cost_scope="Driver cumulative CPU plus waited child; wall after stdlib imports. Final serialization/exit tail unobserved. Build/setup/new compiled cancellation control separate; six native plus two prefix controls retained from original source-qualified run.")
        result["qualification_pass"] = result["complete"] and result["compatibility_gate_pass"] and costs_pass and error is None and reaped
        save_json("RESULT.json", result)
        print("NUMPY_TANH_COMPAT_RESULT " + json.dumps(result, sort_keys=True, allow_nan=False))
    if not result["qualification_pass"]:
        raise SystemExit(1)


if sys.argv[1:] == ["bind"]:
    protocol, protocol_sha = verify_source()
    record = {"source": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO).decode().strip(),
              "protocol_sha256": protocol_sha, "source_sha256": protocol["source_sha256"],
              "rustc": subprocess.check_output(["rustc", "--version"]).decode().strip(),
              "coefficient_words_verified": 288, "two_original_tables_transpose_identical": True}
    save_json("SOURCE.json", record)
    print("NUMPY_TANH_COMPAT_SOURCE " + json.dumps(record, sort_keys=True))
elif sys.argv[1:] == ["run"]:
    run()
else:
    raise SystemExit("usage: qualify.py bind|run")
