#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One fixed public unary batch; no checkpoint, encoder, graph or solver."""
import ctypes
import hashlib
import json
import math
import os
from pathlib import Path
import resource
import struct
import subprocess
import sys
import time
import traceback

START = time.monotonic()
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
OUT = Path(os.environ["RUNNER_TEMP"])/"renewal-tanh-diagnostic"
OUT.mkdir(mode=0o700, exist_ok=True)
digest = lambda raw: hashlib.sha256(raw).hexdigest()


def save(name, raw):
    with (OUT/name).open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    return dict(bytes=len(raw), sha256=digest(raw))


def save_json(name, value):
    return save(name, (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+"\n").encode())


def verify():
    raw = (HERE/"PROTOCOL.json").read_bytes()
    protocol = json.loads(raw)
    for path, expected in protocol["source_sha256"].items():
        if digest((REPO/path).read_bytes()) != expected:
            raise ValueError("source identity: "+path)
    return protocol, digest(raw)


def difference(left, right):
    if len(left) != len(right) or len(left) % 8:
        raise ValueError("complete unary result extent")
    mismatches, maximum, absolute, first = 0, 0, 0.0, []
    def ordered(raw):
        word = int.from_bytes(raw, "little")
        return (~word & ((1 << 64)-1)) if word >> 63 else word ^ (1 << 63)
    for row in range(len(left)//8):
        a, b = left[row*8:row*8+8], right[row*8:row*8+8]
        if a != b:
            mismatches += 1
            maximum = max(maximum, abs(ordered(a)-ordered(b)))
            absolute = max(absolute, abs(struct.unpack("<d",a)[0]-struct.unpack("<d",b)[0]))
            if len(first) < 12:
                first.append(dict(row=row, left_f64_le_hex=a.hex(), right_f64_le_hex=b.hex()))
    return dict(compared_words=len(left)//8, mismatched_words=mismatches, bit_equal=mismatches==0,
        max_ulp_distance_decimal=str(maximum), max_absolute_difference=absolute, first_differences=first)


def run(protocol, protocol_sha):
    work = dict(numpy_vector_calls_attempted=0, numpy_vector_calls_completed=0,
        python_math_tanh_completed=0, native_children_attempted=0, native_words_completed=None)
    result = dict(schema="hepta.renewal.public-tanh-diagnostic.v1", protocol_sha256=protocol_sha,
        complete=False, interface_gates_pass=False, checkpoint_calls=0, hidden_forwards=0,
        model_head_forwards=0, graph_calls=0, neural_gradients=0, optimizer_calls=0,
        original_five_parent_gate_changed=False, old_cache_cause_identified=False, work=work)
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    process, reaped, child_error, returned = None, False, None, b""
    try:
        for name in ("OPENBLAS_NUM_THREADS","OMP_NUM_THREADS","MKL_NUM_THREADS","NUMEXPR_NUM_THREADS"):
            if os.environ.get(name) != "1":
                raise ValueError("single numerical thread")
        os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
        import numpy as np
        if np.__version__ != "2.3.5":
            raise ValueError("fixed NumPy2.3.5 diagnostic")
        words = (HERE/"INPUT_WORDS.txt").read_text().split()
        if len(words) != protocol["input_words"] or any(len(w)!=16 or any(c not in "0123456789abcdef" for c in w) for w in words):
            raise ValueError("fixed public hexadecimal words")
        raw = b"".join(bytes.fromhex(word) for word in words)
        inputs = np.frombuffer(raw, dtype="<f8").copy()
        if not np.isfinite(inputs).all():
            raise ValueError("finite public inputs")
        reader = ctypes.CDLL(str((OUT/"mxcsr.so").resolve()))
        reader.hepta_read_mxcsr.argtypes = []
        reader.hepta_read_mxcsr.restype = ctypes.c_uint
        csr = lambda: int(reader.hepta_read_mxcsr())
        if csr() & 0xe040:
            raise ValueError("RN and gradual underflow required")
        result["numeric_environment"] = dict(numpy=np.__version__,
            numpy_extension_sha256=digest(Path(np._core._multiarray_umath.__file__).read_bytes()),
            python_executable_sha256=digest(Path(sys.executable).resolve().read_bytes()),
            mxcsr_reader_sha256=digest((OUT/"mxcsr.so").read_bytes()),
            mxcsr_before_hex=hex(csr()), cpu_affinity=sorted(os.sched_getaffinity(0)), tanh_dispatch=np.lib.introspect.opt_func_info(
                func_name="^tanh$", signature="float64"),
            compiler_source_closure_attested=False)
        frame = b"HTANH01\0"+struct.pack("<I",len(words))+raw
        result["input_frame"] = save("INPUT_FRAME.bin", frame)
        binary = HERE/"target/release/hepta-renewal-tanh-diagnostic"
        result["native_elf_sha256"] = digest(binary.read_bytes())
        work["native_children_attempted"] += 1
        process = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE)
        try:
            returned, stderr = process.communicate(frame, timeout=10)
            reaped = True
        except subprocess.TimeoutExpired:
            process.kill()
            returned, stderr = process.communicate(timeout=5)
            reaped = True
            raise TimeoutError("public unary child exceeded10 seconds")
        if process.returncode != 0 or stderr or len(returned) != 12+len(words)*16 or returned[:12] != b"HTANR01\0"+struct.pack("<I",len(words)):
            raise ValueError("complete native unary response")
        native = bytearray()
        for i, word in enumerate(words):
            pair = returned[12+16*i:28+16*i]
            if pair[:8] != bytes.fromhex(word):
                raise ValueError("native input word echo differs")
            native.extend(pair[8:])
        native = bytes(native)
        if not np.isfinite(np.frombuffer(native,dtype="<f8")).all():
            raise ValueError("nonfinite native result")
        work["native_words_completed"] = len(words)
        result["native_output"] = save("RUST_OUTPUT.bin", native)
        work["numpy_vector_calls_attempted"] += 1
        numpy_output = np.asarray(np.tanh(inputs),dtype="<f8").tobytes()
        work["numpy_vector_calls_completed"] += 1
        result["numpy_output"] = save("NUMPY_OUTPUT.bin", numpy_output)
        libc_output = bytearray()
        for x in inputs:
            libc_output.extend(struct.pack("<d",math.tanh(float(x))))
            work["python_math_tanh_completed"] += 1
        libc_output = bytes(libc_output)
        result["python_libc_output"] = save("PYTHON_LIBC_OUTPUT.bin", libc_output)
        result["rust_vs_numpy"] = difference(native,numpy_output)
        result["rust_vs_python_math"] = difference(native,libc_output)
        result["numpy_vs_python_math"] = difference(numpy_output,libc_output)
        result["numeric_environment"]["mxcsr_after_hex"] = hex(csr())
        if csr() & 0xe040:
            raise ValueError("numeric mode changed")
        if native[:16] != raw[:16] or numpy_output[:16] != raw[:16] or libc_output[:16] != raw[:16]:
            raise ValueError("signed zero result words differ")
        _, after_protocol_sha = verify()
        if after_protocol_sha != protocol_sha or digest(binary.read_bytes()) != result["native_elf_sha256"]:
            raise ValueError("source or ELF changed during diagnostic")
        result["complete"] = True
        result["interface_gates_pass"] = True
        result["same_host_numpy_rust_primitive_difference_observed"] = not result["rust_vs_numpy"]["bit_equal"]
        result["scope"] = "Public fixed unary inputs only. This can identify a same-host primitive difference, not the cause of original cached checkpoint H differences."
    except BaseException:
        child_error = traceback.format_exc()
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    prefix = after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime
    own = resource.getrusage(resource.RUSAGE_SELF)
    result.update(error=child_error, child_reaped=reaped, child_exit_code=None if process is None else process.returncode,
        waited_child_cpu_seconds_prefix=prefix, complete_child_cpu_seconds=prefix if reaped else None,
        whole_driver_and_waited_cpu_seconds=own.ru_utime+own.ru_stime+prefix,
        whole_entry_wall_seconds=time.monotonic()-START,
        cost_scope="Cumulative driver CPU plus waited unary child; wall starts after stdlib imports. Build/parser controls/lint are separate.",
        failed_partial_unary_work_unknown=not result["complete"])
    save_json("RESULT.json",result)
    print("TANH_RESULT "+json.dumps(result,sort_keys=True))
    if not result["complete"] or not result["interface_gates_pass"]:
        raise SystemExit(1)


protocol, protocol_sha = verify()
if sys.argv[1:] == ["bind"]:
    record = dict(source=subprocess.check_output(["git","rev-parse","HEAD"],cwd=REPO).decode().strip(),
        protocol_sha256=protocol_sha, source_sha256=protocol["source_sha256"],
        rustc=subprocess.check_output(["rustc","--version"]).decode().strip())
    save_json("SOURCE.json",record)
    print("TANH_SOURCE "+json.dumps(record,sort_keys=True))
elif sys.argv[1:] == ["run"]:
    run(protocol,protocol_sha)
else:
    raise SystemExit("usage: qualify.py bind|run")
