#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Public fixed-panel NumPy dispatch check; isolated from the original protocol."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

INPUT_SHA = "c2cb6714d8652449be07e20a8e4be71b73064e2180426f1ca4e54ccd62d02e71"
OUTPUT_SHA = "3819250615d5f949e184691ec4569a919edde7bd233cc2131916fffb159b4bf4"
WIDE = "AVX512F,AVX512_SKX,AVX512_CLX,AVX512_CNL,AVX512_ICL,AVX512_SPR,AVX512_KNL,AVX512_KNM"
CASES = (
    ("unmodified", "", "AVX512_SKX"),
    ("disable_avx512", WIDE, "AVX2"),
    ("disable_avx512_and_avx2", WIDE + ",AVX2", "baseline(SSE SSE2 SSE3)"),
)
INPUT = Path(__file__).with_name("INPUT_WORDS.txt")


def sha(value):
    return hashlib.sha256(value).hexdigest()


def child(expected):
    import numpy as np
    import numpy._core._multiarray_umath as core
    raw = INPUT.read_bytes()
    if sha(raw) != INPUT_SHA or np.__version__ != "2.3.5":
        raise ValueError("the original public input and NumPy version are required")
    bits = bytes.fromhex(raw.decode("ascii"))
    current = np.lib.introspect.opt_func_info(func_name="^tanh$", signature="float64")["tanh"]["dd"]["current"]
    if current != expected:
        raise ValueError(f"dispatch {current!r}, expected {expected!r}; refusing before tanh")
    x = np.frombuffer(bits, dtype="<f8")
    if len(x) != 3164 or not np.isfinite(x).all():
        raise ValueError("invalid original input shape")
    y = np.asarray(np.tanh(x), dtype="<f8").tobytes()
    if y[:16] != bits[:16]:
        raise ValueError("signed zero changed")
    print(json.dumps({"extension_sha256": sha(Path(core.__file__).read_bytes()),
                      "dispatch": current, "words": len(x), "output": y.hex()}))


def rank(word):
    v = int.from_bytes(word, "little")
    return v ^ (2**64 - 1 if v >> 63 else 2**63)


def main():
    env = {k: v for k, v in os.environ.items() if not k.startswith("NPY_")}
    env.update({k: "1" for k in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS")})
    samples = {}
    outputs = {}
    for label, disable, dispatch in CASES:
        e = env.copy()
        if disable:
            e["NPY_DISABLE_CPU_FEATURES"] = disable
        p = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), "--child", dispatch],
                           capture_output=True, check=True, env=e, timeout=15)
        if p.stderr:
            raise ValueError(p.stderr.decode())
        r = json.loads(p.stdout)
        raw = bytes.fromhex(r.pop("output"))
        if len(raw) != 8 * 3164:
            raise ValueError("invalid output extent")
        r.update(output_sha256=sha(raw), historical_numpy_match=sha(raw) == OUTPUT_SHA,
                 disable_cpu_features=disable)
        samples[label] = r
        outputs[label] = raw
    if len({r["extension_sha256"] for r in samples.values()}) != 1:
        raise ValueError("cross-dispatch comparison changed NumPy build")
    ref = outputs["unmodified"]
    if sha(ref) != OUTPUT_SHA:
        raise ValueError("control did not reproduce the historical output")
    for label, output in outputs.items():
        diffs = [abs(rank(a) - rank(b)) for a, b in
                 zip((ref[i:i+8] for i in range(0, len(ref), 8)),
                     (output[i:i+8] for i in range(0, len(output), 8)), strict=True)]
        samples[label].update(mismatches=sum(x != 0 for x in diffs), maximum_ulp=max(diffs))
    print(json.dumps({"scope": "fixed public NumPy dispatch test",
                      "input_sha256": INPUT_SHA, "native_rust_retested": False,
                      "checkpoint_gate_changed": False, "results": samples}, indent=2, sort_keys=True))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--child":
        child(sys.argv[2])
    elif len(sys.argv) == 1:
        main()
    else:
        raise SystemExit("unexpected arguments")
