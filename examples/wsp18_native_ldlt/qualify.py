"""Independent hardware/NumPy/Rust checks of the exact compiled HIA solver."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import os
from pathlib import Path
import random
import struct
import subprocess
import time

os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
import numpy as np

HERE = Path(__file__).resolve().parent
INVALID, NOT_POSITIVE, ARITHMETIC = 0xffffffff, 0xfffffffe, 0xfffffffc


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bits(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]


def value(x):
    return struct.unpack("<d", struct.pack("<Q", x))[0]


def packet(g, d, ridge):
    return struct.pack("<57d", *np.asarray(g).flatten(), *d, ridge)


class Solver:
    def __init__(self, target):
        self.record = json.loads((target / "build.json").read_text())
        image = target / "solver.so"
        if sha(image.read_bytes()) != self.record["build"]["artifact_sha256"]:
            raise ValueError("compiled image changed")
        self.lib = ctypes.CDLL(str(image.resolve()))
        self.fn = getattr(self.lib, self.record["entry"])
        self.fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        self.fn.restype = ctypes.c_uint64

    def raw(self, wire, out_size=56, scratch_size=560, fill=0xa5):
        request = ctypes.create_string_buffer(wire, max(1, len(wire)))
        output = ctypes.create_string_buffer(bytes([0x5a]) * out_size, max(1, out_size))
        scratch = ctypes.create_string_buffer(bytes([fill]) * scratch_size, max(1, scratch_size))
        before = request.raw
        status = self.fn(request, len(wire), output, out_size, scratch, scratch_size)
        if request.raw != before:
            raise AssertionError("input mutation")
        return status, output.raw[:out_size]

    def solve(self, wire):
        code, data = self.raw(wire)
        if code != 56:
            raise AssertionError(("unexpected solver refusal", code))
        return np.array(struct.unpack("<7d", data)), data


def arithmetic(solver):
    rng = random.Random(517718)
    edge = [0, 1, 2, 3, (1 << 52) - 1, 1 << 52, (1 << 52) + 1,
            0x3fefffffffffffff, 0x3ff0000000000000, 0x3ff0000000000001,
            0x7fefffffffffffff, bits(2.0 ** -53), bits(0.5), bits(2.0)]
    edge += [a ^ (1 << 63) for a in edge]
    pairs = [(a, b) for a in edge for b in edge]
    for exponent in range(2047):
        a = (exponent << 52) | rng.getrandbits(52)
        pairs.extend([(a, a), (a, a ^ (1 << 63)), (a, (a ^ (1 << 63)) + 1),
                      (a, bits(0.5)), (a, bits(2.0))])
    for _ in range(4000):
        a, b = rng.getrandbits(64), rng.getrandbits(64)
        if ((a >> 52) & 2047) != 2047 and ((b >> 52) & 2047) != 2047:
            pairs.append((a, b))
    operations = ("add", "sub", "mul", "div", "compare")
    counts = {}
    for name in operations:
        fn = getattr(solver.lib, solver.record["names"][name])
        fn.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        fn.restype = ctypes.c_uint64
        count = 0
        for a, b in pairs:
            x, y = value(a), value(b)
            if name == "add": expected = bits(x + y)
            elif name == "sub": expected = bits(x - y)
            elif name == "mul": expected = bits(x * y)
            elif name == "compare": expected = 0 if x == y else 1 if x < y else 2
            elif y == 0:
                expected = 0x7ff8000000000000 if x == 0 else ((a ^ b) & (1 << 63)) | 0x7ff0000000000000
            else: expected = bits(x / y)
            actual = fn(a, b)
            if actual != expected:
                raise AssertionError((name, hex(a), hex(b), hex(actual), hex(expected)))
            count += 1
        counts[name] = count
    return counts


def problems():
    rng = np.random.default_rng(517718)
    cases = []
    # The rank-six centered Gram is the actual dimension/structure of the r17
    # dual problem. These are generated numerical qualification inputs, not
    # extracted checkpoints or unobserved task examples.
    for index in range(32):
        m = rng.normal(size=(7, 23))
        m -= m.mean(axis=0)
        g = m @ m.T
        g = 0.5 * (g + g.T)
        ridge = max(1e-12, 1e-10 * np.trace(g))
        d = rng.normal(size=7)
        d -= d.mean()
        cases.append(("centered_rank6_" + str(index), g, d, ridge))
    for exponent in (-250, -100, -10, 0, 10, 100, 250):
        scale = 10.0 ** exponent
        for condition in (1, 1e3, 1e6, 1e10):
            q, _ = np.linalg.qr(rng.normal(size=(7, 7)))
            g = (q @ np.diag(np.geomspace(1 / condition, 1, 7)) @ q.T) * scale
            g = 0.5 * (g + g.T)
            d = rng.normal(size=7) * scale
            cases.append((f"scale_{exponent}_condition_{condition:g}", g, d, scale * 1e-11))
    cases += [("zero_gram", np.zeros((7, 7)), rng.normal(size=7), 0.01),
              ("subnormal", np.eye(7) * 1e-310, np.arange(1., 8.) * 1e-310, 1e-311)]
    return cases


def residual(g, d, ridge, x):
    a = g + np.eye(7) * ridge
    scale = np.max(np.abs(a))
    a = a / scale
    b = d / scale
    denominator = np.linalg.norm(a, np.inf) * np.linalg.norm(x, np.inf) + np.linalg.norm(b, np.inf)
    return float(np.linalg.norm(a @ x - b, np.inf) / max(denominator, np.finfo(float).tiny))


def matrix_checks(solver, target, rustc):
    cases = problems()
    source = b"".join(packet(g, d, ridge) for _, g, d, ridge in cases)
    runner = target / "reference"
    subprocess.run([rustc, "--edition=2024", "-C", "opt-level=2", "reference.rs",
                    "-C", "link-arg=" + str((target / "solver.o").resolve()), "-o", str(runner)],
                   cwd=HERE, check=True)
    original = subprocess.check_output([str(runner)], input=source)
    native = subprocess.check_output([str(runner), "--native"], input=source)
    if len(original) != 60 * len(cases) or len(native) != len(original):
        raise AssertionError("reference output extent")
    records = []
    for index, (label, g, d, ridge) in enumerate(cases):
        wire = packet(g, d, ridge)
        x, image = solver.solve(wire)
        code, second = solver.raw(wire, fill=0x3c)
        if code != 56 or second != image:
            raise AssertionError("scratch-initialization dependence")
        rc, *rust = struct.unpack_from("<I7d", original, 60 * index)
        nc, *native_rust = struct.unpack_from("<I7d", native, 60 * index)
        if rc != 0 or nc != 0 or struct.pack("<7d", *native_rust) != image:
            raise AssertionError("Rust bridge/Cholesky refusal")
        a = g + np.eye(7) * ridge
        np_solution = np.linalg.solve(a / np.max(np.abs(a)), d / np.max(np.abs(a)))
        condition = float(np.linalg.cond(a / np.max(np.abs(a))))
        errors = {"hia": residual(g, d, ridge, x),
                  "rust_cholesky": residual(g, d, ridge, np.array(rust)),
                  "numpy_lu": residual(g, d, ridge, np_solution)}
        if not all(math.isfinite(v) and v <= 2e-13 for v in errors.values()):
            raise AssertionError((label, errors))
        relative = float(np.linalg.norm(x - np_solution, np.inf) / max(np.linalg.norm(np_solution, np.inf), 1e-300))
        # Forward differences are condition-dependent. This tolerance does not
        # establish exact parameter equality or downstream action agreement.
        if relative > max(5e-12, condition * np.finfo(float).eps * 64):
            raise AssertionError((label, "condition-scaled forward disagreement", relative, condition))
        records.append({"case": label, "condition": condition, "normalized_backward_error": errors,
                        "relative_difference_numpy": relative, "input_sha256": sha(wire),
                        "output_sha256": sha(image)})
    return records, sha(source), sha(runner.read_bytes())


def refusals(solver):
    good = packet(np.eye(7), np.ones(7), 1.)
    cases = [("short_input", good[:-1], 56, 560, INVALID),
             ("long_input", good + b"x", 56, 560, INVALID),
             ("short_output", good, 55, 560, INVALID),
             ("short_scratch", good, 56, 559, INVALID)]
    for index in range(57):
        for special in (math.nan, math.inf, -math.inf):
            raw = bytearray(good)
            struct.pack_into("<d", raw, index * 8, special)
            cases.append((f"nonfinite_{index}_{special}", bytes(raw), 56, 560, INVALID))
    for ridge in (0., -1.):
        cases.append(("nonpositive_ridge", packet(np.eye(7), np.ones(7), ridge), 56, 560, INVALID))
    asym = np.eye(7); asym[2, 1] = 1e-100
    cases.append(("asymmetric", packet(asym, np.ones(7), 1.), 56, 560, INVALID))
    indefinite = np.eye(7); indefinite[0, 0] = -2.
    cases.append(("negative_pivot", packet(indefinite, np.ones(7), 1.), 56, 560, NOT_POSITIVE))
    cases.append(("zero_pivot", packet(-np.eye(7), np.ones(7), 1.), 56, 560, NOT_POSITIVE))
    cases.append(("diagonal_overflow", packet(np.eye(7) * 1e308, np.ones(7), 1e308), 56, 560, ARITHMETIC))
    cases.append(("solution_overflow", packet(np.zeros((7, 7)), np.ones(7), 5e-324), 56, 560, ARITHMETIC))
    for name, wire, out_size, scratch_size, expected in cases:
        code, output = solver.raw(wire, out_size, scratch_size)
        if code != expected or output != bytes([0x5a]) * out_size:
            raise AssertionError((name, code, expected, "output preservation"))
    return {"count": len(cases), "output_unchanged_on_every_refusal": True}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", type=Path, default=HERE / "target")
    ap.add_argument("--rustc", default="rustc", help="Rust 1.95 compiler executable")
    ap.add_argument("--output", type=Path, default=HERE / "evidence/qualification.json")
    args = ap.parse_args()
    started = time.perf_counter()
    solver = Solver(args.target)
    counts = arithmetic(solver)
    rust_version = subprocess.check_output([args.rustc, "--version"], text=True).strip()
    if not rust_version.startswith("rustc 1.95.0 "):
        raise ValueError("Rust 1.95.0 is required for the independent r17 reference")
    matrices, input_digest, rust_digest = matrix_checks(solver, args.target, args.rustc)
    errors = refusals(solver)
    report = {"status": "PASS", "arithmetic_bitwise_cases": counts, "matrix_cases": matrices,
              "matrix_input_sha256": input_digest, "rust_runner_sha256": rust_digest,
              "refusals": errors, "elapsed_seconds": time.perf_counter() - started,
              "numpy": np.__version__, "rustc": rust_version,
              "build_sha256": sha((args.target / "build.json").read_bytes()),
              "native_image_sha256": solver.record["build"]["artifact_sha256"],
              "qualified_sources": {name: sha((HERE / name).read_bytes()) for name in
                                    ("qualify.py", "reference.rs", "adapter.rs", "solver.hepta", "solver.pseudo")},
              "scope": "generated numerical qualification inputs; not a checkpoint-quality experiment",
              "claims": {"HIA_factorization_and_triangular_arithmetic": True, "actual_machine_execution": True,
                         "bitwise_cholesky_equivalence": False, "formal_correctness_proof": False,
                         "model_quality_improvement": False, "complete_NDU_optimizer": False}}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n")
    print(json.dumps({"status": "PASS", "arithmetic_cases": sum(counts.values()),
                      "matrix_cases": len(matrices), "refusals": errors,
                      "elapsed_seconds": report["elapsed_seconds"]}))


if __name__ == "__main__":
    main()
