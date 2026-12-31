# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen-law audit and HIA workload preparation, without model execution."""

import argparse
from collections import Counter
from decimal import Decimal, localcontext
from fractions import Fraction
from hashlib import sha256
import json
import math
from pathlib import Path
import random
import struct
import sys
import time

sys.dont_write_bytecode = True
import ndu128_reference as exact
import q16_gate as gate

ROOT = Path(__file__).resolve().parent
LAW_SHA256 = "448c22b723bedcd18fb0b73aa71aeb63f455d41b8104582b98ba438342c4fc50"


def put(path, data):
    with path.open("x") as stream:
        json.dump(data, stream, sort_keys=True, separators=(",", ":"), allow_nan=False)
        stream.write("\n")


def dec_fraction(value):
    return Decimal(value.numerator) / Decimal(value.denominator)


def precise_f(values):
    mean, variance = exact.exact_moments(values)
    return dec_fraction(mean) - ((1 + dec_fraction(variance)).sqrt() - 1) / 10


def assert_interval(before, after, answer):
    with localcontext() as context:
        context.prec = 100
        delta = precise_f(after) - precise_f(before)
        lo, hi = map(Fraction, answer["delta_F_interval"])
        assert dec_fraction(lo) <= delta <= dec_fraction(hi)
        return str(delta)


def native_case(raw, expected):
    return {"function": gate.TARGET, "arguments": [{"bytes_hex": raw.hex()}],
            "expected": {"status": "returned", "values": [expected]}}


def make_controls():
    before = [-1.0] * 128
    records = []

    def add(name, after, expected_status):
        raw = struct.pack("<256d", *(before + after))
        answer = gate.reference(raw)
        assert answer["status"] == expected_status, (name, answer)
        if expected_status != 3:
            assert_interval(before, after, answer)
        records.append((name, raw, answer))

    add("constant_identity", before, 0)
    add("constant_gain", [-0.75] * 128, 1)
    add("constant_loss", [-1.25] * 128, 2)
    add("below_conservative_threshold", [-1 + 128 / 65536] + before[1:], 0)
    add("above_conservative_threshold", [-1 + 129 / 65536] + before[1:], 1)
    add("bounded_lower_endpoint", [-2.25] * 128, 2)
    add("bounded_upper_endpoint", [-0.25] * 128, 1)
    add("maximum_population_variance", [-0.25, -2.25] * 64, 2)
    add("one_positive_word", [0.25] + before[1:], 3)
    add("one_nan_word", [float("nan")] + before[1:], 3)
    add("one_infinity_word", [float("-inf")] + before[1:], 3)
    add("one_below_domain", [math.nextafter(-2.25, -math.inf)] + before[1:], 3)
    add("one_above_domain", [math.nextafter(-0.25, math.inf)] + before[1:], 3)
    for size in (0, 2047, 2049):
        raw = b"\0" * size
        answer = gate.reference(raw)
        assert answer["status"] == 3
        records.append((f"invalid_buffer_length_{size}", raw, answer))
    return records


def quantization_checks():
    values = [0.25, 0.5, 1.0, 2.0, 2.25]
    for value in list(values):
        values.extend((math.nextafter(value, -math.inf), math.nextafter(value, math.inf)))
    values.extend((1 + 0.5 / 65536, 1 + 1.5 / 65536, 2 - 0.5 / 65536))
    values = [v for v in values if 0.25 <= v <= 2.25]
    maximum = Fraction()
    for value in values:
        word, = struct.unpack("<Q", struct.pack("<d", -value))
        q = gate.q16_word(word)
        scaled = Fraction.from_float(value) * 65536
        assert q == (scaled + Fraction(1, 2)).numerator // (scaled + Fraction(1, 2)).denominator
        error = abs(Fraction(q, 65536) - Fraction.from_float(value))
        assert error <= Fraction(1, 131072)
        maximum = max(error, maximum)
    # Match the exact 24-step loop used in HIA, including sqrt endpoints.
    radicands = [0, 1, 2, 3, 4, (1 << 46), (1 << 47)]
    rng = random.Random(12820261231)
    radicands += [rng.randrange(1 << 47) for _ in range(128)]
    for a in radicands:
        lo, hi = 0, 1 << 24
        for _ in range(24):
            mid = (lo + hi) >> 1
            if mid * mid <= a:
                lo = mid
            else:
                hi = mid
        assert hi - lo == 1 and lo == math.isqrt(a)
    return {"rounding_cases": len(values), "max_absolute_rounding_error": str(maximum),
            "integer_sqrt_cases": len(radicands), "integer_sqrt_iterations": 24}


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--laws", type=Path, required=True)
    args = parser.parse_args()
    start = time.monotonic()
    raw = args.laws.read_bytes()
    assert sha256(raw).hexdigest() == LAW_SHA256
    laws = json.loads(raw)
    assert len(laws["cases"]) == 36
    mapping = {row["case_id"]: row for row in laws["cases"]}
    assert len(mapping) == 36
    rows, workload_rows, ids = [], [], []
    max_f_error = 0.0
    for case in laws["cases"]:
        before = mapping[case["parent_case_id"]]
        before_wire, after_wire = exact.encode_law(before["values"]), exact.encode_law(case["values"])
        assert sha256(before_wire).hexdigest() == before["f64le_sha256"]
        assert sha256(after_wire).hexdigest() == case["f64le_sha256"]
        answer = gate.reference(before_wire + after_wire)
        assert answer["status"] != 3
        ordering = exact.compare_exact(before["values"], case["values"])
        if answer["status"] in (1, 2):
            assert ordering == (1 if answer["status"] == 1 else -1)
        f_error = abs(exact.evaluate_f64(case["values"])["F"] - case["expected_f"])
        max_f_error = max(max_f_error, f_error)
        assert f_error <= 2e-16
        decimal_delta = assert_interval(before["values"], case["values"], answer)
        expected_delta_u = case["expected_u"] - before["expected_u"]
        assert ((expected_delta_u > 0) - (expected_delta_u < 0)) == ordering
        rows.append({"case_id": case["case_id"], "parent_case_id": case["parent_case_id"],
                     "baseline_law_sha256": before["f64le_sha256"],
                     "candidate_law_sha256": case["f64le_sha256"],
                     "exact_order": ordering, "decimal100_delta_F": decimal_delta,
                     "expected_delta_U": expected_delta_u, "F64_difference_from_source": f_error,
                     **answer})
        workload_rows.append(native_case(before_wire + after_wire, answer["packed"]))
        ids.append(case["case_id"])
    checks = quantization_checks()
    controls = make_controls()
    for name, wire, answer in controls:
        workload_rows.append(native_case(wire, answer["packed"]))
        ids.append("control/" + name)
    assert (ROOT / "ndu128_q16.hepta").read_text() == gate.generate()
    batches = []
    for index in range(0, len(workload_rows), 6):
        batch = {"schema": "hepta.hia.agent.workload.v2",
                 "foreign_buffer_exports": [{"function": gate.TARGET, "max_buffer_bytes": 2049}],
                 "cases": workload_rows[index:index + 6], "warmup_iterations": 0, "repetitions": 1}
        path = ROOT / f"WORKLOAD_{index // 6:02d}.json"
        put(path, batch)
        assert path.stat().st_size < 32768
        batches.append({"file": path.name, "sha256": sha256(path.read_bytes()).hexdigest(),
                        "case_ids": ids[index:index + 6], "bytes": path.stat().st_size})
    report = {"schema": "hepta.ndu128.q16-frozen-law-audit.v1", "status": "passed",
              "law_input_sha256": LAW_SHA256, "source_result_sha256": laws["result_sha256"],
              "checks": checks, "comparisons": rows,
              "gate_counts": dict(Counter(row["status"] for row in rows)),
              "exact_order_counts": dict(Counter(row["exact_order"] for row in rows)),
              "F64_max_absolute_difference_from_source": max_f_error,
              "controls": [{"id": name, "input_bytes": len(wire),
                            "input_sha256": sha256(wire).hexdigest(), **answer}
                           for name, wire, answer in controls],
              "native_workloads_prepared": batches, "native_executed": False,
              "new_model_candidates": 0, "model_forward_calls": 0, "training_steps": 0,
              "model_adoptions": 0, "elapsed_seconds": time.monotonic() - start,
              "source_sha256": {name: sha256((ROOT / name).read_bytes()).hexdigest()
                                for name in ("ndu128_reference.py", "q16_gate.py", "qualify_q16.py", "ndu128_q16.hepta")}}
    put(ROOT / "Q16_ACTUAL_LAWS_RESULT.json", report)
    print(json.dumps({"status": report["status"], "comparisons": len(rows),
                      "controls": len(controls), "gate_counts": report["gate_counts"],
                      "exact_order_counts": report["exact_order_counts"], "checks": checks,
                      "elapsed_seconds": report["elapsed_seconds"], "workloads": len(batches),
                      "native_executed": False, "F64_max_error": max_f_error}))


if __name__ == "__main__":
    main()
