# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Fixed uniform 64-image/64-speech NDU law comparison; host reference only.

The exact comparison uses rational moments of binary64 input atoms and compares
the two square-root terms algebraically. It does not execute an HIA kernel.
"""

import argparse
from fractions import Fraction
from hashlib import sha256
import json
import math
from pathlib import Path
import struct

ATOMS = 128
PER_CHANNEL = 64
BETA = Fraction(1, 10)
WIRE_BYTES = ATOMS * 8


def values_checked(values, count=ATOMS):
    if type(values) not in (list, tuple) or len(values) != count:
        raise ValueError(f"exactly {count} binary64-compatible atoms required")
    result = []
    for value in values:
        if type(value) not in (int, float):
            raise ValueError("atom must be an exact Python int or float, not bool")
        try:
            value = float(value)
        except (OverflowError, ValueError) as exc:
            raise ValueError("atom cannot be represented as binary64") from exc
        if not math.isfinite(value):
            raise ValueError("nonfinite terminal atom")
        result.append(value)
    return result


def from_channels(image_y, speech_y):
    """Accept already computed terminal Y, never infer Y from a loss or label."""
    return values_checked(image_y, PER_CHANNEL) + values_checked(speech_y, PER_CHANNEL)


def encode_law(values):
    return struct.pack("<128d", *values_checked(values))


def decode_law(raw):
    if type(raw) is not bytes or len(raw) != WIRE_BYTES:
        raise ValueError("one law must contain exactly 1024 little-endian bytes")
    return values_checked(list(struct.unpack("<128d", raw)))


def exact_moments(values):
    rational = [Fraction.from_float(v) for v in values_checked(values)]
    mean = sum(rational, Fraction()) / ATOMS
    variance = sum(((v - mean) ** 2 for v in rational), Fraction()) / ATOMS
    return mean, variance


def _sign(value):
    return (value > 0) - (value < 0)


def _radical_difference_sign(d, a, b):
    """Exact sign of d - (sqrt(a)-sqrt(b)); a,b are positive rationals."""
    if d < 0:
        return -_radical_difference_sign(-d, b, a)
    if d == 0:
        return _sign(b - a)
    # Both sides of d + sqrt(b) versus sqrt(a) are nonnegative.
    remainder = a - b - d * d
    if remainder <= 0:
        return 1
    return _sign(4 * d * d * b - remainder * remainder)


def compare_exact(baseline, candidate):
    """Sign of F(candidate)-F(baseline), in the stated real beta=1/10 law."""
    before_mean, before_var = exact_moments(baseline)
    after_mean, after_var = exact_moments(candidate)
    return _radical_difference_sign((after_mean - before_mean) / BETA,
                                   1 + after_var, 1 + before_var)


def evaluate_f64(values):
    """Readable binary64 diagnostic; rounding order differs from a Torch reduce."""
    values = values_checked(values)
    try:
        mean = math.fsum(values) / ATOMS
        variance = math.fsum((v - mean) ** 2 for v in values) / ATOMS
        value = mean - 0.1 * (math.sqrt(1.0 + variance) - 1.0)
        if not all(math.isfinite(v) for v in (mean, variance, value)):
            raise ValueError("nonfinite binary64 intermediate")
        return {"status": "returned", "mean": mean, "population_variance": variance, "F": value}
    except (ValueError, OverflowError) as exc:
        return {"status": "not_representable", "reason": str(exc)}


def compare_arrays(baseline, candidate):
    baseline, candidate = values_checked(baseline), values_checked(candidate)
    before, after = evaluate_f64(baseline), evaluate_f64(candidate)
    exact = compare_exact(baseline, candidate)
    delta, rounded_order = None, None
    if before["status"] == after["status"] == "returned":
        delta = after["F"] - before["F"]
        rounded_order = _sign(delta)
        if not math.isfinite(delta):
            delta = None
    return {
        "baseline_law_sha256": sha256(encode_law(baseline)).hexdigest(),
        "candidate_law_sha256": sha256(encode_law(candidate)).hexdigest(),
        "baseline": before, "candidate": after, "binary64_delta_F": delta,
        "exact_order": exact, "binary64_order": rounded_order,
        "binary64_order_agrees": None if rounded_order is None else rounded_order == exact,
        "strict_improvement_under_frozen_terminal_law": exact == 1,
        "native_executed": False, "native_calls": 0, "model_adopted": False,
    }


def strict_load(path):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def constant(value):
        raise ValueError("nonfinite JSON constant: " + value)

    raw = path.read_bytes()
    if len(raw) > 4 * 1024 * 1024:
        raise ValueError("input JSON exceeds 4 MiB")
    return raw, json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input-json", type=Path)
    parser.add_argument("--baseline-bin", type=Path)
    parser.add_argument("--candidate-bin", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.input_json:
        if args.baseline_bin or args.candidate_bin:
            parser.error("select one input format")
        raw, data = strict_load(args.input_json)
        if (type(data) is not dict or data.get("schema") != "hepta.ndu128.comparison-input.v1"
                or not {"schema", "baseline", "candidates"} <= set(data)
                or set(data) - {"schema", "baseline", "candidates", "binding"}):
            raise ValueError("invalid input schema")
        baseline = from_channels(data["baseline"]["image_y"], data["baseline"]["speech_y"])
        if type(data["candidates"]) is not list or not 1 <= len(data["candidates"]) <= 64:
            raise ValueError("require 1..64 explicit candidates")
        ids, rows = set(), []
        for candidate in data["candidates"]:
            name = candidate["id"]
            if type(name) is not str or not name or len(name) > 256 or name in ids:
                raise ValueError("candidate ID is missing, duplicate, or invalid")
            ids.add(name)
            row = compare_arrays(baseline, from_channels(candidate["image_y"], candidate["speech_y"]))
            rows.append({"id": name, **row})
        provenance = {"input_sha256": sha256(raw).hexdigest(),
                      "caller_supplied_binding": data.get("binding"),
                      "binding_independently_verified": False}
    else:
        if not args.baseline_bin or not args.candidate_bin:
            parser.error("supply JSON or both binary law files")
        rows = [{"id": "candidate", **compare_arrays(decode_law(args.baseline_bin.read_bytes()),
                                                     decode_law(args.candidate_bin.read_bytes()))}]
        provenance = {"binding_independently_verified": False}
    report = {"schema": "hepta.ndu128.host-reference.v1",
              "computation": "Python host reference; no HIA execution",
              "law": {"atoms": 128, "image_atoms": 64, "speech_atoms": 64,
                      "probability": "1/128", "beta": "1/10", "population_variance": True,
                      "wire": "128 little-endian IEEE binary64 values, 1024 bytes",
                      "F": "mean - (sqrt(1+variance)-1)/10"},
              "ordering": "exact real-law order on the input binary64 atoms; not Torch bitwise replay",
              "provenance": provenance, "comparisons": rows,
              "native_calls": 0, "model_forward_calls": 0, "training_steps": 0}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x") as stream:
        json.dump(report, stream, indent=2, sort_keys=True, allow_nan=False)
        stream.write("\n")
    print(json.dumps({"output": str(args.out), "comparisons": len(rows), "native_calls": 0}))


if __name__ == "__main__":
    main()
