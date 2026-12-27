"""Exact-bound transport and oracle for the frozen native HIA quality kernel."""
from fractions import Fraction
import hashlib
import json
import math
from pathlib import Path
import struct

FAILURES = {"nonfinite": 1, "mean_decline": 2, "risk_decline": 4,
            "calls_increase": 8, "insufficient_j": 16, "invalid_margin": 32,
            "unverified_holdout": 64}
FIELDS = ("mean", "risk", "calls", "j")
SIGN = 1 << 63
SCOPE_HELDOUT_LOWER_BOUNDS = 2
CORE_FILE_SHA256 = "635d4327a5ebce256502519c0f7d5d470cd270ad58023fd3778f6d7f88d3ff4a"

def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]

def as_float(word):
    if type(word) is not int or not 0 <= word < 1 << 64:
        raise ValueError("expected a u64 bit pattern")
    return struct.unpack("<d", struct.pack("<Q", word))[0]

def directed_bits(value, direction):
    value = Fraction(value)
    if direction not in ("lower", "upper"):
        raise ValueError("unknown rounding direction")
    rounded = float(value)
    if not math.isfinite(rounded):
        raise ValueError("the rational has no finite binary64 bound")
    if direction == "lower" and Fraction.from_float(rounded) > value:
        rounded = math.nextafter(rounded, -math.inf)
    if direction == "upper" and Fraction.from_float(rounded) < value:
        rounded = math.nextafter(rounded, math.inf)
    if not math.isfinite(rounded):
        raise ValueError("outward rounding requires an infinite bound")
    if rounded == 0 and direction == "upper" and value >= 0:
        rounded = 0.0
    return bits(rounded)

def gate_arguments(lower_bounds, minimum_j, evidence_scope):
    if set(lower_bounds) != set(FIELDS):
        raise ValueError("all four improvement lower bounds are required")
    margin = Fraction(minimum_j)
    if margin < 0:
        raise ValueError("minimum J improvement must be nonnegative")
    return ([directed_bits(lower_bounds[key], "lower") for key in FIELDS]
            + [directed_bits(margin, "upper"), evidence_scope])

def reference(arguments):
    if len(arguments) != 6:
        raise ValueError("six arguments required")
    mean, risk, calls, j, margin = map(as_float, arguments[:5])
    scope = arguments[5]
    if type(scope) is not int or not 0 <= scope < 1 << 64:
        raise ValueError("scope is a u64")
    result = 0
    if not all(math.isfinite(x) for x in (mean, risk, calls, j, margin)):
        result |= FAILURES["nonfinite"]
    for word, value, field in zip(arguments[:3], (mean, risk, calls),
                                  ("mean_decline", "risk_decline", "calls_increase")):
        if math.copysign(1.0, value) < 0 and word != SIGN:
            result |= FAILURES[field]
    if not (arguments[3] < SIGN and arguments[3] > arguments[4]):
        result |= FAILURES["insufficient_j"]
    if math.copysign(1.0, margin) < 0:
        result |= FAILURES["invalid_margin"]
    if scope != SCOPE_HELDOUT_LOWER_BOUNDS:
        result |= FAILURES["unverified_holdout"]
    return result

def semantic_accept(arguments):
    mean, risk, calls, j, margin = map(as_float, arguments[:5])
    return (all(math.isfinite(x) for x in (mean, risk, calls, j, margin))
            and mean >= 0 and risk >= 0 and calls >= 0 and margin >= 0
            and math.copysign(1.0, margin) > 0 and j > margin
            and arguments[5] == SCOPE_HELDOUT_LOWER_BOUNDS)

def core_program():
    raw = (Path(__file__).resolve().parent / "QUALITY_GATE.core.json").read_bytes()
    if hashlib.sha256(raw).hexdigest() != CORE_FILE_SHA256:
        raise ValueError("frozen Core identity changed")
    return json.loads(raw)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()

def save(path, value):
    raw = canonical(value) + b"\n"
    Path(path).write_bytes(raw)
    return {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
