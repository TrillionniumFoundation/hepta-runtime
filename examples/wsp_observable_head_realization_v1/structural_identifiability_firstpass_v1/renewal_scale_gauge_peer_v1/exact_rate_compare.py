# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Unexecuted exact-rate audit; no Gaussian/expm/model/table generation.

The eight supplied binary64 physical words are interpreted as exact dyadics.
This is ideal-real algebra on that point, not a machine-forward certificate.
"""
from fractions import Fraction as F
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import resource
import signal
import stat
import sys
import time

BINDINGS_SHA = "6fd978198be6a79f26c2419713fb6dee469c2e54182c4620da7770f312f03183"
PYTHON = Path("/usr/bin/python3.14")
PYTHON_BYTES = 7477160
PYTHON_SHA = "52e0a13e60a981d8c4b6478be2ba5176f69da07948a056bf49cf6f077e30cb41"
KEYS = ("boundary", "diffusion", "gain", "drift_bias", "reset_plus",
        "reset_minus", "recovery_rate", "reset_sd")
SCALES = ("1023/1024", "1/1", "1025/1024")
HEX64 = re.compile(r"[0-9a-f]{16}\Z")
SHA = re.compile(r"[0-9a-f]{64}\Z")
INPUT_CAP = 16384
RESULT_CAP = 131072

def need(ok, code):
    if not ok:
        raise ValueError(code)

def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def stable(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def read(path, cap):
    need(not path.is_symlink(), "no symlink input")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        first = os.fstat(fd)
        need(stat.S_ISREG(first.st_mode) and first.st_size <= cap, "bounded regular input")
        with os.fdopen(os.dup(fd), "rb") as f:
            raw = f.read(cap + 1)
        need(len(raw) == first.st_size and stable(first) == stable(os.fstat(fd))
             == stable(path.lstat()), "stable original input")
        return raw
    finally:
        os.close(fd)

def parse(raw):
    def pairs(rows):
        obj = {}
        for key, value in rows:
            need(key not in obj, "duplicate JSON key")
            obj[key] = value
        return obj
    def bad_number(_):
        raise ValueError("no JSON floating-point or nonfinite number")
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_float=bad_number, parse_constant=bad_number)

def put(path, value):
    raw = (json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False) + "\n").encode()
    need(len(raw) <= RESULT_CAP, "bounded output")
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return pin(raw)

def exact_word(word):
    need(isinstance(word, str) and HEX64.fullmatch(word), "canonical F64 bit word")
    bits = int(word, 16)
    sign = -1 if bits >> 63 else 1
    exponent = (bits >> 52) & 2047
    fraction = bits & ((1 << 52) - 1)
    need(exponent != 2047, "finite physical word")
    if exponent == 0:
        mantissa, power = fraction, -1074
    else:
        mantissa, power = (1 << 52) + fraction, exponent - 1075
    if power >= 0:
        return F(sign * (mantissa << power))
    return F(sign * mantissa, 1 << (-power))

def text(q):
    return str(q.numerator) + "/" + str(q.denominator)

def interior(p):
    b, s = p["boundary"], p["diffusion"]
    return (F(4, 5) < b < F(6, 5) and F(7, 20) < s < F(4, 5)
        and abs(p["gain"]) < F(9, 10) and abs(p["drift_bias"]) < F(1, 5)
        and abs(p["reset_plus"]) < F(3, 5) * b
        and abs(p["reset_minus"]) < F(3, 5) * b
        and F(1, 4) < p["recovery_rate"] < 2
        and F(3, 50) * b < p["reset_sd"] < F(3, 25) * b)

def invariants(p):
    b = p["boundary"]
    return [p[k] / b for k in ("diffusion", "gain", "drift_bias",
            "reset_plus", "reset_minus", "reset_sd")] + [p["recovery_rate"]]

def rates_and_arguments(p, n):
    b, sigma = p["boundary"], p["diffusion"]
    dx = 2 * b / (n + 1)
    u = [F(-1) + F(2 * (i + 1), n + 1) for i in range(n)]
    need(b * u[0] + b == dx and b - b * u[-1] == dx, "full-dx boundary geometry")
    rates = []
    for drive in (-1, 0, 1):
        mu = p["drift_bias"] + p["gain"] * drive
        diffusion = sigma * sigma / (2 * dx * dx)
        right, left = diffusion + mu / (2 * dx), diffusion - mu / (2 * dx)
        need(right > 0 and left > 0, "positive jump rates")
        rates.extend((right, left))
    edges = [F(-1)] + [(u[i] + u[i + 1]) / 2 for i in range(n - 1)] + [F(1)]
    # Direct physical endpoints; no Gaussian CDF is evaluated.
    z = [(edge * b - p[key]) / p["reset_sd"]
         for key in ("reset_minus", "reset_plus") for edge in edges]
    return rates, z

def compare(base, other, n):
    r0, z0 = rates_and_arguments(base, n)
    r1, z1 = rates_and_arguments(other, n)
    inv0, inv1 = invariants(base), invariants(other)
    groups = {"jump_rates": list(zip(r0, r1)), "reset_standardized_endpoints": list(zip(z0, z1)),
              "dimensionless_coordinates": list(zip(inv0, inv1)),
              "recovery_rate": [(base["recovery_rate"], other["recovery_rate"])]}
    return {name: {"count": len(pairs), "equal": all(a == b for a, b in pairs),
                   "deltas": [text(b - a) for a, b in pairs]}
            for name, pairs in groups.items()}

def audit(inp):
    need(set(inp) == {"schema", "source_bindings_sha256", "role", "source_artifact",
        "metadata_capture", "family", "mode", "learn_boundary", "n_grid", "physical_f64_words"},
        "exact input schema")
    need(inp["schema"] == "renewal-scale-gauge-physical-word-input-v1"
         and inp["source_bindings_sha256"] == BINDINGS_SHA
         and inp["role"] == "root-reviewed-fit53-exported-physical-words"
         and inp["family"] == "renewal" and inp["mode"] == "renewal"
         and inp["learn_boundary"] is True
         and type(inp["n_grid"]) is int and inp["n_grid"] == 31,
         "fixed family, grid and reviewed role")
    for role in ("source_artifact", "metadata_capture"):
        item = inp[role]
        need(isinstance(item, dict) and set(item) == {"bytes", "sha256"}
             and type(item["bytes"]) is int and 0 < item["bytes"] <= 1024**3
             and isinstance(item["sha256"], str) and SHA.fullmatch(item["sha256"]),
             "bound original identity")
    words = inp["physical_f64_words"]
    need(isinstance(words, dict) and set(words) == set(KEYS), "all eight physical words")
    base = {k: exact_word(words[k]) for k in KEYS}
    need(interior(base), "stored dyadic point must lie in the declared real raw-image interior")
    # This interface does not prove that raw sigmoid/tanh produced these words.
    lower = max(F(4, 5) / base["boundary"], F(7, 20) / base["diffusion"])
    upper_candidates = [F(6, 5) / base["boundary"], F(4, 5) / base["diffusion"]]
    for key, bound in (("gain", F(9, 10)), ("drift_bias", F(1, 5))):
        if base[key]:
            upper_candidates.append(bound / abs(base[key]))
    upper = min(upper_candidates)
    need(lower < 1 < upper, "nonempty local scale interval")
    rows, total = [], 0
    for scale_text in SCALES:
        scale = F(scale_text)
        scaled = {k: value if k == "recovery_rate" else scale * value
                  for k, value in base.items()}
        compared = compare(base, scaled, inp["n_grid"])
        need(all(x["equal"] for x in compared.values()), "exact algebra identity")
        count = sum(x["count"] for x in compared.values())
        need(count == 78, "fixed equality count per scale")
        total += count
        legal = interior(scaled)
        need(legal == (lower < scale < upper), "raw-image domain interval agrees")
        rows.append({"scale": scale_text, "inside_real_raw_image": legal,
            "scope": "IN_DOMAIN_IDEAL_GAUGE" if legal else "OUTSIDE_RAW_IMAGE_ALGEBRA_ONLY",
            "comparisons": compared})
    need(total == 234, "fixed total comparisons")
    return {"schema": "renewal-scale-gauge-exact-rate-result-v1",
        "status": "PASS_EXACT_RATE_AND_RESET_ARGUMENT_IDENTITIES",
        "source_artifact": inp["source_artifact"], "metadata_capture": inp["metadata_capture"],
        "source_bindings_sha256": BINDINGS_SHA,
        "physical_word_dictionary_sha256": hashlib.sha256(
            json.dumps(words, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
        "actual_finite_word_decodes": 8, "actual_fixed_scales": len(rows),
        "actual_scalar_equalities": total, "fixed_scale_results": rows,
        "base_dimensionless_coordinates": [text(x) for x in invariants(base)],
        "admissible_real_scale_interval": {"lower": text(lower), "upper": text(upper),
            "lower_closed": False, "upper_closed": False, "no_scale_selected_from_interval": True},
        "word_origin_join": "precondition of root-reviewed exact input; this interface does not read the checkpoint",
        "real_raw_to_stored_physical_consistency_verified": False,
        "Gaussian_CDF_or_expm_evaluations": 0, "matrix_or_graph_DP_calls": 0,
        "model_forward_calls": 0, "checkpoint_edits": 0, "native_calls": 0,
        "old77_validation_reexecuted": False, "F64_bitwise_equivalence_claimed": False,
        "NDU_improvement_claimed": False}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", type=Path, required=True)
    ap.add_argument("--input-bytes", type=int, required=True)
    ap.add_argument("--input-sha256", required=True)
    ap.add_argument("--source-sha256", required=True)
    ap.add_argument("--protocol", type=Path, required=True)
    ap.add_argument("--protocol-sha256", required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    need(all(SHA.fullmatch(v) for v in (args.input_sha256, args.source_sha256,
         args.protocol_sha256)), "fixed SHA arguments")
    exe = read(PYTHON.resolve(), PYTHON_BYTES)
    need(Path(sys.executable).resolve() == PYTHON.resolve()
         and tuple(sys.version_info[:3]) == (3, 14, 4)
         and pin(exe) == {"bytes": PYTHON_BYTES, "sha256": PYTHON_SHA}
         and Path.home() == Path("/home/qq"), "fixed exact-integer audit environment")
    need(0 in os.sched_getaffinity(0), "CPU0 available")
    os.sched_setaffinity(0, {0})
    resource.setrlimit(resource.RLIMIT_AS, (128 * 1024**2, 128 * 1024**2))
    resource.setrlimit(resource.RLIMIT_CPU, (2, 3))
    resource.setrlimit(resource.RLIMIT_FSIZE, (RESULT_CAP, RESULT_CAP))
    source = read(Path(__file__).resolve(), 65536)
    need(pin(source)["sha256"] == args.source_sha256, "exact reviewed source")
    protocol_raw = read(args.protocol, 16384)
    need(pin(protocol_raw)["sha256"] == args.protocol_sha256, "exact reviewed protocol")
    protocol = parse(protocol_raw)
    need(protocol["source"] == pin(source) and protocol["source_bindings_sha256"] == BINDINGS_SHA
         and protocol["fixed_scales"] == list(SCALES)
         and protocol["expected_equalities"] == 234, "protocol/source/algorithm binding")
    raw = read(args.input, INPUT_CAP)
    need(pin(raw) == {"bytes": args.input_bytes, "sha256": args.input_sha256},
         "frozen complete small input")
    inp = parse(raw)
    args.output.mkdir(mode=0o700, exist_ok=False)
    fd = os.open(args.output.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    put(args.output / "INTENT.json", {"input": pin(raw), "source": pin(source),
        "protocol": pin(protocol_raw), "fixed_scales": list(SCALES), "no_retry": True,
        "root_reviewed_origin_join_required": True})
    started = time.monotonic()
    def timeout(_sig, _frame):
        raise TimeoutError("fixed five-second arithmetic acceptance boundary")
    signal.signal(signal.SIGALRM, timeout)
    signal.alarm(5)
    try:
        result = audit(inp)
        result.update(input=pin(raw), source=pin(source), protocol=pin(protocol_raw),
                      arithmetic_wall_seconds=str(time.monotonic() - started))
        need(time.monotonic() - started <= 5, "arithmetic acceptance deadline")
        put(args.output / "RESULT.json", result)
    except BaseException as exc:
        put(args.output / "FAILURE.json", {"status": "FAIL_OR_UNRESOLVED",
            "error_type": type(exc).__name__, "error": str(exc)[:2000],
            "input": pin(raw), "source": pin(source), "no_retry": True})
        raise
    finally:
        signal.alarm(0)

if __name__ == "__main__":
    main()
