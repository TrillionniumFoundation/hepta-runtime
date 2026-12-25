# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact reference and canonical wire for bounded risk53 interval transforms.

Intervals describe numerical enclosure, never statistical confidence.  The
learned-law posterior and accumulated canonical edge fees remain caller-owned
scientific evidence; neither a digest nor this arithmetic kernel proves them.
"""
from fractions import Fraction as F
import hashlib
import json
import struct

Q = 1 << 32
I64_MIN, I64_MAX = -(1 << 63), (1 << 63) - 1
UNKNOWN_ACTION = (1 << 64) - 1
MAGIC_IN = int.from_bytes(b"HRSK53I1", "little")
MAGIC_OUT = int.from_bytes(b"HRSK53O1", "little")
HEADER, ROW, OUT_ROW, MAX_ROWS = 320, 144, 256, 512
MODES = {"expected_next_absolute": 1, "student_normalized": 2}
DIGESTS = ("profile", "objective", "owner", "learned_law", "dataset", "model", "evaluator")
OUTPUT_FIELDS = ("A", "rho", "kappa", "U0_base", "STOP_absolute", "d",
                 "PUT", "CALL", "WAIT", "READ", "REPAIR", "remaining")
PROFILE = {
    "schema": "hepta.risk53.interval-transform.v1", "fractional_bits": 32,
    "gamma": "1/4", "alpha": "19/20", "lambda": "5", "decision_cost": "1/100", "horizon": 6,
    "eta_constant": "global -gamma*eta is omitted from action differences; add once to pooled objective",
    "fee_domain": ["0", "2"], "eta_domain": ["-1", "3"],
    "posterior_domain": ["0", "1"],
    "absolute_expected_next_domain": ["-24", "1"],
    "student_normalized_domain": "ordered signed-i64 Q32 endpoints; identity mapping",
    "fees": "exact sum of original canonical edge fee words; not reset state.charges",
    "posterior": "original E6 learned-law analytic posterior; other laws evaluation only",
    "eta": "single externally frozen pooled-loss threshold shared by every row",
    "actions": ["STOP", "WAIT", "READ", "REPAIR", "SUBMIT_0", "SUBMIT_1"],
    "tie": "strict-greater update in original action order; uncertain intervals abstain",
    "expected_next_absolute": "q=(E[V_next]-U0_base)/A; current cost cancels exactly",
    "next_value_semantics": "V(s)=E[U_eta(R)-c*N from s]; N includes the decision at s and its terminal decision",
    "expected_next_excludes_current_cost": True,
    "Vtilde_continuation_only_cost_inputs_supported": False,
    "student_normalized": "copy three q intervals without another cost or scale",
    "rounding": "exact integer outward enclosure; no clipping or epsilon",
    "scope": "bounded arithmetic profile, not stochastic NDU optimality or model qualification",
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


PROFILE_SHA = hashlib.sha256(canonical(PROFILE)).hexdigest()


def floor(value):
    value = F(value)
    return value.numerator // value.denominator


def ceil(value):
    return -floor(-F(value))


def outward(value):
    """Enclose an exact rational scalar as Q32 integers, without clipping."""
    if isinstance(value, float):
        raise TypeError("explicit Fraction.from_float is required for a binary64 source word")
    value = F(value) * Q
    result = (floor(value), ceil(value))
    if not I64_MIN <= result[0] <= result[1] <= I64_MAX:
        raise ValueError("scalar is outside signed Q32 storage")
    return result


def rounded_interval(lo, hi):
    if lo > hi:
        raise ValueError("unordered exact interval")
    return floor(lo * Q), ceil(hi * Q)


def A_of(x):
    return 1 + F(5, 2) * min(F(2), max(F(0), x + 1))


def rho_of(x):
    return F(5, 2) * max(F(0), 1 - abs(x))


def kappa_of(x):
    return rho_of(x) / A_of(x)


def U0_of(f, eta):
    return -f - 5 * max(F(0), f - eta)


def exact_point(f, eta, posterior, continuation, tick, mode):
    """Scientific real-arithmetic formulas, independent of Q32 interval code."""
    x, d = f - eta, 2 * posterior - 1
    A, rho, U0 = A_of(x), rho_of(x), U0_of(f, eta)
    kappa = rho / A
    qs = tuple((v - U0) / A for v in continuation) if mode == 1 else tuple(continuation)
    return dict(zip(OUTPUT_FIELDS, (A, rho, kappa, U0, U0-F(1, 100), d,
                                   -d-kappa, d-kappa, *qs, F(6-tick, 6))))


def _interval(value, lo, hi, name):
    if (type(value) not in (list, tuple) or len(value) != 2
            or any(type(v) is not int for v in value)
            or not lo <= value[0] <= value[1] <= hi):
        raise ValueError("invalid interval: " + name)
    return tuple(value)


def _digest(value):
    if (type(value) is not str or len(value) != 64
            or set(value) - set("0123456789abcdef") or value == "0" * 64):
        raise ValueError("nonzero canonical SHA256 required")
    return bytes.fromhex(value)


def legal_shape(tick, mask):
    """Only structural consequences of original joint_task.legal, not state proof."""
    return type(tick) is int and type(mask) is int and (
        (0 <= tick < 6 and mask in (51, 55, 59)) or (tick == 6 and mask == 49))


def pack(mode, eta, binding, rows):
    if mode not in MODES:
        raise ValueError("explicit continuation mode required")
    eta = _interval(eta, -Q, 3 * Q, "eta")
    if type(rows) not in (list, tuple) or not 1 <= len(rows) <= MAX_ROWS:
        raise ValueError("bounded nonempty row array required")
    if type(binding) is not dict or set(binding) != set(DIGESTS) - {"profile"}:
        raise ValueError("complete owner/objective/source binding required")
    digests = {"profile": PROFILE_SHA, **binding}
    header = struct.pack("<6Q2q2Q", MAGIC_IN, 1, len(rows), ROW, 32,
                         MODES[mode], *eta, 6, 0)
    header += b"".join(_digest(digests[k]) for k in DIGESTS) + b"\0" * 16
    body, seen = [], set()
    for i, row in enumerate(rows):
        if set(row) != {"tick", "mask", "fee", "posterior", "continuation", "state_fee_sha256"}:
            raise ValueError("exact row fields required")
        if not legal_shape(row["tick"], row["mask"]):
            raise ValueError("original six-action decision mask shape required")
        fee = _interval(row["fee"], 0, 2 * Q, "fee")
        p = _interval(row["posterior"], 0, Q, "posterior")
        if type(row["continuation"]) not in (tuple, list) or len(row["continuation"]) != 3:
            raise ValueError("three continuation intervals required")
        lo, hi = (-24 * Q, Q) if MODES[mode] == 1 else (I64_MIN, I64_MAX)
        qs = [_interval(v, lo, hi, "continuation") for v in row["continuation"]]
        identity = _digest(row["state_fee_sha256"])
        if identity in seen:
            raise ValueError("duplicate state-fee binding")
        seen.add(identity)
        body.append(struct.pack("<4Q10q", i + 1, row["tick"], row["mask"], 0,
                                *fee, *p, *(v for pair in qs for v in pair)) + identity)
    return header + b"".join(body)


def validate_raw(raw, extent):
    """Mirror wire acceptance with deterministic error priority; no output writes."""
    if len(raw) < HEADER:
        return 10, None
    h = struct.unpack("<40Q", raw[:HEADER])
    if (any(h[i] != v for i, v in ((0, MAGIC_IN), (1, 1), (3, ROW), (4, 32),
                                   (8, 6), (9, 0), (38, 0), (39, 0)))
            or raw[80:112].hex() != PROFILE_SHA):
        return 10, None
    n, mode = h[2], h[5]
    if not 1 <= n <= MAX_ROWS:
        return 11, None
    if len(raw) != HEADER + n * ROW or extent != HEADER + n * OUT_ROW:
        return 12, None
    eta = struct.unpack("<2q", raw[48:64])
    if not -Q <= eta[0] <= eta[1] <= 3 * Q:
        return 13, None
    if any(raw[start:start + 32] == b"\0" * 32 for start in range(112, 304, 32)):
        return 14, None
    if mode not in (1, 2):
        return 15, None
    seen, rows = set(), []
    for i in range(n):
        rb = raw[HEADER + i * ROW:HEADER + (i + 1) * ROW]
        seq, tick, mask, reserved = struct.unpack("<4Q", rb[:32])
        words = struct.unpack("<10q", rb[32:112])
        identity = rb[112:]
        if seq != i + 1 or reserved != 0:
            return 1000 + i, None
        if tick > 6:
            return 2000 + i, None
        if not legal_shape(tick, mask):
            return 3000 + i, None
        if identity == b"\0" * 32:
            return 4000 + i, None
        if identity in seen:
            return 5000 + i, None
        seen.add(identity)
        if not 0 <= words[0] <= words[1] <= 2 * Q:
            return 6000 + i, None
        if not 0 <= words[2] <= words[3] <= Q:
            return 7000 + i, None
        lo, hi = (-24 * Q, Q) if mode == 1 else (I64_MIN, I64_MAX)
        if any(not lo <= words[j] <= words[j + 1] <= hi for j in (4, 6, 8)):
            return 8000 + i, None
        rows.append(dict(tick=tick, mask=mask, fee=words[:2], posterior=words[2:4],
                         continuation=[words[j:j + 2] for j in (4, 6, 8)],
                         state_fee_sha256=identity.hex()))
    return 0, (mode, eta, rows)


def interval_values(mode, eta_words, row):
    """Independent Fraction arithmetic for the specified outward algorithm."""
    f0, f1 = (F(v, Q) for v in row["fee"])
    e0, e1 = (F(v, Q) for v in eta_words)
    p0, p1 = (F(v, Q) for v in row["posterior"])
    x0, x1 = f0 - e1, f1 - e0
    knots = [x0, x1] + ([F(0)] if x0 <= 0 <= x1 else [])
    A = rounded_interval(A_of(x0), A_of(x1))
    rho = rounded_interval(min(rho_of(x0), rho_of(x1)), max(map(rho_of, knots)))
    kappa = rounded_interval(min(kappa_of(x0), kappa_of(x1)), max(map(kappa_of, knots)))
    U0 = rounded_interval(U0_of(f1, e0), U0_of(f0, e1))
    stop = (U0[0] - ceil(F(Q, 100)), U0[1] - floor(F(Q, 100)))
    d = rounded_interval(2 * p0 - 1, 2 * p1 - 1)
    put, call = (-d[1] - kappa[1], -d[0] - kappa[0]), (d[0] - kappa[1], d[1] - kappa[0])
    qs = []
    for v0, v1 in row["continuation"]:
        if mode == 2:
            qs.append((v0, v1))
            continue
        z0, z1 = v0 - U0[1], v1 - U0[0]
        den0 = A[1] if z0 >= 0 else A[0]
        den1 = A[0] if z1 >= 0 else A[1]
        qs.append((floor(F(z0 * Q, den0)), ceil(F(z1 * Q, den1))))
    remaining = outward(F(6 - row["tick"], 6))
    return dict(zip(OUTPUT_FIELDS, (A, rho, kappa, U0, stop, d, put, call, *qs, remaining)))


def certified_action(values, mask):
    """An interval proof of original first-index strict-greater argmax, or abstain."""
    scores = [(0, 0), values["WAIT"], values["READ"], values["REPAIR"],
              values["PUT"], values["CALL"]]
    legal = [j for j in range(6) if mask & (1 << j)]
    candidate = legal[0]
    for j in legal[1:]:
        if scores[j][0] > scores[candidate][0]:
            candidate = j
    value = scores[candidate][0]
    for j in legal:
        if j == candidate:
            continue
        if (j < candidate and value <= scores[j][1]) or (j > candidate and value < scores[j][1]):
            return UNKNOWN_ACTION
    return candidate


def reference(raw, extent):
    code, decoded = validate_raw(raw, extent)
    if code:
        return code, b"\xa5" * extent
    mode, eta, rows = decoded
    header = bytearray(raw[:HEADER])
    struct.pack_into("<Q", header, 0, MAGIC_OUT)
    struct.pack_into("<Q", header, 24, OUT_ROW)
    result = bytes(header)
    for i, row in enumerate(rows):
        values = interval_values(mode, eta, row)
        action = certified_action(values, row["mask"])
        result += struct.pack("<4Q24q", i + 1, row["tick"], row["mask"], action,
                              *(v for name in OUTPUT_FIELDS for v in values[name]))
        result += bytes.fromhex(row["state_fee_sha256"])
    return 0, result


def decode_output(raw):
    if len(raw) < HEADER:
        raise ValueError("truncated output")
    h = struct.unpack("<40Q", raw[:HEADER])
    if (h[0] != MAGIC_OUT or h[1] != 1 or h[3] != OUT_ROW
            or not 1 <= h[2] <= MAX_ROWS or len(raw) != HEADER + h[2] * OUT_ROW):
        raise ValueError("wrong output wire")
    rows = []
    for i in range(h[2]):
        at = HEADER + i * OUT_ROW
        seq, tick, mask, action = struct.unpack_from("<4Q", raw, at)
        words = struct.unpack_from("<24q", raw, at + 32)
        rows.append(dict(seq=seq, tick=tick, mask=mask, certified_action=action,
                         values={name: words[2*j:2*j+2] for j, name in enumerate(OUTPUT_FIELDS)},
                         state_fee_sha256=raw[at+224:at+256].hex()))
    return dict(mode=h[5], eta=struct.unpack_from("<2q", raw, 48), rows=rows,
                binding={name: raw[80+32*i:112+32*i].hex() for i, name in enumerate(DIGESTS)})
