# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual native/Fraction qualification with atomic raw-wire counterexamples."""
import argparse
from fractions import Fraction as F
import hashlib
import itertools
import json
from pathlib import Path
import random
import resource
import struct
import time

from risk_contract import *
from native_kernel import NativeKernel


def synthetic_binding():
    return {name: hashlib.sha256(("qualification:" + name).encode()).hexdigest()
            for name in DIGESTS if name != "profile"}


def row(label, *, fee=(0, 0), posterior=(Q//2, Q//2), continuation=None, tick=0, mask=55):
    return dict(tick=tick, mask=mask, fee=fee, posterior=posterior,
                continuation=[(0, 0)]*3 if continuation is None else continuation,
                state_fee_sha256=hashlib.sha256(label.encode()).hexdigest())


def semantic_enclosure(mode, eta, row, values):
    """Evaluate real formulas at box vertices; the separate proof covers interiors."""
    checked = 0
    for f, e, p, side in itertools.product(set(row["fee"]), set(eta), set(row["posterior"]), range(2)):
        vs = [F(v[side], Q) for v in row["continuation"]]
        point = exact_point(F(f, Q), F(e, Q), F(p, Q), vs, row["tick"], mode)
        for name, value in point.items():
            lo, hi = values[name]
            assert F(lo, Q) <= value <= F(hi, Q), (name, lo, hi, str(value))
            checked += 1
    assert values["A"][0] >= Q and values["A"][1] <= 6*Q
    assert values["rho"][0] >= 0 and values["rho"][1] <= 5*Q//2
    assert values["kappa"][0] >= 0 and values["kappa"][1] <= ceil(F(5*Q, 7))
    if mode == 2:
        assert [values[k] for k in ("WAIT", "READ", "REPAIR")] == list(row["continuation"])
    return checked


class Qualification:
    def __init__(self, kernel):
        self.kernel, self.records = kernel, []
        self.rows, self.semantic_checks, self.refusals = 0, 0, 0
        self.maximum_widths = {key: 0 for key in OUTPUT_FIELDS}

    def valid(self, label, mode, eta, rows, expected_actions=None):
        raw = pack(mode, eta, synthetic_binding(), rows)
        extent = HEADER + len(rows)*OUT_ROW
        actual, expected = self.kernel.invoke(raw, extent), reference(raw, extent)
        assert actual == expected, (label, actual[0], expected[0], pin(actual[1]), pin(expected[1]))
        decoded = decode_output(actual[1])
        for source, result in zip(rows, decoded["rows"]):
            self.semantic_checks += semantic_enclosure(MODES[mode], eta, source, result["values"])
            inputs = [eta, source["fee"], source["posterior"], *source["continuation"]]
            if mode == "expected_next_absolute" and all(b-a <= 1 for a, b in inputs):
                limits = dict(A=6, rho=6, kappa=7, U0_base=11, STOP_absolute=12, d=2,
                              PUT=9, CALL=9, WAIT=158, READ=158, REPAIR=158, remaining=1)
                assert all(result["values"][key][1]-result["values"][key][0] <= bound
                           for key, bound in limits.items()), label
            if all(a == b for a, b in [eta, source["fee"], source["posterior"], *source["continuation"]]):
                for name, (a, b) in result["values"].items():
                    self.maximum_widths[name] = max(self.maximum_widths[name], b-a)
                if mode == "expected_next_absolute":
                    assert all(result["values"][name][1]-result["values"][name][0] <= 26
                               for name in ("WAIT", "READ", "REPAIR"))
        if expected_actions is not None:
            assert [r["certified_action"] for r in decoded["rows"]] == expected_actions, label
        self.rows += len(rows)
        self.records.append(dict(label=label, kind="valid", rows=len(rows), input=pin(raw), output=pin(actual[1])))
        return raw, decoded

    def invalid(self, label, raw, extent, code):
        actual, expected = self.kernel.invoke(raw, extent), reference(raw, extent)
        assert actual == expected == (code, b"\xa5"*extent), (label, actual[0], expected[0], code)
        self.refusals += 1
        self.records.append(dict(label=label, kind="atomic-refusal", code=code, input=pin(raw), output_bytes=extent))


def exercise(q):
    points = [(-Q, 2*Q), (0, 0), (Q, 0), (Q-1, 0), (1, 0), (-1, 0), (3*Q, 0)]
    for eta, fee in points:
        rows = [row("gold:%s:%s" % (eta, p), fee=(fee, fee), posterior=(p, p), tick=6, mask=49)
                for p in (0, Q//2, Q)]
        q.valid("hinge-golden-eta-"+str(eta), "expected_next_absolute", (eta, eta), rows, [4, 0, 5])
    # Both signs and every half-LSB scale branch around x=-1,0,+1.
    for x in (-3*Q, -Q-1, -Q, -Q+1, -1, 0, 1, Q-1, Q, Q+1, 3*Q):
        f = 0 if x <= Q else 2*Q
        eta = f-x
        rows = [row("boundary:%s:%s" % (x, v), fee=(f, f), continuation=[(v, v)]*3)
                for v in (-24*Q, -Q, -1, 0, 1, Q)]
        q.valid("scale-rounding-x-"+str(x), "expected_next_absolute", (eta, eta), rows)
    ties = [
        ([(0, 0)]*3, 55, 0),
        ([(Q, Q), (Q, Q), (-Q, -Q)], 55, 1),
        ([(Q-1, Q), (Q, Q), (0, 0)], 55, UNKNOWN_ACTION),
        ([(Q, Q), (Q-1, Q), (0, 0)], 55, 1),
        ([(0, 0), (I64_MAX, I64_MAX), (0, 0)], 51, 0),
        ([(I64_MIN, I64_MIN), (0, 0), (I64_MAX, I64_MAX)], 59, 3),
        ([(I64_MIN, I64_MAX)]*3, 55, UNKNOWN_ACTION),
        ([(I64_MAX, I64_MAX)]*3, 49, 0),
    ]
    rows = [row("tie:"+str(j), continuation=vs, mask=mask, tick=6 if mask == 49 else 0)
            for j, (vs, mask, expected) in enumerate(ties)]
    q.valid("original-order-ties-and-full-i64-student-identity", "student_normalized", (Q, Q), rows,
            [expected for _, _, expected in ties])
    rng = random.Random(202612250053)
    for batch in range(32):
        narrow = batch % 3 == 0
        e = rng.randrange(-Q, 3*Q)
        eta = (e, e+1) if narrow else tuple(sorted(rng.randrange(-Q, 3*Q+1) for _ in range(2)))
        rows = []
        for j in range(32):
            def interval(low, high):
                if narrow:
                    a = rng.randrange(low, high)
                    return a, a+1
                return tuple(sorted(rng.randrange(low, high+1) for _ in range(2)))
            tick = rng.randrange(7)
            rows.append(row("random:%s:%s" % (batch, j), fee=interval(0, 2*Q), posterior=interval(0, Q),
                            continuation=[interval(-24*Q, Q) for _ in range(3)], tick=tick,
                            mask=49 if tick == 6 else rng.choice((51, 55, 59))))
        q.valid("random-exact-enclosure-"+str(batch), "expected_next_absolute", eta, rows)
    full = [row("capacity:"+str(j), tick=6, mask=49,
                continuation=[(I64_MIN, I64_MAX)]*3) for j in range(MAX_ROWS)]
    raw, _ = q.valid("maximum-row-capacity", "student_normalized", (Q, Q), full, [0]*MAX_ROWS)
    bad = bytearray(raw)
    struct.pack_into("<q", bad, HEADER+(MAX_ROWS-1)*ROW+32, -1)
    q.invalid("last-row-invalid-before-any-store", bytes(bad), HEADER+MAX_ROWS*OUT_ROW, 6000+MAX_ROWS-1)
    invalid_matrix(q)


def invalid_matrix(q):
    rows = [row("bad-wire-base-0"), row("bad-wire-base-1")]
    raw = pack("expected_next_absolute", (0, 0), synthetic_binding(), rows)
    extent = HEADER + 2*OUT_ROW
    def word(label, offset, value, code):
        mutated = bytearray(raw)
        struct.pack_into("<Q", mutated, offset, value % (1 << 64))
        q.invalid(label, bytes(mutated), extent, code)
    q.invalid("empty-input", b"", extent, 10)
    q.invalid("truncated-header", raw[:HEADER-1], extent, 10)
    for field, value in ((0, 0), (1, 2), (3, ROW-1), (4, 31), (8, 7), (9, 1), (38, 1), (39, 1)):
        word("header-field-"+str(field), field*8, value, 10)
    word("zero-rows", 16, 0, 11)
    word("too-many-rows", 16, MAX_ROWS+1, 11)
    q.invalid("truncated-body", raw[:-1], extent, 12)
    q.invalid("trailing-byte", raw+b"x", extent, 12)
    q.invalid("output-too-short", raw, extent-1, 12)
    q.invalid("output-too-long", raw, extent+1, 12)
    word("eta-lower-outside", 48, -Q-1, 13)
    word("eta-upper-outside", 56, 3*Q+1, 13)
    word("eta-unordered", 48, 1, 13)
    word("wrong-profile", 80, 0, 10)
    for j, start in enumerate(range(112, 304, 32)):
        mutated = bytearray(raw)
        mutated[start:start+32] = b"\0"*32
        q.invalid("zero-binding-"+str(j), bytes(mutated), extent, 14)
    word("mode-zero", 40, 0, 15)
    word("unsupported-mode", 40, 3, 15)
    word("bad-sequence", HEADER, 2, 1000)
    word("row-reserved", HEADER+24, 1, 1000)
    word("tick-outside", HEADER+8, 7, 2000)
    word("tick-wrap", HEADER+8, -1, 2000)
    for mask in (0, 63, 48, 49, 54):
        word("illegal-mask-"+str(mask), HEADER+16, mask, 3000)
    word("terminal-with-continuation-mask", HEADER+8, 6, 3000)
    zero_identity = bytearray(raw)
    zero_identity[HEADER+112:HEADER+144] = b"\0"*32
    q.invalid("zero-state-fee-binding", bytes(zero_identity), extent, 4000)
    duplicate = bytearray(raw)
    duplicate[HEADER+ROW+112:HEADER+2*ROW] = duplicate[HEADER+112:HEADER+ROW]
    q.invalid("raw-duplicate-binding", bytes(duplicate), extent, 5001)
    word("fee-negative", HEADER+32, -1, 6000)
    word("fee-too-high", HEADER+40, 2*Q+1, 6000)
    word("fee-unordered", HEADER+32, 1, 6000)
    word("posterior-negative", HEADER+48, -1, 7000)
    word("posterior-too-high", HEADER+56, Q+1, 7000)
    word("posterior-unordered", HEADER+48, Q//2+1, 7000)
    for j in range(3):
        word("continuation-low-"+str(j), HEADER+64+16*j, -24*Q-1, 8000)
        word("continuation-high-"+str(j), HEADER+72+16*j, Q+1, 8000)
        word("continuation-unordered-"+str(j), HEADER+64+16*j, 1, 8000)
    student = bytearray(raw)
    struct.pack_into("<Q", student, 40, 2)
    struct.pack_into("<2q", student, HEADER+64, I64_MAX, I64_MIN)
    q.invalid("student-unordered-full-i64", bytes(student), extent, 8000)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--compiler", required=True)
    parser.add_argument("--compiler-identity", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--build", required=True)
    args = parser.parse_args()
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=False)
    here = Path(__file__).resolve().parent
    start, self_start = time.monotonic(), time.process_time()
    children_start = resource.getrusage(resource.RUSAGE_CHILDREN)
    receipt = dict(schema="hepta.risk53.native-qualification.v1", completed=False,
                   profile=PROFILE, profile_sha256=PROFILE_SHA,
                   source_pins={p.name: pin(p.read_bytes()) for p in here.glob("*.py")},
                   model_forward_calls=0, new_worlds=0, new_weights=0, gradient_steps=0,
                   random_seed=202612250053,
                   scope="synthetic arithmetic and numerical enclosure, not model quality or statistical confidence")
    (output/"INTENT.json").write_bytes(canonical(receipt))
    kernel, qualification = None, None
    try:
        kernel = NativeKernel(args.compiler, args.compiler_identity, args.build)
        qualification = Qualification(kernel)
        exercise(qualification)
        kernel.verify_sources()
        receipt.update(completed=True, build=kernel.build_identity,
                       valid_rows=qualification.rows, atomic_refusals=qualification.refusals,
                       exact_point_enclosure_checks=qualification.semantic_checks,
                       maximum_exact_Q32_input_widths=qualification.maximum_widths)
    except Exception as exc:
        receipt.update(error_type=type(exc).__name__, error=str(exc)[:2000])
    finally:
        children_end = resource.getrusage(resource.RUSAGE_CHILDREN)
        receipt.update(wall_seconds=time.monotonic()-start, self_cpu_seconds=time.process_time()-self_start,
                       child_cpu_seconds=(children_end.ru_utime+children_end.ru_stime
                                          -children_start.ru_utime-children_start.ru_stime),
                       native_calls=0 if kernel is None else kernel.calls,
                       native_cpu_ns=0 if kernel is None else kernel.native_cpu_ns,
                       native_wall_ns=0 if kernel is None else kernel.native_wall_ns,
                       cases=[] if qualification is None else qualification.records)
        if kernel is not None:
            kernel.close()
        (output/"RESULT.json").write_bytes(canonical(receipt))
        print(json.dumps({k: v for k, v in receipt.items() if k not in ("cases", "source_pins", "profile")}, sort_keys=True))
    if not receipt["completed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
