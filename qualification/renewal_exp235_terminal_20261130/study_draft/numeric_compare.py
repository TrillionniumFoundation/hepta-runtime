# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pure full-graph NumPy baseline and retained-native word comparison."""
import hashlib
import struct

MAX_ROWS = 4096
INPUT_MAGIC, OUTPUT_MAGIC = b"RXF235I1", b"RXF235O1"
CONTROL_MASK, EXCEPTION_MASKS = 0xe040, 0x1f80
STAGES = ("clipped", "negative", "exp", "denominator", "belief",
          "call_product", "call", "put_product", "put")


def need(condition, message):
    if not condition:
        raise ValueError(message)


def bump(work, name, amount=1):
    work[name] = work.get(name, 0) + amount


def raw_bytes(np, value):
    return np.ascontiguousarray(value, dtype="<f8").tobytes()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def numpy_baseline(np, case, emit_array, work, budget):
    """emit_array must preserve each returned value before admission can fail."""
    raw = case["raw"]
    n = len(raw)
    need(np.__version__ == "2.3.5", "separately sealed NumPy2.3.5 profile")
    need(raw.shape == (n, 4) and raw.dtype == np.dtype("<f8") and raw.strides == (32, 8)
         and 0 < n <= MAX_ROWS and np.isfinite(raw).all(), "whole original raw4 layout")
    # Do not slice to one failing row or turn the old affine256 loop into exp chunks.
    values = {"raw": raw[:, 3]}
    need(values["raw"].strides == (32,), "original belief column stride")
    for name, operation in (
        ("clipped", lambda: np.clip(values["raw"], -700, 700)),
        ("negative", lambda: -values["clipped"]),
        ("exp", lambda: np.exp(values["negative"])),
        ("denominator", lambda: 1 + values["exp"]),
        ("belief", lambda: 1 / values["denominator"]),
        ("call_product", lambda: 2 * values["belief"]),
        ("call", lambda: 1 - values["call_product"]),
        ("put_product", lambda: 2 * values["belief"]),
        ("put", lambda: values["put_product"] - 1),
    ):
        budget()
        bump(work, "numpy_" + name + "_attempted_words", n)
        if name == "exp":
            bump(work, "numpy_exp_vector_calls_attempted")
        value = operation()
        bump(work, "numpy_" + name + "_returned_arrays")
        if name == "exp":
            bump(work, "numpy_exp_vector_calls_returned")
        values[name] = value
        # Callback writes raw bytes and shape/stride metadata, without requiring finite values.
        emit_array(name, value)
        need(value.shape == (n,) and value.strides == (8,) and value.dtype == np.dtype("<f8")
             and np.isfinite(value).all(), "complete finite original temporary")
        bump(work, "numpy_" + name + "_accepted_words", n)
    six = np.column_stack((np.zeros(n), raw[:, :3], values["call"], values["put"]))
    emit_array("six", six)
    six_raw = raw_bytes(np, six)
    observed = sha(six_raw)
    need(observed == case["baseline_sha256"] == case["bank_sha256"],
         "old complete Python/Bank baseline mismatch; preserve prefix and stop before any native frame")
    # Recheck the retained old negative result without recomputing its exp.
    old = case["old_six"]
    need(old.shape == six.shape and old.dtype == six.dtype, "retained old six-score shape")
    old_words = np.ascontiguousarray(old).view("<u8")
    new_words = np.ascontiguousarray(six).view("<u8")
    old_differences = int(np.count_nonzero(old_words != new_words))
    bump(work, "retained_old_six_words_compared", 6 * n)
    need(old_differences == case["original_comparison"]["parity"]["six_scores"]["mismatched_words"],
         "complete original negative result census differs")
    # This stack only copies existing columns; it does not recompute arithmetic.
    trace = np.column_stack((raw, *(values[name] for name in STAGES), six))
    need(trace.shape == (n, 19), "complete19-word reference")
    emit_array("trace19", trace)
    bump(work, "original_baseline_cases_accepted")
    budget()
    return dict(six=six, trace=trace, baseline_sha256=observed, old_mismatched_words=old_differences)


def request(np, cases, baselines):
    need(len(cases) == len(baselines) == 5, "whole five-case baseline barrier")
    need(all(base["baseline_sha256"] == case["baseline_sha256"] == case["bank_sha256"]
             for case, base in zip(cases, baselines)), "all original baseline gates")
    n = sum(len(case["keys"]) for case in cases)
    need(n == 2157 and n <= MAX_ROWS, "one fixed complete2157-row native frame")
    payload = b"".join(raw_bytes(np, case["raw"]) for case in cases)
    need(len(payload) == 32 * n, "exact raw4 words")
    return INPUT_MAGIC + struct.pack("<I", n) + payload


def response(np, output, cases):
    n = sum(len(case["keys"]) for case in cases)
    need(type(output) is bytes and len(output) == 20 + 152 * n, "complete bounded response")
    magic, count, before, after = struct.unpack("<8sIII", output[:20])
    need(magic == OUTPUT_MAGIC and count == n == 2157, "new complete frame identity")
    need((before | after) & CONTROL_MASK == 0 and
         before & EXCEPTION_MASKS == after & EXCEPTION_MASKS == EXCEPTION_MASKS,
         "native RN/gradual/masked mode")
    values = np.frombuffer(output[20:], dtype="<f8").reshape((n, 19)).copy()
    need(np.isfinite(values).all(), "all complete native stage words finite")
    expected_raw = b"".join(raw_bytes(np, case["raw"]) for case in cases)
    need(raw_bytes(np, values[:, :4]) == expected_raw, "all raw4 input word echoes")
    return values, dict(mxcsr_before=before, mxcsr_after=after)


def compare(np, cases, baselines, native, work, budget):
    """No numeric tolerance and no action/quality substitution for unequal words."""
    answer, offset = [], 0
    for case, base in zip(cases, baselines):
        budget()
        n = len(case["keys"])
        observed = native[offset:offset+n]
        expected = base["trace"]
        need(observed.shape == expected.shape == (n, 19), "fixed complete stage comparison")
        left = np.ascontiguousarray(expected).view("<u8")
        right = np.ascontiguousarray(observed).view("<u8")
        counts, first = [0] * 19, None
        for i in range(n):
            for j in range(19):
                bump(work, "native_reference_words_compared")
                a, b = int(left[i, j]), int(right[i, j])
                if a != b:
                    counts[j] += 1
                    if first is None:
                        first = dict(state_sha256=sha(case["keys"][i]), row=i, column=j,
                                     expected_le=struct.pack("<Q", a).hex(),
                                     observed_le=struct.pack("<Q", b).hex())
        native_six = raw_bytes(np, observed[:, 13:])
        reference_six = raw_bytes(np, base["six"])
        record = dict(fit=case["fit"], rows=n, columns=19, compared_words=19*n,
                      column_mismatches=counts, first_mismatch=first,
                      all_stage_words_equal=not any(counts),
                      native_six_sha256=sha(native_six), baseline_six_sha256=sha(reference_six),
                      original_python_six_sha256=case["baseline_sha256"],
                      bank_six_sha256=case["bank_sha256"],
                      six_words_equal=native_six == reference_six)
        answer.append(record)
        offset += n
    need(offset == len(native) == 2157, "complete native comparison cover")
    budget()
    return answer
