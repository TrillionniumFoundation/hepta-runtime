# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pure operator diagnostics. The owned entry must authenticate all original bytes first."""
import hashlib
import math
import struct

STAGES = ("raw", "clipped", "negative", "exp", "denominator", "belief",
          "call_product", "call", "put_product", "put")
MAX_ROWS = 4096
MAPS_CAP = 65536
NATIVE_WORDS = 17
NATIVE_HEADER = 28
INPUT_MAGIC = b"HEXPSI01"
OUTPUT_MAGIC = b"HEXPSO01"


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def bump(work, name, amount=1):
    work[name] = work.get(name, 0) + amount


def words(np, array):
    return np.ascontiguousarray(array, dtype="<f8").tobytes()


def ordered_raw(np, graph, response, comparison, state_bytes):
    """No graph generation, feature extraction, dot product or Bellman operation."""
    need(response["schema"] == "hepta.renewal.private-fma-graph-probe.v1", "original FMA response")
    need(comparison["fit"] == 11 and comparison["gen_list_index"] == 0, "fixed fit11 GEN0")
    nodes = response["graph"]["nodes"]
    keys = [state_bytes(s) for s in graph["states"]]
    actual_keys = [state_bytes(s["state"]) for s in nodes]
    need(0 < len(keys) <= MAX_ROWS and len(set(keys)) == len(keys), "complete original state order")
    need(len(set(actual_keys)) == len(actual_keys) and set(actual_keys) == set(keys),
         "all original rows required, including any zero-edge-only rows; no substitute rows")
    need(all(sha(key) == node["state_bits_sha256"] for key, node in zip(actual_keys, nodes)),
         "native full state words")
    parity = comparison["parity"]
    need(parity["full_state_set_equal"] is True and parity["raw_logits"]["bit_equal"] is True
         and parity["raw_logits"]["compared_words"] == 4 * len(keys)
         and parity["original_total_states"] == len(keys)
         and parity["native_states"] == len(keys), "prior complete raw4 equality commitment")
    table = dict(zip(actual_keys, nodes))
    raw = np.array([table[key]["raw_logits"] for key in keys], dtype="<f8", order="C")
    six = np.array([table[key]["network_scores"] for key in keys], dtype="<f8", order="C")
    need(raw.shape == (len(keys), 4) and raw.strides == (32, 8)
         and six.shape == (len(keys), 6) and np.isfinite(raw).all() and np.isfinite(six).all(),
         "actual finite raw4 and six-score extent")
    return raw, six, keys


def downstream(np, exponential, work, prefix):
    n = len(exponential)
    answer = {"exp": exponential}
    for name, operation in [
        ("denominator", lambda: 1 + answer["exp"]),
        ("belief", lambda: 1 / answer["denominator"]),
        ("call_product", lambda: 2 * answer["belief"]),
        ("call", lambda: 1 - answer["call_product"]),
        ("put_product", lambda: 2 * answer["belief"]),
        ("put", lambda: answer["put_product"] - 1),
    ]:
        bump(work, prefix + "_" + name + "_attempted_words", n)
        value = operation()
        need(value.shape == (n,) and value.dtype == np.dtype("float64") and np.isfinite(value).all(),
             "finite exact-stage extent")
        answer[name] = value
        bump(work, prefix + "_" + name + "_completed_words", n)
    return answer


def numpy_trace(np, raw, work):
    need(raw.ndim == 2 and raw.shape[1] == 4 and 0 < len(raw) <= MAX_ROWS
         and raw.strides == (32, 8) and raw.dtype == np.dtype("float64")
         and np.isfinite(raw).all(), "original whole-graph logits layout")
    # The original 256-row loop applies only to the affine reduction, not exp.
    answer = {"raw": raw[:, 3]}
    need(answer["raw"].strides == (32,), "original fourth-column stride")
    n = len(raw)
    for name, operation in [
        ("clipped", lambda: np.clip(answer["raw"], -700, 700)),
        ("negative", lambda: -answer["clipped"]),
        ("exp", lambda: np.exp(answer["negative"])),
    ]:
        bump(work, "numpy_" + name + "_attempted_words", n)
        if name == "exp":
            bump(work, "numpy_exp_vector_calls_attempted")
        value = operation()
        need(value.shape == (n,) and value.strides == (8,)
             and value.dtype == np.dtype("float64") and np.isfinite(value).all(),
             "original contiguous clip/negative/exp temporary")
        answer[name] = value
        bump(work, "numpy_" + name + "_completed_words", n)
        if name == "exp":
            bump(work, "numpy_exp_vector_calls_completed")
    answer.update(downstream(np, answer["exp"], work, "numpy"))
    return answer


def math_trace(np, raw, work):
    answer = []
    for value in raw[:, 3]:
        value = float(value)
        clipped = max(-700., min(value, 700.))
        negative = -clipped
        bump(work, "math_exp_attempted_words")
        exponential = math.exp(negative)
        bump(work, "math_exp_completed_words")
        denominator = 1 + exponential
        belief = 1 / denominator
        call_product, put_product = 2 * belief, 2 * belief
        answer.append((value, clipped, negative, exponential, denominator, belief,
                       call_product, 1 - call_product, put_product, put_product - 1))
    array = np.array(answer, dtype="<f8")
    return {name: array[:, index] for index, name in enumerate(STAGES)}


def request(np, reference):
    raw, exponential = reference["raw"], reference["exp"]
    need(raw.shape == exponential.shape and 0 < len(raw) <= MAX_ROWS, "single bounded diagnostic frame")
    paired = np.column_stack((raw, exponential)).astype("<f8", copy=False)
    return INPUT_MAGIC + struct.pack("<I", len(raw)) + paired.tobytes()


def response(np, raw, reference):
    need(type(raw) is bytes and 28 <= len(raw) <= 28 + 2 * MAPS_CAP + MAX_ROWS * NATIVE_WORDS * 8,
         "complete bounded native response")
    magic, count, before, after, maps_before, maps_after = struct.unpack("<8sIIIII", raw[:28])
    need(magic == OUTPUT_MAGIC and count == len(reference["raw"])
         and maps_before <= MAPS_CAP and maps_after <= MAPS_CAP, "native response header")
    need((before | after) & 0xe040 == 0, "native RN and gradual underflow")
    offset = 28 + maps_before + maps_after
    need(len(raw) == offset + count * NATIVE_WORDS * 8, "native complete response extent")
    matrix = np.frombuffer(raw[offset:], dtype="<f8").reshape((count, NATIVE_WORDS)).copy()
    need(np.isfinite(matrix).all(), "finite native stages")
    need(words(np, matrix[:, 0]) == words(np, reference["raw"])
         and words(np, matrix[:, 10]) == words(np, reference["exp"]), "both native input word echoes")
    first = {name: matrix[:, index] for index, name in enumerate(STAGES)}
    supplied_names = ("exp", "denominator", "belief", "call_product", "call", "put_product", "put")
    injected = {name: matrix[:, 10 + index] for index, name in enumerate(supplied_names)}
    maps = (raw[28:28 + maps_before], raw[28 + maps_before:offset])
    return first, injected, maps, {"mxcsr_before": before, "mxcsr_after": after}


def six_scores(np, raw, trace):
    # This is only a column copy of retained raw logits and terminal arithmetic.
    return np.column_stack((np.zeros(len(raw)), raw[:, :3], trace["call"], trace["put"]))


def causal_gates(np, raw, old_native, keys, comparison, reference, native, injected, scalar, work):
    reconstructed = six_scores(np, raw, reference)
    native_reconstructed = six_scores(np, raw, native)
    swapped = downstream(np, native["exp"], work, "numpy_with_native_exp")
    same = lambda a, b: words(np, a) == words(np, b)
    prior = comparison["parity"]["six_scores"]
    first = prior["first_mismatch"]
    index = keys.index(next(key for key in keys if sha(key) == first["state_sha256"]))
    column = first["column"]
    need(column in (4, 5), "fixed original terminal difference")
    gates = {
        "complete_numpy_six_sha_equals_original_python": sha(words(np, reconstructed)) == comparison["score_sha256"],
        "complete_numpy_six_sha_equals_original_bank": sha(words(np, reconstructed)) == comparison["bank_score_sha256"],
        "complete_native_six_equals_old_native_words": same(native_reconstructed, old_native),
        "original_first_numpy_word_reproduced": struct.pack("<d", reconstructed[index, column]).hex() == first["reference_f64_le_hex"],
        "original_first_native_word_reproduced": struct.pack("<d", native_reconstructed[index, column]).hex() == first["native_f64_le_hex"],
        "all_raw_clip_negative_words_equal": all(same(reference[name], native[name]) and same(scalar[name], native[name])
                                                 for name in STAGES[:3]),
        "math_exp_equals_native_exp_all_rows": same(scalar["exp"], native["exp"]),
        "numpy_exp_and_native_exp_differ": not same(reference["exp"], native["exp"]),
        "numpy_native_terminal_differ": not same(reconstructed[:, 4:], native_reconstructed[:, 4:]),
        "numpy_using_native_exp_equals_native_all_downstream": all(same(swapped[name], native[name]) for name in STAGES[4:]),
        "native_using_numpy_exp_equals_numpy_all_downstream": all(same(injected[name], reference[name]) for name in STAGES[3:]),
    }
    mismatches = np.flatnonzero(reconstructed.reshape(-1).view("<u8") != native_reconstructed.reshape(-1).view("<u8"))
    gates["original_full_terminal_difference_count_reproduced"] = len(mismatches) == prior["mismatched_words"]
    return gates, {"rows": len(raw), "reference_six_sha256": sha(words(np, reconstructed)),
                   "native_six_sha256": sha(words(np, native_reconstructed)),
                   "first_original_state_sha256": first["state_sha256"], "first_original_index": index,
                   "first_original_column": column, "different_six_words": len(mismatches)}
