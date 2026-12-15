"""Source-only three-bias word encoding and exact hard-policy selection."""
from fractions import Fraction as F
import math
from binary64_grid import value, floor_word, ceil_word

RADIUS = F(1, 16)
ROOTS = tuple(f"{split}_{i:02d}/{law}" for split in ("iid", "ood")
              for i in range(16) for law in ("learned", "independent"))


def need(ok, message):
    if not ok:
        raise ValueError(message)


def encode_point(parent_words, delta_hex, ordinal, temperature, step):
    need(len(parent_words) == len(delta_hex) == 3, "three Q bias words")
    need(type(ordinal) is int and 0 <= ordinal < 12, "fixed candidate ordinal")
    words = []
    actual = []
    for before, text in zip(parent_words, delta_hex, strict=True):
        need(type(text) is str and len(text) <= 64, "bounded binary64 hex delta")
        f = float.fromhex(text)
        need(math.isfinite(f) and f.hex() == text, "canonical finite binary64 proposal")
        proposed = F(f)
        need(abs(proposed) <= RADIUS, "Adam proposal inside original parameter box")
        old = value(before)
        if proposed == 0:
            new = before
        elif proposed > 0:
            new = floor_word(old + proposed)
        else:
            new = ceil_word(old + proposed)
        need(new is not None, "finite inward encoded bias")
        delta = value(new) - old
        need((0 <= delta <= proposed if proposed >= 0 else proposed <= delta <= 0)
             and abs(delta) <= RADIUS, "exact actual serialized delta")
        if delta == 0:
            new = before
        words.append(new)
        actual.append(delta)
    return dict(ordinal=ordinal, temperature=temperature, step=step,
                proposed_delta_hex=list(delta_hex),
                original_bias_word_tuple_hex=[f"{b:016x}" for b in parent_words],
                bias_word_tuple_hex=[f"{b:016x}" for b in words],
                actual_delta_exact=[str(d) for d in actual],
                actual_Linf_exact=str(max(map(abs, actual))),
                baseline_no_change=tuple(words) == tuple(parent_words))


def complete_pool(parent_words, checkpoint_runs):
    need(len(checkpoint_runs) == 2 and all(len(x) == 6 for x in checkpoint_runs),
         "exactly two temperatures and six fixed times")
    expected_steps = (1, 2, 4, 8, 16, 32)
    expected_temperatures = (1.0 / 16.0, 1.0 / 4.0)
    out = []
    seen = {}
    for ti, run in enumerate(checkpoint_runs):
        for si, c in enumerate(run):
            need(c["step"] == expected_steps[si]
                 and c["temperature"] == expected_temperatures[ti], "frozen order")
            p = encode_point(parent_words, c["proposed_delta_hex"], 6 * ti + si,
                             c["temperature"], c["step"])
            key = tuple(p["bias_word_tuple_hex"])
            p["duplicate_of_ordinal"] = seen.get(key)
            seen.setdefault(key, p["ordinal"])
            out.append(p)
    return out


def hard_actions(exact_reference_scores, masks, point):
    need(len(exact_reference_scores) == len(masks), "full state extent")
    delta = tuple(F(x) for x in point["actual_delta_exact"])
    need(len(delta) == 3 and all(abs(d) <= RADIUS for d in delta), "actual3-bias box")
    out = []
    for original, mask in zip(exact_reference_scores, masks, strict=True):
        need(len(original) == len(mask) == 6 and all(type(x) is F for x in original)
             and all(type(x) is bool for x in mask) and any(mask), "full exact row")
        scores = list(original)
        for j in range(3):
            scores[j + 1] += delta[j]
        best = None
        for a in range(6):
            if mask[a] and (best is None or scores[a] > scores[best]):
                best = a
        out.append(best)
    return out


def mean64(root_exact):
    need(set(root_exact) == set(ROOTS), "complete same64 roots")
    return sum((F(root_exact[k]) for k in ROOTS), F(0)) / 64


def select_reference(points, complete_reports, baseline_roots):
    need(len(points) == 12 and [p["ordinal"] for p in points] == list(range(12)),
         "all twelve scheduled points retained")
    active = {p["ordinal"] for p in points
              if p["duplicate_of_ordinal"] is None and not p["baseline_no_change"]}
    need(set(complete_reports) == active, "complete hard-query reports, no missing subset")
    baseline = mean64(baseline_roots)
    eligible = []
    for p in points:
        i = p["ordinal"]
        if i not in active:
            continue
        rep = complete_reports[i]
        need(rep["status"] == "REFERENCE_VALUES_COMPLETE", "full exact evaluation")
        gain = mean64(rep["root_values_exact"]) - baseline
        if gain > 0:
            eligible.append((gain, F(p["actual_Linf_exact"]), i))
    eligible.sort(key=lambda z: (-z[0], z[1], z[2]))
    return [z[2] for z in eligible[:2]]


def materialize_three_bias(parent, point):
    """Independent JSON object only; caller owns one canonical file write/readback."""
    import copy
    import json
    import struct
    canonical = lambda x: json.dumps(x, sort_keys=True, separators=(",", ":"),
                                    allow_nan=False).encode("utf-8")
    need(parent.get("schema") == "joint-policy-v1"
         and parent.get("head_dimensions") == [85, 48, 4], "bound parent architecture")
    before = parent["network"]["b2"]
    need(len(before) == 4, "three Q biases plus unchanged Belief bias")
    old_words = [int.from_bytes(struct.pack("<d", float(x)), "little") for x in before[:3]]
    need([f"{x:016x}" for x in old_words] == point["original_bias_word_tuple_hex"],
         "point belongs to exact original parent")
    new = copy.deepcopy(parent)
    for j, text in enumerate(point["bias_word_tuple_hex"]):
        bits = int(text, 16)
        v = value(bits)
        need(abs(v - value(old_words[j])) <= RADIUS, "exact stored coordinate box")
        new["network"]["b2"][j] = struct.unpack("<d", bits.to_bytes(8, "little"))[0]
    actual_words = [f"{int.from_bytes(struct.pack('<d', x), 'little'):016x}"
                    for x in new["network"]["b2"][:3]]
    need(actual_words == point["bias_word_tuple_hex"], "complete3-word readback")
    unchanged = copy.deepcopy(new)
    unchanged["network"]["b2"][:3] = before[:3]
    need(canonical(unchanged) == canonical(parent), "all nonselected JSON fields unchanged")
    return new
