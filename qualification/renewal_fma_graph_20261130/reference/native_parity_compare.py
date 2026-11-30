"""Full-state, bit-exact native versus frozen Python comparison; no inference."""
from collections import Counter
from fractions import Fraction
import hashlib
import math
import struct

FIELDS = {"tick", "budget", "pending", "broken", "last_symbol", "last_reliability",
          "history", "elapsed", "charges", "terminal", "submitted"}
TERMINAL = (0, 4, 5)
MASK64 = (1 << 64) - 1


def need(condition, message):
    if not condition:
        raise ValueError(message)


def fword(value):
    need(type(value) in (int, float) and math.isfinite(value), "finite scalar word")
    return struct.pack("<d", float(value))


def integer(value, low, high):
    need(type(value) is int and low <= value <= high, "bounded integer state word")
    return value & MASK64


def state_bytes(state):
    need(type(state) is dict and set(state) == FIELDS, "complete eleven-field state")
    need(type(state["broken"]) is bool and type(state["terminal"]) is bool, "state booleans")
    words = [
        integer(state["tick"], 0, 6), integer(state["budget"], 0, 255),
        int(state["broken"]), integer(state["last_symbol"], -128, 127),
        int.from_bytes(fword(state["last_reliability"]), "little"),
        int.from_bytes(fword(state["elapsed"]), "little"),
        int.from_bytes(fword(state["charges"]), "little"),
        int(state["terminal"]),
        256 if state["submitted"] is None else integer(state["submitted"], 0, 255),
        int(state["pending"] is not None)]
    if state["pending"] is not None:
        pending = state["pending"]
        need(type(pending) is dict and set(pending) == {"source_tick", "due_tick"}, "pending fields")
        words.extend(integer(pending[k], 0, 6) for k in ("source_tick", "due_tick"))
    history = state["history"]
    need(type(history) is list and len(history) <= 6, "bounded full observation history")
    words.append(len(history))
    for event in history:
        need(type(event) is dict and set(event) ==
             {"source_tick", "observation_tick", "observation", "reliability"}, "history fields")
        words.extend(integer(event[k], 0, 6) for k in ("source_tick", "observation_tick"))
        words.append(integer(event["observation"], 0, 1))
        words.append(int.from_bytes(fword(event["reliability"]), "little"))
    return b"".join(struct.pack("<Q", word) for word in words)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def ordered_word(value):
    word = int.from_bytes(fword(value), "little")
    return (~word & MASK64) if word >> 63 else word | (1 << 63)


def matrix_stats(reference, native, columns, keys):
    need(len(reference) == len(native) == len(keys), "matched matrix rows")
    result = dict(rows=len(keys), columns=columns, compared_words=0, mismatched_words=0,
                  max_absolute_difference=0., max_ulp_distance=0, first_mismatch=None)
    for key, left, right in zip(keys, reference, native):
        need(len(left) == len(right) == columns, "matched matrix width")
        for column, (a, b) in enumerate(zip(left, right)):
            aw, bw = fword(a), fword(b)
            result["compared_words"] += 1
            result["max_absolute_difference"] = max(result["max_absolute_difference"], abs(a-b))
            result["max_ulp_distance"] = max(result["max_ulp_distance"], abs(ordered_word(a)-ordered_word(b)))
            if aw != bw:
                result["mismatched_words"] += 1
                if result["first_mismatch"] is None:
                    result["first_mismatch"] = dict(state_sha256=digest(key), column=column,
                        reference_f64_le_hex=aw.hex(), native_f64_le_hex=bw.hex())
    result["bit_equal"] = result["mismatched_words"] == 0
    return result


def dyadic(record):
    need(set(record) == {"coefficient_hex", "exponent2"}, "native dyadic fields")
    text, exponent = record["coefficient_hex"], record["exponent2"]
    need(type(text) is str and len(text) <= 2050 and type(exponent) is int
         and abs(exponent) <= 16384, "bounded native dyadic")
    coefficient = int(text, 16)
    need(coefficient.bit_length() <= 8192, "native dyadic bits")
    need((coefficient == 0 and exponent == 0) or coefficient % 2 != 0, "canonical native dyadic")
    return Fraction(coefficient << exponent) if exponent >= 0 else Fraction(coefficient, 1 << -exponent)


def positive_closure(graph, actions=None):
    reached = {graph["initial"]}
    for node in graph["order"]:
        if node not in reached:
            continue
        choices = actions[node] if actions is not None else (1, 2, 3)
        for action in choices:
            if action in TERMINAL or not graph["masks"][node][action]:
                continue
            for probability, after, _ in graph["edges"][node][action-1]:
                if probability > 0:
                    reached.add(after)
    return reached


def first_argmax(values, mask):
    return max((a for a, legal in enumerate(mask) if legal), key=lambda a: (values[a], -a))


def compare(graph, hidden, scores, profile, policy_values, response, work, budget=lambda: None):
    """Diagnostic mismatches remain mismatches; no tolerance or node substitution."""
    need(response["schema"] == "hepta.renewal.private-native-graph-probe.v1", "native response schema")
    need(response["source_authority_granted"] is False and response["weight_writes"] == 0
         and response["production_promotions"] == 0, "research-only native response")
    native, envelope = response["graph"], response["envelope"]
    source_keys = [state_bytes(state) for state in graph["states"]]
    need(len(set(source_keys)) == len(source_keys), "original full-word state key uniqueness")
    positive = positive_closure(graph)
    reference = {source_keys[i]: i for i in positive}
    native_keys = [state_bytes(node["state"]) for node in native["nodes"]]
    need(len(set(native_keys)) == len(native_keys), "native full-word state key uniqueness")
    actual = {key: i for i, key in enumerate(native_keys)}
    need(all(digest(key) == node["state_bits_sha256"] for key, node in zip(native_keys, native["nodes"])),
         "native state-word hash binding")
    need(len(envelope["nodes"]) == len(native_keys), "native exact-node alignment")
    missing, extra = set(reference)-set(actual), set(actual)-set(reference)
    matched = sorted(set(reference) & set(actual))
    need(matched, "no common complete source states")
    report = dict(original_total_states=len(source_keys), original_positive_states=len(positive),
        native_states=len(native_keys), matched_states=len(matched),
        missing_state_sha256=sorted(map(digest, missing)), extra_state_sha256=sorted(map(digest, extra)),
        full_state_set_equal=not missing and not extra,
        original_zero_edge_only_states=len(source_keys)-len(positive))
    report["hidden"] = matrix_stats([hidden[reference[k]] for k in matched],
        [native["nodes"][actual[k]]["hidden"] for k in matched], 49, matched)
    report["six_scores"] = matrix_stats([scores[reference[k]] for k in matched],
        [native["nodes"][actual[k]]["network_scores"] for k in matched], 6, matched)
    report["terminal_payoffs"] = matrix_stats([[graph["terminal"][reference[k]][a] for a in TERMINAL]
        for k in matched], [native["nodes"][actual[k]]["terminal_payoffs"] for k in matched], 3, matched)
    failures = {name: [] for name in ("legal", "positive_edges", "fixed_terminal", "policy_action",
        "exact_upper", "exact_current", "exact_policy_action", "optimal_action_mask", "canonical_action",
        "canonical_support", "all_optimal_support")}
    all_optimal = positive_closure(graph, profile["optimal_actions"])
    chosen_support = set(profile["support"])
    for key in matched:
        budget()
        i, j = reference[key], actual[key]
        node, value = native["nodes"][j], envelope["nodes"][j]
        work["matched_state_comparisons"] = work.get("matched_state_comparisons", 0) + 1
        need(len(node["legal"]) == 6 and all(type(x) is bool for x in node["legal"]), "native mask")
        need(all(type(c["action"]) is int and 1 <= c["action"] <= 3 for c in node["continuations"])
             and len({c["action"] for c in node["continuations"]}) == len(node["continuations"]),
             "native continuation identities")
        for continuation in node["continuations"]:
            need(node["legal"][continuation["action"]] and continuation["outcomes"], "legal native edges")
            for edge in continuation["outcomes"]:
                need(type(edge["target"]) is int and j < edge["target"] < len(native_keys)
                     and math.isfinite(edge["probability"]) and edge["probability"] > 0
                     and math.isfinite(edge["fee"]) and edge["fee"] >= 0, "native positive DAG edge")
        expected_edges = Counter((a, source_keys[to], fword(p), fword(fee))
            for a in (1, 2, 3) for p, to, fee in graph["edges"][i][a-1] if p > 0)
        actual_edges = Counter((c["action"], native_keys[e["target"]], fword(e["probability"]), fword(e["fee"]))
            for c in node["continuations"] for e in c["outcomes"])
        checks = {
            "legal": list(graph["masks"][i]) == node["legal"],
            "positive_edges": expected_edges == actual_edges,
            "fixed_terminal": node["fixed_terminal_action"] == max((a for a in TERMINAL if graph["masks"][i][a]), key=lambda a: (scores[i][a], -a)),
            "policy_action": node["policy_action"] == first_argmax(scores[i], graph["masks"][i]),
            "exact_upper": dyadic(value["upper_value"]) == profile["values"][i],
            "exact_current": dyadic(value["current_policy_value"]) == policy_values[i],
            "exact_policy_action": value["current_policy_action"] == first_argmax(scores[i], graph["masks"][i]),
            "optimal_action_mask": value["optimal_action_mask"] == sum(1 << a for a in profile["optimal_actions"][i]),
            "canonical_action": value["canonical_optimal_action"] == profile["chosen"][i],
            "canonical_support": envelope["canonical_positive_support"][j] == (i in chosen_support),
            "all_optimal_support": envelope["all_optimal_positive_union"][j] == (i in all_optimal),
        }
        for name, passed in checks.items():
            if not passed:
                failures[name].append(digest(key))
    report["failures"] = {name: dict(count=len(values), first_state_sha256=values[0] if values else None)
                          for name, values in failures.items()}
    report["initial_state_equal"] = native_keys[0] == source_keys[graph["initial"]]
    report["initial_gap_equal"] = (dyadic(envelope["initial_upper_minus_current"]) ==
        profile["values"][graph["initial"]] - policy_values[graph["initial"]])
    need(envelope["identity"]["graph_content_sha256"] == native["identity"]["content_sha256"],
         "exact envelope bound to actual generated graph")
    report["unique_optimum_equal"] = (envelope["unique_optimum_on_canonical_support"]
                                     == profile["all_chosen_support_optima_unique"])
    report["parity_pass"] = (report["full_state_set_equal"] and report["initial_state_equal"]
        and report["hidden"]["bit_equal"] and report["six_scores"]["bit_equal"]
        and report["terminal_payoffs"]["bit_equal"] and report["unique_optimum_equal"] and report["initial_gap_equal"]
        and all(not values for values in failures.values()))
    report["numerical_tolerance"] = "zero: exact state/float words and exact rational values"
    report["quality_or_adoption_claim"] = False
    return report
