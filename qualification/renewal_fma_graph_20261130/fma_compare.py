"""Graph/H/head intervention comparison: no Bellman solve or model inference."""
from collections import Counter
import math
from native_parity_compare import (
    need, fword, state_bytes, digest, matrix_stats, positive_closure, first_argmax, TERMINAL,
)


def compare(graph, hidden, scores, logits, response, work, budget=lambda: None):
    need(response["schema"] == "hepta.renewal.private-fma-graph-probe.v1", "new native response schema")
    need(response["source_authority_granted"] is False and response["weight_writes"] == 0
         and response["production_promotions"] == 0, "research-only graph response")
    native = response["graph"]
    source_keys = [state_bytes(state) for state in graph["states"]]
    need(len(set(source_keys)) == len(source_keys), "original full-word key uniqueness")
    positive = positive_closure(graph)
    reference = {source_keys[i]: i for i in positive}
    native_keys = [state_bytes(node["state"]) for node in native["nodes"]]
    need(len(set(native_keys)) == len(native_keys), "native full-word key uniqueness")
    need(all(digest(key) == node["state_bits_sha256"] for key, node in zip(native_keys, native["nodes"])),
         "actual native full-word key hashes")
    actual = {key: i for i, key in enumerate(native_keys)}
    missing, extra = set(reference)-set(actual), set(actual)-set(reference)
    matched = sorted(set(reference) & set(actual))
    need(matched, "no common full source states")
    result = dict(original_total_states=len(source_keys), original_positive_states=len(positive),
        native_states=len(native_keys), matched_states=len(matched),
        missing_state_sha256=sorted(map(digest, missing)), extra_state_sha256=sorted(map(digest, extra)),
        full_state_set_equal=not missing and not extra,
        original_zero_edge_only_states=len(source_keys)-len(positive))
    result["hidden"] = matrix_stats([hidden[reference[k]] for k in matched],
        [native["nodes"][actual[k]]["hidden"] for k in matched], 49, matched)
    result["six_scores"] = matrix_stats([scores[reference[k]] for k in matched],
        [native["nodes"][actual[k]]["network_scores"] for k in matched], 6, matched)
    result["raw_logits"] = matrix_stats([logits[reference[k]] for k in matched],
        [native["nodes"][actual[k]]["raw_logits"] for k in matched], 4, matched)
    result["terminal_payoffs"] = matrix_stats([[graph["terminal"][reference[k]][a] for a in TERMINAL]
        for k in matched], [native["nodes"][actual[k]]["terminal_payoffs"] for k in matched], 3, matched)
    failures = {name: [] for name in ("legal", "positive_edges", "fixed_terminal", "policy_action")}
    for key in matched:
        budget()
        i, j = reference[key], actual[key]
        node = native["nodes"][j]
        work["matched_state_comparisons"] = work.get("matched_state_comparisons", 0)+1
        need(len(node["legal"]) == 6 and all(type(x) is bool for x in node["legal"]), "native legal mask")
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
        checks = dict(legal=list(graph["masks"][i]) == node["legal"],
            positive_edges=expected_edges == actual_edges,
            fixed_terminal=node["fixed_terminal_action"] == first_argmax(scores[i],
                [a in TERMINAL and graph["masks"][i][a] for a in range(6)]),
            policy_action=node["policy_action"] == first_argmax(scores[i], graph["masks"][i]))
        for name, passed in checks.items():
            if not passed: failures[name].append(digest(key))
    result["failures"] = {name: dict(count=len(values), first_state_sha256=values[0] if values else None)
                          for name, values in failures.items()}
    result["initial_state_equal"] = native_keys[0] == source_keys[graph["initial"]]
    result["parity_pass"] = (result["full_state_set_equal"] and result["initial_state_equal"]
        and result["hidden"]["bit_equal"] and result["six_scores"]["bit_equal"]
        and result["raw_logits"]["bit_equal"]
        and result["terminal_payoffs"]["bit_equal"] and all(not values for values in failures.values()))
    result["numerical_tolerance"] = "zero: full-state and every float word"
    result["exact_envelope_recomputed"] = False
    result["quality_or_adoption_claim"] = False
    return result
