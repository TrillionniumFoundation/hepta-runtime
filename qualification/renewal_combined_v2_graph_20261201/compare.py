# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""State-keyed complete graph byte comparison; no forward, law, fold or DP."""
from collections import Counter
import hashlib
import math
import struct

MAGIC = b"RCG235V2"
PROFILE = "hepta.renewal.complete-fixed-b-source-graph.fused-tanh-exp235.v2"
CONTROL_MASK, MASKED = 0xe040, 0x1f80


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def mode(value):
    return type(value) is int and 0 <= value < 1 << 32 and value & CONTROL_MASK == 0 and value & MASKED == MASKED


def f64(value):
    need(type(value) in (int, float) and math.isfinite(value), "finite F64 observation")
    return struct.pack("<d", value)


def array(values, width):
    need(type(values) is list and len(values) == width, "complete observed width")
    return b"".join(f64(x) for x in values)


def raw4(values):
    need(type(values) is list and len(values) == 4 and all(type(x) is int and 0 <= x < 1 << 64 for x in values),
         "four precise u64 words, never a V8 number conversion")
    raw = b"".join(struct.pack("<Q", x) for x in values)
    need(all(math.isfinite(x[0]) for x in struct.iter_unpack("<d", raw)), "finite actual raw4 words")
    return raw


def frames(raw, decode):
    """Return every authenticated complete frame and identify an incomplete suffix."""
    need(type(raw) is bytes and len(raw) <= 16 << 20, "bounded retained native prefix")
    if len(raw) < 8 or raw[:8] != MAGIC:
        return [], dict(complete=False, bytes=len(raw), parsed_bytes=0, error="missing_or_wrong_magic")
    answer, offset = [], 8
    while offset < len(raw):
        start = offset
        if len(raw) - offset < 41:
            return answer, dict(complete=False, bytes=len(raw), parsed_bytes=start, error="partial_frame_header")
        kind = raw[offset]
        size = struct.unpack_from("<Q", raw, offset+1)[0]
        expected = raw[offset+9:offset+41]
        offset += 41
        if not 0 < size <= 4 << 20 or kind not in (1,2,3,4,5):
            return answer, dict(complete=False, bytes=len(raw), parsed_bytes=start, error="invalid_frame_header")
        if size > len(raw)-offset:
            return answer, dict(complete=False, bytes=len(raw), parsed_bytes=start, error="partial_frame_payload")
        body = raw[offset:offset+size]
        if hashlib.sha256(body).digest() != expected:
            return answer, dict(complete=False, bytes=len(raw), parsed_bytes=start, error="frame_sha_mismatch")
        try:
            value = decode(body)
            need(type(value) is dict, "frame object")
        except Exception:
            return answer, dict(complete=False, bytes=len(raw), parsed_bytes=start, error="frame_json_invalid")
        answer.append(dict(kind=kind, value=value, offset=start, bytes=41+size, payload_sha256=sha(body)))
        offset += size
    return answer, dict(complete=True, bytes=len(raw), parsed_bytes=offset, error=None)


def prefix_record(records, parsing):
    return dict(parsing=parsing, frames=[{k:r[k] for k in ("kind","offset","bytes","payload_sha256")} for r in records],
        returned_graph_work=[dict(fit=r["value"].get("fit"), work=r["value"].get("graph",{}).get("work"))
                             for r in records if r["kind"] == 3],
        terminal_records=[r["value"] for r in records if r["kind"] in (4,5)],
        missing_or_partial_frames_are_not_zero_work=True)


def completed(records, parsing, payload_sha, input_sha, probe_sha, math_sha, cases):
    need(parsing["complete"] and [r["kind"] for r in records] == [1,2,3,2,3,2,3,2,3,2,3,4],
         "exact single five-graph frame sequence")
    first, last = records[0]["value"], records[-1]["value"]
    source = first["source"]
    need(first["schema"] == "hepta.combined-v2-admitted.v1" and first["request_sha256"] == payload_sha
         and first["input_commitment_sha256"] == input_sha and first["all_five_source_bytes_admitted"] is True
         and first["scope"] == "ORIGINAL_FIVE_GEN0_V2", "whole native input barrier")
    need(source["graph_profile"] == PROFILE and source["probe_source_sha256"] == probe_sha
         and source["math_source_sha256"] == math_sha and mode(first["mxcsr_before"]), "native source and numeric profile")
    need(last["schema"] == "hepta.combined-v2-native-completion.v1" and last["complete"] is True
         and all(last[name] == 5 for name in ("graph_calls_attempted", "graph_calls_returned", "graphs_retained"))
         and last["unreturned_graph_work_unknown"] is False and mode(last["mxcsr_after"]), "complete native scientific return")
    need(all(last[name] == 0 for name in ("dp_calls", "optimizer_calls", "gradients", "weight_writes"))
         and last["quality"] is False and last["adoption"] is False, "limited graph observation scope")
    returned = []
    for ordinal, case in enumerate(cases):
        before, after = records[1+2*ordinal]["value"], records[2+2*ordinal]["value"]
        for row in (before, after):
            need(row["fit"] == case["fit"] and row["ordinal"] == ordinal and row["world_index"] == case["world_index"],
                 "fixed ordered source case")
        need(before["call_attempt"] == ordinal+1 and before["returned_before"] == ordinal,
             "one generate per parent")
        need(after["content_hash_recomputed"] is True and mode(after["mxcsr_after_graph"]), "returned content and native mode")
        need(after["graph"]["work"] == last["returned_work"][ordinal], "complete work ledger not inferred from elapsed time")
        returned.append(after["graph"])
    return returned, dict(mxcsr_before=first["mxcsr_before"], mxcsr_after=last["mxcsr_after"],
                          native_completion=last, source=source)


def first_maximum(scores, allowed):
    need(allowed and all(type(a) is int and 0 <= a < 6 for a in allowed), "canonical nonempty legal actions")
    return max(allowed, key=lambda a: (scores[a], -a))


def stats(reference, actual, columns, keys):
    need(len(reference) == len(actual) == len(keys), "matched word matrix")
    mismatches, first = 0, None
    for key, expected, observed in zip(keys, reference, actual):
        need(len(expected) == len(observed) == columns*8, "exact matrix row extent")
        for column in range(columns):
            a, b = expected[column*8:(column+1)*8], observed[column*8:(column+1)*8]
            if a != b:
                mismatches += 1
                if first is None:
                    first = dict(state_sha256=sha(key), column=column, expected_le=a.hex(), observed_le=b.hex())
    return dict(compared_words=columns*len(keys), mismatched_words=mismatches, first_mismatch=first,
                bit_equal=mismatches == 0)


def graph_edges(nodes, keys):
    answer = {}
    for index, (node, key) in enumerate(zip(nodes, keys)):
        mask = node["legal"]
        need(type(mask) is list and len(mask) == 6 and all(type(x) is bool for x in mask), "complete legal mask")
        continuations = node["continuations"]
        need(type(continuations) is list and [c["action"] for c in continuations] == [a for a in (1,2,3) if mask[a]],
             "all and only legal continuation actions in canonical order")
        for c in continuations:
            edges = c["outcomes"]
            need(type(edges) is list and edges, "nonempty legal continuation")
            observations = []
            for edge in edges:
                target, p, fee = edge["target"], edge["probability"], edge["fee"]
                need(type(target) is int and index < target < len(keys), "forward topological edge")
                need(type(p) in (int,float) and math.isfinite(p) and 0 < p <= 1+2e-11
                     and type(fee) in (int,float) and math.isfinite(fee) and fee >= 0, "positive edge and finite fee")
                observations.append((keys[target], f64(p), f64(fee)))
            answer[(key,c["action"])] = observations
    return answer


def one(case, graph, state_bytes, math_sha, work, budget):
    nodes, identity, ledger = graph["nodes"], graph["identity"], graph["work"]
    need(identity["profile"] == PROFILE and identity["numeric_math_source_sha256"] == math_sha
         and identity["checkpoint_sha256"] == case["params"]["expected_checkpoint_sha256"]
         and identity["public_sha256"] == case["params"]["expected_public_sha256"]
         and identity["fit"] == case["fit"], "generated graph complete source binding")
    need(all(identity[name] is False for name in ("external_source_authenticated", "original_numpy_encoder_and_score_parity_verified",
        "floating_environment_attested", "exact_probability_and_utility_proof", "model_quality_measured",
        "global_optimality_certified", "production_adoption_eligible", "model_write_authority_granted")),
        "external observed qualification does not mutate opaque graph authority flags")
    old_graph, original, source_keys = case["old_graph"], case["graph"], case["keys"]
    need(identity["head_f64_le_sha256"] == old_graph["identity"]["head_f64_le_sha256"], "same complete original196 head")
    new_keys = [state_bytes(n["state"]) for n in nodes]
    old_keys = [state_bytes(n["state"]) for n in old_graph["nodes"]]
    need(len(new_keys) == len(set(new_keys)) and all(sha(k) == n["state_bits_sha256"] for k,n in zip(new_keys,nodes)),
         "complete unique native state words and hashes")
    need(all(len(n["hidden"]) == 49 and len(n["network_scores"]) == 6 for n in nodes), "full H49/six widths")
    need(identity["hidden_f64_le_sha256"] == sha(b"".join(array(n["hidden"],49) for n in nodes))
         and identity["raw4_f64_le_sha256"] == sha(b"".join(raw4(n["raw4_f64_le_words"]) for n in nodes))
         and identity["scores_f64_le_sha256"] == sha(b"".join(array(n["network_scores"],6) for n in nodes)),
         "actual generated whole-word hashes in its own node order")
    n = len(nodes)
    need(all(ledger[name] == n for name in ("decision_nodes","hidden_forwards","head_forwards","law_terminal_evaluations"))
         and ledger["raw4_words_retained"] == 4*n
         and ledger["compatible_tanh_calls_attempted"] == ledger["compatible_tanh_calls_returned"] == 48*n
         and ledger["compatible_tanh_fused_fma_returned"] == ledger["compatible_tanh_unfused_mul_add_returned"] == 768*n
         and all(ledger[name] == 0 for name in ("neural_gradients","numerical_optimizer_calls","weight_writes")),
         "complete actual forward and retained diagnostic work")
    expected, actual, old = {k:i for i,k in enumerate(source_keys)}, dict(zip(new_keys,nodes)), dict(zip(old_keys,old_graph["nodes"]))
    missing, extra = set(expected)-set(actual), set(actual)-set(expected)
    matched = [k for k in source_keys if k in actual]
    report = dict(fit=case["fit"], world_index=case["world_index"], gen_ordinal=0,
        source_states=len(source_keys), generated_states=n, matched_states=len(matched),
        missing_state_sha256=sorted(map(sha,missing)), extra_state_sha256=sorted(map(sha,extra)),
        full_state_set_equal=not missing and not extra,
        source_binding=dict(checkpoint=identity["checkpoint_sha256"], public=identity["public_sha256"],
            math=math_sha, generated_content=identity["content_sha256"], source=identity["source_sha256"]),
        generated_work=ledger)
    report["hidden"] = stats([array(old[k]["hidden"],49) for k in matched], [array(actual[k]["hidden"],49) for k in matched],49,matched)
    report["raw4"] = stats([case["reference_raw4"][32*expected[k]:32*(expected[k]+1)] for k in matched],
                            [raw4(actual[k]["raw4_f64_le_words"]) for k in matched],4,matched)
    report["six"] = stats([case["reference_six"][48*expected[k]:48*(expected[k]+1)] for k in matched],
                           [array(actual[k]["network_scores"],6) for k in matched],6,matched)
    report["terminal_payoffs"] = stats([array([original["terminal"][expected[k]][a] for a in (0,4,5)],3) for k in matched],
                                        [array(actual[k]["terminal_payoffs"],3) for k in matched],3,matched)
    actual_edges, old_edges = graph_edges(nodes,new_keys), graph_edges(old_graph["nodes"],old_keys)
    failures = {key:[] for key in ("legal", "fixed_terminal", "policy_action", "original_ordered_positive_edges", "fma_ordered_positive_edges")}
    positive_edges = 0
    for key in matched:
        budget()
        i, node = expected[key], actual[key]
        mask = original["masks"][i]
        need(type(mask) is list and len(mask) == 6 and all(type(x) is bool for x in mask), "original masks")
        scores = list(struct.unpack("<6d", case["reference_six"][i*48:(i+1)*48]))
        checks = dict(legal=node["legal"] == mask,
            fixed_terminal=node["fixed_terminal_action"] == first_maximum(scores,[a for a in (0,4,5) if mask[a]]),
            policy_action=node["policy_action"] == first_maximum(scores,[a for a in range(6) if mask[a]]))
        for name, good in checks.items():
            if not good: failures[name].append(sha(key))
        for action in (1,2,3):
            source = [(source_keys[target],f64(p),f64(fee)) for p,target,fee in original["edges"][i][action-1] if p > 0]
            positive_edges += len(actual_edges.get((key,action),[]))
            if actual_edges.get((key,action),[]) != source:
                failures["original_ordered_positive_edges"].append(dict(state_sha256=sha(key),action=action))
            if actual_edges.get((key,action),[]) != old_edges.get((key,action),[]):
                failures["fma_ordered_positive_edges"].append(dict(state_sha256=sha(key),action=action))
        work["complete_state_comparisons"] = work.get("complete_state_comparisons",0)+1
    need(ledger["positive_edges"] == sum(len(v) for v in actual_edges.values()), "actual positive edge count")
    report["structural_failures"] = failures
    report["positive_edges_compared"] = positive_edges
    report["initial_state_equal"] = bool(new_keys and source_keys[original["initial"]] == new_keys[0])
    report["all_gates"] = (report["full_state_set_equal"] and report["initial_state_equal"]
        and all(report[name]["bit_equal"] for name in ("hidden","raw4","six","terminal_payoffs"))
        and not any(failures.values()))
    report["old_profile_result_changed"] = False
    report["task_quality_measured"] = report["registered_transaction_executed"] = report["production_adoption"] = False
    return report
