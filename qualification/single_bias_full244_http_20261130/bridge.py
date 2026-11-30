# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# Licensed under the Apache License, Version 2.0.
"""Frozen single-bias result -> existing native full244 transaction.

This module does no neural evaluation, candidate search, sampling, HTTP, service
control, or publication. It reuses the pinned standard-library input reader and
Fraction Graph from the already completed single-bias study. The caller owns
immutable input/source pins, authenticated MCP receipts, resource accounting,
and one-shot dispatch. A checksum is not scientific provenance or authority.
"""
import copy
import hashlib
import math
import struct
from fractions import Fraction as F

import input_common as c
import fraction_reader as oracle

MODE = "ALL_STATE_SAFE_UNION_KEEP"
FAMILY = "hepta_neuron_f64_charge_column_and_head"
FEATURE_PROFILE = "hepta.renewal.bound-supplied-x85.native-hidden.v1"
ROW, COL, HEAD_INDEX = 2, 48, 146
MAX_MODEL = 2 * 1024 * 1024
MAX_REQUEST = 16 * 1024 * 1024


def require(value, message):
    if not value:
        raise ValueError(message)


def framed(domain, parts):
    domain = domain.encode("ascii")
    parts = list(parts)
    h = hashlib.sha256()
    h.update(struct.pack("<Q", len(domain)))
    h.update(domain)
    h.update(struct.pack("<Q", len(parts)))
    for part in parts:
        require(type(part) is bytes, "framed byte part")
        h.update(struct.pack("<Q", len(part)))
        h.update(part)
    return h.hexdigest()


def word_text(word):
    require(type(word) is int and 0 <= word < (1 << 64), "u64 word")
    return format(word, "016x")


def parse_word(text):
    require(type(text) is str and len(text) == 16
            and all(x in "0123456789abcdef" for x in text), "canonical F64 word")
    word = int(text, 16)
    require((word >> 52) & 2047 != 2047, "finite F64 word")
    return word


def value(word):
    return struct.unpack("<d", struct.pack("<Q", word))[0]


def fraction(word):
    return F.from_float(value(word))


def scalar(x):
    require(type(x) is dict and set(x) == {"coefficient_hex", "exponent"},
            "exact scalar fields")
    s, e = x["coefficient_hex"], x["exponent"]
    require(type(s) is str and type(e) is int and -8192 <= e <= 8192,
            "bounded exact scalar")
    negative = s.startswith("-")
    mag = s[1:] if negative else s
    if mag.startswith("0x"):
        mag = mag[2:]
    require(0 < len(mag) <= 2048 and all(c in "0123456789abcdefABCDEF" for c in mag),
            "bounded hexadecimal coefficient")
    n = int(mag, 16)
    if negative:
        n = -n
    require((n == 0 and e == 0) or (n != 0 and n & 1), "canonical exact scalar")
    return F(n << e) if e >= 0 else F(n, 1 << -e)


def scalar_parts(x):
    require(type(x) is F, "Fraction value")
    n, d = x.numerator, x.denominator
    require(d > 0 and d & (d - 1) == 0, "exact dyadic denominator")
    if n == 0:
        return "0", 0
    mag = abs(n)
    trailing = (mag & -mag).bit_length() - 1
    coefficient = ("-" if n < 0 else "") + format(mag >> trailing, "x")
    return coefficient, trailing - (d.bit_length() - 1)


def exact_values_trace(values, state_ids):
    require(len(values) == len(state_ids), "complete value trace")
    records = []
    for index, (v, state_id) in enumerate(zip(values, state_ids)):
        coefficient, exponent = scalar_parts(v)
        records.append(framed("hepta.weight.exact-policy-value-state.v1", [
            struct.pack("<Q", index), state_id.encode("ascii"),
            coefficient.encode("ascii"), struct.pack("<q", exponent)]).encode("ascii"))
    return framed("hepta.weight.exact-policy-values.v1", records)


def head_trace(logits, scores):
    require(len(logits) == len(scores), "complete head trace")
    raw = bytearray()
    for z, s in zip(logits, scores):
        require(len(z) == 4 and len(s) == 6, "complete logit/score row")
        for w in z + s:
            require(type(w) is int and 0 <= w < (1 << 64), "stored head word")
            raw.extend(struct.pack("<Q", w))
    return framed("hepta.weight.frozen-hidden.logits4-scores6.f64-le.v1", [bytes(raw)])


def same_semantics(left, right, path=(), ignore_target=False):
    if ignore_target and path == ("network", "b2", ROW):
        return
    require(type(left) is type(right), "complete model JSON type changed")
    if type(left) is float:
        require(c.word(left) == c.word(right), "protected F64 storage word changed")
    elif type(left) is dict:
        require(left.keys() == right.keys(), "complete model object fields changed")
        for key in left:
            same_semantics(left[key], right[key], path + (key,), ignore_target)
    elif type(left) is list:
        require(len(left) == len(right), "complete model array extent changed")
        for i, (a, b) in enumerate(zip(left, right)):
            same_semantics(a, b, path + (i,), ignore_target)
    else:
        require(left == right, "protected scalar or metadata changed")


def model_head(model):
    net = model["network"]
    require(len(net["w2"]) == 4 and len(net["b2"]) == 4, "complete four-row head")
    words = []
    for row, bias in zip(net["w2"], net["b2"]):
        require(len(row) == 48, "complete hidden readout width")
        words.extend(c.word(x) for x in row)
        words.append(c.word(bias))
    return words


def first_legal(scores, mask):
    require(len(scores) == len(mask) == 6 and mask[0] is True
            and all(type(x) is bool for x in mask), "complete legal mask")
    best = 0
    for action in range(1, 6):
        if mask[action] and value(scores[action]) > value(scores[best]):
            best = action
    return best


def selected_records(raw, n):
    require(raw.endswith(b"\n") and len(raw) <= 64 * 1024 * 1024,
            "complete bounded prior native JSONL")
    lines = raw.splitlines()
    require(len(lines) <= 50000 and all(0 < len(x) <= 65536 for x in lines),
            "bounded prior native records")
    rows, complete = [], []
    for line in lines:
        record = c.strict(line)
        if record.get("mode") != MODE:
            continue
        if record.get("kind") == "selected_state":
            require(set(record) == {"kind", "mode", "state", "logits4_words",
                    "scores6_words", "action", "exact_value", "exact_gain"},
                    "selected-state exact fields")
            rows.append(record)
        elif record.get("kind") == "selected_complete":
            complete.append(record)
    require(len(rows) == n and [x["state"] for x in rows] == list(range(n))
            and all(type(x["state"]) is int for x in rows),
            "every selected state exactly once in original order")
    require(len(complete) == 1, "unique selected completion")
    return rows, complete[0]


def materialize_bias(current_word, target_word):
    """Compile exact storage; never assume ADD(-0) preserves negative zero."""
    parse_word(word_text(current_word))
    parse_word(word_text(target_word))
    base = {"target": "readout", "rect": [ROW, ROW + 1, COL, COL + 1]}
    if target_word & 0x7fffffffffffffff == 0:
        sign = ((target_word >> 63) ^ (current_word >> 63)) << 63
        return [dict(base, operation={"opcode": "scale", "factor_word": word_text(sign)})]
    return [
        dict(base, operation={"opcode": "scale", "factor_word": "0000000000000000"}),
        dict(base, operation={"opcode": "add", "alpha_word": "3ff0000000000000",
                              "delta_words": [word_text(target_word)]}),
    ]


def prepare(case, pins, expected, contract):
    """Called once inside the frozen owner, not during source preparation.

    case is the exact fit23/world0 member of the externally pinned prior protocol.
    pins binds candidate, prior native_output and prior reader_result. expected
    is the externally frozen fixed case, containing the target word and gains.
    This computes two Fraction policy evaluations and zero neural forwards.
    """
    require(case["fit"] == 23 and case["old_GEN_world"] == 0
            and case["graph"]["states"] == 599, "single frozen old-GEN case")
    require(case["full_original_model"]["sha256"] == expected["parent_sha256"],
            "frozen parent identity")
    require(case["source_files"]["GRAPH.json.gz"]["sha256"]
            == expected["source_graph_sha256"], "frozen source graph")
    require(case["source_files"]["X_AND_BOTH_H.npz"]["sha256"]
            == expected["source_x_npz_sha256"], "frozen X/H archive")
    require(case["graph"]["state_order_sha256"] == expected["source_state_order_sha256"],
            "original source state order")
    d = c.load_case(case, contract)
    n = len(d["H"])
    parent_raw = c.read_pin(case["full_original_model"], MAX_MODEL)
    selected_raw = c.read_pin(pins["candidate"], MAX_MODEL)
    require(c.sha(selected_raw) == expected["sealed_candidate_sha256"],
            "fixed selected candidate")
    selected_model = c.strict(selected_raw)
    same_semantics(d["model"], selected_model, ignore_target=True)
    old_head, new_head = d["head"], model_head(selected_model)
    require(len(old_head) == len(new_head) == 196, "complete head196")
    target_word = parse_word(expected["target_f64_word"])
    require(new_head[HEAD_INDEX] == target_word
            and old_head[HEAD_INDEX] != target_word
            and all(a == b for i, (a, b) in enumerate(zip(old_head, new_head))
                    if i != HEAD_INDEX), "exactly the one fixed bias changes")
    head_raw = struct.pack("<196Q", *new_head)
    require(c.sha(head_raw) == expected["sealed_candidate_head_sha256"],
            "complete selected head storage")
    distance = sum(((fraction(a) - fraction(b)) ** 2
                    for a, b in zip(new_head, old_head)), F(0))
    q_squared = sum((fraction(w) ** 2 for w in old_head[:147]), F(0))
    require(4 * distance <= q_squared, "exact original joint head budget")
    require(new_head[147:] == old_head[147:], "Belief49 protected")

    wire = c.read_pin(case["native_input"], 8 * 1024 * 1024)
    require(len(wire) == expected["source_input_bytes"]
            and c.sha(wire) == expected["source_input_sha256"], "prior native input pin")
    require(wire[:8] == b"HSBIA001", "prior container magic")
    wire_n, graph_len = struct.unpack_from("<II", wire, 8)
    start = 16 + 196 * 8 + n * (49 + 4 + 6) * 8
    require(wire_n == n and start + graph_len == len(wire), "complete prior input extents")
    # Pure encoding comparison, not graph generation or numerical evaluation.
    require(c.make_wire(d) == wire, "raw graph/model/array to original wire binding")
    graph_wire = wire[start:]
    require(graph_wire[:8] == b"HNDAG001"
            and struct.unpack_from("<I", graph_wire, 8)[0] == n
            and graph_wire[16] == 1
            and graph_wire[-n:] == bytes(d["actions"]), "embedded original parent graph")
    x_archive = c.read_pin(case["source_files"]["X_AND_BOTH_H.npz"], 4 * 1024 * 1024)
    features = c.npy(x_archive, "X85", [n, 85], "<f8")
    require(all(math.isfinite(x) and abs(x) <= 8192
                for (x,) in struct.iter_unpack("<d", features)), "finite bounded X85")
    h = c.npy(x_archive, "original_H49", [n, 49], "<f8")
    require(h == d["arrays"]["original_H49"] and c.sha(h) == expected["original_h_sha256"],
            "original H is only a post-computation reference")
    state_ids = [framed("hepta.single-bias.bound-state.v1", [
        expected["source_graph_sha256"].encode("ascii"), struct.pack("<Q", i),
        c.canonical(s)]) for i, s in enumerate(d["graph"]["states"])]
    require(len(state_ids) == n and len(set(state_ids)) == n, "complete unique state sequence")
    state_order = framed("hepta.weight.state-sequence.v1",
                         [x.encode("ascii") for x in state_ids])

    prior_output = c.read_pin(pins["native_output"], 64 * 1024 * 1024)
    rows, completed = selected_records(prior_output, n)
    selected_actions, logits, scores = [], [], []
    for i, row in enumerate(rows):
        require(type(row["action"]) is int and 0 <= row["action"] < 6, "selected action")
        z = list(map(parse_word, row["logits4_words"]))
        s = list(map(parse_word, row["scores6_words"]))
        require(len(z) == 4 and len(s) == 6 and s[0] == 0, "complete selected scores")
        require(first_legal(s, d["graph"]["masks"][i]) == row["action"],
                "selected stored scores to first legal action")
        selected_actions.append(row["action"])
        logits.append(z)
        scores.append(s)
    require([parse_word(x) for x in completed["head196_words"]] == new_head
            and completed["negative_state_count"] == 0
            and completed["other_195_words_and_B49_protected"] is True
            and completed["candidate_actions_from_actual_stored_head"] is True,
            "prior selected completion and stored head")
    old_dp_count = oracle.WORK["fraction_dp"]
    graph = oracle.Graph(d["graph"])
    before, after = graph.values(d["actions"]), graph.values(selected_actions)
    require(oracle.WORK["fraction_dp"] - old_dp_count == 2, "two independent exact DPs")
    for i, row in enumerate(rows):
        require(scalar(row["exact_value"]) == after[i]
                and scalar(row["exact_gain"]) == after[i] - before[i],
                "complete prior candidate values and gains")
    root = graph.root
    gain = after[root] - before[root]
    require(gain == scalar(expected["old_root_gain"]) and gain > 0
            and all(a >= b for a, b in zip(after, before)), "fixed strict and all-state safe result")
    prior_reader = c.strict(c.read_pin(pins["reader_result"], 65536))
    require(prior_reader["status"] == "PASS"
            and prior_reader["native_output_sha256"] == pins["native_output"]["sha256"]
            and prior_reader["selected"][MODE]["full_candidate_sha256"] == c.sha(selected_raw)
            and scalar(prior_reader["selected"][MODE]["root_gain"]) == gain,
            "prior independent reader binding")
    return {
        "case": case, "parent_raw": parent_raw, "parent_model": d["model"],
        "selected_model": selected_model, "old_head": old_head, "new_head": new_head,
        "head_distance": distance, "head_budget": q_squared / 4,
        "graph": d["graph"], "graph_wire": graph_wire, "features": features,
        "state_ids": state_ids, "state_order": state_order, "hidden_sha": c.sha(h),
        "parent_actions": d["actions"], "selected_actions": selected_actions,
        "before": before, "after": after, "root": root, "gain": gain,
        "parent_head_trace": head_trace(d["logits"], d["scores"]),
        "selected_head_trace": head_trace(logits, scores),
        "before_trace": exact_values_trace(before, state_ids),
        "after_trace": exact_values_trace(after, state_ids),
        "independent_fraction_dp": 2, "neural_forwards": 0,
    }


def checkpoint(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_MODEL, "bounded complete model")
    return {"sha256": c.sha(raw), "bytes_hex": raw.hex()}


def inspect_request(prepared):
    return {"operation": "inspect_neuron_charge244",
            "checkpoint": checkpoint(prepared["parent_raw"])}


def verified_inspection(prepared, report):
    require(report["schema"] == "hepta.weight.native-inspection.v1"
            and report["family"] == FAMILY
            and report["complete_source_sha256"] == c.sha(prepared["parent_raw"])
            and report["serialize_readmit_parameters_identical"] is True
            and report["serialize_readmit_noneditable_semantics_identical"] is True,
            "native complete-parent admission")
    identity = report["fixed_noneditable_model_semantics_sha256"]
    require(type(identity) is str and len(identity) == 64
            and all(x in "0123456789abcdef" for x in identity), "native protected identity")
    require(report["hidden_forward_verified_here"] is False
            and report["source_modified"] is False
            and report["production_eligible"] is False, "inspect scope")
    require("native_identity" not in prepared or prepared["native_identity"] == identity,
            "native protected identity cannot drift within the owner")
    prepared["native_identity"] = identity
    return identity


def transaction_request(prepared, identity, session_parent=None):
    """None -> fixed forward; accepted native bytes -> deterministic reverse."""
    require(identity == prepared.get("native_identity"), "identity from bound native inspection")
    forward = session_parent is None
    raw = prepared["parent_raw"] if forward else session_parent
    model = c.strict(raw)
    same_semantics(prepared["parent_model"] if forward else prepared["selected_model"], model)
    current_head = model_head(model)
    target = prepared["new_head"][HEAD_INDEX] if forward else prepared["old_head"][HEAD_INDEX]
    actions = prepared["parent_actions"] if forward else prepared["selected_actions"]
    original_wire = prepared["graph_wire"]
    n = len(actions)
    graph_wire = original_wire[:-n] + bytes(actions)
    require(len(graph_wire) == len(original_wire) and graph_wire[:-n] == original_wire[:-n],
            "identical complete graph law; only parent policy changes")
    parent_sha, anchor_sha = c.sha(raw), c.sha(prepared["parent_raw"])
    graph_sha, feature_sha = c.sha(graph_wire), c.sha(prepared["features"])
    binding = framed("hepta.weight.native-full-hidden-x85.v1", [
        FEATURE_PROFILE.encode("ascii"), parent_sha.encode("ascii"), anchor_sha.encode("ascii"),
        identity.encode("ascii"), graph_sha.encode("ascii"),
        prepared["state_order"].encode("ascii"), feature_sha.encode("ascii"),
        struct.pack("<Q", n)])
    request = {
        "operation": "transact_neuron_charge244",
        "parent": checkpoint(raw), "anchor": checkpoint(prepared["parent_raw"]),
        "program": materialize_bias(current_head[HEAD_INDEX], target),
        "gate": {"graph_wire_hex": graph_wire.hex(), "graph_sha256": graph_sha,
                 "feature_f64_le_hex": prepared["features"].hex(), "feature_sha256": feature_sha,
                 "state_ids": prepared["state_ids"], "state_order_sha256": prepared["state_order"],
                 "feature_binding_sha256": binding, "minimum_gain_word": "0000000000000000",
                 "require_all_states_nondecreasing": True},
    }
    require(len(c.canonical(request)) <= MAX_REQUEST, "existing request capture bound")
    return request


def verify_transaction(prepared, report, session_parent=None):
    """Requires the caller to have checked the authenticated durable envelope.

    The caller independently pages and compares the complete final artifact with
    returned final_checkpoint_hex. This function makes no publication claim.
    """
    require(report["schema"] == "hepta.weight.native-transaction.v1"
            and report["error"] is None, "complete successful native transaction report")
    forward = session_parent is None
    raw_parent = prepared["parent_raw"] if forward else session_parent
    expected_before = prepared["before"] if forward else prepared["after"]
    expected_after = prepared["after"] if forward else prepared["before"]
    before_actions = prepared["parent_actions"] if forward else prepared["selected_actions"]
    after_actions = prepared["selected_actions"] if forward else prepared["parent_actions"]
    expected_gain = prepared["gain"] if forward else -prepared["gain"]
    require(report["family"] == FAMILY
            and report["session_parent_sha256"] == c.sha(raw_parent)
            and report["anchor_checkpoint_sha256"] == c.sha(prepared["parent_raw"]),
            "actual complete parent and original anchor")
    require(report["source_modified"] is False and report["production_eligible"] is False
            and report["gradient_steps"] == report["optimizer_steps"] == 0,
            "native transaction scope")
    require(report["head_budget_pass"] is True and report["structure_budget_pass"] is True
            and report["anchor_budget_pass"] is True, "both original exact budgets")
    budget = report["candidate_budget"]
    require(scalar(budget["structure_anchor_squared_distance"]) == 0
            and scalar(budget["head_budget_squared"]) == prepared["head_budget"]
            and scalar(budget["head_anchor_squared_distance"])
            == (prepared["head_distance"] if forward else 0),
            "actual stored-word cost and separate zero structural cost")
    require(scalar(report["candidate_parent_squared_distance"]) == prepared["head_distance"],
            "complete actual parent-to-candidate edit cost")
    require(report["noneditable_complete_model_semantics_preserved"] is True
            and report["network_storage_words"] == 4324
            and report["complete_model_numeric_leaves"]
            == prepared["case"]["original_model_identity"]["all_numeric_leaves"]["count"],
            "complete source model protection scope")
    expected_request = transaction_request(prepared, prepared["native_identity"], session_parent)
    gate = report["gate"]
    for key in ("graph_sha256", "feature_sha256", "state_order_sha256", "feature_binding_sha256"):
        require(gate[key] == expected_request["gate"][key], "actual bound feature/graph identity")
    require(gate["fixed_noneditable_model_semantics_sha256"] == prepared["native_identity"]
            and gate["feature_binding_session_parent_sha256"] == c.sha(raw_parent)
            and gate["feature_binding_anchor_checkpoint_sha256"] == c.sha(prepared["parent_raw"]),
            "native family and checkpoint binding")
    require(gate["kind"] == "f64_native_full_hidden_exact_ndu"
            and gate["require_all_states_nondecreasing"] is True
            and gate["parent_actions"] == before_actions
            and gate["candidate_actions"] == after_actions,
            "full native model to complete legal policies")
    require(scalar(gate["root_gain"]) == expected_gain
            and scalar(gate["parent_root_value"]) == expected_before[prepared["root"]]
            and scalar(gate["candidate_root_value"]) == expected_after[prepared["root"]],
            "native exact roots")
    expected_negative = [i for i, (a, b) in enumerate(zip(expected_after, expected_before)) if a < b]
    expected_positive = sum(a > b for a, b in zip(expected_after, expected_before))
    require(gate["positive_states"] == expected_positive
            and gate["equal_states"] == len(expected_before) - expected_positive - len(expected_negative)
            and len(gate["negative_states"]) == len(expected_negative),
            "complete state classification")
    for record, index in zip(gate["negative_states"], expected_negative):
        require(record["state_index"] == index and record["state_id"] == prepared["state_ids"][index]
                and scalar({"coefficient_hex": record["coefficient_hex"], "exponent": record["exponent"]})
                == expected_after[index] - expected_before[index], "every negative state")
    require(gate["all_states_nondecreasing"] is (len(expected_negative) == 0)
            and gate["strict_root_gain"] is forward and gate["accepted"] is forward,
            "strict root and all-state decision")
    require(gate["parent_exact_values_trace_sha256"]
            == (prepared["before_trace"] if forward else prepared["after_trace"])
            and gate["candidate_exact_values_trace_sha256"]
            == (prepared["after_trace"] if forward else prepared["before_trace"]),
            "all exact policy values bound by state identity")
    require(gate["parent_logit_score_trace_sha256"]
            == (prepared["parent_head_trace"] if forward else prepared["selected_head_trace"])
            and gate["candidate_logit_score_trace_sha256"]
            == (prepared["selected_head_trace"] if forward else prepared["parent_head_trace"]),
            "all native logits and scores match prior sealed stored arithmetic")
    require(gate["parent_hidden_f64_le_sha256"] == prepared["hidden_sha"]
            and gate["candidate_hidden_f64_le_sha256"] == prepared["hidden_sha"],
            "native hidden recomputation matches original immutable reference")
    n = len(expected_before)
    require(gate["hidden_forwards"] == gate["head_forwards"] == 2 * n
            and gate["exact_policy_evaluations"] == 2
            and gate["hidden_origin_external"] is False
            and gate["feature_origin_verified_here"] is False
            and gate["independent_holdout_verified"] is False
            and gate["hidden_forward_verified_here"] is True
            and gate["full_network_forward_verified_here"] is True
            and gate["candidate_actions_from_native_candidate_model"] is True
            and gate["physics_feature_construction_verified_here"] is False,
            "native work and external feature/holdout boundary")
    canonical_zero = all(c.word(row[3]) == 0 for row in prepared["parent_model"]["network"]["w1"])
    require(gate["candidate_charge_column_is_canonical_zero"] is canonical_zero
            and gate["candidate_conditional_x3_invariance"] is canonical_zero,
            "charge-column fact is preserved, not promoted to a physical premise")
    final = bytes.fromhex(report["final_checkpoint_hex"])
    require(len(final) <= MAX_MODEL and c.sha(final) == report["final_sha256"],
            "complete returned final model")
    if forward:
        require(report["accepted"] is True
                and report["outcome"] == "accepted_on_supplied_evidence",
                "fixed all-state safe forward accepted")
        same_semantics(prepared["selected_model"], c.strict(final))
        require(model_head(c.strict(final)) == prepared["new_head"], "every stored candidate head word")
    else:
        require(report["accepted"] is False and report["outcome"] == "rejected_and_restored"
                and report["rollback_words_verified"] is True
                and report["rollback_complete_source_bytes_verified"] is True
                and report["undo_successful_transaction_applied"] is True
                and final == session_parent, "reverse decline restores every actual parent byte")
    return final
