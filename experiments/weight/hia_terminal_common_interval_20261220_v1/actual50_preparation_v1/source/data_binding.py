"""Custody checks and byte serialization of a previously completed exact result.

No score arithmetic, interval solving, argmax, model forward or F32 reference
evaluation lives here. Raw binary64 words are copied without conversion.
"""
import struct
from common_layout import *
from common_codec import read_rows, verify_frozen_wire
from expected_codec import expected_output
from io_support import need, parse, sha, stable_read


def read_pin(item):
    raw = stable_read(item["path"], item["bytes"])
    need(len(raw) == item["bytes"] and sha(raw) == item["sha256"], "pin " + item["path"])
    return raw


def load_inputs(p):
    return {name: read_pin(item) for name, item in p["inputs"].items()}


def retained_rows_and_reference(p, data):
    """Verify provenance, copy rows and deserialize the old result's endpoints."""
    positions = p["frozen_state_positions"]
    need(len(positions) == 50 and len(set(positions)) == 50, "fixed fifty positions")
    hp = parse(data["HEAD_PROTOCOL"])
    hr = parse(data["HEAD_RESULT"])
    oldp = parse(data["PRIOR_MATH_PROTOCOL"])
    old = parse(data["PRIOR_MATH_RESULT"])
    frozen = parse(data["EXPECTED_CONTRACT"])
    identity_rows = parse(data["STATE_ROWS"])["rows"]
    head_rows = [parse(line) for line in data["HEAD_ROWS"].splitlines()]
    need(len(identity_rows) == 2288 and len(head_rows) == 50, "retained identity lengths")
    need(hp["schema"] == "hepta.current-saved-H-head50-protocol.v1", "head protocol schema")
    need(hr["schema"] == "hepta.current-saved-H-head50-result.v1", "head result schema")
    need(hr["exit_code"] == 0 and hr["qualified_only_as_this_finite_saved_H_head_readback"] is True,
         "completed finite saved-H head only")
    need(hr["inputs_unchanged_after_run"] is True and hr["current_head_profile_unchanged"] is True,
         "head input/profile custody")
    need(hr["protocol_sha256"] == p["inputs"]["HEAD_PROTOCOL"]["sha256"], "head protocol identity")
    need(hp["frozen_state_positions"] == hr["completed_state_positions"] == positions,
         "head exact position order")
    need(hr["counts"]["row_heads_completed"] == hr["counts"]["sigmoid_completed"]
         == hr["counts"]["row_records_completed"] == 50, "prior head completion counts")
    need(hr["counts"]["terminal_expressions_completed"] == 100, "prior terminal count")
    file_map = {x["name"]: x for x in hp["files"]}
    output_map = {x["path"]: x for x in hr["outputs"]}
    for name, original in (("LABEL", "LABELS.uint8"), ("MASK", "MASKS.uint8"),
                           ("STATE_ROWS", "ROW_IDENTITIES.json")):
        item = file_map[original]
        need((item["bytes"], item["sha256"]) == (len(data[name]), sha(data[name])),
             "original head input " + name)
    for name, original in (("Q6", "ACTUAL_SCORES_Q6.f64le"), ("HEAD_ROWS", "ROW_READBACKS.jsonl")):
        item = output_map[original]
        need((item["bytes"], item["sha256"]) == (len(data[name]), sha(data[name])),
             "actual head output " + name)
    checkpoint = file_map["BP4.safetensors"]
    need(checkpoint["role"] == "complete_unchanged_checkpoint" and checkpoint["bytes"] == 17592,
         "checkpoint provenance role")
    need(checkpoint["sha256"] == p["bindings"]["checkpoint_sha256"], "checkpoint digest only")
    need(oldp["schema"] == "hepta.frozen50-terminal-commonc-exact-interval-protocol.v2",
         "old exact protocol schema")
    need(oldp["scientific_key"] == old["scientific_key"] == "wsp601614-currentq-commonc50-20261220-v2",
         "old exact diagnostic key")
    for name in ("HEAD_PROTOCOL", "HEAD_RESULT", "HEAD_ROWS", "LABEL", "MASK", "Q6", "STATE_ROWS"):
        need(oldp["inputs"][name] == p["inputs"][name], "same seven original inputs " + name)
    need(old["schema"] == "hepta.frozen50-terminal-commonc-exact-interval-result.v2",
         "old exact result schema")
    need(old["diagnostic_completed"] is True and old["exit_code"] == 0 and old["input_pins_unchanged"] is True,
         "old exact diagnostic completed")
    need(oldp["frozen_state_positions"] == old["frozen_state_positions"] == positions,
         "old exact position order")
    need(old["counts"] == frozen["prior_counts"], "same old exact counts")
    need(old["global_interval"] == frozen["global_interval"], "immutable primary expectation")
    need(old["real_score_offset_infeasible"] is True and old["candidate_c_selected"] is False,
         "old interval empty without candidate selection")
    need(old["actual_parameter_edit_or_FP_infeasibility_admitted"] is False
         and old["new_checkpoint_or_quality_claimed"] is False and old["OOS_evaluation"] is False,
         "old result limited scope")
    need(len(data["Q6"]) == 2400 and len(data["LABEL"]) == 2288 and len(data["MASK"]) == 13728,
         "raw data sizes")
    need(all(x in (0, 1) for x in data["MASK"]), "Boolean masks")
    need(len(old["all50_rows"]) == 50, "all prior rows retained")
    rows = []
    kinds = {"lower": 0, "upper": 0, "independent": 0}
    comparisons = 0
    for i, position in enumerate(positions):
        need(type(position) is int and 0 <= position < 2288, "original state position")
        hrow = head_rows[i]
        orow = old["all50_rows"][i]
        target = data["LABEL"][position]
        legal = [j for j in range(6) if data["MASK"][position * 6 + j]]
        words = struct.unpack_from("<6Q", data["Q6"], i * 48)
        hex_words = [data["Q6"][i * 48 + j * 8:i * 48 + (j + 1) * 8].hex() for j in range(6)]
        need(hrow["state_position"] == orow["state_position"] == position, "row identity order")
        need(hrow["identity"] == orow["identity"] == identity_rows[position], "full original identity")
        need(hrow["existing_requested_label"] == orow["target"] == target and target in legal,
             "unchanged legal target")
        need(hrow["legal_actions"] == orow["legal_actions"] == legal, "unchanged legal actions")
        need(hrow["q6_f64le_hex"] == orow["actual_saved_q6_f64le_hex"] == hex_words,
             "actual saved score words")
        need(hrow["observed_lower_index_tie_action"] == orow["existing_observed_action"],
             "retained observed action metadata only; no argmax")
        comps = orow["all_legal_target_comparisons"]
        competitors = [j for j in legal if j != target]
        need([x["competitor"] for x in comps] == competitors, "same complete comparison order")
        for comp in comps:
            j = comp["competitor"]
            coefficient = int(j >= 4) - int(target >= 4)
            kind = {1: "lower", -1: "upper", 0: "independent"}[coefficient]
            need(comp["state_position"] == position and comp["winner"] == target,
                 "comparison identity metadata")
            need(comp["common_c_coefficient"] == coefficient and comp["kind"] == kind,
                 "comparison coefficient metadata")
            need(comp["strict"] is (j < target), "actual lower-index tie order")
            if kind == "independent":
                need(comp["passed"] is True, "stored independent comparison verdict")
            kinds[kind] += 1
            comparisons += 1
        need(orow["interval"]["reference_real_offset_set_nonempty"] is True
             and orow["interval"]["independent_failures"] == [], "old individual-row verdict")
        rows.append({"state_id": position, "legal_mask": sum(1 << j for j in legal),
                     "target": target, "tie_ranks": list(range(6)), "score_words": list(words),
                     "margin_words": [0] * 6})
    need(comparisons == 190 and kinds == {"lower": 48, "upper": 70, "independent": 72},
         "same 190 comparison metadata; no gap recomputation")
    interval = old["global_interval"]
    need(interval["bound_interval_nonempty"] is False and interval["independent_comparisons_pass"] is True
         and interval["independent_failures"] == [] and interval["reference_real_offset_set_nonempty"] is False,
         "old global intersection verdict")
    refs = {}
    for name, expected_position, expected_target, expected_competitor, expected_open in (
            ("lower", 2117, 2, 5, False), ("upper", 2263, 5, 2, True)):
        end = interval[name]
        need(end["unbounded"] is None and end["open"] is expected_open and len(end["owners"]) == 1,
             "unique stored endpoint owner")
        owner = end["owners"][0]
        need((owner["state_position"], owner["winner"], owner["competitor"])
             == (expected_position, expected_target, expected_competitor), "original endpoint source")
        ordinal = positions.index(expected_position)
        need(owner in old["all50_rows"][ordinal]["all_legal_target_comparisons"],
             "endpoint source occurs in unchanged row")
        need(owner["strict"] is expected_open and owner["bound"] == end["value"], "endpoint owner value")
        numerator = int(end["value"]["numerator"])
        denominator = int(end["value"]["denominator"])
        need(denominator > 0 and denominator & (denominator - 1) == 0, "retained dyadic denominator")
        shift = 1074 - (denominator.bit_length() - 1)
        need(shift >= 0, "retained endpoint exactly serializable on dyadic grid")
        refs[name] = numerator << shift
        refs[name + "_open"] = expected_open
        refs[name + "_source"] = {"kind": 1, "row": ordinal, "target": expected_target,
                                  "competitor": expected_competitor, "state_id": expected_position}
    refs.update(comparisons=190, independent_failures=0, invalid_targets=0, first_failure=None,
                failure_map=[0] * 50, interval_empty=True, real_contract_feasible=False,
                f32_interval={"nonempty": False, "lower_rank": 0, "upper_exclusive_rank": 0})
    return rows, refs


def primary_bytes(reference, header):
    """Serialize old primary fields; F32 fields are explicitly unfilled zeros."""
    result = bytearray(expected_output(reference, header, 50, False))
    for word in range(O_F32_INTERVAL_STATUS, O_F32_SEARCH_STEPS + 1):
        struct.pack_into("<Q", result, word * 8, 0)
    return bytes(result)


def verify_wire_against_rows(raw, header, wire_sha256, rows):
    verify_frozen_wire(raw, header, wire_sha256)
    decoded, nonnegative = read_rows(raw)
    need(nonnegative is False and len(decoded) == 50, "signed c and fifty wire rows")
    for i, (got, source) in enumerate(zip(decoded, rows)):
        want = {**source, "ordinal": i, "score_words": tuple(source["score_words"]),
                "margin_words": tuple(source["margin_words"])}
        need(got == want, "full raw input row equals original saved data")
