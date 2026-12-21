"""Project three pinned upstream JSON documents to 128 integer aggregate counts."""
import re

UPSTREAM_EVENT = "wsp4e1f-hcsn-aligned128-factorial-20261221-v2"
GROUP_RANGES = [[0, 20], [20, 28], [28, 44], [44, 68], [68, 76], [76, 156], [156, 166]]
RAW_SHA = "143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299"
ALIGNED_SHA = "cb17a50eafffad41c2d691807d0d231c18ba6d5045ca8d8ca18cab7d4623f1be"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def project(result, owner, roster, result_identity, roster_identity):
    need(result.get("schema") == "hcsn.aligned128.factorial.v1" and result.get("qualified") is True,
         "successful original factorial scientific result")
    need(type(result.get("samples")) is int and result["samples"] == 1495
         and type(result.get("arms")) is int and result["arms"] == 128, "original fixed dimensions")
    need(owner.get("schema") == "hcsn.aligned128.owner.v1" and owner.get("event_key") == UPSTREAM_EVENT
         and owner.get("status") == "COMPLETE", "upstream complete owner")
    need(owner.get("scientific_result") == result_identity, "upstream owner binds exact result bytes")
    gates = owner.get("final_resource_acceptance")
    need(type(gates) is dict and set(gates) == {"wall", "additive_CPU", "cgroup_CPU", "owned_tree", "free_reserve"}
         and all(x is True for x in gates.values()), "all original owner resource gates passed")
    checks = owner.get("final_identity_checks")
    need(type(checks) is list and len(checks) > 0 and all(x.get("passed") is True for x in checks),
         "upstream terminal identity checks")
    need(any(x.get("expected") == roster_identity and x.get("actual") == roster_identity for x in checks),
         "same frozen roster occurred in upstream final identity checks")
    need(roster.get("schema") == "hcsn.aligned128.fixed-word-roster.v1"
         and type(roster.get("fixed_count")) is int and roster["fixed_count"] == 128,
         "frozen complete arm roster")
    need(roster.get("groups") == GROUP_RANGES and roster.get("raw_sha256") == RAW_SHA
         and roster.get("aligned_teacher_sha256") == ALIGNED_SHA, "fixed group ordering and endpoints")
    need(roster.get("new_training") is False and roster.get("test_selection") is False,
         "original untrained, development-only arm roster")
    arms = roster.get("arms")
    rows = result.get("results")
    actual = owner.get("actual_candidate_files")
    need(type(arms) is list and len(arms) == 128 and type(rows) is list and len(rows) == 128
         and type(actual) is list and len(actual) == 128, "all128 roster, summaries and actual file identities")
    values = []
    for mask, (arm, row, file_record) in enumerate(zip(arms, rows, actual)):
        need(type(arm.get("mask")) is int and arm["mask"] == mask
             and type(arm.get("body_mask")) is int and arm["body_mask"] == (mask & 31), "ordered exact masks")
        bits = arm.get("seven_bits_low_to_high")
        need(type(bits) is list and len(bits) == 7 and all(type(x) is int for x in bits)
             and bits == [(mask >> i) & 1 for i in range(7)], "seven explicit low-to-high factors")
        need(arm.get("model_file") == "inputs/models/mask_%03d.hcsnq" % mask
             and arm.get("bytes") == 1526 and digest(arm.get("sha256")), "fixed model identity metadata")
        need(file_record == {"path": "run/models/mask_%03d.hcsnq" % mask,
                             "bytes": 1526, "sha256": arm["sha256"]}, "owner recorded same complete artifact roster")
        need(type(row) is dict and row.get("name") == "mask_%03d" % mask, "exact summary order and name")
        need(type(row.get("rows")) is int and row["rows"] == 1495
             and type(row.get("correct")) is int and 0 <= row["correct"] <= 1495,
             "exact bounded correct-count summary")
        values.append(row["correct"])
    need(arms[0]["sha256"] == RAW_SHA and arms[127]["sha256"] == ALIGNED_SHA, "actual endpoint artifact identities")
    return values, {"upstream_event_key": UPSTREAM_EVENT, "all128_ordered_names": True,
                    "all128_actual_artifact_identity_metadata": True, "upstream_owner_complete": True,
                    "upstream_all_resource_gates": True, "upstream_roster_terminal_hash": True,
                    "quality_fields_consumed": ["name", "rows", "correct"],
                    "unused_quality_fields": ["accuracy", "cross_entropy", "brier", "macro_recall_present_classes",
                                              "prediction_counts", "confusion", "paired_wins", "paired_losses"],
                    "raw_feature_logit_label_file_reads": 0, "candidate_file_reads": 0}
