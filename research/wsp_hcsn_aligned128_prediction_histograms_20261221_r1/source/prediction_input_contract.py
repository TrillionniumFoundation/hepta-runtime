"""Bind original completion and roster; decode no label, quality or model values."""
from bounded_support import need, identity

UPSTREAM_EVENT = "wsp4e1f-hcsn-aligned128-factorial-20261221-v2"
GROUP_RANGES = [[0,20],[20,28],[28,44],[44,68],[68,76],[76,156],[156,166]]
RAW_SHA = "143327a76405958b17ccf3ea6f7c3db50b5f4f9efca4c7f339104562a7b39299"
ALIGNED_SHA = "cb17a50eafffad41c2d691807d0d231c18ba6d5045ca8d8ca18cab7d4623f1be"
RESULT_ID = {"bytes": 88535, "sha256": "c9c37f5f04442d06629e7af913a1d87cf25eb2fb11edb6e4a1ebf303e96e1471"}


def project(owner, manifest, roster, container, roster_identity, counters):
    need(owner.get("schema") == "hcsn.aligned128.owner.v1" and owner.get("event_key") == UPSTREAM_EVENT
         and owner.get("status") == "COMPLETE", "original v2 complete owner")
    need(owner.get("scientific_result") == RESULT_ID, "same original qualified result identity")
    gates = owner.get("final_resource_acceptance")
    need(type(gates) is dict and set(gates) == {"wall","additive_CPU","cgroup_CPU","owned_tree","free_reserve"}
         and all(x is True for x in gates.values()), "original five final resource gates")
    checks = owner.get("final_identity_checks")
    need(type(checks) is list and len(checks) == 177 and all(x.get("passed") is True for x in checks),
         "all177 original final identity checks")
    need(any(x.get("expected") == roster_identity and x.get("actual") == roster_identity for x in checks),
         "original terminal binds this roster")
    files = manifest.get("files")
    need(type(files) is list and all(type(x) is dict for x in files), "complete original payload manifest")
    records = {x["path"]: x for x in files}
    need(len(records) == len(files), "no ambiguous manifest paths")
    for name, expected in (("run/RESULT.json", RESULT_ID),
                           ("run/ALL128_PREDICTIONS.private.bin", identity(container))):
        need(records.get(name) == {"path":name, **expected}, "original manifest binds selected artifact")
    need(roster.get("schema") == "hcsn.aligned128.fixed-word-roster.v1"
         and type(roster.get("fixed_count")) is int and roster["fixed_count"] == 128
         and roster.get("groups") == GROUP_RANGES, "original all128 factor roster")
    need(roster.get("raw_sha256") == RAW_SHA and roster.get("aligned_teacher_sha256") == ALIGNED_SHA
         and roster.get("new_training") is False and roster.get("test_selection") is False,
         "original endpoint identities and no test selection")
    arms, actual = roster.get("arms"), owner.get("actual_candidate_files")
    need(type(arms) is list and len(arms) == 128 and type(actual) is list and len(actual) == 128,
         "all128 original and realized artifact identities")
    projected_arms = []
    for mask, (arm, file_record) in enumerate(zip(arms, actual)):
        need(type(arm.get("mask")) is int and arm["mask"] == mask and
             type(arm.get("body_mask")) is int and arm["body_mask"] == (mask & 31), "fixed mask index")
        need(arm.get("seven_bits_low_to_high") == [(mask >> j) & 1 for j in range(7)], "fixed group bits")
        need(arm.get("model_file") == "inputs/models/mask_%03d.hcsnq" % mask and arm.get("bytes") == 1526,
             "original model metadata")
        need(file_record == {"path":"run/models/mask_%03d.hcsnq" % mask,"bytes":1526,"sha256":arm.get("sha256")},
             "same actual original artifact")
        projected_arms.append({"mask":mask,"name":"mask_%03d" % mask,"body_mask":mask & 31,
                               "model_sha256":arm["sha256"]})
    need(arms[0]["sha256"] == RAW_SHA and arms[127]["sha256"] == ALIGNED_SHA, "fixed endpoints")
    counters["prediction_container_header_attempts"] += 1
    need(len(container) == 192879 and container[:8] == b"HCSNP01\0", "original predictions extent and magic")
    dimensions = [int.from_bytes(container[i:i+4], "big") for i in (8,12,16,20)]
    need(dimensions == [1495,128,0,0], "exact original sample-major schema")
    # [24,1519) contains true labels. It is intentionally never sliced or parsed here.
    payload = container[1519:]
    need(len(payload) == 191360, "all1495 times128 prediction bytes")
    projection = {"upstream_event":UPSTREAM_EVENT,"upstream_complete":True,"original_final_checks":177,
                  "rows":1495,"arms":128,"classes":10,"prediction_order":"sample-major then mask0..127,u8",
                  "prediction_payload_identity":identity(payload),"payload_half_open_range":[1519,192879],
                  "opaque_container_identity":identity(container),"embedded_label_region":[24,1519],
                  "embedded_label_bytes_touched_for_full_identity":1495,"label_values_parsed":0,
                  "original_result_read_or_scored":False,"model_files_read":0}
    return payload, projected_arms, projection
