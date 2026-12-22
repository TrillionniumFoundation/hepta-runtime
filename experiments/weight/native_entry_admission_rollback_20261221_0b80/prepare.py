# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Prepare fixed evidence and finite schema controls; no model, DP, native code or fitting."""
from pathlib import Path
from copy import deepcopy
import hashlib
import json
import struct
import sys
from admission import assess, strict_loads

ROOT = Path(__file__).resolve().parent
A = Path("/tmp/wsp0b80-hia-A-swap-v2/event")
PINS = {
    "native": ("actual/RESULT.json", "47520b7aacd3d44ce4e558641c4fd9ed0ca420a449b40eae0c51439fc4d2da30"),
    "science": ("binding/SEMANTIC_RESULT.json", "462d6c7662d2fa134baca767bb4c6042dbd075b7d5b5eb506b205a7d01cf7d00"),
    "science_protocol": ("binding/SEMANTIC_PROTOCOL.json", "49d0b2e009d142420d3d3b22d4ddf5cd05945fd566c813a16bfdfbe9fdf74737"),
    "program": ("endpoint_swap.hepta", "4f07bcb0a674b56e28dfb406dd5760b583e26b417b7326413fb4075b486eef7b")
}
def sha(data):
    return hashlib.sha256(data).hexdigest()
def dump(name, value):
    data = (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)+"\n").encode()
    path = ROOT/name
    with path.open("xb") as f:
        f.write(data)
    return {"path": name, "bytes": len(data), "sha256": sha(data)}
def main():
    loaded = {}
    pin_records = {}
    for key, (rel, digest) in PINS.items():
        raw = (A/rel).read_bytes()
        assert sha(raw) == digest, (key, sha(raw))
        pin_records[key] = {"path": str(A/rel), "bytes": len(raw), "sha256": digest}
        if key != "program":
            loaded[key] = strict_loads(raw)
    n, sc, sp = loaded["native"], loaded["science"], loaded["science_protocol"]
    assert n["passed"] is True and n["all177_Q_words_and_actual_A_actions_equal"] is True
    assert n["counts"]["native_returns"] == 203 and n["counts"]["model_calls"] == 0
    assert sc["completed"] is True and sp["all_outcomes_retained"] is True
    assert (sp["worlds"], sp["states"]) == (177, 76984)
    assert n["semantic_result"]["sha256"] == PINS["science"][1]
    candidate = PINS["program"][1]
    parent = sp["file_inputs"]["e6_checkpoint"]["sha256"]
    assert parent == "e6e85fcf88331ac130ac08ca2cd0afcf1482d8526abd6542664ee71360de7de4"
    epoch = "semantic177-fixed-parent-cache-49d0b2e009d14242"
    slot = {"schema": "hepta.wsp.review-slot.v1", "generation": "1", "epoch": epoch,
            "parent_sha256": parent, "candidate_sha256": candidate,
            "accepted_core_schemas": ["hepta.hia.program.v8"], "accepted_abis": ["integer-bool-scalar-v1"]}
    laws = {}
    for name in ["independent", "learned"]:
        row = sc["aggregate"]["A_submit_label"]["laws"][name]["e6"]
        laws[name] = {k: row[k] for k in ["negative_roots", "positive_roots", "zero_roots",
                                        "negative_states", "positive_states", "mean_root_delta_exact"]}
    evidence = {
        "schema": "hepta.wsp.admission-evidence.v1", "generation": "1", "epoch": epoch,
        "subject": {"kind": "program", "candidate_sha256": candidate, "parent_sha256": parent,
                    "core_schema": "hepta.hia.program.v9", "abi": "borrowed-bytes-v1"},
        "numerical": {"schema": "hepta.wsp.numerical-qualification.v1", "candidate_sha256": candidate,
                      "parent_sha256": parent, "result_sha256": PINS["native"][1],
                      "scientific_result_sha256": PINS["science"][1],
                      "passed": True, "native_execution_observed": True},
        "science": {"schema": "hepta.wsp.scientific-quality.v1", "candidate_sha256": candidate,
                    "parent_sha256": parent, "result_sha256": PINS["science"][1],
                    "protocol_sha256": PINS["science_protocol"][1],
                    "worlds": sp["worlds"], "states": sp["states"], "all_outcomes_retained": True, "laws": laws},
        "ndu": {"schema": "hepta.wsp.ndu-review.v1", "candidate_sha256": candidate,
                "scientific_result_sha256": PINS["science"][1], "pricing_complete": False,
                "net_gain_exact": None, "cost_receipt_sha256": None}}
    pins = []
    pins.append(dump("A_EVIDENCE_BINDING.json", evidence))
    pins.append(dump("A_REVIEW_SLOT.json", slot))
    actual = assess(evidence, slot)
    assert actual["eligible_for_review"] is False and actual["native_numerical_qualified"] is True
    assert set(actual["reasons"]) == {"CORE_SCHEMA_UNSUPPORTED", "ENTRY_ABI_UNSUPPORTED",
                                     "INDEPENDENT_REGRESSION", "NDU_UNPRICED"}, actual
    pins.append(dump("A_ADMISSION_DECISION.json", actual))
    # Explicit counterfactual records qualify a validator; none is a new scientific result.
    good = deepcopy(evidence)
    good["subject"]["core_schema"] = "hepta.hia.program.v8"
    good["subject"]["abi"] = "integer-bool-scalar-v1"
    for law in good["science"]["laws"].values():
        law.update(negative_roots=0, positive_roots=1, zero_roots=176, negative_states=0,
                   positive_states=1, mean_root_delta_exact="1/177")
    good["ndu"].update(pricing_complete=True, net_gain_exact="1/1000", cost_receipt_sha256="d"*64)
    controls = []
    def control(name, change=None, reason=None, positive=False):
        r, sl = deepcopy(good), deepcopy(slot)
        if change:
            change(r, sl)
        decision = assess(r, sl)
        assert decision["eligible_for_review"] is positive, (name, decision)
        assert decision["production_admission"] is False and decision["server_authority_granted"] is False
        if reason:
            assert reason in decision["reasons"], (name, decision)
        controls.append({"name": name, "scope": "synthetic counterfactual schema control; not model evidence",
                         "evidence": r, "slot": sl, "decision": decision})
    control("all-required-claims-valid-review-only", positive=True)
    control("wrong-envelope-schema", lambda r,s: r.update(schema="unknown"), "EVIDENCE_SCHEMA")
    control("unknown-envelope-field", lambda r,s: r.update(untrusted_accept=True), "EVIDENCE_SHAPE")
    control("stale-generation", lambda r,s: r.update(generation="0"), "STALE_GENERATION")
    control("noncanonical-generation", lambda r,s: r.update(generation="01"), "EVIDENCE_GENERATION")
    control("epoch-mismatch", lambda r,s: r.update(epoch="other"), "EPOCH_MISMATCH")
    control("parent-mismatch", lambda r,s: s.update(parent_sha256="e"*64), "PARENT_SHA256_MISMATCH")
    control("candidate-mismatch", lambda r,s: s.update(candidate_sha256="e"*64), "CANDIDATE_SHA256_MISMATCH")
    control("numeric-failed", lambda r,s: r["numerical"].update(passed=False), "NUMERICAL_FAILED")
    control("numeric-not-executed", lambda r,s: r["numerical"].update(native_execution_observed=False), "NATIVE_EXECUTION_UNOBSERVED")
    control("numeric-science-misbound", lambda r,s: r["numerical"].update(scientific_result_sha256="e"*64), "NUMERICAL_SCIENCE_BINDING_MISMATCH")
    control("missing-independent-law", lambda r,s: r["science"]["laws"].pop("independent"), "DUAL_LAW_INCOMPLETE")
    control("negative-independent-root", lambda r,s: r["science"]["laws"]["independent"].update(negative_roots=1,zero_roots=175), "INDEPENDENT_REGRESSION")
    control("negative-learned-state", lambda r,s: r["science"]["laws"]["learned"].update(negative_states=1), "LEARNED_REGRESSION")
    control("no-positive-root", lambda r,s: r["science"]["laws"]["learned"].update(positive_roots=0,zero_roots=177), "LEARNED_NO_POSITIVE_ROOT")
    control("unknown-cost", lambda r,s: r["ndu"].update(pricing_complete=False,net_gain_exact=None,cost_receipt_sha256=None), "NDU_UNPRICED")
    control("nonpositive-net", lambda r,s: r["ndu"].update(net_gain_exact="-1/1000"), "NDU_NONPOSITIVE_NET_GAIN")
    control("unsupported-core", lambda r,s: r["subject"].update(core_schema="hepta.hia.program.v9"), "CORE_SCHEMA_UNSUPPORTED")
    control("unsupported-ABI", lambda r,s: r["subject"].update(abi="borrowed-bytes-v1"), "ENTRY_ABI_UNSUPPORTED")
    control("boolean-count", lambda r,s: r["science"]["laws"]["learned"].update(positive_roots=True), "LEARNED_POSITIVE_ROOTS_COUNT")
    control("missing-outcomes", lambda r,s: r["science"].update(all_outcomes_retained=False), "OUTCOMES_INCOMPLETE")
    control("misbound-quality-candidate", lambda r,s: r["science"].update(candidate_sha256="e"*64), "SCIENCE_CANDIDATE_SHA256_MISMATCH")
    for bad in ['{"x":1,"x":2}', '{"x":NaN}', '{"x":Infinity}']:
        try:
            strict_loads(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid JSON admitted")
    pins.append(dump("COUNTERFACTUAL_SCHEMA_CONTROLS.json", controls))
    header = json.dumps({"weight": {"dtype": "F32", "shape": [1,2], "data_offsets": [0,8]}},
                        separators=(",", ":")).encode()
    header += b" " * ((-len(header)) % 8)
    before = struct.pack("<Q", len(header)) + header + struct.pack("<ff",1.0,-3.0)
    after = before[:-8] + struct.pack("<ff",2.0,-3.0)
    for name, raw in [("FIXTURE_PARENT.safetensors",before),("FIXTURE_EXPECTED.safetensors",after)]:
        with (ROOT/name).open("xb") as f:
            f.write(raw)
        pins.append({"path":name, "bytes":len(raw),"sha256":sha(raw)})
    pins.append(dump("FIXTURE_PATCH.json", {"path": "/tmp/wsp0b80-runtime-admission-20261221-v1/FIXTURE_PARENT.safetensors",
              "expected_sha256":sha(before),"tensor_name":"weight",
              "edits":[{"index":0,"expected_hex":struct.pack("<f",1).hex(),"replacement_hex":struct.pack("<f",2).hex()}]}))
    sources = [{"path":name,"bytes":len((ROOT/name).read_bytes()),"sha256":sha((ROOT/name).read_bytes())}
               for name in ["admission.py","prepare.py","run_native_mcp.py"]]
    protocol = {"schema":"hepta.wsp.native-entry-admission-protocol.v1",
                "scope":"client-side research gate and isolated F32 MCP mechanism; A/LP not production-integrated",
                "actual_A_evidence":pin_records,"frozen_inputs":pins,"sources":sources,
                "runtime":{"host":"desktop","executable":"/home/qian-qi/hia-release-closure-2382-runtime-rebuilt-59ae/target/debug/hepta-runtime",
                           "sha256":"de1c731ef7999c0ea2e253f6f15318557fe3228cf0c0f84fe33eaa0d89128c92",
                           "bytes":63676760,"version":"hepta-runtime 0.1.0",
                           "source_commit_attested":False},
                "entrypoints":["tools/list","weight_artifact_patch","weight_artifact_restore"],
                "native_fixture_events":{"patch":1,"inverse_restore":1,"full_file_stage":1,"full_file_restore":1},
                "control_cases":len(controls),"invalid_json_controls":3,
                "model_Actor_calls":0,"value_DP_calls":0,"fit_steps":0,"hia_native_calls":0,
                "production_admission":False,"resource_bounds":{"job_seconds":120,"stdio_reply_seconds":30},
                "rollback":"Only own regular isolated staged file; lock, identity CAS, native inverse artifact and exact whole-file equality.",
                "non_equivalence":"F32 fixture is not A or LP. Actual A rejection remains a separate pinned scientific audit.",
                "remaining_server_obligations":["trusted evidence registry","server-enforced scientific and NDU gate",
                    "generation/epoch CAS authority","F64 and semantic-program candidates","full borrowed-bytes live ABI"]}
    receipt = dump("PROTOCOL.json",protocol)
    print(json.dumps({"protocol":receipt,"actual_A_decision":actual,"controls":len(controls),
                      "source_count":len(sources),"fixture_parent_sha256":sha(before),"fixture_candidate_sha256":sha(after)}))
if __name__ == "__main__":
    main()

