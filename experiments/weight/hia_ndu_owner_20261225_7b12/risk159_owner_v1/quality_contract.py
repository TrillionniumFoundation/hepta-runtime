# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Identity-bound finite-development intervals; no new scientific evaluation."""
from fractions import Fraction as F
import json
import math
from pathlib import Path
from parameter_contract import (PROTOCOL_SHA, FIT_FREEZE_SHA, PARAMETERS, PARENT_SHA,
    BASE_MODEL_SHA, BASE_HEAD_SHA, canonical, pin, digest, policy_identity)

SCOPE = "finite-development177-risk159-fixed-control-engineering"
STATISTICS_SHA = "98cd7302c3d3fdde0984fedea768782534186310da6de787d89f884a7d141a11"
EVAL_PROTOCOL_SHA = "816261dec454f0d3075a65a6de8f7b76c685d13515d300745ec61356c85796bc"
AUDIT_SHA = "33348171e5ce432c99eeab83e8be6be7636c660f09f335b927f76e024d88fd5f"
COMPARATORS = ("e6", "analytic_terminal_only")
LAWS = ("learned", "independent")
LABELS = ("e6", "analytic_belief_only", "terminal_only_parent_belief", "analytic_terminal_only",
          "exact_consistent_teacher", "direct159", "adam159")


def policy():
    return dict(schema="hepta.wsp.risk159.quality-policy.v1", scope=SCOPE,
        law_names=list(LAWS), comparator_labels=list(COMPARATORS),
        original_scientific_budget_comparator="e6", transaction_parent="analytic_terminal_only",
        additional_parent_requirement="same three nonregression budgets and positive conservative score against actual fixed-profile parent",
        parent_requirement_is_engineering_guard_not_new_scientific_result=True,
        compute_price=dict(kind="research_hypothesis", edit_cost="0", production_price_known=False),
        numeric_policy=dict(gamma=[1,4], call_price=[1,100], epsilon="0", mean_delta_floor="0",
            risk_delta_ceiling="0", calls_delta_ceiling="0", edit_cost_ceiling="0", required_flags=7),
        numerical_evidence_kind="outward binary64 bounds on exact complete finite-study statistics",
        population_coverage_verified=False, production_adoption=False)


def read(path, expected=None):
    path = Path(path)
    if path.is_symlink() or path.stat().st_size > 4 << 20:
        raise ValueError("bounded regular pinned input required")
    before = path.stat()
    raw = path.read_bytes()
    after = path.stat()
    if (before.st_ino,before.st_size,before.st_mtime_ns) != (after.st_ino,after.st_size,after.st_mtime_ns):
        raise ValueError("input changed while reading")
    if expected is not None and pin(raw)["sha256"] != expected:
        raise ValueError("input SHA differs: "+path.name)
    return raw


def recover(science, evaluation_root, profile):
    science, evaluation_root = Path(science), Path(evaluation_root)
    raw = read(science/"EVALUATION_RESULT.json", STATISTICS_SHA)
    original = read(evaluation_root/"RESULT.json", STATISTICS_SHA)
    assert raw == original
    result = json.loads(raw)
    audit_raw = read(science/"INDEPENDENT_VERIFICATION.json", AUDIT_SHA)
    audit = json.loads(audit_raw)
    assert audit["completed"] is True and audit["result"] == pin(raw)
    assert audit["scientific_protocol"]["sha256"] == PROTOCOL_SHA
    assert (audit["worlds"],audit["labels"],audit["laws"]) == (177,7,2)
    assert audit["saved_PMFs_verified"] == 2478 and audit["outward_scalar_checks"] == 15134
    protocol_raw = read(science/"EVALUATION_PROTOCOL.json", EVAL_PROTOCOL_SHA)
    assert read(evaluation_root/"START.json", EVAL_PROTOCOL_SHA) == protocol_raw
    protocol = json.loads(protocol_raw)
    assert protocol["scientific_protocol"]["sha256"] == PROTOCOL_SHA
    assert protocol["parameters_frozen"]["sha256"] == FIT_FREEZE_SHA
    assert result["evaluation_protocol"] == pin(protocol_raw)
    assert result["completed"] is True and result["finite_development_only"] is True
    assert result["production_adoption"] is False and result["confirmation_data_used"] is False
    assert result["all_independent_parameters_frozen_first"] is True
    assert result["labels"] == list(LABELS) and result["graph_count"] == 177
    assert result["augmented_states"] == 80425
    for name, expected in protocol["evaluation_sources"].items():
        assert pin(read(science/name, expected["sha256"])) == expected
    records = result["evaluation_records"]
    assert len(records) == 177
    for i, expected in enumerate(records):
        assert expected["file"] == "evaluation/development_%03d.json.gz" % i
        body = read(evaluation_root/expected["file"], expected["sha256"])
        assert len(body) == expected["bytes"]
    models = {}
    for label in (*COMPARATORS, *PARAMETERS):
        laws = {}
        for law in LAWS:
            metrics = {}
            for source_name, wire_name in (("mean","mean"), ("pooled_CVaR95","cvar"), ("calls","calls")):
                value = result["metrics"][law][label][source_name]
                pair = [value["lower"], value["upper"]]
                assert all(type(v) is float and math.isfinite(v) for v in pair)
                exact = [F.from_float(v) for v in pair]
                assert exact[0] <= exact[1]
                if wire_name == "calls":
                    assert 0 <= exact[0] <= exact[1] <= 7
                if "exact" in value:
                    assert exact[0] <= F(value["exact"]) <= exact[1]
                metrics[wire_name] = dict(interval=list(map(str, exact)),
                    json_pointer="/metrics/"+law+"/"+label+"/"+source_name,
                    binary64_hex=[v.hex() for v in pair],
                    exact_rational_identity_sha256=value["exact_rational_identity_sha256"])
            laws[law] = metrics
        identity = dict(base_model_sha256=BASE_MODEL_SHA, base_readout_sha256=BASE_HEAD_SHA,
                        policy="original E6 frozen Actor") if label == "e6" else policy_identity(
                            profile, PARENT_SHA if label == "analytic_terminal_only" else PARAMETERS[label][1])
        models[label] = dict(policy_identity=identity, laws=laws)
    evidence = dict(schema="hepta.wsp.risk159.finite-evidence.v1", scope=SCOPE,
        statistics=pin(raw), original_statistics=pin(original), evaluation_protocol=pin(protocol_raw),
        independent_source_verification=pin(audit_raw),
        scientific_protocol_sha256=PROTOCOL_SHA, original_parameter_freeze_sha256=FIT_FREEZE_SHA,
        control_profile_sha256=digest(profile), dataset=profile["dataset"], models=models,
        complete_evaluation_record_count=177, evaluation_records_sha256=digest(records),
        worlds=177, complete_augmented_states=80425,
        numeric_scope="outward numerical enclosures of exact finite-study statistics; no population interval",
        risk_definition="pooled loss-CVaR95 of the uniform 177-world mixture",
        source_metric_recomputation=False, new_model_evaluation=False, new_worlds=0,
        production_adoption=False, population_coverage_verified=False,
        surrogate_optimality_is_not_quality_acceptance=True)
    return policy(), evidence
