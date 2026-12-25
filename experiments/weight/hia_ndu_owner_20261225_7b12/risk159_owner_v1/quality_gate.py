# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Exact fixed-profile requests over the existing admitted HIA budget selector."""
from hashlib import sha256
import json
from parameter_contract import PARAMETERS, PARENT_SHA, WORDS, BASE_MODEL_SHA, BASE_HEAD_SHA, digest
from profile_owner import CONTROL_SHA, NAMESPACE
from quality_contract import SCOPE, STATISTICS_SHA, COMPARATORS, LAWS, policy as frozen_policy
from ndu_quality_gate import NduQualityGate
from budget_contract import pack
from wsp_parameter_owner import OwnerRejected, wire


def native_input(policy, evidence, candidate_label, comparator, law):
    if candidate_label not in PARAMETERS or comparator not in COMPARATORS or law not in LAWS:
        raise OwnerRejected("E_RISK159_LAW", "fixed candidate, comparator and law required")
    baseline = {key:value["interval"] for key,value in evidence["models"][comparator]["laws"][law].items()}
    candidate = {key:value["interval"] for key,value in evidence["models"][candidate_label]["laws"][law].items()}
    candidate.update(sha256=PARAMETERS[candidate_label][1], edit_cost=["0","0"], flags=7)
    identity = dict(scope=SCOPE, law=law, comparator=comparator, worlds=177,
        baseline_policy=evidence["models"][comparator]["policy_identity"],
        candidate_policy=evidence["models"][candidate_label]["policy_identity"],
        risk_definition=evidence["risk_definition"], statistics=evidence["statistics"])
    raw = pack(policy["numeric_policy"], baseline, [candidate], policy_sha256=digest(policy),
        evidence_sha256=digest(evidence), parent_sha256=PARENT_SHA, law_sha256=digest(identity))
    return raw, identity


class Risk159QualityGate(NduQualityGate):
    def __init__(self, *, backend, selection_lease, owner_binding, policy, evidence,
                 current_head, observation_sink=None):
        self.backend, self.current_head, self.observation_sink = backend, current_head, observation_sink
        self.selection_lease, self.binding, self.policy, self.evidence = json.loads(
            wire([selection_lease, owner_binding, policy, evidence]))
        self.calls, self.native_calls, self.reports = 0, 0, []
        if wire(self.policy) != wire(frozen_policy()):
            raise OwnerRejected("E_RISK159_POLICY", "frozen original and parent engineering budgets required")
        if (self.evidence.get("scope") != SCOPE or self.evidence.get("statistics", {}).get("sha256") != STATISTICS_SHA
                or self.evidence.get("control_profile_sha256") != CONTROL_SHA
                or self.evidence.get("worlds") != 177 or self.evidence.get("complete_augmented_states") != 80425
                or self.evidence.get("production_adoption") is not False
                or self.evidence.get("population_coverage_verified") is not False
                or self.evidence.get("risk_definition") != "pooled loss-CVaR95 of the uniform 177-world mixture"):
            raise OwnerRejected("E_RISK159_EVIDENCE", "complete original finite-study evidence required")
        if (self.binding.get("policy_sha256") != digest(self.policy)
                or self.binding.get("evidence_sha256") != digest(self.evidence)
                or self.binding.get("control_profile_sha256") != CONTROL_SHA
                or digest(self.binding.get("control_profile")) != CONTROL_SHA
                or self.binding.get("parameter_words") != WORDS
                or self.binding.get("mutable_domain") != list(range(WORDS))
                or wire(self.binding.get("selection_lease")) != wire(self.selection_lease)):
            raise OwnerRejected("E_RISK159_BINDING", "owner, tensor domain, profile, evidence and codelease must agree")
        identity = self.binding.get("parameter_owner")
        if (type(identity) is not dict or set(identity) != {"schema","id","namespace"}
                or identity.get("schema") != "hepta.wsp.parameter-owner-identity.v1"
                or identity.get("namespace") != NAMESPACE or self.binding.get("namespace") != NAMESPACE
                or type(identity.get("id")) is not str or len(identity["id"]) != 32
                or any(c not in "0123456789abcdef" for c in identity["id"])):
            raise OwnerRejected("E_RISK159_OWNER", "physical owner with fixed-profile namespace required")
        if set(self.evidence["models"]) != {*COMPARATORS, *PARAMETERS}:
            raise OwnerRejected("E_RISK159_MODEL", "exact parent, E6 comparator and both candidate identities required")
        for label, tensor_sha in (("analytic_terminal_only", PARENT_SHA),
                                   *((k,v[1]) for k,v in PARAMETERS.items())):
            identity = dict(control_profile_sha256=CONTROL_SHA, residual_tensor_sha256=tensor_sha,
                            base_model_sha256=BASE_MODEL_SHA, base_readout_sha256=BASE_HEAD_SHA)
            if self.evidence["models"][label]["policy_identity"] != identity:
                raise OwnerRejected("E_RISK159_MODEL", "evaluated policy must bind both tensor and control profile")

    def request(self, stage_head, *, candidate_label):
        if candidate_label not in PARAMETERS:
            raise OwnerRejected("E_RISK159_CANDIDATE", "only two pre-evaluation frozen tensors are registered")
        return dict(schema="hepta.wsp.risk159.quality-request.v1", owner_sha256=self.owner_sha256,
            policy_sha256=digest(self.policy), evidence_sha256=digest(self.evidence),
            selection_lease_sha256=digest(self.selection_lease), control_profile_sha256=CONTROL_SHA,
            expected_stage=json.loads(wire(stage_head)), candidate_label=candidate_label,
            parent_label="analytic_terminal_only", parent_sha256=PARENT_SHA,
            candidate_sha256=PARAMETERS[candidate_label][1],
            parent_policy=self.evidence["models"]["analytic_terminal_only"]["policy_identity"],
            candidate_policy=self.evidence["models"][candidate_label]["policy_identity"])

    def __call__(self, raw):
        self.calls += 1
        if (digest(self.evidence) != self.binding["evidence_sha256"]
                or digest(self.policy) != self.binding["policy_sha256"]):
            raise OwnerRejected("E_RISK159_BINDING", "frozen evidence or policy changed")
        request, head = json.loads(raw), self.current_head()
        if wire(head.get("owner_identity")) != wire(self.binding["parameter_owner"]):
            raise OwnerRejected("E_RISK159_OWNER", "current physical owner differs")
        label = request.get("candidate_label") if type(request) is dict else None
        expected = self.request(head, candidate_label=label)
        if (wire(request) != wire(expected) or head.get("state") != "quality_pending"
                or head.get("reservation") is not None or head.get("byte_length") != WORDS*8
                or head["artifact"]["sha256"] != PARAMETERS[label][1]):
            raise OwnerRejected("E_RISK159_BINDING", "exact current fixed-profile candidate request required")
        current = self.backend.read(head["artifact"])
        if len(current) != WORDS*8 or sha256(current).hexdigest() != PARAMETERS[label][1]:
            raise OwnerRejected("E_RISK159_MODEL", "retained tensor differs from evaluated frozen candidate")
        reports = {}
        for comparator in COMPARATORS:
            reports[comparator] = {}
            for law in LAWS:
                packed, identity = native_input(self.policy, self.evidence, label, comparator, law)
                decoded, invocation = self._native(packed)
                if self.observation_sink is not None:
                    self.observation_sink(label, comparator, law, packed, decoded, invocation)
                reports[comparator][law] = dict(selection=decoded, law_sha256=digest(identity),
                    native_code_sha256=invocation["artifact"]["sha256"])
        report = dict(schema="hepta.wsp.risk159.quality-decision.v1", scope=SCOPE,
            accepted=all(v["selection"]["selected_index"] == 1 for laws in reports.values() for v in laws.values()),
            evaluation_complete=True, comparator_results=reports, parent_sha256=PARENT_SHA,
            candidate_sha256=PARAMETERS[label][1], candidate_label=label,
            parent_label="analytic_terminal_only", control_profile_sha256=CONTROL_SHA,
            parent_policy=expected["parent_policy"], candidate_policy=expected["candidate_policy"],
            owner_sha256=self.owner_sha256, policy_sha256=digest(self.policy), evidence_sha256=digest(self.evidence),
            original_statistics_sha256=STATISTICS_SHA, exact_finite_development_scope_only=True,
            population_coverage_verified=False, production_applied=False, new_model_evaluation=False,
            source_metrics_recomputed=False, original_e6_is_transaction_parent=False,
            production_price_known=False, surrogate_optimality_implies_quality=False, authority="DENY_ALL")
        self.reports.append(report)
        return report
