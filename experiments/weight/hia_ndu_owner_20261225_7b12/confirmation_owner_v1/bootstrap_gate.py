# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Dedicated paired-bootstrap scope over the unchanged native budget checker."""
from fractions import Fraction as F
from hashlib import sha256
import json

from confirmation_contract import SCOPE, PARENT_SHA, CANDIDATE_SHA, STATISTICS_SHA, AGGREGATE_SHA, ORIGIN
from confirmation_contract import policy as frozen_policy
from ndu_quality_gate import NduQualityGate, Q_DOMAIN
from budget_contract import digest, pack
from wsp_parameter_owner import OwnerRejected, wire


def native_input(policy, evidence, law):
    if law not in policy["law_names"]:
        raise OwnerRejected("E_WSP_BOOTSTRAP_LAW", "unregistered evaluation law")
    baseline = {name: [value, value] for name, value in ORIGIN.items()}
    candidate = dict(sha256=CANDIDATE_SHA, edit_cost=["0", "0"], flags=7)
    for metric in ORIGIN:
        interval = evidence["intervals"][law][metric]["exact_binary64_rationals"]
        candidate[metric] = [str(F(ORIGIN[metric])+F(v)) for v in interval]
    identity = dict(scope=SCOPE, law=law, worlds=256,
                    original_statistics=evidence["original_statistics"],
                    risk_definition=evidence["risk_definition"], wire_origin=ORIGIN)
    raw = pack(policy["numeric_policy"], baseline, [candidate],
               policy_sha256=digest(policy), evidence_sha256=digest(evidence),
               parent_sha256=PARENT_SHA, law_sha256=digest(identity))
    return raw, identity


class BootstrapQualityGate(NduQualityGate):
    """Reuse only the pinned native observation checker, not old development semantics."""

    def __init__(self, *, backend, selection_lease, owner_binding, policy, evidence,
                 current_head, observation_sink=None):
        self.backend, self.current_head, self.observation_sink = backend, current_head, observation_sink
        self.selection_lease, self.binding, self.policy, self.evidence = json.loads(
            wire([selection_lease, owner_binding, policy, evidence]))
        self.calls, self.native_calls, self.reports = 0, 0, []
        if wire(self.policy) != wire(frozen_policy()):
            raise OwnerRejected("E_WSP_BOOTSTRAP_POLICY", "the predeclared research coefficients and all three budgets are immutable")
        if (self.policy.get("scope") != SCOPE or self.evidence.get("scope") != SCOPE
                or self.policy.get("production_adoption") is not False
                or self.evidence.get("production_adoption") is not False
                or self.evidence.get("population_coverage_verified") is not False
                or self.evidence.get("approximate_population_coverage_only") is not True
                or self.evidence.get("new_evaluation_performed") is not False
                or self.evidence.get("worlds") != 256):
            raise OwnerRejected("E_WSP_BOOTSTRAP_SCOPE", "only the frozen approximate-bootstrap engineering scope is admitted")
        if (self.evidence.get("original_statistics", {}).get("sha256") != STATISTICS_SHA
                or self.evidence.get("published_aggregate", {}).get("sha256") != AGGREGATE_SHA
                or self.evidence.get("parsed_aggregate_exactly_equals_original") is not True
                or self.evidence.get("paired_model_heads") != [PARENT_SHA, CANDIDATE_SHA]):
            raise OwnerRejected("E_WSP_BOOTSTRAP_EVIDENCE", "full original paired statistics and models must be bound")
        if (self.binding.get("policy_sha256") != digest(self.policy)
                or self.binding.get("evidence_sha256") != digest(self.evidence)
                or wire(self.binding.get("selection_lease")) != wire(self.selection_lease)
                or self.binding.get("mutable_domain") != list(Q_DOMAIN)
                or self.binding.get("parameter_words") != 196):
            raise OwnerRejected("E_WSP_BOOTSTRAP_BINDING", "owner policy/evidence/codelease binding differs")
        identity = self.binding.get("parameter_owner")
        if (type(identity) is not dict or set(identity) != {"schema", "id", "namespace"}
                or identity.get("schema") != "hepta.wsp.parameter-owner-identity.v1"
                or type(identity.get("id")) is not str or len(identity["id"]) != 32
                or any(c not in "0123456789abcdef" for c in identity["id"])
                or identity.get("namespace") != self.binding.get("namespace")):
            raise OwnerRejected("E_WSP_BOOTSTRAP_OWNER", "persistent database owner identity required")
        if self.policy.get("law_names") != ["learned", "independent"] or self.policy.get("wire_origin") != ORIGIN:
            raise OwnerRejected("E_WSP_BOOTSTRAP_LAW", "both laws and the declared affine origin are required")
        if self.policy.get("numeric_policy", {}).get("required_flags") != 7:
            raise OwnerRejected("E_WSP_BOOTSTRAP_SCOPE", "population COVERED flag must remain absent")

    def request(self, stage_head, *, parent_sha256, candidate_sha256):
        return dict(schema="hepta.wsp.confirm256-bootstrap-request.v1", owner_sha256=self.owner_sha256,
            policy_sha256=digest(self.policy), evidence_sha256=digest(self.evidence),
            selection_lease_sha256=digest(self.selection_lease), expected_stage=json.loads(wire(stage_head)),
            parent_sha256=parent_sha256, candidate_sha256=candidate_sha256)

    def __call__(self, raw):
        self.calls += 1
        request, head = json.loads(raw), self.current_head()
        if wire(head.get("owner_identity")) != wire(self.binding["parameter_owner"]):
            raise OwnerRejected("E_WSP_BOOTSTRAP_OWNER", "current physical owner differs")
        expected = self.request(head, parent_sha256=PARENT_SHA, candidate_sha256=CANDIDATE_SHA)
        if (wire(request) != wire(expected) or head.get("state") != "quality_pending"
                or head.get("reservation") is not None or head["artifact"]["sha256"] != CANDIDATE_SHA):
            raise OwnerRejected("E_WSP_BOOTSTRAP_BINDING", "exact original pair/current-stage request required")
        current = self.backend.read(head["artifact"])
        if len(current) != 1568 or sha256(current).hexdigest() != CANDIDATE_SHA:
            raise OwnerRejected("E_WSP_BOOTSTRAP_MODEL", "current candidate bytes differ from confirmed model")
        reports = {}
        for law in self.policy["law_names"]:
            packed, identity = native_input(self.policy, self.evidence, law)
            decoded, invocation = self._native(packed)
            if self.observation_sink is not None:
                self.observation_sink(law, packed, decoded, invocation)
            reports[law] = dict(selection=decoded, law_sha256=digest(identity),
                                native_code_sha256=invocation["artifact"]["sha256"])
        report = dict(schema="hepta.wsp.confirm256-bootstrap-decision.v1", scope=SCOPE,
            accepted=all(r["selection"]["selected_index"] == 1 for r in reports.values()),
            evaluation_complete=True, laws=reports, parent_sha256=PARENT_SHA, candidate_sha256=CANDIDATE_SHA,
            owner_sha256=self.owner_sha256, policy_sha256=digest(self.policy), evidence_sha256=digest(self.evidence),
            original_statistics_sha256=STATISTICS_SHA, published_aggregate_sha256=AGGREGATE_SHA,
            approximate_bootstrap=True, population_coverage_verified=False, production_applied=False,
            production_price_known=False, new_quality_evaluation=False, authority="DENY_ALL")
        self.reports.append(report)
        return report
