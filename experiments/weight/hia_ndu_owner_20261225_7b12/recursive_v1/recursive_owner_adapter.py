# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Full-path recursive evidence beside an unchanged existing WSP quality gate.

The trusted owner supplies frozen, source-checked paths. An Agent can request an
evaluation against that binding; it cannot supply acceptance, terminal evidence,
preferences or an abbreviated path. Recursive deltas are advisory in v1.
"""
from fractions import Fraction as F
from hashlib import sha256
import json

from recursive_contract import (Q, canonical, digest, validate_path, pack,
    reference, decode, output_extent, evidence_digest, require_sha)
from frozen_paths import utility_contract, unit_control, quantize
from generate_recursive_hia import TARGET
from wsp_parameter_owner import OwnerRejected, wire


class RecursiveOwnerAdapter:
    def __init__(self, *, backend, recursive_lease, owner_binding, profile, bundle,
                 primary_gate, current_head, observation_sink=None):
        self.backend, self.primary_gate, self.current_head = backend, primary_gate, current_head
        self.lease, self.binding, self.profile, self.bundle = json.loads(canonical(
            [recursive_lease, owner_binding, profile, bundle]))
        self.observation_sink = observation_sink
        self.calls, self.native_calls, self.reports = 0, 0, []
        if (self.binding.get("profile_sha256") != digest(self.profile)
                or self.binding.get("bundle_sha256") != digest(self.bundle)
                or self.binding.get("utility_contract_sha256") != digest(utility_contract(self.profile))
                or wire(self.binding.get("recursive_lease")) != wire(self.lease)
                or self.binding.get("primary_owner_sha256") != self.primary_gate.owner_sha256
                or wire(self.binding.get("parameter_owner")) != wire(self.primary_gate.binding["parameter_owner"])):
            raise OwnerRejected("E_WSP_RECURSIVE_BINDING", "recursive owner binding differs from frozen dependencies")
        if (self.profile.get("production_adoption") is not False
                or self.profile.get("population_coverage_verified") is not False
                or self.bundle.get("production_applied") is not False
                or self.bundle.get("population_coverage_verified") is not False
                or self.bundle.get("scope") != "finite-frozen-benchmark-path-engineering"
                or self.bundle.get("profile_sha256") != digest(self.profile)
                or self.bundle.get("utility_contract_sha256") != digest(utility_contract(self.profile))):
            raise OwnerRejected("E_WSP_RECURSIVE_SCOPE", "only the explicit frozen benchmark evidence is admitted")
        self._check_bundle()

    @property
    def owner_sha256(self):
        return digest(self.binding)

    def _check_bundle(self):
        """Recheck content links/coverage; source legitimacy was established by the owner builder."""
        try:
            if (self.profile["law_names"] != ["learned", "independent"]
                    or self.bundle["terminal_evidence_kind"] != self.profile["terminal_evidence_kind"]):
                raise ValueError("registered laws and outcome evidence kind required")
            for model_sha, model in self.bundle["models"].items():
                require_sha(model_sha)
                if set(model["laws"]) != set(self.profile["law_names"]):
                    raise ValueError("missing required law")
                for law, group in model["laws"].items():
                    paths = group["paths"]
                    if (type(paths) is not list or not 1 <= len(paths) <= self.profile["path_cap_per_model_law"]
                            or group["path_count"] != len(paths) or group["probability_mass"] != "1"
                            or group["all_legal"] is not True or group["complete_original_pmf_reproduced"] is not True
                            or group["terminal_gross_not_net"] is not True):
                        raise ValueError("complete legal source-checked path set required")
                    mass_sum, calls, original_mean = F(0), F(0), F(0)
                    identities = set()
                    for item in paths:
                        path, episode, support = item["path"], item["episode"], item["terminal_support"]
                        validate_path(path)
                        mass = F(item["probability"])
                        if not 0 < mass <= 1 or digest(path) in identities:
                            raise ValueError("duplicate path or invalid mass")
                        identities.add(digest(path))
                        if (episode["parameter_sha256"] != model_sha or episode["law"] != law
                                or episode["world_compact"] != self.bundle["source_pins"]["world_compact"]
                                or episode["actions"] != model["actions"]
                                or path["episode_digest"] != digest(episode)
                                or path["objective_digest"] != digest(self.profile["objective"])
                                or path["coefficient_digest"] != digest(self.profile["coefficient"])
                                or path["units_digest"] != digest(self.profile["units"])
                                or path["terminal_outcome_digest"] != digest(support)
                                or support["kind"] != self.profile["terminal_evidence_kind"]
                                or support["episode"] != episode or support["accumulated_fee_is_excluded"] is not True
                                or type(support["gross_payment"]) is not int or support["gross_payment"] not in (-1, 0, 1)
                                or path["terminal_q32"] != Q * support["gross_payment"]
                                or path["lower_q32"] != self.profile["units"]["lower_q32"]
                                or path["upper_q32"] != self.profile["units"]["upper_q32"]):
                            raise ValueError("path identity, units or terminal support changed")
                        steps = item["transitions"]
                        if len(path["events"]) != len(steps) + 1 or len(path["events"]) > self.profile["maximum_events"]:
                            raise ValueError("event horizon differs from full transition path")
                        original_fee, transition_mass = F(0), F(1)
                        for j, event in enumerate(path["events"]):
                            if event["preference_digest"] != digest(self.profile["preference"]):
                                raise ValueError("unknown or changed preference")
                            if j < len(steps):
                                step = steps[j]
                                if (step["action"] not in (1, 2, 3) or step["child"] <= step["state"]
                                        or (j == 0 and step["state"] != 0)
                                        or (j and step["state"] != steps[j - 1]["child"])
                                        or not 0 < F(step["probability"]) <= 1 or F(step["fee"]) < 0
                                        or event["instant_q32"] != quantize(-F(step["fee"]))
                                        or event["discount_q32"] != self.profile["coefficient"]["continuation_discount_q32"]
                                        or event["event_digest"] != digest({"episode":episode, "sequence":j + 1, "transition":step})):
                                    raise ValueError("transition/preference trace changed")
                                original_fee += F(step["fee"])
                                transition_mass *= F(step["probability"])
                            elif (support["action"] not in (0, 4, 5)
                                    or support["state"] != (steps[-1]["child"] if steps else 0)
                                    or event["instant_q32"] != 0
                                    or event["discount_q32"] != self.profile["coefficient"]["terminal_discount_q32"]
                                    or event["event_digest"] != digest({"episode":episode, "sequence":j + 1, "terminal":support})):
                                raise ValueError("terminal event changed")
                        posterior = F(support["posterior"])
                        if not 0 <= posterior <= 1:
                            raise ValueError("invalid terminal posterior support")
                        if support["action"] == 0:
                            probability = F(1)
                            if support["gross_payment"] != 0:
                                raise ValueError("abstain cannot invent a gross payment")
                        else:
                            if support["gross_payment"] == 0:
                                raise ValueError("call/put terminal needs binary gross outcome")
                            correct = posterior if support["action"] == 5 else 1 - posterior
                            probability = correct if support["gross_payment"] == 1 else 1 - correct
                        if (probability != F(support["conditional_mass"]) or mass != transition_mass * probability
                                or F(item["original_net_payoff"]) != support["gross_payment"] - original_fee
                                or F(item["unit_discount_conversion_bound"]) != F(len(steps), 2 * Q)):
                            raise ValueError("mass or gross-minus-fee support changed")
                        mass_sum += mass
                        calls += mass * len(path["events"])
                        original_mean += mass * F(item["original_net_payoff"])
                    if (mass_sum != 1 or calls != F(group["original_calls"])
                            or original_mean != F(group["original_net_mean"])):
                        raise ValueError("full path set does not reproduce original mass, mean and call count")
        except (ValueError, TypeError, KeyError, ZeroDivisionError) as error:
            raise OwnerRejected("E_WSP_RECURSIVE_EVIDENCE", str(error)) from error

    def request(self, stage_head, *, parent_sha256, candidate_sha256):
        return {"schema":"hepta.wsp.recursive-owner-request.v1", "owner_sha256":self.owner_sha256,
            "profile_sha256":digest(self.profile), "bundle_sha256":digest(self.bundle),
            "utility_contract_sha256":digest(utility_contract(self.profile)),
            "recursive_lease_sha256":digest(self.lease), "expected_stage":json.loads(wire(stage_head)),
            "parent_sha256":parent_sha256, "candidate_sha256":candidate_sha256,
            "primary_gate_request":self.primary_gate.request(stage_head,
                parent_sha256=parent_sha256, candidate_sha256=candidate_sha256)}

    def _native(self, path, binding):
        raw, extent = pack(path, binding_sha256=digest(binding)), output_extent(len(path["events"]))
        reply = self.backend.invoke(self.lease, TARGET,
            [{"bytes_hex":raw.hex()}, {"byte_length":extent, "fill_byte":165}])
        self.native_calls += 1
        if (reply.get("termination_confirmed") is not True or reply.get("status") != "returned"
                or reply.get("values") != [0] or reply.get("artifact") != self.lease["artifact"]
                or reply.get("generation") != self.lease["generation"]):
            raise OwnerRejected("E_WSP_RECURSIVE_NATIVE", "incomplete or wrong recursive codelease observation")
        buffers = reply.get("buffers", [])
        if (len(buffers) != 2 or [b.get("argument") for b in buffers] != [0, 1]
                or [b.get("kind") for b in buffers] != ["readbuf", "mutbuf"]):
            raise OwnerRejected("E_WSP_RECURSIVE_NATIVE", "recursive observation omitted owned buffers")
        bodies = []
        for buffer in buffers:
            body = self.backend.read(buffer["artifact"])
            if sha256(body).hexdigest() != buffer["artifact"]["sha256"]:
                raise OwnerRejected("E_WSP_RECURSIVE_NATIVE", "retained recursive buffer changed")
            bodies.append(body)
        code, expected = reference(raw, extent)
        if code != 0 or bodies != [raw, expected]:
            raise OwnerRejected("E_WSP_RECURSIVE_NATIVE", "native recursive words differ from admitted exact semantics")
        decoded = decode(bodies[1])
        receipt = {"values_q32":decoded["values_q32"], "projection_count":decoded["projection_count"],
            "original_Rust_evidence_digest":evidence_digest(path, decoded["values_q32"], decoded["projection_count"]),
            "evidence_digest_computed_by":"owner SHA-256 framing adapter; arithmetic was native HIA",
            "input_sha256":sha256(raw).hexdigest(), "output_sha256":sha256(bodies[1]).hexdigest(),
            "full_path_sha256":digest(path), "binding_sha256":digest(binding),
            "native_artifact_sha256":reply["artifact"]["sha256"], "authority":"DENY_ALL"}
        if self.observation_sink is not None:
            self.observation_sink(raw, receipt, reply)
        return receipt

    def __call__(self, raw):
        self.calls += 1
        request = json.loads(raw)
        if type(request) is not dict:
            raise OwnerRejected("E_WSP_RECURSIVE_BINDING", "exact typed owner request required")
        parent, candidate = request.get("parent_sha256"), request.get("candidate_sha256")
        head = self.current_head()
        if wire(head.get("owner_identity")) != wire(self.binding["parameter_owner"]):
            raise OwnerRejected("E_WSP_RECURSIVE_OWNER", "persistent owner database identity changed")
        if (wire(request) != wire(self.request(head, parent_sha256=parent, candidate_sha256=candidate))
                or head.get("state") != "quality_pending" or head.get("reservation") is not None
                or head["artifact"]["sha256"] != candidate or parent == candidate
                or parent not in self.bundle["models"] or candidate not in self.bundle["models"]):
            raise OwnerRejected("E_WSP_RECURSIVE_BINDING", "request does not bind current stage and complete path evidence")
        current = self.backend.read(head["artifact"])
        if len(current) != 1568 or sha256(current).hexdigest() != candidate:
            raise OwnerRejected("E_WSP_RECURSIVE_MODEL", "staged parameter bytes differ from full Actor evidence")
        model_reports = {}
        for model_sha in (parent, candidate):
            law_reports = {}
            for law in self.profile["law_names"]:
                group = self.bundle["models"][model_sha]["laws"][law]
                weighted, unit_weighted, error_bound = F(0), F(0), F(0)
                rows = []
                for index, item in enumerate(group["paths"]):
                    binding = {"owner_sha256":self.owner_sha256, "expected_stage":head,
                        "parent_sha256":parent, "candidate_sha256":candidate, "model_sha256":model_sha,
                        "law":law, "path_index":index, "bundle_sha256":digest(self.bundle),
                        "path_sha256":digest(item["path"]), "probability":item["probability"], "role":"recursive"}
                    receipt = self._native(item["path"], binding)
                    control = unit_control(item["path"])
                    unit = self._native(control, {**binding, "path_sha256":digest(control), "role":"unit-discount-control"})
                    mass = F(item["probability"])
                    error = F(unit["values_q32"][0], Q) - F(item["original_net_payoff"])
                    bound = F(item["unit_discount_conversion_bound"])
                    if unit["projection_count"] != 0 or abs(error) > bound or error != F(item["unit_discount_error"]):
                        raise OwnerRejected("E_WSP_RECURSIVE_FEE", "unit-discount control changed gross/fee semantics")
                    weighted += mass * receipt["values_q32"][0]
                    unit_weighted += mass * unit["values_q32"][0]
                    error_bound += mass * bound
                    rows.append({"probability":str(mass), "recursive":receipt, "unit_discount":unit})
                if abs(unit_weighted / Q - F(group["original_net_mean"])) > error_bound:
                    raise OwnerRejected("E_WSP_RECURSIVE_FEE", "aggregate unit-discount mean exceeds frozen conversion bound")
                law_reports[law] = {"expected_recursive_raw_q32":str(weighted),
                    "unit_discount_mean_error":str(unit_weighted / Q - F(group["original_net_mean"])),
                    "unit_discount_mean_error_bound":str(error_bound), "path_count":len(rows),
                    "complete_probability_mass":"1", "paths":rows}
            model_reports[model_sha] = law_reports
        # The existing gate remains the sole numerical accept/reject authority.
        primary = self.primary_gate(wire(request["primary_gate_request"]))
        if (primary.get("evaluation_complete") is not True or primary.get("parent_sha256") != parent
                or primary.get("candidate_sha256") != candidate or type(primary.get("accepted")) is not bool):
            raise OwnerRejected("E_WSP_RECURSIVE_PRIMARY", "existing quality gate did not return complete bound evidence")
        deltas = {law:str(F(model_reports[candidate][law]["expected_recursive_raw_q32"]) -
                          F(model_reports[parent][law]["expected_recursive_raw_q32"])) for law in self.profile["law_names"]}
        result = {"schema":"hepta.wsp.recursive-owner-decision.v1", "accepted":primary["accepted"],
            "evaluation_complete":True, "parent_sha256":parent, "candidate_sha256":candidate,
            "owner_sha256":self.owner_sha256, "profile_sha256":digest(self.profile),
            "bundle_sha256":digest(self.bundle), "utility_contract_sha256":digest(utility_contract(self.profile)),
            "primary_quality_decision":primary, "recursive_models":model_reports,
            "advisory_recursive_delta_raw_q32":deltas, "recursive_values_change_primary_decision":False,
            "scope":self.bundle["scope"], "population_coverage_verified":False,
            "general_stochastic_FBSDE_claim":False, "production_applied":False,
            "production_preference_known":False, "quality_improvement_claim":False}
        self.reports.append(result)
        return result
