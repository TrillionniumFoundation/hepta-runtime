from fractions import Fraction
import json
from evidence import CONTROL_SHA, PARENT_BYTES, PARENT_SHA, comparisons, pin, wire
from exact_gate import TARGET, pack
from wsp_parameter_owner import OwnerRejected, SnapshotOwner

def demand(condition, code):
    if not condition:
        raise OwnerRejected(code, code)

def predicates(mean_floor, risk_ceiling, calls_ceiling, score_floor):
    zero = Fraction(0)
    return [(pack([zero, -mean_floor, risk_ceiling, zero, calls_ceiling, zero], 0, 55), 0),
            (pack([zero, score_floor, zero, zero, zero, zero], 0, 51), 1)]

class RayOwner(SnapshotOwner):
    def __init__(self, database, backend, *, evidence, profile, patch_lease, selection_lease):
        evidence.guard()
        demand(pin(wire(profile))["sha256"] == CONTROL_SHA, "E_RAY_PROFILE")
        self.evidence, self.profile = evidence, json.loads(wire(profile))
        self.patch_lease, self.selection_lease = json.loads(wire([patch_lease, selection_lease]))
        self.namespace = "risk159/rays-v2/" + evidence.identity
        super().__init__(database, backend, quality_validator=self.evaluate)
        try:
            self.owner_identity = self.bind_identity(self.namespace)
        except BaseException:
            self.close()
            raise
        self.binding = dict(owner=self.owner_identity, evidence_sha256=evidence.identity, control_profile_sha256=CONTROL_SHA,
                            patch_lease=self.patch_lease, selection_lease=self.selection_lease)
        self.binding_sha = pin(wire(self.binding))["sha256"]
        self.observations = []

    def guard(self, expected=None):
        self.evidence.guard()
        demand(pin(wire(self.profile))["sha256"] == CONTROL_SHA, "E_RAY_PROFILE")
        demand(pin(wire(self.binding))["sha256"] == self.binding_sha, "E_RAY_BINDING")
        demand(wire(self.identity()) == wire(self.owner_identity), "E_RAY_OWNER")
        if expected is not None:
            demand(wire(expected.get("owner_identity")) == wire(self.owner_identity), "E_RAY_OWNER")

    def initialize(self, artifact):
        self.guard()
        demand(artifact.get("sha256") == PARENT_SHA, "E_RAY_PARENT")
        return super().initialize(artifact)

    def inspect(self):
        self.guard()
        head = super().inspect()
        demand(head["byte_length"] == 1272, "E_RAY_SHAPE")
        return head

    def stage(self, key, expected, lease, edits, *, candidate_label, candidate_sha256, control_profile_sha256):
        self.guard(expected)
        demand(control_profile_sha256 == CONTROL_SHA, "E_RAY_PROFILE")
        demand(candidate_label in self.evidence.body["candidates"], "E_RAY_CANDIDATE")
        demand(candidate_sha256 == self.evidence.body["candidates"][candidate_label]["parameters"]["sha256"], "E_RAY_CANDIDATE")
        demand(expected["artifact"]["sha256"] == PARENT_SHA and expected["byte_length"] == 1272, "E_RAY_PARENT")
        demand(wire(lease) == wire(self.patch_lease), "E_RAY_LEASE")
        demand(wire(edits) == wire(self.evidence.edits(candidate_label)), "E_RAY_WORD_PLAN")
        return super().stage(key, expected, lease, edits, candidate_sha256=candidate_sha256)

    def decide(self, key, expected, decision_artifact):
        self.guard(expected)
        return super().decide(key, expected, decision_artifact)

    def request(self, head, label):
        self.guard(head)
        demand(label in self.evidence.body["candidates"], "E_RAY_CANDIDATE")
        demand(head["artifact"]["sha256"] == self.evidence.body["candidates"][label]["parameters"]["sha256"], "E_RAY_CANDIDATE")
        return dict(schema="hepta.wsp.risk159.ray-decision.v2", owner_binding_sha256=self.binding_sha,
                    expected=head, candidate_label=label, parent_sha256=PARENT_SHA, parent_label="zero159",
                    candidate_sha256=head["artifact"]["sha256"], production_adoption=False)

    def select(self, raw):
        self.guard()
        response = self.backend.invoke(self.selection_lease, TARGET, [{"bytes_hex": raw.hex()}, {"byte_length": 258, "fill_byte": 165}])
        demand(response.get("termination_confirmed") is True and response.get("status") == "returned" and response.get("values") == [0], "E_RAY_NATIVE")
        demand(wire(response.get("artifact")) == wire(self.selection_lease["artifact"]) and response.get("generation") == self.selection_lease["generation"], "E_RAY_NATIVE_BINDING")
        buffers = response.get("buffers", [])
        demand([(buffer.get("argument"), buffer.get("kind")) for buffer in buffers] == [(0, "readbuf"), (1, "mutbuf")], "E_RAY_BUFFERS")
        input_raw, output_raw = [self.read(buffer["artifact"]) for buffer in buffers]
        demand(input_raw == raw and len(output_raw) == 258, "E_RAY_BUFFERS")
        demand(output_raw[0] < 6 and output_raw[1] & (1 << output_raw[0]) and output_raw[1] & ~raw[3] == 0, "E_RAY_SELECTION")
        return dict(selected=output_raw[0], ties=output_raw[1], input=pin(raw), output=pin(output_raw))

    def evaluate(self, raw):
        request = json.loads(raw)
        head, label = self.inspect(), request.get("candidate_label")
        demand(wire(request) == wire(self.request(head, label)), "E_RAY_DECISION_BINDING")
        demand(head["state"] == "quality_pending" and head["reservation"] is None, "E_RAY_PENDING")
        demand(pin(self.read(head["artifact"])) == self.evidence.body["candidates"][label]["parameters"], "E_RAY_PARAMETER_BINDING")
        results = []
        for law, baseline, mean_floor, risk_ceiling, calls_ceiling, score_floor in comparisons(self.evidence.body, label):
            selections = [dict(self.select(encoded), required=required) for encoded, required in predicates(mean_floor, risk_ceiling, calls_ceiling, score_floor)]
            results.append(dict(law=law, baseline=baseline, accepted=all(row["selected"] == row["required"] for row in selections),
                                conservative_deltas=list(map(str, (mean_floor, risk_ceiling, calls_ceiling, score_floor))), selections=selections))
        result = dict(candidate_sha256=request["candidate_sha256"], parent_sha256=PARENT_SHA, evaluation_complete=True,
                      accepted=all(row["accepted"] for row in results), rows=results, actual_edit_cost=None,
                      score_after_actual_edit_cost=None, finite_development_only=True, production_adoption=False)
        self.observations.append(result)
        return result
