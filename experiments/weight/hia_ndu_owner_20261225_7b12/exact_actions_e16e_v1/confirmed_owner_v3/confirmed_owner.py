import json
import struct
from bindings import CONTROL_SHA, LABELS, pin, require, wire
import codec
from parameter_contract import PARENT_BYTES, PARENT_SHA
from recovery_v3 import BoundRecovery

class ConfirmedOwner(BoundRecovery):
    def __init__(self, database, backend, *, source, expected_identity, evidence):
        self.evidence, self.backend = evidence, backend
        require(expected_identity["namespace"] == "risk159/confirmed-v3/" + evidence.identity, "OWNER_NAMESPACE")
        super().__init__(database, backend, source=source, expected_identity=expected_identity, quality_validator=self.evaluate, admission_validator=backend.valid)

    def _identity(self):
        self.evidence.guard()
        super()._identity()

    def stage(self, key, expected, label, *, edits=None, control_profile_sha256=CONTROL_SHA):
        self._admitted()
        require(control_profile_sha256 == CONTROL_SHA, "CONTROL_PROFILE")
        require(label in LABELS, "CANDIDATE_ALLOWLIST")
        require(expected["artifact"]["sha256"] == PARENT_SHA and expected["byte_length"] == len(PARENT_BYTES), "ZERO159_PARENT")
        authorized = self.evidence.edits(label)
        require(edits is None or wire(edits) == wire(authorized), "EXACT_159_EDITS")
        return super().stage(key, expected, authorized, candidate_sha256=self.evidence.body["candidates"][label]["parameters"]["sha256"])

    def request(self, head, label):
        require(label in LABELS, "CANDIDATE_ALLOWLIST")
        return dict(schema="confirmed-owner-decision.v3", expected=head, owner=self.expected_identity, candidate_label=label,
                    evidence_sha256=self.evidence.identity, control_profile_sha256=CONTROL_SHA,
                    candidate_sha256=self.evidence.body["candidates"][label]["parameters"]["sha256"], parent_sha256=PARENT_SHA, production_adoption=False)

    def affine(self, parameters, label):
        self._admitted()
        require(label in LABELS and pin(parameters) == self.evidence.body["candidates"][label]["parameters"], "AFFINE_PARAMETER_BINDING")
        rows = []
        for row in self.evidence.body["rows"]:
            try:
                raw = codec.pack(parameters, bytes.fromhex(row["features"]), bytes.fromhex(row["parents"]), row["tick"], row["mask"])
            except codec.TransportRefused as error:
                self.backend.record(event="transport_refusal", label=label, index=row["index"], code=error.code, scalar_index=error.index)
                raise
            output, invocation = self.backend.call("affine", codec.TARGET, raw, codec.OUTPUT_SIZE)
            selected, ties, numerators = codec.decode(output)
            observed = dict(label=label, index=row["index"], action=selected, ties=ties, saved_F64_action=row["actions"][label], F64_action_match=selected == row["actions"][label], input=pin(raw), output=pin(output))
            self.backend.record(event="affine_row", **observed)
            rows.append(observed)
        return rows

    def evaluate(self, raw):
        self._admitted()
        request = json.loads(raw)
        head, label = self.owner.inspect(), request.get("candidate_label")
        require(wire(request) == wire(self.request(head, label)), "DECISION_BINDING")
        require(head["state"] == "quality_pending" and head["reservation"] is None, "QUALITY_PENDING")
        affine_rows = self.affine(self.owner.read(head["artifact"]), label)
        results = []
        for cohort, laws in self.evidence.body["metrics"].items():
            for law, labels in laws.items():
                candidate = labels[label]
                for baseline in ("e6", "zero159"):
                    checks = []
                    for metric in ("mean", "pooled_CVaR95", "calls", "J"):
                        parent = labels[baseline]
                        if metric == "mean":
                            first, second, required = candidate[metric][0], parent[metric][1], 0
                        elif metric == "J":
                            first, second, required = parent[metric][1], candidate[metric][0], 1
                        else:
                            first, second, required = parent[metric][0], candidate[metric][1], 0
                        parents = struct.pack("<6d", first, second, first, first, first, first)
                        try:
                            encoded = codec.pack(PARENT_BYTES, bytes(424), parents, 0, 51)
                        except codec.TransportRefused as error:
                            self.backend.record(event="transport_refusal", stage="quality", label=label, cohort=cohort, law=law, baseline=baseline, metric=metric, code=error.code, scalar_index=error.index)
                            raise
                        output, invocation = self.backend.call("quality", codec.TARGET, encoded, codec.OUTPUT_SIZE)
                        checks.append(dict(metric=metric, selected=output[0], ties=output[1], required=required, passed=output[0] == required, input=pin(encoded), output=pin(output)))
                    results.append(dict(cohort=cohort, law=law, baseline=baseline, accepted=all(check["passed"] for check in checks), checks=checks))
        result = dict(candidate_label=label, candidate_sha256=request["candidate_sha256"], parent_sha256=PARENT_SHA, evaluation_complete=True,
                      accepted=all(row["accepted"] for row in results) and all(row["F64_action_match"] for row in affine_rows), rows=results, affine=affine_rows,
                      request=pin(raw), owner=self.expected_identity, evidence_sha256=self.evidence.identity, actual_edit_cost=None,
                      score_after_actual_edit_cost=None, finite_saved_evidence_only=True, production_adoption=False)
        self.backend.record(event="quality_result", artifact=self.backend.put(wire(result)))
        return result
