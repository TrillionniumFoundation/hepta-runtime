# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source-bound, read-only WSP observation through a retained native codelease."""
from fractions import Fraction as F
import hashlib
import json

from risk_contract import (Q, HEADER, OUT_ROW, MAX_ROWS, MODES, PROFILE_SHA, OUTPUT_FIELDS,
    UNKNOWN_ACTION, canonical, pin, outward, exact_point, pack, reference, decode_output)
from generate_risk_hia import TARGET
from wsp_parameter_owner import OwnerRejected, wire


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


class Risk53Observer:
    """Observe every frozen row. This is not a model-acceptance callback."""

    def __init__(self, *, backend, lease, binding, bundle, current_head, sink=None):
        self.backend, self.current_head, self.sink = backend, current_head, sink
        self.lease, self.binding, self.bundle = json.loads(canonical([lease, binding, bundle]))
        self.calls, self.native_attempts, self.native_completed, self.reports = 0, 0, 0, []
        if (self.binding.get("profile_sha256") != PROFILE_SHA
                or self.binding.get("bundle_sha256") != digest(self.bundle)
                or wire(self.binding.get("native_lease")) != wire(self.lease)
                or self.binding.get("readout_sha256") != self.bundle["sources"]["readout"]["sha256"]
                or self.binding.get("model_source_sha256") != self.bundle["sources"]["parent"]["sha256"]):
            raise OwnerRejected("E_RISK53_BINDING", "owner, source evidence and native codelease must be frozen together")
        if (self.bundle.get("schema") != "hepta.risk53.frozen-first-world-evidence.v1"
                or self.bundle.get("profile_sha256") != PROFILE_SHA
                or self.bundle.get("scope") != "old177-development_000-complete-fee-augmented-support-engineering"
                or self.bundle.get("complete_first_world") is not True
                or self.bundle.get("production_applied") is not False
                or self.bundle.get("quality_improvement_claim") is not False
                or self.bundle.get("new_Actor_calls") != 0 or self.bundle.get("new_teacher_DPs") != 0
                or len(self.bundle["rows"]) != self.bundle["augmented_audit"]["augmented_states"]):
            raise OwnerRejected("E_RISK53_SCOPE", "complete preselected development evidence required")
        identity = self.binding.get("parameter_owner")
        if (type(identity) is not dict or set(identity) != {"schema", "id", "namespace"}
                or identity["schema"] != "hepta.wsp.parameter-owner-identity.v1"
                or type(identity["id"]) is not str or len(identity["id"]) != 32
                or any(c not in "0123456789abcdef" for c in identity["id"])):
            raise OwnerRejected("E_RISK53_OWNER", "persistent physical parameter owner required")
        for mode in MODES:
            self._rows(mode)

    @property
    def owner_sha256(self):
        return digest(self.binding)

    def request(self, head, mode):
        if mode not in MODES:
            raise OwnerRejected("E_RISK53_MODE", "absolute-EV and normalized-student modes must be explicit")
        return dict(schema="hepta.wsp.risk53-observation-request.v1", owner_sha256=self.owner_sha256,
                    bundle_sha256=digest(self.bundle), profile_sha256=PROFILE_SHA,
                    expected_head=json.loads(wire(head)), mode=mode)

    def _rows(self, mode):
        field = "expected_next" if mode == "expected_next_absolute" else "parent_q0"
        rows, seen = [], set()
        for n, source in enumerate(self.bundle["rows"]):
            if source["source_index"] != n or source["state_fee_sha256"] in seen:
                raise OwnerRejected("E_RISK53_ROWS", "ordered complete unique source rows required")
            seen.add(source["state_fee_sha256"])
            rows.append(dict(tick=source["tick"], mask=source["mask"], fee=outward(F(source["fee"])),
                posterior=outward(F(source["posterior"])), continuation=[outward(F(v)) for v in source[field]],
                state_fee_sha256=source["state_fee_sha256"]))
        return rows

    def observe(self, raw_request):
        self.calls += 1
        if digest(self.bundle) != self.binding["bundle_sha256"]:
            raise OwnerRejected("E_RISK53_BINDING", "frozen scientific evidence changed")
        request, head = json.loads(raw_request), self.current_head()
        if wire(head.get("owner_identity")) != wire(self.binding["parameter_owner"]):
            raise OwnerRejected("E_RISK53_OWNER", "current database is not the bound parameter owner")
        mode = request.get("mode") if type(request) is dict else None
        expected = self.request(head, mode)
        if (wire(request) != wire(expected) or head.get("state") != "ready"
                or head.get("reservation") is not None or head.get("pending_stage") is not None
                or head["artifact"]["sha256"] != self.binding["readout_sha256"]):
            raise OwnerRejected("E_RISK53_REQUEST", "exact unchanged ready-owner request required")
        current = self.backend.read(head["artifact"])
        if len(current) != 1568 or hashlib.sha256(current).hexdigest() != self.binding["readout_sha256"]:
            raise OwnerRejected("E_RISK53_MODEL", "actual retained head differs from frozen scientific source")
        rows, observations = self._rows(mode), []
        bindings = {**self.bundle["scientific_bindings"], "owner":digest(expected)}
        certified = unresolved = precision_checks = 0
        widths = {key: 0 for key in OUTPUT_FIELDS}
        for start in range(0, len(rows), MAX_ROWS):
            batch = rows[start:start+MAX_ROWS]
            raw = pack(mode, outward(F(self.bundle["eta"])), bindings, batch)
            extent = HEADER+len(batch)*OUT_ROW
            self.native_attempts += 1
            reply = self.backend.invoke(self.lease, TARGET,
                [{"bytes_hex":raw.hex()}, {"byte_length":extent, "fill_byte":165}])
            if (reply.get("termination_confirmed") is not True or reply.get("status") != "returned"
                    or reply.get("values") != [0] or reply.get("artifact") != self.lease["artifact"]
                    or reply.get("generation") != self.lease["generation"]):
                raise OwnerRejected("E_RISK53_NATIVE", "complete matching native lease observation required")
            self.native_completed += 1
            buffers = reply.get("buffers", [])
            if (len(buffers) != 2 or [v.get("argument") for v in buffers] != [0, 1]
                    or [v.get("kind") for v in buffers] != ["readbuf", "mutbuf"]):
                raise OwnerRejected("E_RISK53_NATIVE", "owned native input and output buffers required")
            bodies = [self.backend.read(v["artifact"]) for v in buffers]
            if any(hashlib.sha256(body).hexdigest() != meta["artifact"]["sha256"] for body, meta in zip(bodies, buffers)):
                raise OwnerRejected("E_RISK53_NATIVE", "retained native buffers changed")
            code, expected_output = reference(raw, extent)
            if code != 0 or bodies != [raw, expected_output]:
                raise OwnerRejected("E_RISK53_NATIVE", "native output differs from exact interval reference")
            decoded = decode_output(bodies[1])
            for j, output in enumerate(decoded["rows"]):
                source = self.bundle["rows"][start+j]
                values = output["values"]
                field = "expected_next" if mode == "expected_next_absolute" else "parent_q0"
                exact_values = exact_point(F(source["fee"]), F(self.bundle["eta"]), F(source["posterior"]),
                                           [F(v) for v in source[field]], source["tick"], MODES[mode])
                for name in OUTPUT_FIELDS:
                    lo, hi = values[name]
                    if not F(lo, Q) <= exact_values[name] <= F(hi, Q):
                        raise OwnerRejected("E_RISK53_ENCLOSURE", "original exact source value escapes interval")
                    widths[name] = max(widths[name], hi-lo)
                    precision_checks += 1
                expected_action = source["teacher_action"]
                if mode == "student_normalized":
                    actual = [F(v) for v in source["parent_decoder_score_rationals"]]
                    pairs = [(0, 0), values["WAIT"], values["READ"], values["REPAIR"], values["PUT"], values["CALL"]]
                    if any(not F(lo, Q) <= score <= F(hi, Q) for (lo, hi), score in zip(pairs, actual)):
                        raise OwnerRejected("E_RISK53_F64", "actual original F64 decoder score escapes numerical enclosure")
                    precision_checks += 6
                    expected_action = source["parent_decoder_action"]
                chosen = output["certified_action"]
                if chosen == UNKNOWN_ACTION:
                    unresolved += 1
                else:
                    if chosen != expected_action:
                        raise OwnerRejected("E_RISK53_ACTION", "certified action differs from original source action")
                    certified += 1
            observation = dict(start=start, rows=len(batch), input=pin(raw), output=pin(bodies[1]),
                               invocation_sha256=digest(reply), generation=reply["generation"],
                               native_artifact_sha256=reply["artifact"]["sha256"])
            if self.sink is not None:
                self.sink(mode, start, raw, reply, decoded)
            observations.append(observation)
        if wire(self.current_head()) != wire(head):
            raise OwnerRejected("E_RISK53_OWNER_MOVED", "parameter owner changed during read-only observation")
        report = dict(schema="hepta.wsp.risk53-observation.v1", mode=mode,
            owner_sha256=self.owner_sha256, request_sha256=digest(expected), bundle_sha256=digest(self.bundle),
            scope=self.bundle["scope"], profile_sha256=PROFILE_SHA, rows=len(rows),
            complete_first_world=True, certified_actions=certified, unresolved_actions=unresolved,
            exact_source_or_F64_enclosure_checks=precision_checks, maximum_interval_widths=widths,
            observations=observations, ready_parameter_head_unchanged=True,
            model_quality_admission=False, production_applied=False, population_coverage_verified=False,
            new_Actor_calls=0, new_teacher_DPs=0, new_weights=0, gradient_steps=0,
            numerical_intervals_not_statistical_confidence=True, authority="DENY_ALL")
        self.reports.append(report)
        return report
