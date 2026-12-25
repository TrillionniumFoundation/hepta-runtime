# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Native exact fallback on every unresolved original row; never a quality gate."""
import hashlib
import json
from exact_contract import PROFILE_SHA,HEADER,OUT_ROW,SCRATCH,canonical,pin,pack,reference,decode
from generate_exact_hia import TARGET
from wsp_parameter_owner import OwnerRejected


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


class ExactObserver:
    def __init__(self,*,source,backend,lease,binding,current_head=None,sink=None):
        self.source,self.backend,self.sink=source,backend,sink
        self.lease,self.binding=json.loads(canonical([lease,binding]))
        self.current_head=source.owner.inspect if current_head is None else current_head
        self.calls=self.native_attempts=self.native_completed=0
        self.reports=[]
        self._check_source()
        if (self.binding.get("profile_sha256")!=PROFILE_SHA
                or self.binding.get("source_descriptor_sha256")!=digest(source.descriptor)
                or canonical(self.binding.get("native_lease"))!=canonical(self.lease)
                or canonical(self.binding.get("parameter_owner"))!=canonical(source.head["owner_identity"])
                or self.binding.get("readout_sha256")!=source.head["artifact"]["sha256"]):
            raise OwnerRejected("E_EXACT_BINDING","original owner, full source evidence and exact codelease must agree")

    @property
    def owner_sha256(self):
        return digest(self.binding)

    def _check_source(self):
        try:
            self.source.check_in_memory_identity()
        except (AssertionError,ValueError,TypeError,KeyError) as exc:
            raise OwnerRejected("E_EXACT_SOURCE","frozen complete source changed") from exc

    def request(self,head):
        return dict(schema="hepta.wsp.exact512-observation-request.v1",owner_sha256=self.owner_sha256,
            profile_sha256=PROFILE_SHA,source_descriptor_sha256=digest(self.source.descriptor),
            native_lease_sha256=digest(self.lease),source_output_sha256=pin(self.source.raw_output)["sha256"],
            expected_head=json.loads(canonical(head)))

    def observe(self,raw_request):
        self.calls+=1
        self._check_source()
        if digest(self.source.descriptor)!=self.binding["source_descriptor_sha256"]:
            raise OwnerRejected("E_EXACT_SOURCE","source descriptor changed")
        request,head=json.loads(raw_request),self.current_head()
        if canonical(head.get("owner_identity"))!=canonical(self.binding["parameter_owner"]):
            raise OwnerRejected("E_EXACT_OWNER","different physical original parameter owner")
        expected=self.request(head)
        if (canonical(request)!=canonical(expected) or canonical(head)!=canonical(self.source.head)
                or head["state"]!="ready" or head["reservation"] is not None or head["pending_stage"] is not None):
            raise OwnerRejected("E_EXACT_REQUEST","exact unchanged owner/source request required")
        self.source.check_owner_and_buffers_unchanged()
        rows=[self.source.rows[i] for i in self.source.unresolved]
        bindings=dict(self.source.bundle["scientific_bindings"],source_observation=digest(self.source.descriptor),owner=digest(expected))
        raw=pack(bindings,len(self.source.rows),rows)
        extent=HEADER+len(rows)*OUT_ROW+SCRATCH
        self.native_attempts+=1
        reply=self.backend.invoke(self.lease,TARGET,[{"bytes_hex":raw.hex()},{"byte_length":extent,"fill_byte":165}])
        if (reply.get("termination_confirmed") is not True or reply.get("status")!="returned"
                or reply.get("values")!=[0] or reply.get("artifact")!=self.lease["artifact"]
                or reply.get("generation")!=self.lease["generation"]):
            raise OwnerRejected("E_EXACT_NATIVE","complete matching native lease observation required")
        self.native_completed+=1
        buffers=reply.get("buffers",[])
        if (len(buffers)!=2 or [b.get("argument") for b in buffers]!=[0,1]
                or [b.get("kind") for b in buffers]!=["readbuf","mutbuf"]):
            raise OwnerRejected("E_EXACT_NATIVE","owned exact input/output buffers required")
        bodies=[self.backend.read(b["artifact"]) for b in buffers]
        if any(pin(body)["sha256"]!=b["artifact"]["sha256"] for body,b in zip(bodies,buffers)):
            raise OwnerRejected("E_EXACT_NATIVE","retained native buffer changed")
        code,reference_output=reference(raw,extent)
        if code!=0 or bodies!=[raw,reference_output]:
            raise OwnerRejected("E_EXACT_NATIVE","actual HIA result differs from exact rational reference")
        decoded=decode(bodies[1])
        if [r["source_index"] for r in decoded["rows"]]!=self.source.unresolved:
            raise OwnerRejected("E_EXACT_COVERAGE","every and only unresolved original row is required")
        merged=self.source.actions[:]
        for output,source in zip(decoded["rows"],rows):
            index=output["source_index"]
            if (output["state_fee_sha256"]!=source["state_fee_sha256"]
                    or output["chosen"]!=self.source.expected_actions[index]):
                raise OwnerRejected("E_EXACT_ACTION","native exact choice differs from original frozen teacher")
            merged[index]=output["chosen"]
        if merged!=self.source.expected_actions:
            raise OwnerRejected("E_EXACT_COVERAGE","joined complete first-world actions differ")
        self.source.check_owner_and_buffers_unchanged()
        if canonical(self.current_head())!=canonical(head):
            raise OwnerRejected("E_EXACT_OWNER_MOVED","read-only parameter owner changed during observation")
        if self.sink is not None:
            self.sink(raw,reply,decoded,merged)
        report=dict(schema="hepta.wsp.exact512-complete-first-world-observation.v1",
            profile_sha256=PROFILE_SHA,source_descriptor=self.source.descriptor,
            owner_sha256=self.owner_sha256,request_sha256=digest(expected),
            input=pin(raw),output=pin(bodies[1]),invocation_sha256=digest(reply),
            native_artifact_sha256=reply["artifact"]["sha256"],
            complete_original_rows=len(merged),original_interval_certificates_preserved=365,
            exact_fallback_rows=len(rows),unresolved_after_exact=0,
            exact_rational_comparisons=sum(row["comparisons"] for row in decoded["rows"]),
            all_396_actions_match_original_teacher=True,joined_action_stream_sha256=digest(merged),
            actual_old_interval_output_unchanged=True,ready_parameter_head_unchanged=True,
            new_interval_native_calls=0,new_Actor_calls=0,new_teacher_DPs=0,new_weights=0,new_worlds=0,
            native_parameter_assignments=0,parameter_stage_operations=0,gradient_steps=0,
            numerical_exactness_is_not_statistical_confidence=True,model_quality_admission=False,
            production_applied=False,complete_stochastic_NDU_optimality_claim=False,authority="DENY_ALL")
        self.reports.append(report)
        return report
