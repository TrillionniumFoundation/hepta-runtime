# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Separate test publication from an actual native probe with no quality authority."""
from copy import deepcopy
import struct
from manifest_contract import canonical,sha,require,Rejected
from dot_contract import (Q,TARGET,OUTPUT_BASE,pack,reference,decode_output)


def verdict(context,accepted,reason):
    return dict(schema="hepta.wsp.generation-quality-verdict.v1",context_sha256=sha(canonical(context)),
        accepted=accepted,reason=reason,scope=context["scope"])


class SyntheticGate:
    """Only for isolated fixtures, with a frozen complete-tensor expected digest."""
    def __init__(self,expected,*,accept=True,after_validation=None,verdict_mutator=None):
        self.expected=expected
        self.accept=accept
        self.after_validation=after_validation
        self.verdict_mutator=verdict_mutator
        self.calls=0

    def __call__(self,context,evidence,parent,candidate):
        self.calls+=1
        require(context["scope"]=="isolated-synthetic-qualification","E_GATE_SCOPE","synthetic gate cannot inspect actual model quality")
        require(type(evidence) is dict and set(evidence)=={"schema","expected_tensors_sha256"}
            and evidence["schema"]=="hepta.wsp.synthetic-generation-evidence.v1"
            and evidence["expected_tensors_sha256"]==self.expected==sha(b"".join(candidate)),
            "E_GATE_EVIDENCE","synthetic complete-tensor fixture identity differs")
        if self.after_validation is not None:self.after_validation()
        result=verdict(context,bool(self.accept),"synthetic-fixture-pass" if self.accept else "synthetic-fixture-reject")
        if self.verdict_mutator is not None:self.verdict_mutator(result)
        return result


class ActualNumericalProbeGate:
    """One real coefficient-dot probe. It always rejects model publication."""
    def __init__(self,backend,lease,contract,root,save_record):
        self.backend=backend;self.lease=deepcopy(lease);self.contract=deepcopy(contract)
        self.root=deepcopy(root);self.save_record=save_record
        self.calls=self.native_attempts=self.native_completed=self.reference_dots=0
        self.result=None

    def __call__(self,context,evidence,parent,candidate):
        self.calls+=1
        require(context["scope"]=="isolated-actual-transaction-probe","E_GATE_SCOPE","actual probe scope required")
        require(type(evidence) is dict and set(evidence)=={"schema","probe","quality_evidence_present"}
            and evidence["schema"]=="hepta.wsp.actual-generation-probe-request.v1"
            and evidence["probe"]=="root0-stop-vertex0-one-pair-plus-one-unit"
            and evidence["quality_evidence_present"] is False,
            "E_GATE_EVIDENCE","fixed numerical probe and absent quality evidence required")
        require(self.lease["artifact"]["sha256"]==context["native_artifact_sha256"],
            "E_GATE_NATIVE_IDENTITY","retained native code differs")
        layout=self.contract["layout"][0]
        require(layout["root"]==0 and layout["action"]==0 and layout["vectors"]==1
            and len(parent)==len(candidate)==len(self.contract["layout"]),
            "E_GATE_COVERAGE","complete model and declared STOP vector required")
        belief=[(Q,Q)]+[(0,0)]*32
        binding=dict(scientific_protocol=self.contract["scientific_protocol_sha256"],
            source_head=context["candidate_manifest_sha256"],model=self.contract["model_sha256"],
            dataset=self.contract["dataset_sha256"],control=self.contract["control_sha256"],
            owner_manifest=sha(canonical(context)),weights=sha(candidate[0]),belief=sha(canonical(belief)))
        coordinate=dict(vectors=1,root=0,node=layout["node"],action=0,first_vector=layout["first_vector"],
            belief_index=0,tick=self.root["tick"],mask=self.root["mask"])
        descriptor=pack(coordinate,binding,belief);extent=OUTPUT_BASE+16
        code,expected=reference(descriptor,candidate[0],extent);self.reference_dots+=1
        require(code==0,"E_GATE_ENDPOINT","candidate probe exceeds the native profile")
        parent_binding={**binding,"source_head":context["parent_manifest_sha256"],"weights":sha(parent[0])}
        parent_descriptor=pack(coordinate,parent_binding,belief)
        parent_code,parent_expected=reference(parent_descriptor,parent[0],extent);self.reference_dots+=1
        require(parent_code==0,"E_GATE_ENDPOINT","parent probe exceeds the native profile")
        before=decode_output(parent_expected)["maximum"]
        after=decode_output(expected)["maximum"]
        require(tuple(after)==tuple(value+1 for value in before),"E_GATE_EFFECT","one-unit parameter edit did not yield the exact expected value shift")
        self.save_record("NATIVE_INTENT.private.json",dict(context_sha256=sha(canonical(context)),
            descriptor_sha256=sha(descriptor),candidate_tensor_sha256=sha(candidate[0]),
            native_call_count_bounds=[0,1],original_model_calls=0))
        self.native_attempts+=1
        reply=self.backend.invoke(self.lease,TARGET,[dict(bytes_hex=descriptor.hex()),dict(bytes_hex=candidate[0].hex()),
            dict(byte_length=extent,fill_byte=165)])
        require(reply.get("termination_confirmed") is True,"E_GATE_NATIVE_UNKNOWN","native completion is unknown")
        self.native_completed+=1
        require(reply.get("status")=="returned" and canonical(reply.get("values"))==canonical([0])
            and canonical(reply.get("artifact"))==canonical(self.lease["artifact"])
            and canonical(reply.get("generation"))==canonical(self.lease["generation"]),
            "E_GATE_NATIVE","native invocation does not match its code lease")
        buffers=reply.get("buffers")
        require(type(buffers) is list and len(buffers)==3
            and canonical([row.get("argument") for row in buffers])==canonical([0,1,2])
            and [row.get("kind") for row in buffers]==["readbuf","readbuf","mutbuf"],
            "E_GATE_NATIVE","native buffer result is incomplete")
        bodies=[self.backend.read(row["artifact"]) for row in buffers]
        require(bodies==[descriptor,candidate[0],expected],"E_GATE_NUMERICAL","native edited-weight output differs from exact endpoint reference")
        self.result=dict(schema="hepta.wsp.actual-generation-numerical-probe.v1",completed=True,
            context_sha256=sha(canonical(context)),native_code_sha256=self.lease["artifact"]["sha256"],
            parent_tensor_sha256=sha(parent[0]),candidate_tensor_sha256=sha(candidate[0]),
            native_calls=1,native_vector_dots=1,endpoint_reference_dots=2,
            exact_output_shift_Q48_units=[1,1],all_other_tensors_unchanged=parent[1:]==candidate[1:],
            numerical_correct=True,end_to_end_quality_evidence=False,model_promotion_authorized=False,
            original_Actor_calls=0,new_teacher_DPs=0,new_worlds=0,gradient_calls=0)
        self.save_record("NATIVE_RESULT.private.json",dict(result=self.result,invocation=reply))
        return verdict(context,False,"end-to-end-quality-evidence-missing")
