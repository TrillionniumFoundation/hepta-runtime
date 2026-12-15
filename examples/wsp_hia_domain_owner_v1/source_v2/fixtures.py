# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Finite public owner/control cases; no checkpoints or original science inputs."""
from dataclasses import dataclass
import struct
import domain_contract as c
from wire import digest,event,expected_state,get,put

@dataclass(frozen=True)
class Case:
    name: str
    state: bytes
    event: bytes
    expected_return: int
    expected_output: bytes | None
    mode: str = "distinct"

def changed(raw,at,value):
    out=bytearray(raw)
    put(out,at,value)
    return bytes(out)

def controller(bindings,phase,seq,mask=0):
    out=bytearray(800)
    out[:64]=struct.pack("<8Q",c.C_STATE_MAGIC,1,phase,seq,mask,0,1,0)
    out[64:608]=bindings[:544]
    if phase==1:
        out[352:544]=bytes(192)
    out[608:640]=digest("controller-"+str(phase))
    for i in range(3):
        if mask&(1<<i):
            out[640+32*i:672+32*i]=digest("gate-"+str(i))
    if phase>=4:
        out[768:800]=digest("edit-receipt")
    if phase==10:
        out[736:768]=digest("rollback-receipt")
    return bytes(out)

def header(phase,seq,active,high,epoch,rev,candidate,parent,verdict):
    return (c.STATE_MAGIC,1,phase,seq,active,high,epoch,rev,candidate,parent,verdict,c.SCOPE)

def cases():
    bindings=b"".join(digest("binding-"+str(i)) for i in range(24))
    empty=bytes(1024)
    risk=[(1,2)]*4+[(0,0)]*4+[(-2,0)]*4
    result=[]
    def good(name,state,op,control,h,r=None):
        e=event(state,op,bindings,control,r,name)
        expected=expected_state(state,e,h)
        result.append(Case(name,state,e,1024,expected))
        return expected,e
    s1,e1=good("inspect",empty,c.INSPECT,controller(bindings,1,1),header(1,1,1,1,0,0,0,1,0))
    s2,e2=good("plan_reserves_generation",s1,c.PLAN,controller(bindings,2,2),header(2,2,1,2,0,0,2,1,0))
    s3,e3=good("edit_has_no_activation",s2,c.EDIT,controller(bindings,4,4),header(3,3,1,2,0,0,2,1,0))
    s4,e4=good("verify_all_risk_domains",s3,c.VERIFY,controller(bindings,6,8,7),header(4,4,1,2,0,0,2,1,1),risk)
    s5,e5=good("accept_fresh_generation",s4,c.ACCEPT,controller(bindings,7,9,7),header(5,5,2,2,1,0,2,1,1))
    s6,e6=good("inverse_allocates_fresh_parent_generation",s5,c.ROLLBACK,controller(bindings,10,11,7),header(7,6,3,3,2,1,2,1,1))
    sr,er=good("revoke_accepted_handle",s5,c.REVOKE,bytes(800),header(8,6,2,2,2,1,2,1,1))
    good("cleanup_after_revocation",sr,c.ROLLBACK,controller(bindings,10,11,7),header(7,7,3,3,3,2,2,1,1))
    def riskcase(name,values,verdict):
        good(name,s3,c.VERIFY,controller(bindings,6,8,7),
             header(4 if verdict==1 else 6,4,1,2,0,0,2,1,verdict),values)
    riskcase("strict_primary_zero_is_fail",[(0,0)]*4+risk[4:],2)
    riskcase("one_negative_primary_group_is_fail",[(-2,-1)]+risk[1:],2)
    riskcase("strict_primary_straddle_is_unresolved",[(0,1)]*4+risk[4:],3)
    riskcase("negative_CVaR_is_fail",risk[:4]+[(-2,-1)]+risk[5:],2)
    riskcase("CVaR_straddle_is_unresolved",risk[:4]+[(-1,1)]+risk[5:],3)
    riskcase("positive_ES0_is_fail",risk[:8]+[(1,2)]+risk[9:],2)
    riskcase("ES0_straddle_is_unresolved",risk[:8]+[(-1,1)]+risk[9:],3)
    r0,_=good("revoke_before_plan",s1,c.REVOKE,bytes(800),header(8,2,1,1,1,1,0,1,0))
    failed_c=changed(changed(controller(bindings,8,8,3),40,2),56,4)
    good("original_objective_failure_cannot_be_laundered",s3,c.VERIFY,failed_c,
         header(6,4,1,2,0,0,2,1,2),risk)
    def bad(name,state,packet,code,mode="distinct"):
        result.append(Case(name,state,packet,code,None,mode))
    for name,at in (("generation",40),("epoch",48),("revocation",56),("candidate_generation",88),
                    ("high_water",96),("parent_generation",104),("sequence",32)):
        bad("stale_"+name,s3,changed(e4,at,get(e4,at)+1),c.STALE_HANDLE)
    bad("foreign_feature_pipeline",s3,changed(e4,c.BINDING_START+17*32,42),c.INVALID_BINDING)
    bad("foreign_candidate_identity",s3,changed(e4,c.BINDING_START+9*32,42),c.INVALID_BINDING)
    bad("different_NDU_goal",s3,changed(e4,c.BINDING_START+20*32,42),c.INVALID_BINDING)
    bad("controller_candidate_changed",s3,changed(e4,c.CONTROLLER_AT+352,42),c.INVALID_CONTROLLER)
    bad("controller_gate_incomplete",s3,changed(e4,c.CONTROLLER_AT+32,3),c.INVALID_CONTROLLER)
    bad("missing_controller_forward_receipt",s3,
        e4[:c.CONTROLLER_AT+672]+bytes(32)+e4[c.CONTROLLER_AT+704:],c.INVALID_CONTROLLER)
    bad("accept_without_verify",s3,event(s3,c.ACCEPT,bindings,controller(bindings,7,9,7),receipt_label="bad-accept"),c.INVALID_TRANSITION)
    bad("accept_after_revoke",sr,event(sr,c.ACCEPT,bindings,controller(bindings,7,9,7),receipt_label="bad-revoke"),c.INVALID_TRANSITION)
    bad("changed_previous_receipt",s3,changed(e4,c.EVENT_PREVIOUS,42),c.INVALID_RECEIPT)
    bad("duplicate_receipt",s3,e4[:c.EVENT_RECEIPT]+e4[c.EVENT_PREVIOUS:c.EVENT_PREVIOUS+32]+e4[c.EVENT_RECEIPT+32:],c.INVALID_RECEIPT)
    bad("different_risk_cohort",s3,changed(e4,c.RISK_AT+32,15),c.INVALID_RISK)
    bad("nonzero_reserved_event",s3,changed(e4,2032,1),c.INVALID_EVENT)
    bad("reversed_interval",s3,changed(e4,c.RISK_VALUES+8,0),c.INVALID_RISK)
    bad("interval_magnitude",s3,changed(e4,c.RISK_VALUES+8,(1<<55)+1),c.INVALID_RISK)
    bad("revoke_cannot_carry_hidden_native_receipt",s5,changed(er,c.CONTROLLER_AT,1),c.INVALID_EVENT)
    sh=changed(s1,40,c.MAX_U64)
    bad("generation_overflow",sh,event(sh,c.PLAN,bindings,controller(bindings,2,2),receipt_label="overflow-gen"),c.COUNTER_EXHAUSTED)
    se=changed(s4,48,c.MAX_U64)
    bad("epoch_overflow",se,event(se,c.ACCEPT,bindings,controller(bindings,7,9,7),receipt_label="overflow-epoch"),c.COUNTER_EXHAUSTED)
    sv=changed(s5,56,c.MAX_U64)
    bad("revocation_overflow",sv,event(sv,c.ROLLBACK,bindings,controller(bindings,10,11,7),receipt_label="overflow-rev"),c.COUNTER_EXHAUSTED)
    sq=changed(s3,24,c.MAX_U64)
    bad("sequence_overflow",sq,event(sq,c.VERIFY,bindings,controller(bindings,6,8,7),risk,"overflow-seq"),c.COUNTER_EXHAUSTED)
    bad("rollback_without_reserved_candidate",r0,event(r0,c.ROLLBACK,bindings,controller(bindings,10,10,7),receipt_label="never-edit-rollback"),c.INVALID_TRANSITION)
    bad("bad_state_extent",s3[:-8],e4,c.INVALID_EXTENT)
    bad("bad_event_extent",s3,e4[:-8],c.INVALID_EXTENT)
    bad("output_aliases_state_full_u64",s3,e4,4<<32,"alias_state")
    bad("output_aliases_event_full_u64",s3,e4,4<<32,"alias_event")
    wrong_parent=changed(sr,32,1)
    bad("revoked_parent_generation_with_candidate_artifact",wrong_parent,
        event(wrong_parent,c.ROLLBACK,bindings,controller(bindings,10,11,7),
              receipt_label="bad-revoked-parent-artifact"),c.INVALID_STATE)
    wrong_candidate=sr[:c.ACTIVE_ARTIFACT]+sr[c.BINDING_START+6*32:c.BINDING_START+7*32]
    bad("revoked_candidate_generation_with_parent_artifact",wrong_candidate,
        event(wrong_candidate,c.ROLLBACK,bindings,controller(bindings,10,11,7),
              receipt_label="bad-revoked-candidate-artifact"),c.INVALID_STATE)
    accepted_bad_parent=changed(s5,72,2)
    bad("accepted_candidate_equals_parent_generation",accepted_bad_parent,
        event(accepted_bad_parent,c.REVOKE,bindings,bytes(800),
              receipt_label="bad-accepted-parent"),c.INVALID_STATE)
    restored_bad_parent=changed(s6,72,3)
    bad("restored_candidate_below_parent_generation",restored_bad_parent,
        event(restored_bad_parent,c.REVOKE,bindings,bytes(800),
              receipt_label="bad-restored-parent"),c.INVALID_STATE)
    return result
