#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Add a pre-admission HIA caller event around the complete qualified owners."""
import hashlib,json,types
from pathlib import Path
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
PRIOR=dict(bytes=8209,sha256="1a5ef05031fe42e684a2bcb45a20b9a463be5b07370041ed492ece917b029f31")
def changed(raw,pairs):
    text=raw.decode();changes=[]
    for before,after in pairs:
        assert before!=after and text.count(before)==1 and after not in text,before
        text=text.replace(before,after,1);changes.append(dict(before=before,after=after,count=1))
    inverse=text
    for row in reversed(changes):
        assert inverse.count(row["after"])==1
        inverse=inverse.replace(row["after"],row["before"],1)
    assert inverse.encode()==raw
    return text.encode(),dict(original=pin(raw),derived=pin(text.encode()),changes=changes,complete_prior_inverse_exact=True)
def derive(runtime,folder):
    folder=Path(folder);raw=(folder/"derive_custody.py").read_bytes();assert pin(raw)==PRIOR
    m=types.ModuleType("prequeue_complete_prior_custody");m.__file__=str(folder/"derive_custody.py")
    exec(compile(raw,m.__file__,"exec",dont_inherit=True),m.__dict__)
    values,prior=m.derive(runtime,folder)
    worker,worker_relation=changed(values["effect-worker.S"],[
        ("    inc rax\n    mov r15,rax\n    mov [rbp+RW_REQUESTED],rax\n",
         "    inc rax\n    mov r15,rax\n"
         "    mov rdx,[rbp+200]\n    test rdx,rdx\n    jz .Lrw_prequeue_publish\n"
         "    cmp qword ptr [rdx+224],1\n    jne .Lrw_prequeue_publish\n"
         "    mov rdi,rdx\n    mov esi,1179648\n    mov rdx,rbp\n    mov rcx,r12\n    mov r8,r15\n"
         "    call ssh_master_root_prequeue_admit\n    test rax,rax\n    jnz rw_unlock_return\n"
         ".Lrw_prequeue_publish:\n    mov rax,r15\n    mov [rbp+RW_REQUESTED],rax\n")])
    parent,parent_relation=changed(values["effect-parent.S"],[
        (".equ PA_INPUT,256\n",".equ PA_PREQUEUE_ENABLED,224\n.equ PA_QUEUE_GATE,232\n.equ PA_QUEUE_LAST,240\n.equ PA_INPUT,256\n"),
        ("    cmp qword ptr [rbp+PA_OUTPUT+88],2\n    jne pa_busy_locked\n"
         "    cmp qword ptr [rbp+PA_OUTPUT+72],1\n    jne pa_busy_locked\n"
         "    cmp qword ptr [rbp+PA_OUTPUT+80],1\n    jne pa_busy_locked\n",
         "    cmp qword ptr [rbp+PA_OUTPUT+88],2\n    jne pa_busy_locked\n"
         "    cmp qword ptr [rbp+PA_OUTPUT+64],0\n    je .Lpq_transfer_unspawned\n"
         "    cmp qword ptr [rbp+PA_OUTPUT+56],0\n    je pa_busy_locked\n"
         "    cmp qword ptr [rbp+PA_OUTPUT+72],1\n    jne pa_busy_locked\n"
         "    cmp qword ptr [rbp+PA_OUTPUT+80],1\n    jne pa_busy_locked\n"
         "    jmp .Lpq_transfer_closed_child\n.Lpq_transfer_unspawned:\n"
         "    cmp qword ptr [rbp+PA_OUTPUT+56],0\n    jne pa_busy_locked\n"
         "    cmp qword ptr [rbp+PA_OUTPUT+72],0\n    jne pa_busy_locked\n"
         "    cmp qword ptr [rbp+PA_OUTPUT+80],0\n    jne pa_busy_locked\n"
         ".Lpq_transfer_closed_child:\n"),
        ("    # Sticky flag publication is independent of parent/worker execution.\n    lock or [rbp+PA_FLAGS],r12\n",
         "    # Both atomic words remain sticky and publication never waits for HIA.\n"
         "    cmp qword ptr [rbp+PA_PREQUEUE_ENABLED],1\n    jne .Lpa_original_flag_publish\n"
         "    lock or [rbp+PA_QUEUE_GATE],r12\n.Lpa_original_flag_publish:\n    lock or [rbp+PA_FLAGS],r12\n"),
        ("    call ssh_root_worker_queue\n    test rax,rax\n    jle pa_fault\n",
         "    call ssh_root_worker_queue\n    cmp rax,-125\n    je .Lpa_prequeue_refused\n"
         "    test rax,rax\n    jle pa_fault\n"),
        (".Lpa_root_pending:\n    mov eax,1\n    jmp pa_unlock\n",
         ".Lpa_root_pending:\n    mov eax,1\n    jmp pa_unlock\n"
         ".Lpa_prequeue_refused:\n    mov rax,[rbp+PA_STATUS]\n    jmp pa_unlock\n")])
    effects,effects_relation=changed(values["master-effects.S"],[
        (".Lme_queue:\n    mov rdi,[rbp+ME_WORKER]\n    mov esi,16384\n    mov edx,3\n"
         "    xor ecx,ecx\n    xor r8d,r8d\n    call ssh_root_worker_queue\n",
         ".Lme_queue:\n    mov rdi,[rbp+ME_PARENT]\n    mov esi,1179648\n"
         "    mov rdx,[rbp+ME_WORKER]\n    lea rcx,[rbp+ME_MO_OUTPUT]\n"
         "    call ssh_master_root_bound_queue\n    cmp rax,-125\n    je .Lme_pending\n")])
    custody,custody_relation=changed(values["root-custody.S"],[
        (".equ RC_OUTPUT,288640\n",".equ RC_OUTPUT,290688\n"),
        (".equ RC_RECORD,288896\n",".equ RC_RECORD,290944\n"),
        (".equ RC_INPUT_BYTES,140672\n",".equ RC_INPUT_BYTES,142720\n"),
        (".equ RC_RECORD_BYTES,576896\n",".equ RC_RECORD_BYTES,580992\n"),
        ("    cmp [rbx+200],r13\n    jne rc_bad\n    test r15,r15\n",
         "    cmp [rbx+200],r13\n    jne rc_bad\n"
         "    mov rdi,[rbx+216]\n    mov esi,1048576\n    call rc_disjoint\n"
         "    test rax,rax\n    jnz rc_return\n"
         "    cmp qword ptr [rbx+224],1048576\n    jne rc_bad\n"
         "    mov rdx,[rbx+216]\n    mov rax,0x3130303046454d48\n    cmp [rdx],rax\n    jne rc_bad\n"
         "    cmp [rdx+8],rdx\n    jne rc_bad\n    cmp [rdx+16],rbx\n    jne rc_bad\n"
         "    cmp [rdx+24],r13\n    jne rc_bad\n    test r15,r15\n"),
        ("    lea rsi,[r13+RC_PARENT_OUTPUT]\n    mov ecx,RC_PARENT_OUTPUT_BYTES/8\n    rep movsq\n    call rc_invoke\n",
         "    lea rsi,[r13+RC_PARENT_OUTPUT]\n    mov ecx,RC_PARENT_OUTPUT_BYTES/8\n    rep movsq\n"
         "    lea rsi,[r13+232320]\n    mov ecx,512/8\n    rep movsq\n"
         "    lea rsi,[r13+412544]\n    mov ecx,256/8\n    rep movsq\n"
         "    mov rsi,r13\n    mov ecx,256/8\n    rep movsq\n"
         "    mov rsi,rbx\n    mov ecx,256/8\n    rep movsq\n"
         "    mov rdx,[rbx+216]\n    mov rsi,rdx\n    mov ecx,512/8\n    rep movsq\n"
         "    lea rsi,[rdx+250128]\n    mov ecx,96/8\n    rep movsq\n"
         "    lea rsi,[rdx+389744]\n    mov ecx,64/8\n    rep movsq\n"
         "    xor eax,eax\n    mov ecx,96/8\n    rep stosq\n    call rc_invoke\n")])
    extra=(folder/"prequeue_parent.S").read_bytes()
    values["effect-worker.S"]=worker
    values["effect-parent.S"]=parent+b"\n"+extra
    values["master-effects.S"]=effects
    values["root-custody.S"]=custody
    proof=dict(schema="hepta.runtime.master-prequeue-native-source-relation.v1",
        prior_complete_custody=prior,worker=worker_relation,parent=parent_relation,effects=effects_relation,custody=custody_relation,
        parent_append=pin(extra),complete_prior_source_inverse_exact=True,
        original_ticket_limits_wake_pending_delivery_mask_and_clear_tid_guards_retained=True,
        original_root_policy_work_result_and_custody_guards_unchanged=True,
        independent_flags_publication_preserved=True,original_worker_acceptance_counter_not_reset=True,
        products={n:pin(v) for n,v in values.items()},actual_native_qualified=False,
        prequeue_cancellation_qualified=False,public_hub_integrated=False,production_activated=False)
    return values,proof
if __name__=="__main__":
    import argparse,os
    os.umask(0o022);p=argparse.ArgumentParser()
    for n in ("runtime","source","output"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    values,proof=derive(a.runtime,a.source)
    for name,raw in values.items():(a.output/name).write_bytes(raw)
    (a.output/"PREQUEUE_SOURCE_RELATION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    print(json.dumps(dict(status="PREQUEUE_SOURCE_RELATION_PASS",products=len(values),native_execution=False)))
