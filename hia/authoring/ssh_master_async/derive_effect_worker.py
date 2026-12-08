#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extend the exact owned-worker queue with one bound internal master actor."""
import hashlib,json
from pathlib import Path
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
ORIGINAL=dict(bytes=15177,sha256="f74967f42a7ad42bdb2d3f289b776e16cf97ea58ff7a68d0e99340d5b01e3b16")
def derive(folder):
    folder=Path(folder);raw=(folder/"worker.S").read_bytes()
    assert pin(raw)==ORIGINAL
    text=raw.decode();changes=[]
    def edit(before,after):
        nonlocal text
        assert before!=after and text.count(before)==1 and after not in text
        text=text.replace(before,after,1);changes.append(dict(before=before,after=after,count=1))
    edit(".equ RW_INPUT,512\n",".equ RW_EFFECT_CONTEXT,216\n.equ RW_EFFECT_BYTES,224\n.equ RW_INPUT,512\n")
    edit("    cmp r12,2\n    ja rw_bad\n    cmp r12,1\n",
         "    cmp r12,3\n    ja rw_bad\n    cmp r12,3\n    jne .Lrw_queue_original\n"
         "    cmp qword ptr [rbp+RW_EFFECT_CONTEXT],0\n    je rw_bad\n    jmp .Lrw_queue_step\n"
         ".Lrw_queue_original:\n    cmp r12,1\n")
    edit("    cmp qword ptr [rbp+RW_PENDING],0\n    jne rw_busy_locked\n    mov r12,[rbp+RW_ROOT]\n",
         "    cmp qword ptr [rbp+RW_PENDING],0\n    jne rw_busy_locked\n"
         "    mov rdi,[rbp+RW_EFFECT_CONTEXT]\n    test rdi,rdi\n    jz .Lrw_close_original_root\n"
         "    mov rsi,[rbp+RW_EFFECT_BYTES]\n    call ssh_master_effects_retireable\n"
         "    test rax,rax\n    jnz rw_unlock_return\n.Lrw_close_original_root:\n"
         "    mov r12,[rbp+RW_ROOT]\n")
    edit("    cmp qword ptr [rbp+RW_ACCEPTING],0\n    je .Lrw_child_refused\n    mov rdi,[rbp+RW_ROOT]\n",
         "    cmp qword ptr [rbp+RW_ACCEPTING],0\n    je .Lrw_child_refused\n"
         "    cmp qword ptr [rbp+RW_COMMAND],3\n    je .Lrw_child_master_effect\n"
         "    mov rdi,[rbp+RW_ROOT]\n")
    edit(".Lrw_child_refused:\n",
         ".Lrw_child_master_effect:\n    mov rdi,[rbp+RW_EFFECT_CONTEXT]\n"
         "    mov rsi,[rbp+RW_EFFECT_BYTES]\n    call ssh_master_effects_step\n"
         "    jmp .Lrw_child_result\n.Lrw_child_refused:\n")
    inverse=text
    for row in reversed(changes):
        assert inverse.count(row["after"])==1
        inverse=inverse.replace(row["after"],row["before"],1)
    assert inverse.encode()==raw
    extra=(folder/"effect_worker.S").read_bytes()
    result=text.encode()+b"\n"+extra
    return result,dict(schema="hepta.runtime.master-effect-worker-source-relation.v1",
        original=ORIGINAL,changes=changes,whole_original_inverse_exact=True,
        derived_worker=pin(text.encode()),extra=pin(extra),combined=pin(result),
        source_only=True,actual_native_qualified=False,public_hub_integrated=False,production_activated=False)
if __name__=="__main__":
    import argparse
    p=argparse.ArgumentParser();p.add_argument("--source",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    value,relation=derive(a.source);(a.output/"effect-worker.S").write_bytes(value)
    (a.output/"SOURCE_RELATION.json").write_text(json.dumps(relation,sort_keys=True,indent=2)+"\n")
