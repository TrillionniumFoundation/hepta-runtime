#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Whole 177-image fixture inverse, plus private retained Core selector."""
import hashlib
import re

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def derive(original,extension):
    before=original.decode()
    lease_first=before.index('pool_capability_fixture_enter:\n')
    lease_last=before.index('/* r12 is the original fixture control;',lease_first)
    old_lease=before[lease_first:lease_last]
    changes=[
        ('    sub rsp, 1536\n    mov r12, rsp','    sub rsp, 4096\n    mov r12, rsp'),
        ('    lea rdi, [r12 + 512]\n    mov ecx, 1024\n','    lea rdi, [r12 + 512]\n    mov ecx, 3584\n'),
        ('    cmp qword ptr [r12 + 80], 1002\n    je fs_fixture_authority_selector\n',
         '    cmp qword ptr [r12 + 80], 1002\n    je fs_fixture_authority_selector\n'
         '    cmp qword ptr [r12 + 80], 1003\n    je fs_fixture_authority_selector\n'),
        ('    mov r15, [r12 + rax * 8]\n    cmp qword ptr [r12 + 80], 1000',
         '    mov r15, [r12 + rax * 8]\n'
         '    cmp qword ptr [r12 + 80], 1003\n    je pool_core_fixture_call\n'
         '    cmp qword ptr [r12 + 1008], 0\n    jne fs_fixture_failure\n'
         '    cmp qword ptr [r12 + 1016], 0\n    jne fs_fixture_failure\n'
         '    cmp qword ptr [r12 + 80], 1000'),
        ('pool_private_root_fixture_finish:\n    xor r13d,r13d\n',
         'pool_private_root_fixture_finish:\n    jmp pool_core_fixture_finish\n'
         'pool_core_fixture_original_finish:\n    xor r13d,r13d\n'),
        (old_lease,'pool_capability_fixture_enter:\n    jmp pool_core_fixture_query_enter\n'
         'pool_capability_fixture_leave:\n    jmp pool_core_fixture_query_leave\n\n'),
    ]
    text=before
    for old,new in changes:
        assert text.count(old)==1,old
        text=text.replace(old,new)
    inverse=text
    for old,new in reversed(changes):
        assert inverse.count(new)==1
        inverse=inverse.replace(new,old)
    assert inverse==before
    return text.encode()+b'\n'+extension,dict(original=pin(original),extension=pin(extension),
        changes=[dict(before=a,after=b) for a,b in changes],whole_inverse_exact=True,
        original_177_images_preserved=True,new_private_selector=1003,control_bytes=4096,
        original_selectors_retained_when_no_live_core=True,
        query_lease='all Core workers and owner calls share original same-engine lease; old selectors reject while Core lives',
        public_query_coordination_qualified=False,core_freed_before_root_and_profile=True)

def append_units(prefix,units,original_projection):
    parts=[prefix];proofs=[]
    for i,(raw,generated) in enumerate(units):
        cooked,proof=original_projection.assembly_unit(raw,'poolcoreunit'+str(i),generated_c=generated)
        parts.append((b'\n.att_syntax prefix\n' if generated else b'\n.intel_syntax noprefix\n')+cooked)
        proofs.append(proof)
    whole=b'\n'.join(parts);before=whole
    names=set(re.findall(rb'([A-Za-z_][A-Za-z_0-9]*)@PLT',whole))
    definitions=set(re.findall(rb'^([A-Za-z_][A-Za-z_0-9]*):',whole,re.M))
    assert names<=definitions,names-definitions
    edits=[]
    for name in sorted(names):
        old,new=name+b'@PLT',name;positions=[];at=0
        while (found:=whole.find(old,at))>=0:positions.append(found);at=found+len(old)
        changed=whole.replace(old,new);inverse=changed
        for ordinal,position in reversed(list(enumerate(positions))):
            offset=position+ordinal*(len(new)-len(old));assert inverse[offset:offset+len(new)]==new
            inverse=inverse[:offset]+old+inverse[offset+len(new):]
        assert inverse==whole
        edits.append(dict(before=old.decode(),after=new.decode(),positions=positions,input=pin(whole),output=pin(changed)))
        whole=changed
    return whole,dict(original_prefix=pin(prefix),units=proofs,local_calls=edits,
        complete_before_call_projection=pin(before),whole_instruction_and_constant_inverse_exact=True)
