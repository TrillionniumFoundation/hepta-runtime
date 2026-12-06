#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Whole-source inverse for the private Root selector; no old node replaced."""
import hashlib
import re

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def derive(original,extension):
    before=original.decode()
    changes=(
      ("    test rax, rax\n    jnz fs_fixture_failure\n    mov rdi, [r12 + 496]",
       "    test rax, rax\n    jnz fs_fixture_failure\n"
       "    lea rdi, [r12 + 912]\n    call runtime_pool_entropy_anchor_init_native\n"
       "    test rax, rax\n    jnz fs_fixture_failure\n    mov rdi, [r12 + 496]"),
      ("    cmp qword ptr [r12 + 80], 1001\n    je fs_fixture_authority_selector\n",
       "    cmp qword ptr [r12 + 80], 1001\n    je fs_fixture_authority_selector\n"
       "    cmp qword ptr [r12 + 80], 1002\n    je fs_fixture_authority_selector\n"),
      ("    cmp qword ptr [r12 + 80], 1001\n    je pool_capability_fixture_call\n",
       "    cmp qword ptr [r12 + 80], 1001\n    je pool_capability_fixture_call\n"
       "    cmp qword ptr [r12 + 80], 1002\n    je pool_private_root_fixture_call\n"),
      ("pool_capability_fixture_finish:\n    xor r13d,r13d\n",
       "pool_capability_fixture_finish:\n    jmp pool_private_root_fixture_finish\n"
       "pool_private_root_fixture_original_finish:\n    xor r13d,r13d\n"),
    )
    text=before
    for old,new in changes:
        assert text.count(old)==1,old
        text=text.replace(old,new)
    inverse=text
    for old,new in reversed(changes):
        assert inverse.count(new)==1
        inverse=inverse.replace(new,old)
    assert inverse==before
    # The retained complete fixture has 1536 control bytes. These slots were
    # zero-initialized by its original extended startup and were previously idle.
    assert "sub rsp, 1536" in before and "mov ecx, 1024" in before
    return text.encode()+b"\n"+extension,dict(original=pin(original),extension=pin(extension),
        changes=[dict(before=a,after=b) for a,b in changes],whole_inverse_exact=True,
        preserved_existing_selectors=[1000,1001],new_private_selector=1002,
        root_slots=[880,888],unique_entropy_anchor_offset=912,metadata_anchor_offset=544,
        control_bytes=1536,root_freed_before_profile=True)

def append_units(prefix,units,original_projection):
    parts=[prefix];proofs=[]
    for i,raw in enumerate(units):
        cooked,proof=original_projection.assembly_unit(raw,"poolrootunit"+str(i),generated_c=True)
        parts.append(b"\n.att_syntax prefix\n"+cooked);proofs.append(proof)
    whole=b"\n".join(parts);before=whole
    names=set(re.findall(rb"([A-Za-z_][A-Za-z_0-9]*)@PLT",whole))
    definitions=set(re.findall(rb"^([A-Za-z_][A-Za-z_0-9]*):",whole,re.M))
    assert names<=definitions,names-definitions
    edits=[]
    for name in sorted(names):
        old,new=name+b"@PLT",name
        positions=[];at=0
        while (found:=whole.find(old,at))>=0:
            positions.append(found);at=found+len(old)
        changed=whole.replace(old,new);inverse=changed
        for ordinal,position in reversed(list(enumerate(positions))):
            offset=position+ordinal*(len(new)-len(old))
            assert inverse[offset:offset+len(new)]==new
            inverse=inverse[:offset]+old+inverse[offset+len(new):]
        assert inverse==whole
        edits.append(dict(before=old.decode(),after=new.decode(),positions=positions,input=pin(whole),output=pin(changed)))
        whole=changed
    return whole,dict(original_prefix=pin(prefix),units=proofs,local_calls=edits,
        complete_before_call_projection=pin(before),whole_instruction_and_constant_inverse_exact=True)
