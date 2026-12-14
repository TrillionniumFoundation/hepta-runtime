#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain startup effects while binding actual environment and HIA canonical ownership."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ORIGINAL_SHA="fecf5bae7c1fdad9e41b36eee8d649ac47db9b560bcabc5ec19d2440febdd668"
OLD_ENV="""\
.Lenv:
    test r15,r15
    jz .Lbad
    call .Lcstring
    test eax,eax
    jnz .Lbad
    call r15
    test rax,rax
    setnz al
    movzx eax,al
    jmp .Lack
"""
NEW_ENV="""\
.Lenv:
    test rbp,rbp
    jz .Lbad
    cmp qword ptr [rbp],0
    je .Lbad
    call .Lcstring
    test eax,eax
    jnz .Lbad
    mov rsi,[rbp]
    call .Lenvironment_present
    jmp .Lack
"""
OLD_CANONICAL="""\
.Lcanonical:
    test rbp,rbp
    jz .Lbad
    cmp qword ptr [rsp],0
    je .Lbad
    cmp qword ptr [rbx+56],4096
    jb .Lbad
    call .Lcstring
    test eax,eax
    jnz .Lbad
    add rsi,r12
    call rbp
    test rax,rax
    jz .Lerrno
    mov rcx,[rbx+56]
    mov rsi,[rbx+48]
    add rsi,r12
    xor edx,edx
.Llength:
    cmp rdx,rcx
    jae .Lbad
    cmp byte ptr [rsi+rdx],0
    je .Lcanonical_ok
    inc rdx
    jmp .Llength
.Lcanonical_ok:
    mov [rbx+88],rdx
    xor eax,eax
    jmp .Lack
.Lerrno:
    call [rsp]
    mov eax,[rax]
    jmp .Lack
"""
NEW_CANONICAL="""\
.Lcanonical:
    test r15,r15
    jz .Lbad
    test rbp,rbp
    jz .Lbad
    cmp qword ptr [r15+40],0
    je .Lbad
    cmp qword ptr [rbp+8],1
    ja .Lbad
    cmp qword ptr [rbx+56],4096
    jb .Lbad
    call .Lcstring
    test eax,eax
    jnz .Lbad
    mov rdx,rdi
    mov rcx,[rbx+40]
    mov r8,[rbx+48]
    add r8,r12
    mov r9,[rbx+56]
    lea rax,[rbx+88]
    mov [rsp],rax
    mov rdi,[r15+40]
    mov rsi,[rbp+8]
    call runtime_controller_startup_canonical_text
    cmp rax,4095
    ja .Lbad
    jmp .Lack
"""
ENVIRONMENT="""\
/* Mechanical getenv presence over the process entry's actual NULL-terminated
 * environment vector. Empty values remain present. There is no copied profile,
 * public environment argument or mutable cache. HIA selects the fixed names. */
.Lenvironment_present:
    cmp byte ptr [rdi],0
    je .Lenvironment_absent
.Lenvironment_entry:
    mov r8,[rsi]
    test r8,r8
    jz .Lenvironment_absent
    xor ecx,ecx
.Lenvironment_compare:
    mov al,[rdi+rcx]
    test al,al
    jz .Lenvironment_name_end
    cmp al,[r8+rcx]
    jne .Lenvironment_next
    inc rcx
    jmp .Lenvironment_compare
.Lenvironment_name_end:
    cmp byte ptr [r8+rcx],61
    je .Lenvironment_found
.Lenvironment_next:
    add rsi,8
    jmp .Lenvironment_entry
.Lenvironment_found:
    mov eax,1
    ret
.Lenvironment_absent:
    xor eax,eax
    ret
"""
def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def derive(raw):
    assert pin(raw)==dict(bytes=2765,sha256=ORIGINAL_SHA)
    before=raw.decode();body=before;changes=[]
    def change(old,new,count=1):
        nonlocal body
        assert body.count(old)==count and new not in body,(old,body.count(old))
        body=body.replace(old,new);changes.append(dict(before=old,after=new,count=count))
    change("# int run(work, size, aligned_pointer_cell, getenv, realpath, errno_location)\n",
        "# int run(work, size, aligned_pointer_cell, images, actual_process_capabilities)\n")
    symbol="runtime_controller_startup_effect"
    change(symbol,symbol+"_text",body.count(symbol))
    change("    sub rsp,24\n","    sub rsp,40\n")
    change("    mov [rsp],r9\n","    /* r15=images; rbp=actual process capabilities. */\n")
    change(OLD_ENV,NEW_ENV)
    change(OLD_CANONICAL,NEW_CANONICAL)
    change("    add rsp,24\n","    add rsp,40\n")
    marker='.section .note.GNU-stack,"",@progbits\n'
    change(marker,ENVIRONMENT+marker)
    private=set(re.findall(r"(?m)^(\.L[A-Za-z0-9_]+):",body))
    labels={name:".Lsce_"+name[2:] for name in private}
    pattern=r"(?<![A-Za-z0-9_])("+ "|".join(sorted(map(re.escape,labels),key=len,reverse=True))+r")(?![A-Za-z0-9_])"
    body=re.sub(pattern,lambda m:labels[m[0]],body)
    inverse=body
    for old,new in sorted(labels.items(),key=lambda p:len(p[1]),reverse=True):inverse=inverse.replace(new,old)
    for row in reversed(changes):
        assert inverse.count(row["after"])==row["count"]
        inverse=inverse.replace(row["after"],row["before"])
    assert inverse==before
    out=body.encode()
    return out,dict(schema="hepta.runtime.controller-startup-effect-native-projection.v1",
        original=pin(raw),derived=pin(out),whole_original_source_inverse_exact=True,
        changes=changes,private_label_renaming=labels,
        actual_process_environment_presence=True,canonical_policy_owned_by_original_HIA=True,
        original_close_and_atomic_publication_unchanged=True,
        actual_native_qualified=False,public_route_qualified=False)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--original",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    args=p.parse_args();raw=args.original.read_bytes();out,proof=derive(raw)
    args.output.mkdir();(args.output/"controller_startup_effect_native_bridge.S").write_bytes(out)
    (args.output/"PROJECTION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    assert args.original.read_bytes()==raw
    print(json.dumps(pin(out)),flush=True)
if __name__=="__main__":main()
