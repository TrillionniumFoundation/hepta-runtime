#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain the complete role-file effect bridge around the shared FileAttr owner."""
import argparse
import hashlib
import json
from pathlib import Path
import re

ORIGINAL_SHA="31c9eba206377d7b3a1a79450fb7997312606a28fe6f13a62bcf96c5fcfc2b6e"
OLD_STAT="""\
.Lstat:
    mov edi,[r14+24]
    mov rsi,rsp
    xor rax,rax
    mov [rsp+24],rax
    mov [rsp+48],rax
    mov eax,5                    /* fstat */
    syscall
    mov rdx,[rsp+24]             /* st_mode | st_uid << 32 */
    mov [r14+72],rdx
    mov rdx,[rsp+48]             /* st_size */
    mov [r14+80],rdx
    jmp .Lack
"""
NEW_STAT="""\
.Lstat:
    /* The actual Rust File::metadata call shares the process statx owner.
     * Keep this descriptor borrowed; the unchanged role HIA owns its close. */
    mov rdi,[rsp+224]
    mov rsi,[rsp+232]
    xor edx,edx
    mov ecx,[r14+24]
    xor r8d,r8d
    xor r9d,r9d
    lea rax,[rsp]
    sub rsp,16
    mov [rsp],rax
    mov qword ptr [rsp+8],224
    call runtime_statx_metadata_native
    add rsp,16
    mov eax,eax
    cmp rax,224
    je .Lmetadata_frame
    mov edx,0xfffffffc
    cmp rax,rdx
    je .Lmetadata_resource
    jmp .Linvalid
.Lmetadata_frame:
    mov rax,0x3130524d53524a50
    cmp [rsp],rax
    jne .Linvalid
    cmp qword ptr [rsp+200],0
    jne .Linvalid
    cmp qword ptr [rsp+208],0
    jne .Linvalid
    cmp qword ptr [rsp+216],0
    jne .Linvalid
    cmp qword ptr [rsp+8],0
    jne .Lmetadata_error
    cmp qword ptr [rsp+16],0
    jne .Linvalid
    cmp qword ptr [rsp+24],1
    ja .Linvalid
    je .Lmetadata_copy
    cmp qword ptr [rsp+176],0
    jne .Linvalid
    cmp qword ptr [rsp+184],0
    jne .Linvalid
    cmp qword ptr [rsp+192],0
    jne .Linvalid
.Lmetadata_copy:
    mov rdx,[rsp+56]
    mov [r14+72],rdx
    mov rdx,[rsp+80]
    mov [r14+80],rdx
    xor eax,eax
    jmp .Lack
.Lmetadata_error:
    cmp qword ptr [rsp+8],1
    jne .Linvalid
    mov rax,[rsp+16]
    test rax,rax
    jz .Linvalid
    cmp rax,4095
    ja .Linvalid
    lea rsi,[rsp+24]
    mov ecx,25
.Lmetadata_error_zero:
    cmp qword ptr [rsi],0
    jne .Linvalid
    add rsi,8
    dec ecx
    jnz .Lmetadata_error_zero
    mov qword ptr [r14+72],0
    mov qword ptr [r14+80],0
    neg rax
    jmp .Lack
.Lmetadata_resource:
    mov eax,0xfffffffc
    jmp .Lreturn
"""
HEADER="""\
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
#ifndef HIA_CONTROLLER_ROLE_FILE_NATIVE_BRIDGE_H
#define HIA_CONTROLLER_ROLE_FILE_NATIVE_BRIDGE_H
#include "statx_metadata_native_bridge.h"
/* Same twelve fixed effects; only File::metadata uses its shared HIA owner.
 * The effect never closes a descriptor on behalf of the metadata child. */
uint32_t runtime_controller_role_file_effect_text(void *,uint64_t,const char *,
    hia_runtime_byte_image,hia_runtime_byte_image,struct hia_runtime_statx_native_anchor *);
#endif
"""

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def derive(raw):
    assert pin(raw)==dict(bytes=3439,sha256=ORIGINAL_SHA)
    before=raw.decode();body=before;changes=[]
    def change(old,new,count=1):
        nonlocal body
        assert body.count(old)==count and new not in body
        body=body.replace(old,new);changes.append(dict(before=old,after=new,count=count))
    change("# int bridge(work, capacity, const char *anchored_path, hia_sha256)\n",
        "# int bridge(work, capacity, anchored_path, hia_sha256, metadata_image, shared_anchor)\n")
    old="runtime_controller_role_file_effect";new=old+"_text"
    change(old,new,body.count(old))
    change("    sub rsp,144\n","    sub rsp,240\n")
    change("    mov r13,rdx\n","    mov r13,rdx\n    mov [rsp+224],r8\n    mov [rsp+232],r9\n")
    change(OLD_STAT,NEW_STAT)
    change("    add rsp,144\n","    add rsp,240\n")
    change(".section .rodata\n.Lname:\n",".section .text\n.Lname:\n")
    private=set(re.findall(r"(?m)^(\.L[A-Za-z0-9_]+):",body))
    labels={name:".Lscrole_"+name[2:] for name in private}
    pattern=r"(?<![A-Za-z0-9_])("+ "|".join(sorted(map(re.escape,labels),key=len,reverse=True))+r")(?![A-Za-z0-9_])"
    body=re.sub(pattern,lambda m:labels[m[0]],body)
    inverse=body
    for old,new in sorted(labels.items(),key=lambda p:len(p[1]),reverse=True):inverse=inverse.replace(new,old)
    for row in reversed(changes):
        assert inverse.count(row["after"])==row["count"]
        inverse=inverse.replace(row["after"],row["before"])
    assert inverse==before
    out=body.encode()
    return out,dict(schema="hepta.runtime.controller-role-file-native-projection.v1",
        original=pin(raw),derived=pin(out),whole_original_source_inverse_exact=True,
        changes=changes,private_label_renaming=labels,shared_metadata_ownership=True,
        borrowed_descriptor_not_closed_by_metadata=True,other_eleven_effects_unchanged=True,
        actual_native_qualified=False,public_route_qualified=False)

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--original",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    args=p.parse_args();raw=args.original.read_bytes();out,proof=derive(raw)
    args.output.mkdir();(args.output/"controller_role_file_native_bridge.S").write_bytes(out)
    (args.output/"controller_role_file_native_bridge.h").write_text(HEADER)
    (args.output/"PROJECTION.json").write_text(json.dumps(proof,sort_keys=True,indent=2)+"\n")
    assert args.original.read_bytes()==raw
    print(json.dumps(pin(out)),flush=True)
if __name__=="__main__":main()
