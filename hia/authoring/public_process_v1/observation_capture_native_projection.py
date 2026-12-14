#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Whole-source inverse for the original sealed-role effect bridge.

The original Rust Release::native_job_artifact obtains length through
File::metadata. The new private size transport therefore borrows the same
metadata HIA and process anchor as every other std metadata consumer. All
seal, pread, hash, freeze, errno and acknowledgement blocks remain unchanged.
"""
import hashlib

ORIGINAL_SHA256="9a884fca90b1f4d14eb5f9f40bfcb1b2d210c8594f710edb3c5096cfdc235dc9"
OLD_SIZE=b""".Lcapture_size:
    mov rdi,r13
    mov rsi,rsp
    mov eax,5                  /* fstat */
    syscall
    test rax,rax
    jne .Lcapture_ack
    mov rcx,[rsp+48]           /* x86-64 Linux struct stat st_size */
    mov [r14+72],rcx
    jmp .Lcapture_ack
"""
NEW_SIZE=b""".Lcapture_size:
    mov rdi,[rsp+168]
    mov rsi,[rsp+176]
    xor edx,edx                /* mode 0; descriptor remains borrowed */
    mov ecx,r13d
    xor r8d,r8d
    xor r9d,r9d
    lea rax,[rsp+184]
    sub rsp,16
    mov [rsp],rax
    mov qword ptr [rsp+8],224
    call runtime_statx_metadata_native
    add rsp,16
    mov eax,eax                /* uint32 effect API; owned HIA checked u64 */
    cmp rax,224
    je .Lcapture_metadata_frame
    mov edx,0xfffffffc
    cmp rax,rdx
    jne .Lcapture_invalid
    mov rax,-12                /* the original raw errno acknowledgement */
    jmp .Lcapture_ack
.Lcapture_metadata_frame:
    mov rax,0x3130524d53524a50  /* PJRSMR01 */
    cmp [rsp+184],rax
    jne .Lcapture_invalid
    cmp qword ptr [rsp+384],0
    jne .Lcapture_invalid
    cmp qword ptr [rsp+392],0
    jne .Lcapture_invalid
    cmp qword ptr [rsp+400],0
    jne .Lcapture_invalid
    cmp qword ptr [rsp+192],0
    jne .Lcapture_metadata_error
    cmp qword ptr [rsp+200],0
    jne .Lcapture_invalid
    cmp qword ptr [rsp+208],1
    ja .Lcapture_invalid
    je .Lcapture_metadata_size
    cmp qword ptr [rsp+360],0
    jne .Lcapture_invalid
    cmp qword ptr [rsp+368],0
    jne .Lcapture_invalid
    cmp qword ptr [rsp+376],0
    jne .Lcapture_invalid
.Lcapture_metadata_size:
    mov rcx,[rsp+264]          /* complete frame + stat64.st_size */
    mov [r14+72],rcx
    xor eax,eax
    jmp .Lcapture_ack
.Lcapture_metadata_error:
    cmp qword ptr [rsp+192],1
    jne .Lcapture_invalid
    mov rax,[rsp+200]
    test rax,rax
    jz .Lcapture_invalid
    cmp rax,4095
    ja .Lcapture_invalid
    lea rsi,[rsp+208]
    mov ecx,25
.Lcapture_metadata_error_zero:
    cmp qword ptr [rsi],0
    jne .Lcapture_invalid
    add rsi,8
    dec ecx
    jnz .Lcapture_metadata_error_zero
    neg rax
    jmp .Lcapture_ack
"""

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def derive(original):
    assert pin(original)==dict(bytes=3612,sha256=ORIGINAL_SHA256)
    changes=[
        (b"# int bridge(work, work_capacity, borrowed_fd, hia_sha256, hia_errno)",
         b"# New private text(work, cap, borrowed_fd, sha, errno, metadata, shared_anchor)"),
        (b"    sub rsp,168\n",b"    sub rsp,408\n"),
        (b"    mov rbp,r8\n",b"""    mov rbp,r8
    mov [rsp+168],r9
    mov rax,[rsp+464]
    mov [rsp+176],rax
    cmp qword ptr [rsp+168],0
    je .Lcapture_invalid
    mov rdi,rax
    call hia_runtime_statx_native_validate
    test eax,eax
    jne .Lcapture_invalid
"""),
        (OLD_SIZE,NEW_SIZE),
        (b"    add rsp,168\n",b"    add rsp,408\n"),
        (b".global runtime_observation_capture_effect\n",
         b".global runtime_observation_capture_effect\n.hidden runtime_observation_capture_effect\n")]
    changed=original
    for old,new in changes:
        assert changed.count(old)==1
        changed=changed.replace(old,new)
    renames=[(b"runtime_observation_capture_effect",b"runtime_observation_capture_effect_text"),
             (b".Lcapture_",b".Lcapture_text_")]
    for old,new in renames:
        assert new not in changed
        changed=changed.replace(old,new)
    inverse=changed
    for old,new in reversed(renames):inverse=inverse.replace(new,old)
    for old,new in reversed(changes):
        assert inverse.count(new)==1
        inverse=inverse.replace(new,old)
    assert inverse==original
    return changed,dict(schema="hepta.runtime.capture-native-projection.v1",original=pin(original),
        derived=pin(changed),whole_source_inverse_exact=True,
        only_size_metadata_transport_and_private_capabilities_changed=True,
        other_five_effects_and_acknowledgements_unchanged=True,borrowed_fd_never_closed=True,
        metadata_resource_acknowledged_as_raw_ENOMEM=True,no_new_availability_cell=True,
        actual_installed_graph_qualified=False)

if __name__=="__main__":
    import argparse,json
    from pathlib import Path
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original",type=Path,required=True);parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args();changed,proof=derive(args.original.read_bytes());args.output.write_bytes(changed)
    print(json.dumps(proof,sort_keys=True))
