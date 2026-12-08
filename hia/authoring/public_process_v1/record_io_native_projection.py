#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive the new private metadata ABI from the complete frozen reader pump.

Only the call signature, private capability admission, two metadata syscall
sites and their validated result transport change. All original HIA frame,
sequence, open/read/close, acknowledgement and invalid-cleanup bytes survive
an exact full-source inverse. The new resource exit closes an owned descriptor
before returning RESOURCE; it never enters the old residual-FD INVALID guard.
"""
import hashlib
from pathlib import Path

ORIGINAL_BYTES = 5395
ORIGINAL_SHA256 = "f0c0659d0c136004be0f1f3c0beb23da46d209fad2e5c433982ec2892c54ab96"

OLD_PROLOGUE = b"""    sub rsp,88
    mov [rsp],rdi
    mov [rsp+8],rsi
    mov [rsp+16],rdx
    mov [rsp+24],rcx
    mov [rsp+32],r8
    mov [rsp+40],r9
    mov rax,[rbp+16]
    mov [rsp+48],rax
    mov qword ptr [rsp+56],-1
    mov qword ptr [rsp+72],0
"""
NEW_PROLOGUE = b"""    # Original locals 0..79, immutable metadata/anchor 80/88,
    # padding 96..103 and complete child result 104..327.
    sub rsp,328
    mov [rsp],rdi
    mov [rsp+80],rsi
    mov [rsp+88],rdx
    mov [rsp+8],rcx
    mov [rsp+16],r8
    mov [rsp+24],r9
    mov rax,[rbp+16]
    mov [rsp+32],rax
    mov rax,[rbp+24]
    mov [rsp+40],rax
    mov rax,[rbp+32]
    mov [rsp+48],rax
    mov qword ptr [rsp+56],-1
    mov qword ptr [rsp+72],0
    cmp qword ptr [rsp+80],0
    je .Lrecord_io_invalid
    mov rdi,[rsp+88]
    call hia_runtime_statx_native_validate
    test eax,eax
    jne .Lrecord_io_invalid
"""
OLD_LSTAT = b"""    lea rdi,[r12+2112]
    lea rsi,[r12+rbx]
    mov eax,6
    syscall
    jmp .Lrecord_io_metadata
"""
NEW_LSTAT = b"""    mov edx,2
    mov ecx,-100                 # AT_FDCWD; path is borrowed.
    lea r8,[r12+2112]
    mov r9,[r14+40]
    jmp .Lrecord_io_statx
"""
OLD_FSTAT = b"""    mov rdi,[rsp+56]
    lea rsi,[r12+rbx]
    mov eax,5
    syscall
"""
NEW_FSTAT = b"""    xor edx,edx                 # mode 0, borrowed descriptor.
    mov ecx,[rsp+56]
    xor r8d,r8d
    xor r9d,r9d
.Lrecord_io_statx:
    mov rdi,[rsp+80]
    mov rsi,[rsp+88]
    lea rax,[rsp+104]
    sub rsp,16
    mov [rsp],rax
    mov qword ptr [rsp+8],224
    call runtime_statx_metadata_native
    add rsp,16
    # Public native effect return is uint32; its owned HIA return is u64.
    mov eax,eax
    cmp rax,224
    je .Lrecord_io_statx_frame
    mov edx,0xfffffffc
    cmp rax,rdx
    je .Lrecord_io_statx_resource
    jmp .Lrecord_io_invalid
.Lrecord_io_statx_frame:
    mov rax,0x3130524d53524a50   # PJRSMR01
    cmp [rsp+104],rax
    jne .Lrecord_io_invalid
    cmp qword ptr [rsp+304],0
    jne .Lrecord_io_invalid
    cmp qword ptr [rsp+312],0
    jne .Lrecord_io_invalid
    cmp qword ptr [rsp+320],0
    jne .Lrecord_io_invalid
    cmp qword ptr [rsp+112],0
    jne .Lrecord_io_statx_error
    cmp qword ptr [rsp+120],0
    jne .Lrecord_io_invalid
    cmp qword ptr [rsp+128],1
    ja .Lrecord_io_invalid
    je .Lrecord_io_statx_copy
    cmp qword ptr [rsp+280],0
    jne .Lrecord_io_invalid
    cmp qword ptr [rsp+288],0
    jne .Lrecord_io_invalid
    cmp qword ptr [rsp+296],0
    jne .Lrecord_io_invalid
.Lrecord_io_statx_copy:
    # Only a wholly admitted frame can write the original stat64[144].
    lea rdi,[r12+rbx]
    lea rsi,[rsp+136]
    mov ecx,18
    cld
    rep movsq
    xor eax,eax
    jmp .Lrecord_io_metadata
.Lrecord_io_statx_error:
    cmp qword ptr [rsp+112],1
    jne .Lrecord_io_invalid
    mov rax,[rsp+120]
    test rax,rax
    jz .Lrecord_io_invalid
    cmp rax,4095
    ja .Lrecord_io_invalid
    lea rsi,[rsp+128]
    mov ecx,25
.Lrecord_io_statx_error_zero:
    cmp qword ptr [rsi],0
    jne .Lrecord_io_invalid
    add rsi,8
    dec ecx
    jnz .Lrecord_io_statx_error_zero
    neg rax
    jmp .Lrecord_io_ack
.Lrecord_io_statx_resource:
    # Unlike an invalid continuation, an admitted child RESOURCE keeps its
    # code. Retire the original owned FD first, using the same close syscall.
    cmp qword ptr [rsp+56],-1
    je .Lrecord_io_statx_resource_done
    mov rdi,[rsp+56]
    mov qword ptr [rsp+56],-1
    mov eax,3
    syscall
.Lrecord_io_statx_resource_done:
    mov eax,0xfffffffc
    mov [rsp+64],rax
    jmp .Lrecord_io_done
"""

def identity(raw):
    return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def derive(original):
    assert identity(original)==dict(bytes=ORIGINAL_BYTES,sha256=ORIGINAL_SHA256)
    edits=[
        (b"# int64 call(entry, input, input_size, output, output_capacity, work, work_capacity)",
         b"# New private ABI: uint64 native(entry, metadata, shared_anchor, input, n, out, cap, work, workcap)"),
        (OLD_PROLOGUE,NEW_PROLOGUE),(OLD_LSTAT,NEW_LSTAT),(OLD_FSTAT,NEW_FSTAT),
        (b"    add rsp,88\n",b"    add rsp,328\n"),
        (b".global runtime_process_record_io_call\n",
         b".global runtime_process_record_io_call\n.hidden runtime_process_record_io_call\n"),
    ]
    changed=original
    for before,after in edits:
        assert changed.count(before)==1,(before,changed.count(before))
        changed=changed.replace(before,after)
    renames=[(b"runtime_process_record_io_call",b"runtime_process_record_io_native"),
             (b".Lrecord_io_",b".Lrecord_io_native_")]
    for before,after in renames:
        assert before in changed and after not in changed
        changed=changed.replace(before,after)
    inverse=changed
    for before,after in reversed(renames):inverse=inverse.replace(after,before)
    for before,after in reversed(edits):
        assert inverse.count(after)==1
        inverse=inverse.replace(after,before)
    assert inverse==original
    return changed,dict(schema="hepta.runtime.record-io-native-projection.v1",
        original=identity(original),derived=identity(changed),whole_source_inverse_exact=True,
        original_reader_pump_sequence_and_acknowledgements_unchanged=True,
        original_open_read_close_and_invalid_cleanup_unchanged=True,
        two_metadata_syscalls_replaced_by_same_borrowed_shared_anchor=True,
        no_new_availability_cell=True,metadata_full_frame_before_stat_copy=True,
        new_resource_exit_closes_owned_descriptor_before_preserving_resource=True,
        actual_installed_graph_qualified=False)

if __name__=="__main__":
    import argparse,json
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--original",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args();raw=args.original.read_bytes();derived,proof=derive(raw)
    args.output.write_bytes(derived)
    print(json.dumps(proof,sort_keys=True))
