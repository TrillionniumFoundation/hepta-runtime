#!/usr/bin/env python3
"""Derive the fixed metadata syscall carrier from the retained write carrier."""
from pathlib import Path
import argparse,hashlib,json

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();base=a.runtime/'runtime_support/binary_write/source/parent/dependency/asm/binary_write_body_callable.S'
    raw=base.read_bytes();old=raw.decode()
    def span(first,last):return old[old.index(first):old.index(last)]
    prefix=old[:old.index('/* Fixed graph: callback')].replace('0x3130494354574248 /* HBWTCI01 */','0x313049434d554248 /* HBUMCI01 */')
    prefix=prefix.replace('Fixed locked binary write capability. All write policy is HIA.','Fixed metadata syscall capability. All file policy and JSON stay in HIA.')
    create=span('/* Fixed graph: callback','/* Callback is observational')
    for name,offset in [('stat',24),('codec',416),('base64',424)]:
        item=f'    lea rax, [rip+.Lbw_{name}]\n    mov [r12+{offset}], rax\n';assert item in create;create=create.replace(item,'')
    create=create.replace('call binary_read_body_create','call binary_upload_json_create').replace('call publish_at_create','call binary_upload_receipt_create')
    for pair,size in [(120,20480),(448,4096),(464,4096)]:
        if pair==120:create=create.replace('mov esi, W_REPLY_CAP','mov esi, 20480')
    common=span('/* Callback is observational','/* Only owned slots are returned;')
    common=common.replace('    or rax, [rdi+368]\n','    or rax, [rdi+368]\n    or rax, [rdi+576]\n    or rax, [rdi+584]\n    or rax, [rdi+592]\n')
    common=common.replace('call binary_read_body_destroy','call binary_upload_graph_destroy').replace('call publish_at_destroy','call binary_upload_graph_destroy')
    common=common.replace('mov ebx, 6','mov ebx, 7').replace('.quad 64,88,104,120,448,464','.quad 64,88,104,120,448,464,576')
    owned=span('/* Only owned slots are returned;','/* Fixed effects only.')
    # Scratch uses the original guarding/copy-free mapping primitive with only
    # its physical bound expanded for the admitted signed FileIO buffer size.
    scratch=span('.Lbw_map:', '/* Grow a pointer/capacity pair')
    scratch=scratch.replace('.Lbw_map','.Lbw_scratch_map').replace('    cmp rdi, W_MAX_WORK','    mov rax, 2147483648\n    cmp rdi, rax')
    cap=r'''
/* Closed effects. Registry provenance and fixed byte names, never HIA phases. */
.Lbw_capability:
    W_ENTER
    mov qword ptr [r12+232], 0
    mov qword ptr [r12+240], 0
    cmp qword ptr [r12+352], 1
    jne .Lbw_cap_bad
    mov rbx, [rbp+24]
    cmp rbx, 14
    je .Lbw_cap_read_fields
    cmp qword ptr [rbp+48], 0
    jne .Lbw_cap_bad
    cmp rbx, 17
    je .Lbw_cap_reserve
    cmp rbx, 18
    je .Lbw_cap_release_scratch
    cmp rbx, 8
    je .Lbw_cap_seek_fields
    cmp rbx, 11
    je .Lbw_cap_write_fields
    cmp qword ptr [rbp+40], 0
    jne .Lbw_cap_bad
    cmp rbx, 1
    je .Lbw_cap_open
    cmp rbx, 7
    je .Lbw_cap_open
    cmp rbx, 13
    je .Lbw_cap_unlink
    cmp rbx, 15
    je .Lbw_cap_rename
    cmp qword ptr [rbp+56], 0
    jne .Lbw_cap_bad
    cmp rbx, 16
    je .Lbw_cap_parent_sync
    cmp rbx, 5
    je .Lbw_cap_geteuid
    jmp .Lbw_cap_owned
.Lbw_cap_seek_fields:
    mov rax, [rbp+40]
    cmp rax, 1
    jb .Lbw_cap_bad
    cmp rax, 2
    ja .Lbw_cap_bad
    cmp qword ptr [rbp+56], 0
    jne .Lbw_cap_bad
    jmp .Lbw_cap_owned
.Lbw_cap_write_fields:
    mov rax, [rbp+40]
    test rax, rax
    jz .Lbw_cap_bad
    cmp rax, [rbp+56]
    jne .Lbw_cap_bad
    jmp .Lbw_cap_owned
.Lbw_cap_read_fields:
    cmp qword ptr [rbp+56], 0
    jne .Lbw_cap_bad
    mov rax, [rbp+40]
    test rax, rax
    jz .Lbw_cap_bad
    cmp rax, 2147483647
    ja .Lbw_cap_bad
    mov rdx, [rbp+48]
    cmp rdx, rax
    ja .Lbw_cap_bad
    cmp rdx, 16385
    ja .Lbw_cap_bad
.Lbw_cap_owned:
    mov rdi, [rbp+32]
    call .Lbw_fd_find
    cmp rax, -1
    je .Lbw_cap_bad
    mov r15, rax
    cmp rbx, 2
    je .Lbw_cap_stat
    cmp rbx, 3
    je .Lbw_cap_close
    cmp rbx, 4
    je .Lbw_cap_orphan
    mov rax, [r12+512+r15*8]
    cmp rbx, 11
    je .Lbw_cap_temp
    cmp rbx, 12
    je .Lbw_cap_temp
    cmp rax, 1
    jne .Lbw_cap_bad
    cmp rbx, 8
    je .Lbw_cap_seek
    cmp rbx, 9
    je .Lbw_cap_isatty
    cmp rbx, 14
    je .Lbw_cap_read
    jmp .Lbw_cap_bad
.Lbw_cap_temp:
    cmp rax, 3
    jne .Lbw_cap_bad
    cmp rbx, 11
    je .Lbw_cap_write
    jmp .Lbw_cap_fsync
.Lbw_cap_orphan:
    cmp qword ptr [r12+400], -1
    je .Lbw_cap_resource
    mov rdi, [r12+376]
    mov rsi, [rbp+32]
    mov rdx, r12
    mov rcx, [r12+192]
    call hia_process_orphans_append
    test rax, rax
    jnz .Lbw_cap_resource
    mov qword ptr [r12+256+r15*8], -1
    mov qword ptr [r12+512+r15*8], 0
    dec qword ptr [r12+184]
    inc qword ptr [r12+400]
    jmp .Lbw_cap_ok
.Lbw_cap_open:
    mov rax, [rbp+32]
    cmp rax, [r12+344]
    jne .Lbw_cap_bad
    cmp qword ptr [r12+184], 8
    jae .Lbw_cap_bad
    xor r15d, r15d
.Lbw_cap_free_slot:
    cmp qword ptr [r12+256+r15*8], -1
    je .Lbw_cap_open_slot
    inc r15d
    cmp r15d, 8
    jb .Lbw_cap_free_slot
    jmp .Lbw_cap_bad
.Lbw_cap_open_slot:
    mov rax, [r12+88]
    lea rsi, [rax+8192]
    mov ecx, 84
    cmp rbx, 1
    je .Lbw_cap_open_name
    lea rsi, [rax+640]
    mov ecx, 45
.Lbw_cap_open_name:
    cmp [rbp+56], rcx
    jne .Lbw_cap_bad
    lea rdi, [rbp+64]
    repe cmpsb
    jne .Lbw_cap_bad
    lea rdi, [rbp+64]
    mov rsi, [rbp+56]
    call .Lbw_name
    test eax, eax
    jnz .Lbw_cap_bad
    mov rdi, [rbp+32]
    lea rsi, [rbp+64]
    mov edx, 657408
    cmp rbx, 1
    je .Lbw_cap_open_flags
    mov edx, 657601
.Lbw_cap_open_flags:
    mov r10d, 384
    mov eax, 257
    syscall
    mov [r12+232], rax
    cmp rax, -4095
    jae .Lbw_cap_ok
    cmp rax, 2147483647
    ja .Lbw_cap_bad
    mov [r12+256+r15*8], rax
    mov eax, 1
    cmp rbx, 1
    je .Lbw_cap_open_role
    mov eax, 3
.Lbw_cap_open_role:
    mov [r12+512+r15*8], rax
    inc qword ptr [r12+184]
    jmp .Lbw_cap_ok
.Lbw_cap_stat:
    mov rdi, [r12+120]
    add rdi, 96
    xor eax, eax
    mov ecx, 18
    rep stosq
    mov rdi, [rbp+32]
    mov rsi, [r12+120]
    add rsi, 96
    mov eax, 5
    syscall
    mov [r12+232], rax
    test rax, rax
    jnz .Lbw_cap_ok
    mov qword ptr [r12+240], 144
    jmp .Lbw_cap_ok
.Lbw_cap_close:
    mov rdi, [rbp+32]
    mov eax, 3
    syscall
    mov [r12+232], rax
    mov qword ptr [r12+256+r15*8], -1
    mov qword ptr [r12+512+r15*8], 0
    dec qword ptr [r12+184]
    jmp .Lbw_cap_ok
.Lbw_cap_geteuid:
    cmp qword ptr [rbp+32], 0
    jne .Lbw_cap_bad
    mov eax, 107
    syscall
    mov [r12+232], rax
    jmp .Lbw_cap_ok
.Lbw_cap_seek:
    mov rdi, [rbp+32]
    xor esi, esi
    mov rdx, [rbp+40]
    mov eax, 8
    syscall
    mov [r12+232], rax
    jmp .Lbw_cap_ok
.Lbw_cap_isatty:
    mov rdi, [r12+120]
    add rdi, 96
    xor eax, eax
    mov ecx, 8
    rep stosq
    mov rdi, [rbp+32]
    mov esi, 0x5401
    mov rdx, [r12+120]
    add rdx, 96
    mov eax, 16
    syscall
    mov [r12+232], rax
    test rax, rax
    jnz .Lbw_cap_ok
    mov qword ptr [r12+240], 36
    jmp .Lbw_cap_ok
.Lbw_cap_write:
    mov rdi, [rbp+32]
    lea rsi, [rbp+64]
    mov rdx, [rbp+56]
    mov eax, 1
    syscall
    mov [r12+232], rax
    jmp .Lbw_cap_ok
.Lbw_cap_fsync:
    mov rdi, [rbp+32]
    mov eax, 74
    syscall
    mov [r12+232], rax
    jmp .Lbw_cap_ok
.Lbw_cap_unlink:
    mov rax, [rbp+32]
    cmp rax, [r12+344]
    jne .Lbw_cap_bad
    cmp qword ptr [rbp+56], 45
    jne .Lbw_cap_bad
    mov rsi, [r12+88]
    add rsi, 640
    lea rdi, [rbp+64]
    mov ecx, 45
    repe cmpsb
    jne .Lbw_cap_bad
    lea rdi, [rbp+64]
    mov esi, 45
    call .Lbw_name
    test eax, eax
    jnz .Lbw_cap_bad
    mov rdi, [rbp+32]
    lea rsi, [rbp+64]
    xor edx, edx
    mov eax, 263
    syscall
    mov [r12+232], rax
    jmp .Lbw_cap_ok
.Lbw_cap_rename:
    mov rax, [rbp+32]
    cmp rax, [r12+344]
    jne .Lbw_cap_bad
    cmp qword ptr [rbp+56], 129
    jne .Lbw_cap_bad
    mov rsi, [r12+88]
    add rsi, 640
    lea rdi, [rbp+64]
    mov ecx, 45
    repe cmpsb
    jne .Lbw_cap_bad
    mov rsi, [r12+88]
    add rsi, 8192
    mov ecx, 84
    repe cmpsb
    jne .Lbw_cap_bad
    lea rdi, [rbp+64]
    mov esi, 45
    call .Lbw_name
    test eax, eax
    jnz .Lbw_cap_bad
    lea rdi, [rbp+109]
    mov esi, 84
    call .Lbw_name
    test eax, eax
    jnz .Lbw_cap_bad
    mov rdi, [r12+344]
    lea rsi, [rbp+64]
    mov rdx, rdi
    lea r10, [rbp+109]
    mov eax, 264
    syscall
    mov [r12+232], rax
    jmp .Lbw_cap_ok
.Lbw_cap_parent_sync:
    mov rdi, [r12+344]
    cmp [rbp+32], rdi
    jne .Lbw_cap_bad
    mov eax, 74
    syscall
    mov [r12+232], rax
    jmp .Lbw_cap_ok
.Lbw_cap_read:
    mov r13, [r12+120]
    add r13, 96
    cmp qword ptr [rbp+40], 16385
    jbe .Lbw_cap_read_do
    mov r13, [r12+576]
    test r13, r13
    jz .Lbw_cap_bad
    mov rax, [rbp+40]
    cmp rax, [r12+592]
    ja .Lbw_cap_bad
.Lbw_cap_read_do:
    mov rdi, [rbp+32]
    mov rsi, r13
    mov rdx, [rbp+40]
    xor eax, eax
    syscall
    mov [r12+232], rax
    cmp rax, -4095
    jae .Lbw_cap_ok
    cmp rax, [rbp+40]
    ja .Lbw_cap_bad
    cmp rax, [rbp+48]
    jbe .Lbw_cap_read_prefix
    mov rax, [rbp+48]
.Lbw_cap_read_prefix:
    mov [r12+240], rax
    mov rdi, [r12+120]
    add rdi, 96
    cmp rdi, r13
    je .Lbw_cap_ok
    mov rsi, r13
    mov rcx, rax
    rep movsb
    jmp .Lbw_cap_ok
.Lbw_cap_reserve:
    mov rax, [rbp+32]
    or rax, [rbp+56]
    or rax, [r12+576]
    or rax, [r12+584]
    or rax, [r12+592]
    jnz .Lbw_cap_bad
    mov r13, [rbp+40]
    test r13, r13
    jz .Lbw_cap_bad
    cmp r13, 2147483647
    ja .Lbw_cap_bad
    lea rdi, [r13+4095]
    and rdi, -4096
    mov r14, rdi
    call .Lbw_scratch_map
    cmp rax, -4095
    jae .Lbw_cap_reserve_error
    mov [r12+576], rax
    mov [r12+584], r14
    mov [r12+592], r13
    jmp .Lbw_cap_ok
.Lbw_cap_reserve_error:
    mov [r12+232], rax
    jmp .Lbw_cap_ok
.Lbw_cap_release_scratch:
    mov rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+56]
    jnz .Lbw_cap_bad
    mov rdi, [r12+576]
    test rdi, rdi
    jz .Lbw_cap_bad
    mov rsi, [r12+584]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbw_cap_resource
    mov qword ptr [r12+576], 0
    mov qword ptr [r12+584], 0
    mov qword ptr [r12+592], 0
.Lbw_cap_ok:
    xor eax, eax
    jmp .Lbw_cap_done
.Lbw_cap_resource:
    mov eax, W_RESOURCE
    jmp .Lbw_cap_done
.Lbw_cap_bad:
    mov eax, W_INVALID
.Lbw_cap_done:
    W_LEAVE
'''
    invoke=span('/* Fixed graph-only parent capability.', '.Lbw_invoke_loop:')
    begin=invoke.index('    cmp r14, 96\n');end=invoke.index('    cmp qword ptr [r12+192], -1\n')
    invoke=invoke[:begin]+r'''    cmp r14, 179
    jb .Lbw_invoke_reject
    cmp r14, W_MAX_INPUT
    ja .Lbw_invoke_reject
    test r13, r13
    jz .Lbw_invoke_reject
    mov rax, 0x313030514d554248
    cmp [r13], rax
    jne .Lbw_invoke_reject
    cmp qword ptr [r13+8], 1
    jne .Lbw_invoke_reject
    mov rax, [r13+24]
    cmp rax, 1
    jb .Lbw_invoke_reject
    cmp rax, 2
    ja .Lbw_invoke_reject
    mov rax, [r13+16]
    or rax, [r13+32]
    or rax, [r13+56]
    or rax, [r13+64]
    or rax, [r13+72]
    or rax, [r13+80]
    or rax, [r12+576]
    or rax, [r12+584]
    or rax, [r12+592]
    jnz .Lbw_invoke_reject
    cmp qword ptr [r13+40], 83
    jne .Lbw_invoke_reject
    lea rax, [r14-96]
    cmp [r13+88], rax
    jne .Lbw_invoke_reject
    sub rax, 83
    cmp [r13+48], rax
    jne .Lbw_invoke_reject
    cmp qword ptr [r13+24], 1
    jne .Lbw_invoke_prior_ready
    test rax, rax
    jnz .Lbw_invoke_reject
.Lbw_invoke_prior_ready:
'''+invoke[end:]
    invoke=invoke.replace('    mov [r12+80], r14\n','    mov [r12+80], r14\n    mov rax, [r13+24]\n    mov [r12+600], rax\n')
    loop=span('.Lbw_invoke_loop:', '.Lbw_invoke_child:')
    child=r'''
.Lbw_invoke_child:
    mov rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+48]
    jnz .Lbw_invoke_failed
    cmp qword ptr [rbp+56], 96
    jb .Lbw_invoke_failed
    cmp qword ptr [rbp+72], 1
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+80], 0
    jne .Lbw_invoke_failed
    mov edx, 5
    lea rcx, [rbp+64]
    mov r8, [rbp+56]
    call .Lbw_emit
    test rax, rax
    jnz .Lbw_invoke_failed
    mov rbx, [rbp+24]
    cmp rbx, 4
    je .Lbw_child_entropy
    cmp rbx, 5
    je .Lbw_child_json
    cmp rbx, 6
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+56], 160
    jb .Lbw_invoke_failed
    mov rax, 0x3130305152554248
    cmp [rbp+64], rax
    jne .Lbw_invoke_failed
    mov rax, [rbp+88]
    cmp rax, 2
    je .Lbw_child_receipt_ok
    cmp rax, 7
    jb .Lbw_invoke_failed
    cmp rax, 9
    ja .Lbw_invoke_failed
.Lbw_child_receipt_ok:
    mov rax, [r12+392]
    jmp .Lbw_child_graph
.Lbw_child_json:
    mov rax, 0x313030514a554248
    cmp [rbp+64], rax
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+88], 1
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+112], 9997
    jne .Lbw_invoke_failed
    mov rax, [r12+384]
.Lbw_child_graph:
    mov [r12+360], rax
    mov [r12+368], rbx
    mov rdi, rax
    lea rsi, [rbp+64]
    mov rdx, [rbp+56]
    call binary_upload_graph_invoke
    cmp rax, 64
    jne .Lbw_invoke_failed
    mov rdi, [r12+360]
    mov rsi, [r12+368]
    jmp .Lbw_child_copied
.Lbw_child_entropy:
    cmp qword ptr [rbp+56], 96
    jne .Lbw_invoke_failed
    mov rax, 0x31303051544e4548
    cmp [rbp+64], rax
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+88], 2
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+96], 0
    jne .Lbw_invoke_failed
    mov rax, [r12+408]
    mov [r12+360], rax
    mov qword ptr [r12+368], 4
    mov rdi, rax
    lea rsi, [rbp+64]
    mov rdx, [rbp+56]
    call binary_entropy_invoke
    cmp rax, 64
    jne .Lbw_invoke_failed
    mov rdi, [r12+408]
    mov esi, 4
.Lbw_child_copied:
    call .Lbw_copy_nested
    cmp eax, W_RESOURCE
    je .Lbw_invoke_resource
    test eax, eax
    jnz .Lbw_invoke_failed
    jmp .Lbw_invoke_reply
'''
    reply=span('.Lbw_invoke_reply:', '.Lbw_invoke_final:')
    final=span('.Lbw_invoke_final:', '/* Copy all actual borrowed output')
    final=final.replace('    or rax, [r12+368]\n','    or rax, [r12+368]\n    or rax, [r12+576]\n    or rax, [r12+584]\n    or rax, [r12+592]\n')
    start=final.index('    mov rax, [rbp+24]\n');end=final.index('.Lbw_invoke_error:\n')
    final=final[:start]+r'''    mov rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+48]
    jnz .Lbw_invoke_failed
    cmp qword ptr [rbp+8], 3
    je .Lbw_invoke_error
    cmp qword ptr [r12+600], 1
    jne .Lbw_final_save
    cmp qword ptr [rbp+24], 1
    ja .Lbw_invoke_failed
    cmp qword ptr [rbp+56], 16384
    ja .Lbw_invoke_failed
    cmp qword ptr [rbp+24], 0
    jne .Lbw_invoke_borrow
    cmp qword ptr [rbp+56], 0
    jne .Lbw_invoke_failed
    jmp .Lbw_invoke_borrow
.Lbw_final_save:
    cmp qword ptr [rbp+24], 0
    jne .Lbw_invoke_failed
    jmp .Lbw_invoke_borrow
'''+final[end:]
    final=final.replace('.Lbw_invoke_error:\n','.Lbw_invoke_error:\n    cmp qword ptr [rbp+24], 0\n    jne .Lbw_invoke_failed\n')
    final=final.replace('    mov rax, 0x3130305344524248\n',r'''    mov rax, 0x3130305252554248
    cmp [rbp+64], rax
    jne .Lbw_error_original
    cmp qword ptr [rbp+72], 1
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+88], 1
    jne .Lbw_invoke_failed
    mov rax, [rbp+80]
    or rax, [rbp+96]
    or rax, [rbp+104]
    or rax, [rbp+112]
    jnz .Lbw_invoke_failed
    jmp .Lbw_error_extent
.Lbw_error_original:
    mov rax, 0x3130305344524248
''')
    final=final.replace('    mov rax, [rbp+56]\n    sub rax, 64\n','.Lbw_error_extent:\n    mov rax, [rbp+56]\n    sub rax, 64\n')
    copy=span('/* Copy all actual borrowed output', '.Lbw_release_child:')
    release=r'''
.Lbw_release_child:
    cmp rsi, 4
    je .Lbw_release_entropy
    cmp rsi, 5
    je .Lbw_release_graph
    cmp rsi, 6
    je .Lbw_release_graph
    mov eax, W_INVALID
    ret
.Lbw_release_entropy:
    jmp binary_entropy_release
.Lbw_release_graph:
    jmp binary_upload_graph_release

.global binary_upload_meta_output
binary_upload_meta_output:
    cmp qword ptr [rdi+56], 2
    jne .Lbw_output_bad
    mov rax, [rdi+104]
    ret
.global binary_upload_meta_output_length
binary_upload_meta_output_length:
    cmp qword ptr [rdi+56], 2
    jne .Lbw_output_bad
    mov rax, [rdi+168]
    ret
.Lbw_output_bad:
    xor eax,eax
    ret

.balign 16
.Lbw_body:
    .byte 0xe9
.global binary_upload_meta_body_call_displacement
binary_upload_meta_body_call_displacement:
    .long 0
.section .note.GNU-stack,"",@progbits
'''
    result=''.join((prefix,create,common,owned,scratch,cap,invoke,loop,child,reply,final,copy,release))
    result=result.replace('binary_write_body','binary_upload_meta').replace('binary_upload_meta_invoke','binary_upload_meta_invoke_at')
    result=result.replace('.Lbw_','.Lbm_').replace('W_','UM_')
    result=result.replace('0x3130305154574248','0x313030514d554248').replace('0x3130305254574248','0x313030524d554248')
    a.output.mkdir(parents=True,exist_ok=False);(a.output/'binary_upload_meta_callable.S').write_text(result)
    proof={'schema':'hepta.runtime.binary-upload-metadata-pump.author.v1','baseline':{'path':str(base),**pin(raw)},
        'assembly':pin(result.encode()),'fixed_effects':[1,2,3,4,5,7,8,9,11,12,13,14,15,16,17,18],
        'fixed_children':{'4':'process-shared entropy','5':'json','6':'receipt'},
        'private_fault_owned_cleanup':'retained binary_write_body_destroy registry only',
        'borrowed_parent_closed':False,'shared_orphans_closed':False,'shared_entropy_destroyed':False,
        'metadata_json_interpretation_in_transport':False,'executed':False}
    (a.output/'AUTHOR.json').write_text(json.dumps(proof,indent=2,sort_keys=True)+'\n')
    print(json.dumps(proof['assembly'],sort_keys=True))

if __name__=='__main__':main()
