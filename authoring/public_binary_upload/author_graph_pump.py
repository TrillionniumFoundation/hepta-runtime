#!/usr/bin/env python3
"""Compose a fixed SysV byte pump; all JSON and receipt policy stays in HIA."""
from pathlib import Path
import argparse, hashlib, json

def digest(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--runtime',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    baseline=a.runtime/'runtime_support/binary_write/source/parent/dependency/asm/binary_write_body_callable.S'
    raw=baseline.read_bytes(); old=raw.decode()
    def span(first,last):
        return old[old.index(first):old.index(last)]
    prefix=old[:old.index('/* Fixed graph: callback')]
    prefix=prefix.replace('Fixed locked binary write capability. All write policy is HIA.',
                          'Fixed upload JSON/receipt byte graph. All application policy is HIA.')
    prefix=prefix.replace('0x3130494354574248 /* HBWTCI01 */',
                          '0x3130494347554248 /* HBUGCI01 */')
    emit=span('/* Callback is observational', '.global binary_write_body_release')
    loop=span('.Lbw_invoke_loop:', '.Lbw_invoke_child:')
    loop=loop.replace('0x3130305254574248','0x313030524a554248')
    loop=loop.replace('    cmp rbx, 3\n    je .Lbw_invoke_final\n','')
    begin=loop.index('    mov rax, [rbp+16]\n')
    loop=loop[:begin]+'''    cmp rbx, 2
    jne .Lbw_invoke_failed
    mov rax, [r12+216]
    inc rax
    jz .Lbw_invoke_failed
    cmp [rbp+16], rax
    jne .Lbw_invoke_failed
    mov [r12+216], rax
    jmp .Lbw_invoke_child

'''
    growth=span('.Lbw_invoke_growth:', '.Lbw_invoke_final:')
    reply=span('.Lbw_invoke_reply:', '.Lbw_invoke_growth:')
    reply=reply.replace('0x3130305154574248','0x313030514a554248')
    create=r'''
/* The only selectable roots are the two statically installed HIA actors. */
.global binary_upload_json_create
binary_upload_json_create:
    lea rdx, [rip+.Lbw_json]
    mov ecx, 1
    jmp .Lbw_create
.global binary_upload_receipt_create
binary_upload_receipt_create:
    lea rdx, [rip+.Lbw_receipt]
    mov ecx, 2
.Lbw_create:
    W_ENTER
    mov r13, rdi
    mov r14, rsi
    mov r15, rdx
    mov ebx, ecx
    mov edi, 4096
    call .Lbw_map
    cmp rax, -4095
    jae .Lbw_create_return
    mov r12, rax
    mov rax, W_MAGIC
    mov [r12], rax
    mov qword ptr [r12+8], 4096
    mov [r12+16], r15
    mov [r12+40], r13
    mov [r12+48], r14
    mov [r12+384], rbx
    mov eax, 39
    syscall
    mov [r12+480], rax
    lea rdi, [r12+88]
    mov esi, 4096
    call .Lbw_grow
    test eax, eax
    jnz .Lbw_create_fail
    lea rdi, [r12+104]
    mov esi, 4096
    call .Lbw_grow
    test eax, eax
    jnz .Lbw_create_fail
    mov rax, r12
    jmp .Lbw_create_return
.Lbw_create_fail:
    mov rdi, r12
    call binary_upload_graph_destroy
    mov rax, -12
.Lbw_create_return:
    W_LEAVE

/* rdi is a trusted graph context. PID prevents accidental post-fork reuse. */
.Lbw_validate:
    test rdi, rdi
    jz .Lbw_validate_bad
    test rdi, 4095
    jnz .Lbw_validate_bad
    mov rax, W_MAGIC
    cmp [rdi], rax
    jne .Lbw_validate_bad
    cmp qword ptr [rdi+8], 4096
    jne .Lbw_validate_bad
    mov eax, 39
    syscall
    cmp [rdi+480], rax
    jne .Lbw_validate_bad
    xor eax, eax
    ret
.Lbw_validate_bad:
    mov eax, W_INVALID
    ret

.global binary_upload_graph_release
binary_upload_graph_release:
    call .Lbw_validate
    test eax, eax
    jnz .Lbw_release_return
    cmp qword ptr [rdi+56], 2
    jne .Lbw_release_bad
    mov qword ptr [rdi+56], 0
    mov qword ptr [rdi+168], 0
    mov qword ptr [rdi+176], 0
    xor eax, eax
.Lbw_release_return:
    ret
.Lbw_release_bad:
    mov eax, W_INVALID
    ret
.global binary_upload_graph_output
binary_upload_graph_output:
    call .Lbw_validate
    test eax, eax
    jnz .Lbw_get_bad
    cmp qword ptr [rdi+56], 2
    jne .Lbw_get_bad
    mov rax, [rdi+104]
    ret
.global binary_upload_graph_output_length
binary_upload_graph_output_length:
    call .Lbw_validate
    test eax, eax
    jnz .Lbw_get_bad
    cmp qword ptr [rdi+56], 2
    jne .Lbw_get_bad
    mov rax, [rdi+168]
    ret
.Lbw_get_bad:
    xor eax, eax
    ret

.global binary_upload_graph_destroy
binary_upload_graph_destroy:
    W_ENTER
    mov r12, rdi
    call .Lbw_validate
    test eax, eax
    jnz .Lbw_destroy_return
    mov rax, [r12+56]
    cmp rax, 1
    je .Lbw_destroy_busy
    cmp rax, 2
    je .Lbw_destroy_busy
    cmp rax, 3
    ja .Lbw_destroy_bad
    lea r13, [rip+.Lbw_pairs]
    mov ebx, 6
.Lbw_destroy_pair:
    mov r14, [r13]
    mov rdi, [r12+r14]
    test rdi, rdi
    jz .Lbw_destroy_pair_next
    mov rsi, [r12+r14+8]
    add rsi, 4096
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbw_destroy_resource
    mov qword ptr [r12+r14], 0
    mov qword ptr [r12+r14+8], 0
.Lbw_destroy_pair_next:
    add r13, 8
    dec ebx
    jnz .Lbw_destroy_pair
    mov rdi, r12
    mov esi, 8192
    mov eax, 11
    syscall
    jmp .Lbw_destroy_return
.Lbw_destroy_busy:
    mov eax, W_BUSY
    jmp .Lbw_destroy_return
.Lbw_destroy_bad:
    mov eax, W_INVALID
    jmp .Lbw_destroy_return
.Lbw_destroy_resource:
    mov eax, W_RESOURCE
.Lbw_destroy_return:
    W_LEAVE
.balign 8
.Lbw_pairs:
    .quad 64,88,104,120,448,464

/* Invoke copies one immutable start. No request byte selects a code address. */
.global binary_upload_graph_invoke
binary_upload_graph_invoke:
    W_ENTER
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    call .Lbw_validate
    test eax, eax
    jnz .Lbw_invoke_reject
    cmp qword ptr [r12+56], 0
    jne .Lbw_invoke_busy
    test r13, r13
    jz .Lbw_invoke_reject
    cmp r14, W_MAX_INPUT
    ja .Lbw_invoke_reject
    cmp r14, 96
    jb .Lbw_invoke_reject
    cmp qword ptr [r13+8], 1
    jne .Lbw_invoke_reject
    cmp qword ptr [r13+16], 0
    jne .Lbw_invoke_reject
    cmp qword ptr [r12+384], 1
    jne .Lbw_invoke_receipt
    mov rax, 0x313030514a554248
    cmp [r13], rax
    jne .Lbw_invoke_reject
    lea rax, [r14-96]
    cmp [r13+88], rax
    jne .Lbw_invoke_reject
    jmp .Lbw_invoke_admitted
.Lbw_invoke_receipt:
    cmp qword ptr [r12+384], 2
    jne .Lbw_invoke_reject
    cmp r14, 160
    jb .Lbw_invoke_reject
    mov rax, 0x3130305152554248
    cmp [r13], rax
    jne .Lbw_invoke_reject
    lea rax, [r14-160]
    cmp [r13+152], rax
    jne .Lbw_invoke_reject
.Lbw_invoke_admitted:
    cmp qword ptr [r12+192], -1
    je .Lbw_invoke_reject
    lea rdi, [r12+64]
    mov rsi, r14
    call .Lbw_grow
    test eax, eax
    jnz .Lbw_invoke_return
    mov rdi, [r12+64]
    mov rsi, r13
    mov rcx, r14
    rep movsb
    mov rdi, [r12+88]
    mov rcx, [r12+96]
    shr rcx, 3
    xor eax, eax
    rep stosq
    mov rax, [r12+64]
    mov [r12+200], rax
    mov [r12+208], r14
    mov [r12+80], r14
    inc qword ptr [r12+192]
    mov qword ptr [r12+216], 0
    mov qword ptr [r12+248], 0
    mov qword ptr [r12+56], 1
    mov qword ptr [r12+168], 0
    mov qword ptr [r12+176], 0
    jmp .Lbw_invoke_loop
'''
    child=r'''
.Lbw_invoke_child:
    mov rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+48]
    jnz .Lbw_invoke_failed
    mov edx, 5
    lea rcx, [rbp+64]
    mov r8, [rbp+56]
    call .Lbw_emit
    test rax, rax
    jnz .Lbw_invoke_failed
    mov rbx, [rbp+24]
    cmp rbx, 1
    je .Lbw_child_bytes
    cmp qword ptr [rbp+56], 64
    jb .Lbw_invoke_failed
    cmp rbx, 2
    jne .Lbw_child_policy
    cmp qword ptr [r12+384], 1
    jne .Lbw_invoke_failed
    lea rax, [rip+.Lbw_value]
    mov [r12+320], rax
    mov rax, 0x313051534a595048
    cmp [rbp+64], rax
    jne .Lbw_invoke_failed
    jmp .Lbw_child_value_extent
.Lbw_child_policy:
    cmp rbx, 3
    jne .Lbw_invoke_failed
    cmp qword ptr [r12+384], 2
    jne .Lbw_invoke_failed
    lea rax, [rip+.Lbw_policy]
    mov [r12+320], rax
    mov rax, 0x3130305652554248
    cmp [rbp+64], rax
    jne .Lbw_invoke_failed
.Lbw_child_value_extent:
    mov rax, [rbp+80]
    add rax, [rbp+88]
    jc .Lbw_invoke_failed
    mov rbx, rax
    imul rax, rax, 4
    jo .Lbw_invoke_failed
    mov rcx, [rbp+56]
    sub rcx, 64
    cmp rax, rcx
    jne .Lbw_invoke_failed
    imul rax, rbx, 24
    jo .Lbw_invoke_failed
    add rax, 128
    jc .Lbw_invoke_failed
    cmp rax, 4096
    jae .Lbw_child_value_out
    mov eax, 4096
.Lbw_child_value_out:
    mov [r12+328], rax
    imul rax, rbx, 72
    jo .Lbw_invoke_failed
    add rax, 16480
    jc .Lbw_invoke_failed
    mov [r12+336], rax
    jmp .Lbw_child_buffers
.Lbw_child_bytes:
    lea rax, [rip+.Lbw_bytes]
    mov [r12+320], rax
    mov rax, [rbp+56]
    imul rax, rax, 4
    jo .Lbw_invoke_failed
    add rax, 64
    jc .Lbw_invoke_failed
    cmp rax, 512
    jae .Lbw_child_bytes_out
    mov eax, 512
.Lbw_child_bytes_out:
    mov [r12+328], rax
    mov qword ptr [r12+336], 1024
.Lbw_child_buffers:
    cmp qword ptr [r12+328], W_MAX_OUT
    ja .Lbw_invoke_failed
    cmp qword ptr [r12+336], W_MAX_WORK
    ja .Lbw_invoke_failed
    lea rdi, [r12+448]
    mov rsi, [r12+328]
    call .Lbw_grow
    test eax, eax
    jnz .Lbw_invoke_resource
    lea rdi, [r12+464]
    mov rsi, [r12+336]
    call .Lbw_grow
    test eax, eax
    jnz .Lbw_invoke_resource
    mov rdi, [r12+448]
    mov rcx, [r12+328]
    mov eax, 0xa5
    rep stosb
    mov rdi, [r12+464]
    mov rcx, [r12+336]
    xor eax, eax
    rep stosb
    mov edx, 13
    mov rcx, [r12+448]
    mov r8, [r12+328]
    call .Lbw_emit
    test rax, rax
    jnz .Lbw_invoke_failed
    mov edx, 14
    mov rcx, [r12+464]
    mov r8, [r12+336]
    call .Lbw_emit
    test rax, rax
    jnz .Lbw_invoke_failed
    lea rdi, [rbp+64]
    mov rsi, [rbp+56]
    mov rdx, [r12+448]
    mov rcx, [r12+328]
    mov r8, [r12+464]
    mov r9, [r12+336]
    call qword ptr [r12+320]
    cmp rax, 64
    jb .Lbw_invoke_failed
    cmp rax, [r12+328]
    ja .Lbw_invoke_failed
    mov [r12+232], rax
    mov [r12+240], rax
    mov edx, 6
    mov rcx, [r12+448]
    mov r8, [r12+328]
    call .Lbw_emit
    test rax, rax
    jnz .Lbw_invoke_failed
    mov edx, 7
    mov rcx, [r12+464]
    mov r8, [r12+336]
    call .Lbw_emit
    test rax, rax
    jnz .Lbw_invoke_failed
    lea rdi, [r12+120]
    mov rsi, [r12+240]
    add rsi, 96
    call .Lbw_grow
    test eax, eax
    jnz .Lbw_invoke_resource
    mov rdi, [r12+120]
    add rdi, 96
    mov rsi, [r12+448]
    mov rcx, [r12+240]
    rep movsb
    jmp .Lbw_invoke_reply
'''
    final=r'''
.Lbw_invoke_final:
    mov rax, [rbp+24]
    or rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+48]
    jnz .Lbw_invoke_failed
    mov rax, [rbp+16]
    cmp [r12+216], rax
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+56], 64
    jb .Lbw_invoke_failed
    mov rax, [rbp+56]
    add rax, 64
    mov [r12+168], rax
    mov qword ptr [r12+56], 2
    mov eax, 64
    jmp .Lbw_invoke_return
.Lbw_invoke_resource:
    mov eax, W_RESOURCE
    jmp .Lbw_invoke_record_failure
.Lbw_invoke_failed:
    mov eax, W_INVALID
.Lbw_invoke_record_failure:
    mov [r12+176], rax
    mov qword ptr [r12+56], 3
    mov qword ptr [r12+168], 0
    jmp .Lbw_invoke_return
.Lbw_invoke_busy:
    mov eax, W_BUSY
    jmp .Lbw_invoke_return
.Lbw_invoke_reject:
    mov eax, W_INVALID
.Lbw_invoke_return:
    W_LEAVE
'''
    stubs='\n/* Fixed HIA image entries, bound by the complete build manifest. */\n'
    for name in ('json','receipt','bytes','value','policy'):
        stubs+=f'''.balign 16
.Lbw_{name}:
    .byte 0xe9
.global binary_upload_graph_{name}_call_displacement
binary_upload_graph_{name}_call_displacement:
    .long 0
'''
    stubs+='\n.section .note.GNU-stack,"",@progbits\n'
    result=''.join((prefix,create,emit,loop,child,reply,growth,final,stubs)).replace('.Lbw_', '.Lbg_')
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'binary_upload_graph_callable.S').write_text(result)
    proof={'schema':'hepta.runtime.binary-upload-fixed-graph-pump.author.v1',
           'baseline':{'path':str(baseline),**digest(raw)},'assembly':digest(result.encode()),
           'retained_exact_blocks':{key:digest(value.encode()) for key,value in (
             ('guarded-map-and-preserving-grow',span('/* rdi nonzero','/* Fixed graph: callback')),
             ('observational-callback',emit),('owner-growth',growth))},
           'fixed_roots':['json','receipt'],'fixed_leaves':['bytes','value','policy'],
           'leaf_workspace_factor':72,'out_capacity':134217728,'work_capacity':268435456,
           'application_policy_in_native_transport':False,'executed':False}
    (a.output/'AUTHOR.json').write_text(json.dumps(proof,indent=2,sort_keys=True)+'\n')
    print(json.dumps(proof['assembly'],sort_keys=True))

if __name__=='__main__':main()
