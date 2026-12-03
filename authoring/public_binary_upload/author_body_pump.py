#!/usr/bin/env python3
"""Mechanical upload syscall/child delta over the complete retained writer."""
import argparse,hashlib,json,re
from pathlib import Path

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def main():
    p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();source=a.runtime/'runtime_support/binary_write/source/parent/dependency/asm/binary_write_body_callable.S'
    raw=source.read_bytes();code=raw.decode();edits=[]
    def edit(before,after,count=1):
        nonlocal code
        assert code.count(before)==count,(before,code.count(before))
        positions=[m.start()+i*(len(after)-len(before)) for i,m in enumerate(re.finditer(re.escape(before),code))]
        code=code.replace(before,after)
        edits.append(dict(before=before,after=after,count=count,after_offsets=positions))
    edit('0x3130494354574248 /* HBWTCI01 */','0x3130494342554248 /* HBUBCI01 */')
    edit('    mov [r12+392], rax\n    mov rax, r12',r'''    mov [r12+392], rax
    mov rdi, r13
    mov rsi, r14
    mov rdx, r15
    mov rcx, [r12+408]
    call binary_upload_meta_create
    cmp rax, -4095
    jae .Lbw_create_fail
    mov [r12+608], rax
    mov rdi, r13
    mov rsi, r14
    call binary_upload_receipt_create
    cmp rax, -4095
    jae .Lbw_create_fail
    mov [r12+616], rax
    mov rax, r12''')
    edit('    mov rdi, [r12+384]\n    test rdi, rdi\n    jz .Lbw_destroy_publish',r'''    mov rdi, [r12+616]
    test rdi, rdi
    jz .Lbw_destroy_metadata
    call binary_upload_graph_destroy
    test rax, rax
    jnz .Lbw_destroy_resource
    mov qword ptr [r12+616], 0
.Lbw_destroy_metadata:
    mov rdi, [r12+608]
    test rdi, rdi
    jz .Lbw_destroy_read
    call binary_upload_meta_destroy
    test rax, rax
    jnz .Lbw_destroy_resource
    mov qword ptr [r12+608], 0
.Lbw_destroy_read:
    mov rdi, [r12+384]
    test rdi, rdi
    jz .Lbw_destroy_publish''')
    edit('    cmp rbx, 13\n    ja .Lbw_cap_bad','    cmp rbx, 15\n    ja .Lbw_cap_bad\n    cmp rbx, 14\n    je .Lbw_cap_upload_seek_fields\n    cmp rbx, 15\n    je .Lbw_cap_upload_read_fields')
    edit('.Lbw_cap_seek_fields:\n',r'''.Lbw_cap_upload_seek_fields:
    cmp qword ptr [rbp+56], 0
    jne .Lbw_cap_bad
    cmp qword ptr [rbp+40], 0
    jl .Lbw_cap_bad
    jmp .Lbw_cap_owned
.Lbw_cap_upload_read_fields:
    cmp qword ptr [rbp+56], 0
    jne .Lbw_cap_bad
    cmp qword ptr [rbp+40], 1048576
    ja .Lbw_cap_bad
    jmp .Lbw_cap_owned
.Lbw_cap_seek_fields:
''')
    edit('    cmp rbx, 12\n    je .Lbw_cap_fsync\n    jmp .Lbw_cap_bad','''    cmp rbx, 12
    je .Lbw_cap_fsync
    cmp rbx, 14
    je .Lbw_cap_upload_seek
    cmp rbx, 15
    je .Lbw_cap_upload_read
    jmp .Lbw_cap_bad''')
    edit('    mov ecx, 46','    mov ecx, 79',2)
    edit('    mov edx, 657601','    mov edx, 657474')
    edit('    cmp qword ptr [rbp+56], 46','    cmp qword ptr [rbp+56], 79')
    edit('    mov esi, 46','    mov esi, 79')
    edit('.Lbw_cap_unlink:\n',r'''.Lbw_cap_upload_seek:
    mov rdi, [rbp+32]
    mov rsi, [rbp+40]
    xor edx, edx
    mov eax, 8
    syscall
    mov [r12+232], rax
    jmp .Lbw_cap_ok
.Lbw_cap_upload_read:
    lea rdi, [r12+120]
    mov rsi, [rbp+40]
    add rsi, 96
    call .Lbw_grow
    test eax, eax
    jnz .Lbw_cap_resource
    mov rdi, [rbp+32]
    mov rsi, [r12+120]
    add rsi, 96
    mov rdx, [rbp+40]
    xor eax, eax
    syscall
    mov [r12+232], rax
    cmp rax, -4095
    jae .Lbw_cap_ok
    cmp rax, [rbp+40]
    ja .Lbw_cap_bad
    mov [r12+240], rax
    jmp .Lbw_cap_ok
.Lbw_cap_unlink:
''')
    first=code.index('    cmp r14, 96\n',code.index('binary_write_body_invoke:'))
    last=code.index('    cmp qword ptr [r12+192], -1\n',first)
    edit(code[first:last],r'''    cmp r14, 160
    jb .Lbw_invoke_reject
    cmp r14, W_MAX_INPUT
    ja .Lbw_invoke_reject
    test r13, r13
    jz .Lbw_invoke_reject
    mov rax, 0x3130305142554248
    cmp [r13], rax
    jne .Lbw_invoke_reject
    cmp qword ptr [r13+8], 1
    jne .Lbw_invoke_reject
    mov rax, [r13+24]
    cmp rax, 1
    jb .Lbw_invoke_reject
    cmp rax, 3
    ja .Lbw_invoke_reject
    mov rax, [r13+16]
    or rax, [r13+32]
    or rax, [r13+120]
    or rax, [r13+128]
    or rax, [r13+136]
    or rax, [r13+144]
    or rax, [r13+152]
    jnz .Lbw_invoke_reject
    lea rax, [r14-160]
    cmp [r13+88], rax
    jne .Lbw_invoke_reject
    mov ecx, 40
.Lbw_invoke_field:
    cmp ecx, 64
    je .Lbw_invoke_field_next
    cmp [r13+rcx], rax
    ja .Lbw_invoke_reject
    sub rax, [r13+rcx]
.Lbw_invoke_field_next:
    add ecx, 8
    cmp ecx, 80
    jbe .Lbw_invoke_field
    test rax, rax
    jnz .Lbw_invoke_reject
    cmp qword ptr [r13+64], 1
    ja .Lbw_invoke_reject
    cmp qword ptr [r13+64], 0
    jne .Lbw_invoke_prior_ready
    cmp qword ptr [r13+48], 0
    jne .Lbw_invoke_reject
.Lbw_invoke_prior_ready:
''')
    edit('    mov rbx, [r12+408]\n    cmp qword ptr [rbx+56], 0\n    jne .Lbw_invoke_reject',r'''    mov rbx, [r12+408]
    cmp qword ptr [rbx+56], 0
    jne .Lbw_invoke_reject
    mov rbx, [r12+608]
    cmp qword ptr [rbx+56], 0
    jne .Lbw_invoke_reject
    mov rbx, [r12+616]
    cmp qword ptr [rbx+56], 0
    jne .Lbw_invoke_reject''')
    edit('    cmp rbx, 3\n    jbe .Lbw_child_direct','    cmp rbx, 3\n    jbe .Lbw_child_direct\n    cmp rbx, 7\n    jae .Lbw_child_upload')
    edit('.Lbw_child_publish:\n',r'''.Lbw_child_upload:
    cmp qword ptr [rbp+40], 0
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+56], 160
    jb .Lbw_invoke_failed
    cmp qword ptr [rbp+72], 1
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+80], 0
    jne .Lbw_invoke_failed
    cmp rbx, 7
    je .Lbw_child_metadata
    cmp rbx, 8
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+32], 0
    jne .Lbw_invoke_failed
    mov rax, 0x3130305152554248
    cmp [rbp+64], rax
    jne .Lbw_invoke_failed
    mov rax, [r12+616]
    mov [r12+360], rax
    mov qword ptr [r12+368], 8
    mov rdi, rax
    lea rsi, [rbp+64]
    mov rdx, [rbp+56]
    call binary_upload_graph_invoke
    cmp rax, 64
    jne .Lbw_invoke_failed
    mov rdi, [r12+616]
    mov esi, 8
    jmp .Lbw_child_copied
.Lbw_child_metadata:
    cmp qword ptr [rbp+56], 179
    jb .Lbw_invoke_failed
    mov rax, [rbp+32]
    cmp rax, [r12+344]
    jne .Lbw_invoke_failed
    mov rax, 0x313030514d554248
    cmp [rbp+64], rax
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+96], 0
    jne .Lbw_invoke_failed
    mov rax, [r12+608]
    mov [r12+360], rax
    mov qword ptr [r12+368], 7
    mov rdi, rax
    mov rsi, [r12+344]
    lea rdx, [rbp+64]
    mov rcx, [rbp+56]
    call binary_upload_meta_invoke_at
    cmp rax, 64
    jne .Lbw_invoke_failed
    mov rdi, [r12+608]
    mov esi, 7
    jmp .Lbw_child_copied
.Lbw_child_publish:
''')
    edit('    cmp rsi, 6\n    je .Lbw_release_read','    cmp rsi, 6\n    je .Lbw_release_read\n    cmp rsi, 7\n    je .Lbw_release_metadata\n    cmp rsi, 8\n    je .Lbw_release_receipt')
    edit('.Lbw_release_read:\n    jmp binary_read_body_release','.Lbw_release_read:\n    jmp binary_read_body_release\n.Lbw_release_metadata:\n    jmp binary_upload_meta_release\n.Lbw_release_receipt:\n    jmp binary_upload_graph_release')
    edit('    mov rax, 0x3130305344524248\n    cmp [rbp+64], rax\n    je .Lbw_invoke_error_magic',r'''    mov rax, 0x3130305252554248
    cmp [rbp+64], rax
    jne .Lbw_invoke_original_error
    cmp qword ptr [rbp+72], 1
    jne .Lbw_invoke_failed
    cmp qword ptr [rbp+88], 1
    jne .Lbw_invoke_failed
    mov rax, [rbp+80]
    or rax, [rbp+96]
    or rax, [rbp+104]
    or rax, [rbp+112]
    jnz .Lbw_invoke_failed
    jmp .Lbw_invoke_error_extent
.Lbw_invoke_original_error:
    mov rax, 0x3130305344524248
    cmp [rbp+64], rax
    je .Lbw_invoke_error_magic''')
    edit('    mov rax, [rbp+56]\n    sub rax, 64\n    cmp [rbp+120], rax','.Lbw_invoke_error_extent:\n    mov rax, [rbp+56]\n    sub rax, 64\n    cmp [rbp+120], rax')
    for before,after in [('0x3130305154574248','0x3130305142554248'),('0x3130305254574248','0x3130305242554248')]:
        edit(before,after,code.count(before))
    original_restored=code
    for row in reversed(edits):
        for at in reversed(row['after_offsets']):
            assert original_restored[at:at+len(row['after'])]==row['after'],at
            original_restored=original_restored[:at]+row['before']+original_restored[at+len(row['after']):]
    assert original_restored==raw.decode(),'complete mechanical inverse differs'
    code=code.replace('binary_write_body','binary_upload_body').replace('.Lbw_','.Lbu_').replace('W_','U_')
    a.output.mkdir(parents=True,exist_ok=False);(a.output/'binary_upload_body_callable.S').write_text(code)
    proof=dict(schema='hepta.runtime.binary-upload-body-pump.author.v1',baseline={'path':str(source),**pin(raw)},assembly=pin(code.encode()),
        explicit_edits=edits,closed_effects=list(range(1,16)),closed_children=list(range(1,9)),
        new_effects={'14':'owned staging lseek SET','15':'owned staging read including zero'},
        staging_flags=657474,temp_name_bytes=78,native_application_policy=False,executed=False)
    proof['whole_original_inverse']=True
    (a.output/'AUTHOR.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
    print(json.dumps(proof['assembly'],sort_keys=True))

if __name__=='__main__':main()
