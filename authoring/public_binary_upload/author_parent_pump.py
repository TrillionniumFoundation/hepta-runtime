#!/usr/bin/env python3
"""Derive the fixed upload parent carrier from the qualified path owner."""
import argparse,hashlib,json,re
from pathlib import Path

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def main():
    p=argparse.ArgumentParser();p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();source=a.runtime/'runtime_support/binary_write/source/parent/asm/binary_parent_owner_callable.S'
    raw=source.read_bytes();code=raw.decode();edits=[]
    def edit(before,after,count=1):
        nonlocal code
        assert code.count(before)==count,(before,code.count(before))
        positions=[m.start()+i*(len(after)-len(before)) for i,m in enumerate(re.finditer(re.escape(before),code))]
        code=code.replace(before,after);edits.append(dict(before=before,after=after,count=count,after_offsets=positions))
    edit('0x3130494357504248 /* HBPWCI01 */','0x3130494350554248 /* HBUPCI01 */')
    first=code.index('    cmp r14, 96\n',code.index('binary_parent_owner_invoke:'))
    last=code.index('    cmp qword ptr [r12+192], -1\n',first)
    edit(code[first:last],r'''    cmp r14, 176
    jb .Lbp_invoke_reject
    cmp r14, W_MAX_INPUT
    ja .Lbp_invoke_reject
    mov rax, 0x3130305150554248
    cmp [r13], rax
    jne .Lbp_invoke_reject
    cmp qword ptr [r13+8], 1
    jne .Lbp_invoke_reject
    mov rax, [r13+24]
    cmp rax, 1
    jb .Lbp_invoke_reject
    cmp rax, 3
    ja .Lbp_invoke_reject
    mov rax, [r13+16]
    or rax, [r13+120]
    or rax, [r13+128]
    or rax, [r13+136]
    or rax, [r13+144]
    or rax, [r13+152]
    or rax, [r13+160]
    or rax, [r13+168]
    jnz .Lbp_invoke_reject
    lea rax, [r14-176]
    cmp [r13+88], rax
    jne .Lbp_invoke_reject
    mov ecx, 32
.Lbp_invoke_field:
    cmp ecx, 64
    je .Lbp_invoke_field_next
    cmp [r13+rcx], rax
    ja .Lbp_invoke_reject
    sub rax, [r13+rcx]
.Lbp_invoke_field_next:
    add ecx, 8
    cmp ecx, 80
    jbe .Lbp_invoke_field
    test rax, rax
    jnz .Lbp_invoke_reject
    cmp qword ptr [r13+64], 1
    ja .Lbp_invoke_reject
    cmp qword ptr [r13+64], 0
    jne .Lbp_invoke_prior_ok
    cmp qword ptr [r13+48], 0
    jne .Lbp_invoke_reject
.Lbp_invoke_prior_ok:
    cmp qword ptr [r13+112], 15
    ja .Lbp_invoke_reject
    test qword ptr [r13+112], 1
    jnz .Lbp_invoke_size_present
    cmp qword ptr [r13+96], 0
    jne .Lbp_invoke_reject
.Lbp_invoke_size_present:
    test qword ptr [r13+112], 2
    jnz .Lbp_invoke_data_present
    cmp qword ptr [r13+104], 0
    jne .Lbp_invoke_reject
.Lbp_invoke_data_present:
    test qword ptr [r13+112], 4
    jnz .Lbp_invoke_sha_present
    cmp qword ptr [r13+56], 0
    jne .Lbp_invoke_reject
.Lbp_invoke_sha_present:
    test qword ptr [r13+112], 8
    jnz .Lbp_invoke_fields_done
    cmp qword ptr [r13+80], 0
    jne .Lbp_invoke_reject
.Lbp_invoke_fields_done:
''')
    edit('    mov rax, 0x3130305344524248\n    cmp [rbp+64], rax\n    je .Lbp_invoke_error_magic',r'''    mov rax, 0x3130305252554248
    cmp [rbp+64], rax
    jne .Lbp_invoke_original_error
    cmp qword ptr [rbp+72], 1
    jne .Lbp_invoke_failed
    cmp qword ptr [rbp+88], 1
    jne .Lbp_invoke_failed
    mov rax, [rbp+80]
    or rax, [rbp+96]
    or rax, [rbp+104]
    or rax, [rbp+112]
    jnz .Lbp_invoke_failed
    jmp .Lbp_invoke_error_extent
.Lbp_invoke_original_error:
    mov rax, 0x3130305344524248
    cmp [rbp+64], rax
    je .Lbp_invoke_error_magic''')
    edit('    mov rax, [rbp+56]\n    sub rax, 64\n    cmp [rbp+120], rax','.Lbp_invoke_error_extent:\n    mov rax, [rbp+56]\n    sub rax, 64\n    cmp [rbp+120], rax')
    for before,after in [('0x3130305157504248','0x3130305150554248'),('0x3130305257504248','0x3130305250554248')]:
        edit(before,after,code.count(before))
    inverse=code
    for row in reversed(edits):
        for at in reversed(row['after_offsets']):
            assert inverse[at:at+len(row['after'])]==row['after']
            inverse=inverse[:at]+row['before']+inverse[at+len(row['after']):]
    assert inverse==raw.decode()
    code=code.replace('binary_parent_owner','binary_upload_parent').replace('binary_write_body','binary_upload_body')
    code=code.replace('.Lbp_','.Lbup_').replace('.Lbw_','.Lbu_').replace('W_','U_').replace('P_MAGIC','UP_MAGIC')
    a.output.mkdir(parents=True,exist_ok=False);(a.output/'binary_upload_parent_callable.S').write_text(code)
    proof=dict(schema='hepta.runtime.binary-upload-parent-pump.author.v1',baseline={'path':str(source),**pin(raw)},assembly=pin(code.encode()),
        explicit_edits=edits,whole_original_inverse=True,request='HBUPQ001',response='HBUPR001',
        path_policy_in_hia=True,unresolved_path_tokens_still_require_process_exit=True,
        native_application_policy=False,executed=False,public_route=False)
    (a.output/'AUTHOR.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps(proof['assembly'],sort_keys=True))

if __name__=='__main__':main()
