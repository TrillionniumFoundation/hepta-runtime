#!/usr/bin/env python3
"""Add only fixed lock-buffer allocation effects to the upload carrier."""
import argparse,hashlib,json,re
from pathlib import Path

def pin(raw):return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def main():
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    raw=a.source.read_bytes();assert pin(raw)=={'bytes':34116,'sha256':'962a4d053ccc1248acc6fab0a788398284666f81821b884b95f2ce0a9ae48cb2'}
    code=raw.decode();edits=[]
    def edit(before,after,count=1):
        nonlocal code
        assert code.count(before)==count,(before,code.count(before))
        positions=[m.start()+i*(len(after)-len(before)) for i,m in enumerate(re.finditer(re.escape(before),code))]
        code=code.replace(before,after);edits.append(dict(before=before,after=after,count=count,after_offsets=positions))
    edit('    or rax, [rdi+368]\n    jnz .Lbu_release_bad','    or rax, [rdi+368]\n    or rax, [rdi+624]\n    or rax, [rdi+632]\n    or rax, [rdi+640]\n    jnz .Lbu_release_bad')
    edit('    lea r13, [rip+.Lbu_pairs]\n    mov ebx, 6','    lea r13, [rip+.Lbu_pairs]\n    mov ebx, 7')
    edit('    .quad 64,88,104,120,448,464','    .quad 64,88,104,120,448,464,624')
    edit('    cmp rbx, 15\n    ja .Lbu_cap_bad','''    cmp rbx, 17
    ja .Lbu_cap_bad
    cmp rbx, 16
    je .Lbu_cap_lock_reserve
    cmp rbx, 17
    je .Lbu_cap_lock_release''')
    edit('.Lbu_cap_upload_seek_fields:\n',r'''.Lbu_cap_lock_reserve:
    cmp qword ptr [rbp+56], 0
    jne .Lbu_cap_bad
    mov rax, [r12+624]
    or rax, [r12+632]
    or rax, [r12+640]
    jnz .Lbu_cap_bad
    mov rdi, [rbp+32]
    call .Lbu_fd_find
    cmp rax, -1
    je .Lbu_cap_bad
    cmp qword ptr [r12+512+rax*8], 2
    jne .Lbu_cap_bad
    mov r13, [rbp+40]
    cmp r13, 131072
    jb .Lbu_cap_bad
    cmp r13, 8388608
    ja .Lbu_cap_bad
    lea r14, [r13+4095]
    and r14, -4096
    mov rdi, r14
    call .Lbu_map
    cmp rax, -4095
    jae .Lbu_cap_lock_reserve_error
    mov [r12+624], rax
    mov [r12+632], r14
    mov [r12+640], r13
    jmp .Lbu_cap_ok
.Lbu_cap_lock_reserve_error:
    mov [r12+232], rax
    jmp .Lbu_cap_ok
.Lbu_cap_lock_release:
    mov rax, [rbp+32]
    or rax, [rbp+40]
    or rax, [rbp+56]
    or rax, [r12+184]
    jnz .Lbu_cap_bad
    mov rdi, [r12+624]
    test rdi, rdi
    jz .Lbu_cap_bad
    test rdi, 4095
    jnz .Lbu_cap_bad
    mov rax, [r12+640]
    cmp rax, 131072
    jb .Lbu_cap_bad
    cmp rax, 8388608
    ja .Lbu_cap_bad
    add rax, 4095
    and rax, -4096
    cmp rax, [r12+632]
    jne .Lbu_cap_bad
    lea rsi, [rax+4096]
    mov eax, 11
    syscall
    test rax, rax
    jnz .Lbu_cap_resource
    mov qword ptr [r12+624], 0
    mov qword ptr [r12+632], 0
    mov qword ptr [r12+640], 0
    jmp .Lbu_cap_ok
.Lbu_cap_upload_seek_fields:
''')
    edit('.Lbu_invoke_prior_ready:\n','.Lbu_invoke_prior_ready:\n    mov rax, [r12+624]\n    or rax, [r12+632]\n    or rax, [r12+640]\n    jnz .Lbu_invoke_reject\n')
    edit('.Lbu_invoke_final:\n','.Lbu_invoke_final:\n    mov rax, [r12+624]\n    or rax, [r12+632]\n    or rax, [r12+640]\n    jnz .Lbu_invoke_failed\n')
    inverse=code
    for row in reversed(edits):
        for at in reversed(row['after_offsets']):
            assert inverse[at:at+len(row['after'])]==row['after']
            inverse=inverse[:at]+row['before']+inverse[at+len(row['after']):]
    assert inverse==raw.decode()
    a.output.mkdir(parents=True,exist_ok=False);(a.output/'binary_upload_body_callable.S').write_text(code)
    proof=dict(schema='hepta.runtime.binary-upload-body-314-carrier.author.v1',baseline={'path':str(a.source),**pin(raw)},assembly=pin(code.encode()),
        explicit_edits=edits,whole_original_inverse=True,closed_effects=list(range(1,18)),
        lock_buffer={'pointer':624,'rounded_bytes':632,'requested_bytes':640,'reserve_effect':16,'release_effect':17},
        allocation_errno_is_returned_to_hia=True,private_fault_destroy_closes_owned_then_frees_scratch=True,
        application_policy_changed=False,executed=False,public_route=False)
    (a.output/'AUTHOR.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps(proof['assembly']))
if __name__=='__main__':main()
