#!/usr/bin/env python3
"""Adapt the retained process byte entry to the qualified complete inode ABI."""
import argparse,hashlib,json,re
from pathlib import Path
SHA=lambda b:hashlib.sha256(b).hexdigest()
def pin(b):return dict(bytes=len(b),sha256=SHA(b))

def main():
    p=argparse.ArgumentParser()
    for k in ('runtime','main_build','output'):p.add_argument('--'+k.replace('_','-'),type=Path,required=True)
    a=p.parse_args();original=(a.runtime/'asm/public_binary_write_stdio.S').read_bytes();code=original.decode();edits=[]
    def edit(before,after,count=1):
        nonlocal code
        assert code.count(before)==count,(before,code.count(before))
        positions=[m.start()+i*(len(after)-len(before)) for i,m in enumerate(re.finditer(re.escape(before),code))]
        code=code.replace(before,after);edits.append(dict(before=before,after=after,positions=positions))
    edit('fixed HIA binary-write parent operation.','fixed HIA complete inode operation.')
    edit('    cmp qword ptr [r15+24], 96\n','    cmp qword ptr [r15+24], 256\n')
    edit('0x3130305157504248 /* HBPWQ001 */','0x313051414d4e4948 /* HINMAQ01 */')
    edit('    cmp qword ptr [r12+24], 1\n    jne .Lbwh_fatal\n','')
    edit('    call binary_parent_owner_create\n    cmp rax, -4095\n    jae .Lbwh_fatal\n',
         '    call inode_main_create\n    mov edx, 0xffffffff\n    cmp rax, rdx\n    jbe .Lbwh_fatal\n')
    edit('''    mov r12, [r15]
    cmp qword ptr [r12+56], 2
    jne .Lbwh_fatal
    cmp qword ptr [r12+184], 0
    jne .Lbwh_fatal
    mov r13, [r12+104]
    mov r14, [r12+168]
''','''    mov rdi, [r15]
    call inode_main_output
    mov edx, 0xffffffff
    cmp rax, rdx
    jbe .Lbwh_fatal
    mov r13, rax
    mov rdi, [r15]
    call inode_main_output_length
    mov r14, rax
    mov edx, 0xffff0000
    cmp r14, rdx
    jae .Lbwh_fatal
''')
    edit('0x3130305257504248 /* HBPWR001 */','0x313052414d4e4948 /* HINMAR01 */')
    edit('    cmp r14, 128\n    jb .Lbwh_fatal\n',
         '    cmp r14, 128\n    jb .Lbwh_fatal\n'
         '    mov rax, 0x3130305252554248 /* HBURR001 */\n'
         '    cmp [r13+64], rax\n    je .Lbwh_raw_error\n')
    edit('.Lbwh_format_grow:\n','''.Lbwh_raw_error:
    cmp qword ptr [r13+72], 1
    jne .Lbwh_fatal
    cmp qword ptr [r13+88], 1
    jne .Lbwh_fatal
    mov rax, [r13+80]
    or rax, [r13+96]
    or rax, [r13+104]
    or rax, [r13+112]
    jnz .Lbwh_fatal
    lea rax, [r14-128]
    cmp [r13+120], rax
    jne .Lbwh_fatal
    mov [r15+88], rax
    lea rax, [r13+128]
    mov [r15+80], rax
    mov qword ptr [r15+64], 2
    mov qword ptr [r15+72], 1
    jmp .Lbwh_publish
.Lbwh_format_grow:
''')
    edit('''.Lbwh_error:
    .byte 0xe9
.global public_binary_write_error_call_displacement
public_binary_write_error_call_displacement:
    .long 0
''','''.Lbwh_error:
    jmp inode_stdio_error
''')
    for before,after in [('hia_process_orphans_create','inode_main_process_orphans_create'),
                         ('binary_entropy_create','inode_main_entropy_create'),('binary_parent_owner','inode_main'),
                         ('.Lbwh_','.Linstdio_')]:edit(before,after,code.count(before))
    inverse=code
    for row in reversed(edits):
        for at in reversed(row['positions']):
            assert inverse[at:at+len(row['after'])]==row['after']
            inverse=inverse[:at]+row['before']+inverse[at+len(row['after']):]
    assert inverse.encode()==original
    retained_path=a.runtime/'runtime_support/binary_write/source/parent/dependency/asm/binary_read_body_callable.S'
    retained=retained_path.read_bytes();prefix=retained[:retained.index(b'/* Trusted graph registers:')]
    assert b'.Lbrd_map:' in prefix and b'.Lbrd_grow:' in prefix
    build=json.loads((a.main_build/'BUILD.json').read_bytes());elf=(a.main_build/'inode-main.elf').read_bytes()
    assert pin(elf)==build['native_elf']==dict(bytes=6713344,sha256='75dd287fcb51a3d8646a42ed68184d1cda289f5438b26426731946317f0fd72e')
    wrappers={n:256+build['symbols'][n] for n in ('inode_main_create','inode_main_invoke','inode_main_output',
        'inode_main_output_length','inode_main_release','inode_main_destroy','inode_main_process_orphans_create','inode_main_entropy_create')}
    wrappers['inode_stdio_error']=256+build['symbols']['inode_main_error_call_displacement']-1
    code+='\n.section .text\n    .byte 0xe9\n.global inode_stdio_main_blob_displacement\ninode_stdio_main_blob_displacement:\n.Linstdio_blob_displacement:\n    .long 0\n'
    for name,offset in wrappers.items():
        code+=f'''\n.global {name}
.type {name},@function
{name}:
    lea r11,[rip+.Linstdio_blob_displacement]
    movsxd rax,dword ptr [r11]
    lea r11,[r11+rax+4]
    lea r11,[r11+{offset}]
    jmp r11
.size {name},.-{name}
'''
    code=prefix.decode()+'\n'+code+'\n.section .note.GNU-stack,"",@progbits\n'
    a.output.mkdir(parents=True,exist_ok=False)
    (a.output/'inode_main_stdio.S').write_text(code)
    (a.output/'stdio.preimage.S').write_bytes(original);(a.output/'read_carrier.preimage.S').write_bytes(retained)
    (a.output/'main.BUILD.json').write_bytes((a.main_build/'BUILD.json').read_bytes())
    (a.output/'author.py').write_bytes(Path(__file__).read_bytes())
    proof=dict(schema='hepta.runtime.inode-main-stdio.author.v1',baseline=pin(original),retained_memory_owner=pin(retained),
               retained_memory_prefix=pin(prefix),whole_original_stdio_inverse=True,exact_edits=edits,source=pin(code.encode()),
               wrappers=wrappers,embedded_native=pin(elf),requires_stdin_eof=True,parent_death_signal_unchanged=True,
               public_route_qualified=False,executed=False)
    (a.output/'AUTHOR.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps(proof['source']))
if __name__=='__main__':main()
