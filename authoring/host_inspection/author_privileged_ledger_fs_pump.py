#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive an isolated ledger byte pump with the complete old transport inverse."""
from pathlib import Path
from hashlib import sha256
import argparse,json
def pin(raw):return {'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime;out=a.output;out.mkdir(parents=True,exist_ok=False)
 old=(r/'asm/jobs_audit_pump.S').read_bytes();canonical=(r/'asm/jobs_audit_canonical.S').read_bytes()
 assert sha256(old).hexdigest()=='521e18f1f521208699b4e746d868f30b812e6adfa670e305cdcb25e5540e3ffd'
 text=old.decode();edits=[]
 def edit(before,after):
  nonlocal text
  assert text.count(before)==1,(before,text.count(before));text=text.replace(before,after);edits.append({'before':before,'after':after})
 edit('    cmp rax, 22\n    ja ja_invoke_bad\n','    cmp rax, 23\n    ja ja_invoke_bad\n')
 before='    mov rcx, 0x31304d4746435248 /* HRCFGM01 */\n'
 after='    mov rcx, 0x31303052464c5048 /* HPLFR001 */\n    cmp [rdx], rcx\n    je ja_ledger_result\n'+before
 edit(before,after)
 addition=r'''
/* The new byte frame carries opaque complete record bytes or original text.
 * It grants no audit publication readiness. Only HIA selects its status. */
ja_ledger_result:
    cmp rax,64
    jb ja_invoke_bad
    cmp qword ptr [rdx+8],1
    jne ja_invoke_bad
    cmp qword ptr [rdx+16],3
    ja ja_invoke_bad
    lea rcx,[rax-64]
    cmp [rdx+24],rcx
    jne ja_invoke_bad
    mov rcx,[rdx+32]
    or rcx,[rdx+40]
    or rcx,[rdx+48]
    or rcx,[rdx+56]
    jnz ja_invoke_bad
    mov rcx,[rdx+16]
    cmp rcx,1
    je ja_ledger_empty
    cmp rcx,2
    jne ja_ledger_admitted
ja_ledger_empty:
    cmp rax,64
    jne ja_invoke_bad
ja_ledger_admitted:
    mov qword ptr [rbx+128],0
    jmp ja_result_ready
'''
 edit('\nja_namespace_return:\n',addition+'\nja_namespace_return:\n')
 rename=r'''
/* Op 23: rename two independently checked NUL-terminated workspace paths. */
ja_rename:
    JA_ZEROS 56,1
    mov rdi,[r14+24]
    mov rsi,[r14+32]
    call ja_path
    mov r12,rax
    mov rdi,[r14+40]
    mov rsi,[r14+48]
    call ja_path
    mov rdi,r12
    mov rsi,rax
    mov eax,82
    syscall
    jmp ja_kernel_return
'''
 edit('\n/* Canonicalization is an effectful fixed child.',rename+'\n/* Canonicalization is an effectful fixed child.')
 edit('    .long ja_namespace - ja_effect_table, ja_errno - ja_effect_table\n','    .long ja_namespace - ja_effect_table, ja_errno - ja_effect_table\n    .long ja_rename - ja_effect_table\n')
 restored=text
 for row in reversed(edits):
  assert restored.count(row['after'])==1;restored=restored.replace(row['after'],row['before'])
 assert restored.encode()==old
 def renamed(v):return v.replace('jobs_audit_','host_ledger_fs_').replace('ja_','hlf_').replace('JA_','HLF_')
 def inverse(v):return v.replace('host_ledger_fs_','jobs_audit_').replace('hlf_','ja_').replace('HLF_','JA_')
 pump=renamed(text).encode();canon=renamed(canonical.decode()).encode()
 assert inverse(pump.decode())==text and inverse(canon.decode()).encode()==canonical
 (out/'host_privileged_ledger_fs_pump.S').write_bytes(pump);(out/'host_privileged_ledger_fs_canonical.S').write_bytes(canon)
 proof={'schema':'hepta.runtime.host-privileged-ledger-fs.pump-author.v1','original_pump':pin(old),'original_canonical':pin(canonical),'pump':pin(pump),'canonical':pin(canon),'exact_semantic_free_boundary_edits':edits,'whole_original_pump_inverse_exact':True,'whole_original_canonical_namespace_inverse_exact':True,'original_22_effects_preserved':True,'new_effect':{'opcode':23,'syscall':'rename','arguments':['old_offset','old_length','new_offset','new_length',0]},'new_response_magic':'HPLFR001','independent_namespace':'host_ledger_fs_','runtime_libraries_required':False,'actual_physical_qualified':False,'author':pin(Path(__file__).read_bytes())}
 (out/'host_privileged_ledger_fs_pump_composition.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps({'pump':pin(pump),'canonical':pin(canon),'whole_old_inverse':True}),flush=True)
if __name__=='__main__':main()
