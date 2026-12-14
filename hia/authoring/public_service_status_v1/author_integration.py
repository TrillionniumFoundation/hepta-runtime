#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Append an owned service pair to the exact public HIA Worker graph.

The original prefix and every previous global slot are recoverable byte for
byte. The descriptor arena is relocated before slot 120 is admitted, since
the old continuation area would otherwise overlap its descriptor table.
"""
from pathlib import Path
import argparse
import hashlib
import importlib.util
import json
import re


def identity(raw):
 return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def derive(root,base,base_proof):
 assert base_proof['schema']=='hepta.runtime.public-hia-worker.persistent-service-integration.v1'
 assert identity(base)==base_proof['assembled_source'] and base_proof['whole_original_prefix_inverse_exact']
 assert base_proof['queued_hia_pair']==[98,99] and base_proof['pure_result']==100
 original=base.decode();current=original;edits=[]
 def replace(old,new):
  nonlocal current
  assert current.count(old)==1,(old,current.count(old))
  current=current.replace(old,new,1);edits.append((old,new))
 replace('.equ RG_SLOTS, 101\n','.equ RG_SLOTS, 128\n')
 replace('.equ RG_ENGINE, 16384\n','.equ RG_ENGINE, 32768\n')
 replace('.equ RG_TABLE, 8192\n','.equ RG_TABLE, 16384\n')
 replace('.equ RG_WORK_HIGH, 15872\n','.equ RG_WORK_HIGH, 24576\n')
 replace('.equ RG_OUTPUT_HIGH, 15880\n','.equ RG_OUTPUT_HIGH, 24584\n.equ RG_SERVICE_CELL,24592\n')
 replace('    .zero 808 /* 101 fixed slots, including the HIA Worker pair and result. */',
         '    .zero 1024 /* 128 fixed slots, with separately owned service queries. */')
 replace('.equ PM_HIA_HUB,1240\n','.equ PM_HIA_HUB,1240\n.equ PM_SERVICE_HUB,1248\n'
         '.equ PN_SVC_ACTIVE,2944\n.equ PN_SVC_DESCRIPTORS,2976\n.equ PN_SVC_CONTINUATIONS,3104\n'
         '.equ PN_SVC_CONTEXT,3232\n.equ PN_SVC_WORKMAP,3240\n.equ PN_SVC_OUTMAP,3248\n')
 replace('    mov [r15 + 504], rdi\n','    mov [r15 + 504], rdi\n'
         '    lea rdi, [r12 + PM_SERVICE_HUB]\n    mov [r15 + RG_SERVICE_CELL], rdi\n')
 replace('    or rax, [r15 + 504] /* The process HIA service cell must be detached. */\n',
         '    or rax, [r15 + 504] /* The process HIA service cell must be detached. */\n'
         '    or rax, [r15 + RG_SERVICE_CELL] /* The process service query cell must be detached. */\n')
 replace('    call runtime_hia_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n',
         '    call runtime_hia_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n'
         '    call runtime_service_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n')
 replace('    cmp ebp, 99\n    je runtime_grow_hia_body_dispatch\n',
         '    cmp ebp, 121\n    je runtime_grow_service_body_dispatch\n'
         '    cmp ebp, 99\n    je runtime_grow_hia_body_dispatch\n')
 replace('    cmp ebp, 99\n    je runtime_grow_resume_hia_body\n',
         '    cmp ebp, 121\n    je runtime_grow_resume_service_body\n'
         '    cmp ebp, 99\n    je runtime_grow_resume_hia_body\n')
 replace('runtime_grow_resume_hia_body:\n',
         'runtime_grow_resume_service_body:\n    cmp qword ptr [r12 + 8], 0\n'
         '    jne runtime_grow_bad_early\n    mov rdx, [rsp + 80]\n'
         '    call runtime_service_public_resume\n    jmp runtime_grow_done\n\n'
         'runtime_grow_resume_hia_body:\n')
 replace('runtime_grow_hia_body_dispatch:\n',
         'runtime_grow_service_body_dispatch:\n    call runtime_service_public_owned\n'
         '    jmp runtime_grow_done\n\nruntime_grow_hia_body_dispatch:\n')
 replace('    cmp esi, 98\n    je runtime_grow_extract_chain_ok\n',
         '    cmp esi, 98\n    je runtime_grow_extract_chain_ok\n'
         '    cmp esi, 120\n    je runtime_grow_extract_chain_ok\n')
 replace('runtime_grow_hia_chain_98:\n    cmp edi, 98\n',
         'runtime_grow_service_chain_120:\n    cmp edi, 120\n    jne runtime_grow_original_hia_chain_98\n'
         '    cmp esi, 121\n    jne runtime_grow_extract_chain_bad\n    jmp runtime_grow_extract_chain_ok\n'
         'runtime_grow_hia_chain_98:\n    jmp runtime_grow_service_chain_120\n'
         'runtime_grow_original_hia_chain_98:\n    cmp edi, 98\n')
 replace('    mov r13, [rbx + 32]\n    cmp ebp, 98\n',
         '    mov r13, [rbx + 32]\n    cmp ebp, 120\n    je runtime_grow_gateway_result\n'
         '    cmp ebp, 122\n    je runtime_grow_service_params_result\n'
         '    cmp ebp, 125\n    je runtime_grow_gateway_result\n    cmp ebp, 98\n')
 # This is exactly the existing typed Vec extent/capacity boundary, with only
 # its private result tag and local labels changed.
 start=original.index('runtime_grow_multi_read_params_result:\n')
 end=original.index('runtime_grow_multi_read_plan_result:\n',start)
 typed=original[start:end].replace('runtime_grow_multi_read_','runtime_grow_service_')
 typed=typed.replace('0x3130305250524d48','0x'+int.from_bytes(b'SVCPR001','little').to_bytes(8,'big').hex())
 replace('runtime_grow_multi_read_params_result:\n',typed+'runtime_grow_multi_read_params_result:\n')
 replace('runtime_grow_target:\nruntime_grow_target_flat:\n',
         'runtime_grow_target:\nruntime_grow_target_flat:\n'
         '    cmp edi, 120\n    je runtime_grow_target_service_gateway\n')
 replace('runtime_grow_target_hia_gateway:\n',
         'runtime_grow_target_service_gateway:\n    cmp rsi, 6\n    ja runtime_grow_target_invalid\n'
         '    lea rdx, [rip + runtime_grow_service_gateway_targets]\n    jmp runtime_grow_target_byte\n'
         'runtime_grow_target_hia_gateway:\n')
 replace('runtime_grow_target_frontend:\n    cmp rsi, 33\n',
         'runtime_grow_target_frontend:\n    cmp rsi, 40\n')
 replace('    .quad 0, 0 /* 99 owned service transport, 100 pure response admission */\n',
         '    .quad 0, 0 /* 99 owned service transport, 100 pure response admission */\n'
         '    .zero 152 /* 101..119 remain reserved for request ownership. */\n'
         '    .ascii "SVCGWA01" /* 120 service gateway */\n'
         '    .zero 56 /* 121 owned SSH; 122..125 pure/fixed service inputs; 126..127 reserved. */\n'
         'runtime_grow_service_gateway_targets:\n    .byte 122, 11, 121, 77, 10, 81, 125\n')
 replace('    .byte 98, 98, 98, 98, 98, 98, 98, 98, 98, 98, 98\n',
         '    .byte 98, 98, 98, 98, 98, 98, 98, 98, 98, 98, 98\n'
         '    .byte 0, 0, 0, 0, 0, 0, 120 /* selectors34..39 reserved; service40 */\n')
 replace('    mov r8,[rbp+PN_HIA_ACTIVE]\n    cmp r8,1\n    ja public_span_fail\n    add rcx,r8\n',
         '    mov r8,[rbp+PN_HIA_ACTIVE]\n    cmp r8,1\n    ja public_span_fail\n    add rcx,r8\n'
         '    mov r8,[rbp+PN_SVC_ACTIVE]\n    cmp r8,1\n    ja public_span_fail\n    add rcx,r8\n')
 replace('    lea rax,[rcx+rcx*4]\npp_kind_done:\n',
         '    lea rax,[rcx+rcx*4]\n    test rax,rax\n    jnz pp_kind_done\n'
         '    mov rcx,[rbp+PN_SVC_ACTIVE]\n    imul rax,rcx,6\npp_kind_done:\n')
 for label in ('ps_detach_done','ps_restore_done','pf_detach_done','pf_restore_done'):
  anchor='    cmp eax,5\n    je '+label+' /* HIA service owns no local Scope or write fence. */\n'
  replace(anchor,anchor+'    cmp eax,6\n    je '+label+' /* Service query owns no local Scope or write fence. */\n')
 replace('    cmp rax,98\n    je pump_accept_hia_wait\n',
         '    cmp rax,120\n    je pump_accept_service_wait\n    cmp rax,98\n    je pump_accept_hia_wait\n')
 replace('pump_accept_hia_wait:\n',
         'pump_accept_service_wait:\n    mov qword ptr [rbp+PN_SVC_ACTIVE],1\n'
         '    jmp pump_accept_frontend_returned\npump_accept_hia_wait:\n')
 replace('    cmp eax,5\n    je pump_handle_hia_wait\n',
         '    cmp eax,6\n    je pump_handle_service_wait\n    cmp eax,5\n    je pump_handle_hia_wait\n')
 replace('pump_handle_hia_wait:\n',
         'pump_handle_service_wait:\n    mov rdi,rbp\n    call pump_service_status_pending\n'
         '    jmp pump_frontend_done\npump_handle_hia_wait:\n')
 replace('    cmp eax,5\n    je pump_resume_hia_prepare\n',
         '    cmp eax,6\n    je pump_resume_service_prepare\n    cmp eax,5\n    je pump_resume_hia_prepare\n')
 replace('pump_resume_hia_prepare:\n',
         'pump_resume_service_prepare:\n    mov rdi,rbp\n    mov rsi,r13\n'
         '    call pump_resume_service_status\n    PM_RETURN\npump_resume_hia_prepare:\n')
 for event in ('detach','restore','retire'):
  replace(f'    call pump_hia_{event}\n',f'    call pump_hia_{event}\n    mov rdi,rbp\n    call pump_service_status_{event}\n')
 replace('    call pump_service_hia\n','    call pump_service_hia\n    call pump_service_status_poll\n')
 replace('    call pump_hia_clear_idle\n    mov qword ptr [r15+504],0\n',
         '    call pump_hia_clear_idle\n    call pump_service_status_clear_idle\n'
         '    mov qword ptr [r15+RG_SERVICE_CELL],0\n    mov qword ptr [r15+504],0\n')
 replace('    call pump_close_hia\n','    call pump_close_hia\n    call pump_close_service_status\n')
 inverse=current
 for old,new in reversed(edits):
  assert inverse.count(new)==1
  inverse=inverse.replace(new,old,1)
 assert inverse.encode()==base
 # Explicit structural disjointness, including the old fixed fence/Scope tail.
 assert 512+128*64<=16384 and 16384+128*64<=24576
 assert 24576+8<=24584 and 24584+8<=24592 and 24592+8<=32768
 spans=[(2608,2920),(2944,2952),(2976,3104),(3104,3232),(3232,3256),(3584,3888)]
 assert all(left[1]<=right[0] for left,right in zip(spans,spans[1:]))
 author=Path(__file__).with_name('author_async.py')
 spec=importlib.util.spec_from_file_location('service_async',author)
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 parts=module.derive(root)
 names=('runtime_mcp_task_service_v1.S','runtime_mcp_service_bridge_v1.S','public_service_ssh_v1.S')
 additions='\n'+b'\n'.join(parts[name] for name in names).decode()
 before_aliases=current+additions
 text=before_aliases;aliases=[]
 def splice(start,end,new):
  nonlocal text
  old=text[start:end];text=text[:start]+new+text[end:];aliases.append((start,old,new))
 for name in re.findall(r'^\.global ([A-Za-z_][A-Za-z_0-9]*)$',text,re.M):
  if name=='_start':continue
  alias=name+'_flat'
  if '\n'+alias+':' not in text:
   old='\n'+name+':'
   assert text.count(old)==1
   at=text.index(old);splice(at,at+len(old),old+'\n'+alias+':')
  pattern=r'\b(call|jmp) '+re.escape(name)+r'\b'
  for match in reversed(list(re.finditer(pattern,text))):
   splice(match.start(),match.end(),match[1]+' '+alias)
  old='[rip + '+name+']'
  for match in reversed(list(re.finditer(re.escape(old),text))):
   splice(match.start(),match.end(),'[rip + '+alias+']')
 check=text
 for at,old,new in reversed(aliases):
  assert check[at:at+len(new)]==new
  check=check[:at]+old+check[at+len(new):]
 assert check==before_aliases and check.endswith(additions)
 projected=check[:-len(additions)]
 for old,new in reversed(edits):projected=projected.replace(new,old,1)
 assert projected.encode()==base
 proof={'schema':'hepta.runtime.public-service-status.integration.v1','baseline':identity(base),
        'baseline_proof':base_proof,'assembled_source':identity(text.encode()),
        'transforms':edits,'alias_splices':aliases,'additions':{name:identity(parts[name]) for name in names},
        'async_composition':json.loads(parts['async_composition.json']),
        'whole_previous_public_prefix_inverse_exact':True,'global_slots':list(range(120,126)),
        'reserved_global_slots':[126,127],'reserved_other_owner_slots':list(range(101,120)),
        'selector':40,'retained_hia_selectors':list(range(23,34)),
        'layout':{'slots':128,'table':16384,'engine':32768,'work_high':24576,'output_high':24584,
                  'service_cell':24592,'process_hub':1248,'node_spans':spans},
        'outer_ssh_timeout_seconds':20,'public_route_qualified':False,'darwin_qualified':False}
 return text.encode(),proof


if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__)
 for name in ('runtime','base','base_proof','output'):p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();raw,proof=derive(a.runtime.resolve(strict=True),a.base.read_bytes(),json.loads(a.base_proof.read_bytes()))
 a.output.mkdir(parents=True,exist_ok=False)
 (a.output/'combined.S').write_bytes(raw)
 (a.output/'integration.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'source':identity(raw),'whole_previous_public_prefix_inverse_exact':True},sort_keys=True))
