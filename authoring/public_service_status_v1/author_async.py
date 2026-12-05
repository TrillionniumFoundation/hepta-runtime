#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Relocate complete owned SSH boundaries for the separate service query pair."""
from pathlib import Path
import argparse
import hashlib
import json
import re

PINS={
 'scripts/runtime_mcp_task_health.S':(10977,'1f2a2c5c160141cb630f48d16ee91edd981d9eabadba1f6be0a7b8a972834062'),
 'scripts/runtime_mcp_health_bridge.S':(5139,'ce47c7fda1c916fbb14d9365367ec6455ffc2a870eca7f03cab0a6c623e99faa'),
 'asm/public_inode_ssh.S':(14829,'777c4340906ae3bb2dad0bfb5d865edbad3920bc8ba0d091e8e62af2e0a48e91')}
MASK=(1<<56)|(1<<57)
OUTPUT=1<<56


def identity(raw):
 return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def derive(root):
 files={};relations={}
 for source,(size,digest) in PINS.items():
  original=(root/source).read_bytes()
  assert (len(original),hashlib.sha256(original).hexdigest())==(size,digest),source
  current=original.decode();edits=[]
  def replace(old,new,count=None):
   nonlocal current
   actual=current.count(old)
   assert actual>0 and (count is None or actual==count),(source,old,actual,count)
   current=current.replace(old,new)
   edits.append({'before':old,'after':new,'count':actual})
  if source.endswith('public_inode_ssh.S'):
   for old,new in [('runtime_read_','runtime_service_'),('RSH_','SVSH_'),('rsh_','svsh_')]:
    replace(old,new)
   replace('mov rcx,30000000000','mov rcx,20000000000',1)
   replace('cmp rax,6\n    ja .Lsvsh_start_invalid','cmp rax,2\n    ja .Lsvsh_start_invalid',1)
   for old,new in [('HRSHHUB1','SVSHHUB1'),('HRSSHST1','SVSSHST1')]:
    replace('0x'+int.from_bytes(old.encode(),'little').to_bytes(8,'big').hex(),
            '0x'+int.from_bytes(new.encode(),'little').to_bytes(8,'big').hex())
   replace('    mov [r12+520],rcx\n',
           '    mov [r12+520],rcx\n    mov rax,[r14+8]\n    mov [r12+528],rax\n',1)
   name='public_service_ssh_v1.S'
  else:
   for old,new in [('runtime_health_','runtime_service_'),('pump_health_','pump_service_status_'),
                   ('pump_resume_health','pump_resume_service_status'),('pump_service_health','pump_service_status_poll'),
                   ('pump_close_health','pump_close_service_status'),('PN_H_','PN_SVC_'),
                   ('PM_HEALTH_HUB','PM_SERVICE_HUB'),('ph_','psv_'),('hhp_','svcp_')]:
    if old in current:replace(old,new)
   for old,new in [('83*','120*'),('84*','121*'),('],83\n','],120\n'),('],84\n','],121\n'),
                   ('[r15+496]','[r15+RG_SERVICE_CELL]'),('PH_MASK','PSV_MASK'),('PH_OUTPUT','PSV_OUTPUT')]:
    if old in current:replace(old,new)
   for field in ('WORK','OUTPUT'):
    for old,new in ((19,56),(20,57)):
     before=f'[r15+RG_{field}_HIGH],{old}'
     if before in current:replace(before,f'[r15+RG_{field}_HIGH],{new}')
   if source.endswith('task_health.S'):
    replace('.equ PSV_MASK,1572864',f'.equ PSV_MASK,{MASK}',1)
    replace('.equ PSV_OUTPUT,524288',f'.equ PSV_OUTPUT,{OUTPUT}',1)
    replace('    and eax,PSV_MASK\n','    mov rdx,PSV_MASK\n    and rax,rdx\n')
    replace('    cmp eax,PSV_MASK\n','    cmp rax,rdx\n')
    replace('    cmp eax,PSV_OUTPUT\n','    mov rdx,PSV_OUTPUT\n    cmp rax,rdx\n')
    for field in ('WORK','OUTPUT'):
     replace(f'    and qword ptr [r15+RG_{field}_HIGH],-1572865\n',
             f'    mov rax,{-MASK-1}\n    and qword ptr [r15+RG_{field}_HIGH],rax\n')
    for field,mask in (('WORKMAP','PSV_MASK'),('OUTMAP','PSV_OUTPUT')):
     replace(f'    cmp qword ptr [rbp+PN_SVC_{field}],{mask}\n',
             f'    mov rax,{mask}\n    cmp qword ptr [rbp+PN_SVC_{field}],rax\n')
    for field,mask in (('WORK','PSV_MASK'),('OUTPUT','PSV_OUTPUT')):
     replace(f'    or qword ptr [r15+RG_{field}_HIGH],{mask}\n',
             f'    mov rax,{mask}\n    or qword ptr [r15+RG_{field}_HIGH],rax\n')
    replace('mov qword ptr [rbp+PN_KIND],8','mov qword ptr [rbp+PN_KIND],10',1)
    name='runtime_mcp_task_service_v1.S'
   else:
    replace('    mov rax,[r15]\n    mov rsi,[rax+121*8]\n    xor edx,edx\n'
            '    mov rcx,[rax+86*8]\n    xor r8d,r8d\n    call runtime_service_hub_create\n',
            '    mov rax,[r15]\n    mov rsi,[rax+121*8]\n    mov rdx,[rax+123*8]\n'
            '    mov rcx,[rax+123*8]\n    mov r8,[rax+124*8]\n    call runtime_service_hub_create\n',1)
    name='runtime_mcp_service_bridge_v1.S'
  inverse=current
  for row in reversed(edits):
   assert inverse.count(row['after'])==row['count'],(source,row['after'])
   inverse=inverse.replace(row['after'],row['before'])
  assert inverse.encode()==original,'whole boundary inverse differs'
  files[name]=current.encode()
  relations[name]={'original_path':source,'original':identity(original),'source':identity(files[name]),
                   'transforms':edits,'whole_original_source_inverse_exact':True}
 proof={'schema':'hepta.runtime.public-service-status.async-relocation.v1','files':relations,
        'pair':[120,121],'ownership_bits':[56,57],'outer_ssh_deadline_ns':20000000000,
        'helper_kinds':{'1':'Linux x86-64','2':'Darwin arm64, explicit source-artifact profile'},'public_route_qualified':False}
 files['async_composition.json']=(json.dumps(proof,sort_keys=True,indent=2)+'\n').encode()
 return files


if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
 a=p.parse_args();files=derive(a.runtime.resolve(strict=True));a.output.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():(a.output/name).write_bytes(raw)
 print(json.dumps({name:identity(raw) for name,raw in files.items()},sort_keys=True))
