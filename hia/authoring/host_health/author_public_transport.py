#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Preserve fixed mapping/lifecycle mechanics under a separate health namespace."""
from pathlib import Path
import argparse
import hashlib
import json

HERE=Path(__file__).resolve().parent
pin=lambda raw:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();root=args.runtime.resolve(strict=True)
    original=(root/'asm/public_io_ssh.S').read_text()
    first=original.index('/* rdi=request-owned 4096-byte zeroed context, rsi=shared hub,')
    last=original.index('/* Original global freeze/join. A pending receipt belongs to this same actor. */')
    before=original[:first];after=original[last:]
    replacements=[('runtime_read_','runtime_health_'),('RSH_','HSH_'),('RS_','HS_'),('rsh_','hsh_'),('.Lrsh_','.Lhsh_')]
    def rename(raw):
        for a,b in replacements:raw=raw.replace(a,b)
        return raw
    prefix,suffix=rename(before),rename(after)
    for raw,original_part in ((prefix,before),(suffix,after)):
        restored=raw
        for a,b in reversed(replacements):restored=restored.replace(b,a)
        assert restored==original_part
    body=(HERE/'public_probe_body.S').read_text()
    raw=(prefix+body+'\n'+suffix).encode()
    bridge=(root/'scripts/runtime_mcp_read_bridge.S').read_text()
    bridge_changes=[]
    def edit(old,new):
        nonlocal bridge
        assert bridge.count(old)==1,(old,bridge.count(old))
        bridge=bridge.replace(old,new);bridge_changes.append([old,new])
    for a,b in [('runtime_read_','runtime_health_'),('rrp_','hhp_'),('74*64','84*64'),('74*8','84*8')]:
        old=bridge;bridge=bridge.replace(a,b)
        assert bridge.replace(b,a)==old,(a,b)
        bridge_changes.append([a,b])
    for old,new in [
        ('    sub rsp,32\n','    sub rsp,48\n'),
        ('    add rsp,32\n','    add rsp,48\n'),
        ('    mov r14,[r15+472]\n','    mov edi,1\n    lea rsi,[rsp+24]\n    mov eax,228\n    syscall\n    test rax,rax\n    jnz hhp_resource_active\n    mov r14,[r15+496]\n'),
        ('    mov rdx,[rax+79*8]\n    mov rcx,[rax+78*8]\n    mov r8,[rax+80*8]\n','    xor edx,edx\n    mov rcx,[rax+86*8]\n    xor r8d,r8d\n'),
        ('    bts qword ptr [r15+RG_WORK_HIGH],10\n','    bts qword ptr [r15+RG_WORK_HIGH],20\n'),
        ('    inc qword ptr [r15+128]\n    call runtime_health_request_start\n','    mov r8,[rsp+24]\n    mov r9,[rsp+32]\n    inc qword ptr [r15+128]\n    call runtime_health_request_start\n'),
    ]:edit(old,new)
    restored=bridge
    for old,new in reversed(bridge_changes):restored=restored.replace(new,old)
    assert restored==(root/'scripts/runtime_mcp_read_bridge.S').read_text()
    task=(root/'scripts/runtime_mcp_task_read.S').read_text()
    substitutions=[('pump_read_','pump_health_'),('pump_service_read','pump_service_health'),
        ('pump_resume_read','pump_resume_health'),('pump_close_read','pump_close_health'),
        ('runtime_read_','runtime_health_'),('PN_R_','PN_H_'),('PM_READ_HUB','PM_HEALTH_HUB'),
        ('PR_MASK','PH_MASK'),('PR_OUTPUT','PH_OUTPUT'),('pr_','ph_'),
        ('73*64','83*64'),('74*64','84*64'),('],74\n','],84\n'),('],73\n','],83\n'),
        ('1536','1572864'),('1537','1572865'),('512 /* slot74','524288 /* slot84'),
        ('RG_WORK_HIGH],10','RG_WORK_HIGH],20'),('RG_OUTPUT_HIGH],10','RG_OUTPUT_HIGH],20'),
        ('RG_WORK_HIGH],9','RG_WORK_HIGH],19'),('RG_OUTPUT_HIGH],9','RG_OUTPUT_HIGH],19'),
        ('PN_KIND],7','PN_KIND],8')]
    for old,new in substitutions:task=task.replace(old,new)
    restored=task
    for old,new in reversed(substitutions):restored=restored.replace(new,old)
    assert restored==(root/'scripts/runtime_mcp_task_read.S').read_text()
    output=args.output.absolute();output.mkdir(parents=True,exist_ok=False)
    (output/'public_health_ssh.S').write_bytes(raw)
    (output/'runtime_mcp_health_bridge.S').write_text(bridge)
    (output/'runtime_mcp_task_health.S').write_text(task)
    evidence=dict(schema='hepta.runtime.public-health.transport-author.v1',
        original_transport=pin(original.encode()),mapping_and_reset_prefix=pin(before.encode()),
        original_shutdown_and_drop=pin(after.encode()),complete_mapping_and_lifecycle_inverse=True,
        namespace_replacements=replacements,body=pin(body.encode()),transport=pin(raw),
        original_bridge=pin((root/'scripts/runtime_mcp_read_bridge.S').read_bytes()),
        bridge=pin(bridge.encode()),bridge_replacements=bridge_changes,complete_bridge_inverse=True,
        original_task_owner=pin((root/'scripts/runtime_mcp_task_read.S').read_bytes()),
        task_owner=pin(task.encode()),task_replacements=substitutions,complete_task_owner_inverse=True,
        fixed_actor_slot=84,fixed_command_slot=86,original_actor_result=True,
        separate_actor_namespace=True,public_route_qualified=False)
    (output/'public_health_transport_composition.json').write_text(json.dumps(evidence,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:evidence[k] for k in ['transport','bridge','task_owner']},sort_keys=True))


if __name__=='__main__':main()
