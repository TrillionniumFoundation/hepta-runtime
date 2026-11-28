#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Derive the two fixed routes from complete retained public175 boundaries."""
from pathlib import Path
import argparse
import hashlib
import json

PIN=lambda raw:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def author(root):
    base=root/'authoring/host_health/public_base'
    changes={}; originals={}; texts={}
    def edit(path,old,new):
        if path not in texts:
            originals[path]=(base/path).read_text()
            texts[path]=originals[path]
            changes[path]=[]
        assert texts[path].count(old)==1,(path,old,texts[path].count(old))
        texts[path]=texts[path].replace(old,new)
        changes[path].append([old,new])
    path='scripts/runtime_mcp_extra_engine.S'
    edit(path,'.equ RG_SLOTS, 83\n','.equ RG_SLOTS, 92\n')
    edit(path,'.equ RG_WORK_HIGH, 13504\n.equ RG_OUTPUT_HIGH, 13512\n',
              '.equ RG_WORK_HIGH, 14080\n.equ RG_OUTPUT_HIGH, 14088\n')
    edit(path,'    or rax, [r15 + 488] /* The process audit cell must be detached. */\n',
              '    or rax, [r15 + 488] /* The process audit cell must be detached. */\n'
              '    or rax, [r15 + 496] /* The process health cell must be detached. */\n')
    edit(path,'    call runtime_read_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n',
              '    call runtime_read_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n'
              '    call runtime_health_public_destroy\n    test rax, rax\n    jnz runtime_grow_destroy_done\n')
    edit(path,'    cmp ebp, 82\n    je runtime_grow_jobs_audit_dispatch\n',
              '    cmp ebp, 84\n    je runtime_grow_health_body_dispatch\n'
              '    cmp ebp, 82\n    je runtime_grow_jobs_audit_dispatch\n')
    edit(path,'    mov edi, 4096\n    cmp ebp, 4\n',
              '    mov edi, 8192\n    cmp ebp, 88\n    je runtime_grow_allocate_work\n'
              '    mov edi, 4096\n    cmp ebp, 4\n')
    edit(path,'    cmp rax, 12\n    ja runtime_grow_bad\nruntime_grow_config_query_admitted:',
              '    cmp rax, 15\n    ja runtime_grow_bad\nruntime_grow_config_query_admitted:')
    edit(path,'    cmp ebp, 11\n    jne runtime_grow_classify_result\n',
              '    cmp ebp, 88\n    je runtime_grow_config_output /* Pure health rendering; workspace is already 8192 bytes. */\n'
              '    cmp ebp, 11\n    jne runtime_grow_classify_result\n')
    edit(path,'    mov rdx, [rsp]\n    cmp qword ptr [rdx + 8], 11\n',
              '    mov rdx, [rsp]\n    cmp qword ptr [rdx + 8], 13\n    je runtime_grow_config_output\n'
              '    cmp qword ptr [rdx + 8], 14\n    je runtime_grow_config_output\n'
              '    cmp qword ptr [rdx + 8], 11\n')
    edit(path,'runtime_grow_classify_result:\n',
              'runtime_grow_classify_result:\n    cmp ebp, 83\n    je runtime_grow_text_gateway_result\n'
              '    cmp ebp, 89\n    je runtime_grow_text_gateway_result\n')
    edit(path,'    cmp ebp, 71\n    je runtime_grow_binary_read_params_result\n',
              '    cmp ebp, 85\n    je runtime_grow_host_params_result\n'
              '    cmp ebp, 91\n    je runtime_grow_host_params_result\n'
              '    cmp ebp, 71\n    je runtime_grow_binary_read_params_result\n')
    edit(path,'    cmp ebp, 74\n    je runtime_grow_resume_read_body\n',
              '    cmp ebp, 84\n    je runtime_grow_resume_health_body\n'
              '    cmp ebp, 74\n    je runtime_grow_resume_read_body\n')
    edit(path,'runtime_grow_resume_read_body:\n',
              'runtime_grow_resume_health_body:\n    cmp qword ptr [r12 + 8], 0\n'
              '    jne runtime_grow_bad_early\n    mov rdx, [rsp + 80]\n'
              '    call runtime_health_public_resume\n    jmp runtime_grow_done\n\n'
              'runtime_grow_resume_read_body:\n')
    edit(path,'    cmp esi, 73\n    je runtime_grow_extract_chain_ok\n',
              '    cmp esi, 73\n    je runtime_grow_extract_chain_ok\n'
              '    cmp esi, 83\n    je runtime_grow_extract_chain_ok\n')
    edit(path,'runtime_grow_read_chain_73:\n    cmp edi, 73\n    jne runtime_grow_extract_chain_bad\n'
              '    cmp esi, 74\n    jne runtime_grow_extract_chain_bad\n',
              'runtime_grow_read_chain_73:\n    cmp edi, 73\n    jne runtime_grow_health_chain_83\n'
              '    cmp esi, 74\n    jne runtime_grow_extract_chain_bad\n    jmp runtime_grow_extract_chain_ok\n'
              'runtime_grow_health_chain_83:\n    cmp edi, 83\n    jne runtime_grow_extract_chain_bad\n'
              '    cmp esi, 84\n    jne runtime_grow_extract_chain_bad\n')
    edit(path,'runtime_grow_read_body_dispatch:\n',
              'runtime_grow_health_body_dispatch:\n    call runtime_health_public_owned\n'
              '    jmp runtime_grow_done\n\nruntime_grow_read_body_dispatch:\n')
    edit(path,'runtime_grow_target:\n',
              'runtime_grow_target:\n    cmp edi, 83\n    je runtime_grow_target_health_gateway\n'
              '    cmp edi, 89\n    je runtime_grow_target_weight_gateway\n')
    edit(path,'runtime_grow_target_read_gateway:\n',
              'runtime_grow_target_health_gateway:\n    cmp rsi, 4\n    ja runtime_grow_target_invalid\n'
              '    lea rdx, [rip + runtime_grow_health_gateway_targets]\n    jmp runtime_grow_target_byte\n'
              'runtime_grow_target_weight_gateway:\n    cmp rsi, 2\n    ja runtime_grow_target_invalid\n'
              '    lea rdx, [rip + runtime_grow_weight_gateway_targets]\n    jmp runtime_grow_target_byte\n'
              'runtime_grow_target_read_gateway:\n')
    edit(path,'runtime_grow_target_frontend:\n    cmp rsi, 17\n',
              'runtime_grow_target_frontend:\n    cmp rsi, 19\n')
    edit(path,'    .zero 72 /* 74..82 fixed I/O and audit dependencies; no caller-selected code. */\n',
              '    .zero 72 /* 74..82 fixed I/O and audit dependencies; no caller-selected code. */\n'
              '    .ascii "HHGWA001" /* 83 health gateway */\n'
              '    .zero 40 /* 84..88 health actor and closed HIA leaves */\n'
              '    .ascii "HWPGA001" /* 89 weight profiles gateway */\n'
              '    .zero 16 /* 90 value and 91 typed params */\n'
              'runtime_grow_health_gateway_targets:\n    .byte 85, 11, 84, 87, 88\n'
              'runtime_grow_weight_gateway_targets:\n    .byte 91, 11, 90\n')
    edit(path,'    .byte 19, 1, 0, 10, 2, 13, 11, 20, 21, 37, 46, 54, 56, 47, 57, 59, 64, 73\n',
              '    .byte 19, 1, 0, 10, 2, 13, 11, 20, 21, 37, 46, 54, 56, 47, 57, 59, 64, 73, 83, 89\n')
    typed=(root/'authoring/host_health/public_params_boundary.S').read_text()
    edit(path,'/* Dynamic typed-vector result; business path count remains HIA-owned. */\n',
              typed+'\n/* Dynamic typed-vector result; business path count remains HIA-owned. */\n')
    path='scripts/runtime_mcp_task_storage.S'
    edit(path,'.equ PM_JOBS_AUDIT_HUB,1224\n',
              '.equ PM_JOBS_AUDIT_HUB,1224\n.equ PM_HEALTH_HUB,1232\n'
              '.equ PN_H_ACTIVE,2272\n.equ PN_H_DESCRIPTORS,2304\n.equ PN_H_CONTINUATIONS,2432\n'
              '.equ PN_H_CONTEXT,2560\n.equ PN_H_WORKMAP,2568\n.equ PN_H_OUTMAP,2576\n')
    for suffix in ['detach','restore','retire']:
        old='    call pump_read_'+suffix+'\n'
        edit(path,old,old+'    mov rdi,rbp\n    call pump_health_'+suffix+'\n')
    # Both actual remote-read and fixed health futures own no local Scope or
    # write-fence guard. Their separate caller futures still retain all SSH
    # descriptors until the existing wake/drop lifecycle settles them.
    for label,comment in [
        ('ps_detach_done',' /* Original remote reads hold no local Scope. */'),
        ('ps_restore_done',''),
        ('pf_detach_done',' /* Original remote reads hold no write fence. */'),
        ('pf_restore_done',''),
    ]:
        old='    cmp eax,3\n    je '+label+comment+'\n'
        edit(path,old,old+'    cmp eax,4\n    je '+label+' /* Fixed health owns no local Scope or write fence. */\n')
    path='scripts/runtime_mcp_task_publication.S'
    edit(path,'pump_waiting_kind:\n','pump_waiting_kind:\n    push r8\n')
    edit(path,'    add rcx,rdx\n    add rcx,rax\n',
              '    mov r8,[rbp+PN_H_ACTIVE]\n    cmp r8,1\n    ja public_span_fail\n'
              '    add rcx,r8\n    add rcx,rdx\n    add rcx,rax\n')
    edit(path,'    lea rax,[rcx+rcx*2]\npp_kind_done:',
              '    lea rax,[rcx+rcx*2]\n    test rax,rax\n    jnz pp_kind_done\n'
              '    lea rax,[r8*4]\npp_kind_done:\n    pop r8')
    path='scripts/runtime_mcp_task_policy.S'
    edit(path,'    cmp rax,73\n    je pump_accept_read_wait\n',
              '    cmp rax,73\n    je pump_accept_read_wait\n'
              '    cmp rax,83\n    je pump_accept_health_wait\n')
    edit(path,'pump_accept_read_wait:\n',
              'pump_accept_health_wait:\n    mov qword ptr [rbp+PN_H_ACTIVE],1\n'
              '    jmp pump_accept_frontend_returned\npump_accept_read_wait:\n')
    edit(path,'    cmp eax,3\n    je pump_handle_read_wait\n',
              '    cmp eax,4\n    je pump_handle_health_wait\n'
              '    cmp eax,3\n    je pump_handle_read_wait\n')
    edit(path,'pump_handle_read_wait:\n',
              'pump_handle_health_wait:\n    mov rdi,rbp\n    call pump_health_pending\n'
              '    jmp pump_frontend_done\npump_handle_read_wait:\n')
    path='scripts/runtime_mcp_task_worker.S'
    edit(path,'    cmp eax,3\n    je pump_resume_read_prepare\n',
              '    cmp eax,4\n    je pump_resume_health_prepare\n'
              '    cmp eax,3\n    je pump_resume_read_prepare\n')
    edit(path,'pump_resume_read_prepare:\n',
              'pump_resume_health_prepare:\n    mov rdi,rbp\n    mov rsi,r13\n'
              '    call pump_resume_health\n    PM_RETURN\npump_resume_read_prepare:\n')
    path='scripts/runtime_mcp_task_send.S'
    edit(path,'    call pump_service_read\n','    call pump_service_read\n    call pump_service_health\n')
    path='scripts/runtime_mcp_task_teardown.S'
    edit(path,'    call pump_read_clear_idle\n',
              '    call pump_read_clear_idle\n    call pump_health_clear_idle\n'
              '    mov qword ptr [r15+496],0\n')
    edit(path,'    call pump_close_read\n','    call pump_close_read\n    call pump_close_health\n')
    path='scripts/runtime_mcp_transport.S'
    edit(path,'    lea rdi, [r12 + PM_JOBS_AUDIT_HUB]\n',
              '    lea rdi, [r12 + PM_HEALTH_HUB]\n    mov [r15 + 496], rdi\n'
              '    lea rdi, [r12 + PM_JOBS_AUDIT_HUB]\n')
    edit(path,'    .zero 664 /* 83 fixed slots; shared I/O and process-owned audit82. */\n',
              '    .zero 736 /* 92 fixed slots; read/write, health and profiles. */\n')
    path='scripts/runtime_mcp_filesystem_fixture.S'
    edit(path,'    .zero 664 /* 83 fixed slots; private extract selector64 remains a fixture alias. */\n',
              '    .zero 736 /* 92 fixed slots; private extract selector64 remains a fixture alias. */\n')
    path='scripts/public_nine_build.py'
    edit(path,'from public_io_build import source_paths as read_source_paths, constants as read_constants, build_images as read_build_images, verify_base as verify_public_base\n',
              'from public_health_build import source_paths as read_source_paths, constants as read_constants, build_images as read_build_images, verify_base as verify_public_base\n')
    edit(path,"    'scripts/runtime_mcp_task_read.S',\n", "    'scripts/runtime_mcp_task_read.S',\n"
              "    'scripts/runtime_mcp_task_health.S',\n    'scripts/runtime_mcp_health_bridge.S',\n    'asm/public_health_ssh.S',\n")
    edit(path,"    ('owner', 'config_directory_owner_span', 'history.v1'),\n",
              "    ('owner', 'config_catalog_owner_span', 'history.v1'),\n")
    edit(path,"    ('mcp', 'public_io_frontend', 'history.v1'),\n",
              "    ('mcp', 'public_catalog_frontend', 'history.v1'),\n")
    edit(path,"    ('rf_owner', 'effect_owner_fence', 'standard'),\n",
              "    ('health_gateway', 'public_health_gateway', 'history.v1'),\n"
              "    ('health_params', 'host_health_params', 'history.v1'),\n"
              "    ('health_command', 'host_health_command', 'history.v1'),\n"
              "    ('health_result', 'host_health_probe_result', 'history.v1'),\n"
              "    ('health_value', 'host_health_value', 'history.v1'),\n"
              "    ('weight_profiles_gateway', 'public_weight_profiles_gateway', 'history.v1'),\n"
              "    ('weight_profiles_value', 'weight_profiles_value', 'history.v1'),\n"
              "    ('weight_profiles_params', 'weight_profiles_params', 'history.v1'),\n"
              "    ('rf_owner', 'effect_owner_fence', 'standard'),\n")
    edit(path,"EXTRA.append('jobs_audit')\n", "EXTRA.append('jobs_audit')\n"
              "EXTRA.extend(['health_gateway','health_ssh','health_params','health_command','health_result','health_value',\n"
              "              'weight_profiles_gateway','weight_profiles_value','weight_profiles_params'])\n")
    edit(path,'len(physical) != len(MEMBERS) + 3 or len(MEMBERS) != 130',
              'len(physical) != len(MEMBERS) + 4 or len(MEMBERS) != 138')
    edit(path,"'private_slots': 83, 'private_work_high': 13504, 'private_output_high': 13512,",
              "'private_slots': 92, 'private_work_high': 14080, 'private_output_high': 14088,\n"
              "              'host_health_slots': [83,84,85,86,87,88], 'host_health_query': 13,\n"
              "              'host_health_pending_node_span': [2272,2584],\n"
              "              'host_health_public_route_registered': True, 'host_health_public_route_qualified': False,\n"
              "              'weight_profiles_slots': [89,90,91], 'weight_profiles_query': 14,\n"
              "              'weight_profiles_public_route_registered': True, 'weight_profiles_public_route_qualified': False,")
    for label in ['implemented_tools','source_registered_tools']:
        old="'"+label+"': ['batch_edit', 'binary_read', 'binary_write', 'directory_create', 'directory_move', 'effective_config', 'execution_shadow_admit', 'extract_lines', 'file_info', 'file_move', 'host_list', 'read_multiple_files', 'text_editor', 'text_file_write', 'view', 'weight_bellman_plan', 'workdir']"
        new=old.replace("'host_list',","'host_health', 'host_list',").replace("'workdir']","'weight_profiles', 'workdir']")
        edit(path,old,new)
    edit(path,"'source_registered_route_count': 17,","'source_registered_route_count': 19,")
    edit(path,"'advertised_catalog_tools_by_presence': {'0': 10, '1': 113},",
              "'advertised_catalog_tools_by_presence': {'0':10,'1':113,'3':124,'5':118,'7':129,'9':119,'11':130,'13':125,'15':136},\n"
              "              'installed_catalog_query': 15, 'installed_catalog_profile': 136,")
    path='scripts/public_full_catalog_build.py'
    edit(path,'"complete_declaration_input_count": 136, "profile": 11,\n'
              '        "configured_presence_flags": [0, 1],',
              '"complete_declaration_input_count": 136, "profile": 136,\n'
              '        "configured_presence_flags": [0,1,3,5,7,9,11,13,15],')
    path='scripts/hia_native_runtime_mcp_build.py'
    edit(path,'The default build includes 130 direct HIA members, the exact eight-member\nshared worker capability, and thirty-three native I/O dependency image instances plus four additional\n',
              'The default build includes 138 direct HIA members, the exact eight-member\nshared worker capability, and thirty-eight native I/O dependency image instances plus four additional\n')
    edit(path,'schema="hepta.runtime.public175-io-audit-routes.build.v1"',
              'schema="hepta.runtime.public188-health-profiles-routes.build.v1"')
    edit(path,'len(MEMBERS) == 130 and len(EXTRA) == 83','len(MEMBERS) == 138 and len(EXTRA) == 92')
    edit(path,'and EXTRA[73:] == ["read_gateway", "read_ssh", "multi_read_params", "multi_read_plan",\n'
              '                    "read_result", "read_wire", "read_bootstrap", "read_helpers", "read_serde_error", "jobs_audit"],',
              'and EXTRA[73:83] == ["read_gateway", "read_ssh", "multi_read_params", "multi_read_plan",\n'
              '                    "read_result", "read_wire", "read_bootstrap", "read_helpers", "read_serde_error", "jobs_audit"]\n'
              '                and EXTRA[83:] == ["health_gateway", "health_ssh", "health_params", "health_command", "health_result", "health_value",\n'
              '                    "weight_profiles_gateway", "weight_profiles_value", "weight_profiles_params"],')
    edit(path,'md["physical_images"] == 133 and len(md["members"]) == 130 and md["runtime_hia_images"] == 175',
              'md["physical_images"] == 142 and len(md["members"]) == 138 and md["runtime_hia_images"] == 188')
    edit(path,'fresh == 130 - len(reuse)','fresh == 138 - len(reuse)')
    edit(path,'physical_images=133, runtime_hia_images=175,\n            direct_hia_members=130,',
              'physical_images=142, runtime_hia_images=188,\n            direct_hia_members=138,')
    edit(path,'            jobs_audit_slot=82, jobs_audit_native_integrated=True, jobs_audit_public_qualified=False,\n',
              '            jobs_audit_slot=82, jobs_audit_native_integrated=True, jobs_audit_public_qualified=False,\n'
              '            host_health_slots=[83,84,85,86,87,88], host_health_query=13, host_health_public_qualified=False,\n'
              '            weight_profiles_slots=[89,90,91], weight_profiles_query=14, weight_profiles_public_qualified=False,\n')
    report={}
    for path,current in texts.items():
        restored=current
        for old,new in reversed(changes[path]):
            assert restored.count(new)==1,(path,'inverse',new)
            restored=restored.replace(new,old)
        assert restored==originals[path]
        report[path]=dict(original=PIN(originals[path].encode()),current=PIN(current.encode()),
                          changes=changes[path],complete_original_inverse=True)
    return texts,dict(schema='hepta.runtime.public-health.fixed-graph-author.v1',files=report,
                      original_graph_retained=True,fixed_global_slots=92,public_route_qualified=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--runtime',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    args=p.parse_args();root=args.runtime.resolve(strict=True)
    texts,report=author(root);out=args.output.absolute();out.mkdir(parents=True,exist_ok=False)
    for name,text in texts.items():
        path=out/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(text)
    (out/'public_health_integration_composition.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(files=len(texts),complete_original_inverses=True),sort_keys=True))


if __name__=='__main__':main()
