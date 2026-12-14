#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Derive the fixed synchronous REA edge from the complete public188 boundary."""
from pathlib import Path
import argparse,hashlib,json
HERE=Path(__file__).resolve().parent
PIN=lambda raw:dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def author(root):
 base=HERE/'public_base';profile=json.loads((HERE/'PUBLIC_BASE.json').read_bytes());binding=json.loads((base/'native/runtime_mcp_sources.json').read_bytes())
 assert PIN((base/'native/runtime_mcp_sources.json').read_bytes())==profile['binding'] and profile['binding']['sha256']=='290e1881098799cf3d9897b48b5ff386df4cda50e3375a504795cd0f35634c86'
 assert len(binding['sources'])==1159 and len(profile['retained_paths'])==6
 before={n:(base/n).read_text() for n in profile['retained_paths']};current=dict(before);changes=[]
 for n,v in before.items():assert PIN(v.encode())==binding['sources'][n],n
 def edit(name,old,new):
  assert current[name].count(old)==1,(name,old,current[name].count(old));current[name]=current[name].replace(old,new);changes.append(dict(path=name,before=old,after=new))
 p='scripts/runtime_mcp_extra_engine.S'
 edit(p,'.equ RG_SLOTS, 92','.equ RG_SLOTS, 94');edit(p,'.equ RG_WORK_HIGH, 14080','.equ RG_WORK_HIGH, 14208');edit(p,'.equ RG_OUTPUT_HIGH, 14088','.equ RG_OUTPUT_HIGH, 14216')
 edit(p,'    cmp rax, 15\n    ja runtime_grow_bad\n','    cmp rax, 16\n    ja runtime_grow_bad\n')
 old='    cmp qword ptr [rdx + 8], 14\n    je runtime_grow_config_output\n';edit(p,old,old+'    cmp qword ptr [rdx + 8], 16\n    je runtime_grow_config_output\n')
 old='    cmp ebp, 89\n    je runtime_grow_text_gateway_result\n';edit(p,old,old+'    cmp ebp, 92\n    je runtime_grow_text_gateway_result\n')
 old='    cmp edi, 89\n    je runtime_grow_target_weight_gateway\n';edit(p,old,old+'    cmp edi, 92\n    je runtime_grow_target_rea_gateway\n')
 old='runtime_grow_target_read_gateway:\n';edit(p,old,'runtime_grow_target_rea_gateway:\n    cmp rsi, 2\n    ja runtime_grow_target_invalid\n    lea rdx, [rip + runtime_grow_rea_gateway_targets]\n    jmp runtime_grow_target_byte\n'+old)
 edit(p,'runtime_grow_target_frontend:\n    cmp rsi, 19\n','runtime_grow_target_frontend:\n    cmp rsi, 20\n')
 old='    .zero 16 /* 90 value and 91 typed params */\n';edit(p,old,old+'    .ascii "HRPGA001" /* 92 installed REA profiles gateway */\n    .zero 8 /* 93 REA JSON and profile identity */\n')
 old='runtime_grow_weight_gateway_targets:\n    .byte 91, 11, 90\n';edit(p,old,old+'runtime_grow_rea_gateway_targets:\n    .byte 91, 11, 93\n')
 old='    .byte 19, 1, 0, 10, 2, 13, 11, 20, 21, 37, 46, 54, 56, 47, 57, 59, 64, 73, 83, 89\n';edit(p,old,old.rstrip() + ', 92\n')
 for p in ['scripts/runtime_mcp_transport.S','scripts/runtime_mcp_filesystem_fixture.S']:
  edit(p,'.zero 736 /* 92 fixed slots;', '.zero 752 /* 94 fixed slots;')
 p='scripts/public_nine_build.py'
 for name,old,new in [('owner','config_catalog_owner_span','config_rea_profiles_owner_span'),('json','config_json_span','config_json_span_rea'),('validation','config_validation_span','config_validation_span_rea'),('identity','config_identity','config_identity_rea'),('mcp','public_catalog_frontend','public_rea_frontend')]:
  edit(p,"('"+name+"', '"+old+"', 'history.v1')","('"+name+"', '"+new+"', 'history.v1')")
 old="    ('weight_profiles_params', 'weight_profiles_params', 'history.v1'),\n";edit(p,old,old+"    ('rea_profiles_gateway', 'public_rea_profiles_gateway', 'history.v1'),\n    ('rea_profiles_value', 'rea_profiles_value', 'history.v1'),\n")
 old="              'weight_profiles_gateway','weight_profiles_value','weight_profiles_params'])\n";edit(p,old,old+"EXTRA.extend(['rea_profiles_gateway','rea_profiles_value'])\n")
 edit(p,'len(MEMBERS) != 138','len(MEMBERS) != 140')
 edit(p,"'private_slots': 92, 'private_work_high': 14080, 'private_output_high': 14088,","'private_slots': 94, 'private_work_high': 14208, 'private_output_high': 14216,")
 old="              'weight_profiles_public_route_registered': True, 'weight_profiles_public_route_qualified': False,\n";edit(p,old,old+"              'rea_profiles_slots': [92,93], 'rea_profiles_params_slot': 91, 'rea_profiles_query': 16,\n              'rea_profiles_public_route_registered': True, 'rea_profiles_public_route_qualified': False,\n")
 for key in ['implemented_tools','source_registered_tools']:
  line=next(line for line in current[p].splitlines(keepends=True) if "'"+key+"': [" in line);edit(p,line,line.replace("'read_multiple_files',","'read_multiple_files', 'rea_static_profiles',"))
 p='scripts/hia_native_runtime_mcp_build.py'
 for old,new in [('includes 138 direct','includes 140 direct'),('public188-health-profiles-routes','public190-rea-profiles-routes'),('len(MEMBERS) == 138 and len(EXTRA) == 92','len(MEMBERS) == 140 and len(EXTRA) == 94'),('md["physical_images"] == 142 and len(md["members"]) == 138 and md["runtime_hia_images"] == 188','md["physical_images"] == 144 and len(md["members"]) == 140 and md["runtime_hia_images"] == 190'),('fresh == 138 - len(reuse)','fresh == 140 - len(reuse)'),('physical_images=142, runtime_hia_images=188','physical_images=144, runtime_hia_images=190'),('direct_hia_members=138','direct_hia_members=140')]:edit(p,old,new)
 old='"weight_profiles_gateway", "weight_profiles_value", "weight_profiles_params"],';edit(p,old,'"weight_profiles_gateway", "weight_profiles_value", "weight_profiles_params", "rea_profiles_gateway", "rea_profiles_value"],')
 old='            weight_profiles_slots=[89,90,91], weight_profiles_query=14, weight_profiles_public_qualified=False,\n';edit(p,old,old+'            rea_profiles_slots=[92,93], rea_profiles_query=16, rea_profiles_public_qualified=False,\n')
 p='scripts/public_health_build.py'
 edit(p,"'authoring/weight_profiles','authoring/installed_catalog'","'authoring/weight_profiles','authoring/installed_catalog','authoring/rea_profiles'")
 old="                 'weight_profiles_value','public_weight_profiles_gateway']:\n";edit(p,old,"                 'weight_profiles_value','public_weight_profiles_gateway',\n                 'config_json_span_rea','config_validation_span_rea','config_identity_rea',\n                 'config_rea_profiles_owner_span','rea_profiles_value','public_rea_profiles_gateway',\n                 'public_rea_frontend']:\n")
 old="                  'native/public_health_transport_composition.json','native/public_health_integration_composition.json',\n";edit(p,old,old+"                  'native/public_rea_integration_composition.json',\n")
 old='    return selected,binding\n';extra='''    # Independently reconstruct the complete qualified public188 source closure.
    rea=root/'authoring/rea_profiles'
    previous_binding=rea/'public_base/native/runtime_mcp_sources.json'
    require(pin(previous_binding)['sha256']=='290e1881098799cf3d9897b48b5ff386df4cda50e3375a504795cd0f35634c86',
            'complete retained public188 binding changed')
    previous=json.loads(previous_binding.read_bytes())
    paths=set(json.loads((rea/'PUBLIC_BASE.json').read_bytes())['retained_paths'])
    require(len(previous['sources'])==1159 and len(paths)==6,'complete retained public188 extent changed')
    for name,expected in previous['sources'].items():
        path=(rea/'public_base' if name in paths else root)/name
        require(path.is_file() and not path.is_symlink() and path.resolve()==path and pin(path)==expected,
                'complete public188 source inverse differs: '+name)
''';edit(p,old,extra+old)
 inverse=dict(current)
 for row in reversed(changes):
  assert inverse[row['path']].count(row['after'])==1,row['path'];inverse[row['path']]=inverse[row['path']].replace(row['after'],row['before'])
 assert inverse==before
 return {p:v.encode() for p,v in current.items()},dict(schema='hepta.runtime.public-rea-profiles.integration-author.v1',base_commit=profile['base_commit'],baseline=profile['binding'],changes=changes,complete_original_boundary_inverse_exact=True,source_before={p:PIN(v.encode()) for p,v in before.items()},source_after={p:PIN(v.encode()) for p,v in current.items()},slots=94,direct_hia_images=140,runtime_hia_images=190,physical_images=144,frontend_selector=20,child_slots=[91,11,93],public_route_qualified=False,whole_runtime_replaced=False,old_path_removed=False)

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();files,proof=author(a.runtime.resolve(strict=True));out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 for name,raw in files.items():f=out/name;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(raw)
 f=out/'native/public_rea_integration_composition.json';f.parent.mkdir(parents=True,exist_ok=True);f.write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps(dict(status='AUTHOR_PASS',files=len(files),changes=len(proof['changes']),whole_original_inverse=True)))
if __name__=='__main__':main()
