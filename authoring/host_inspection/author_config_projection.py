#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Add one read-only installed Host projection, retaining the complete original owner."""
from pathlib import Path
import argparse,copy,hashlib,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
SOURCE_PIN={'bytes':416543,'sha256':'4bd58289980fdf0a7b71757c7c8e87aef5de7142863066ed87057494c192bdd5'}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ['runtime','base-runtime','hepta','output']:p.add_argument('--'+name,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();base=a.base_runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('host_projection_support',r/'authoring/public_publication_v1/source_support.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s)
 api=s.tools(a.hepta);assemble,render=api[3:]
 raw=(base/'native/public_hia_held_configuration.hepta').read_bytes();assert s.identity(raw)==SOURCE_PIN
 prior_raw=(base/'native/public_hia_held_configuration_composition.json').read_bytes();prior=json.loads(prior_raw)
 assert prior['source']==SOURCE_PIN and prior['functions']==82 and prior['operations']==7801
 schema_raw=(r/'scripts/config_schema.py').read_bytes();assert s.SHA(schema_raw)=='08d824139f405928b7f30f264158d4756d67daf7d8997aa97bff6e5b0601a6dc'
 spec=importlib.util.spec_from_file_location('host_projection_schema',r/'scripts/config_schema.py');schema=importlib.util.module_from_spec(spec);spec.loader.exec_module(schema)
 assert schema.SCHEMAS[101][2][2:7]==[('execution_mode',11,0,False),('ssh_target',1,None,False),('platform',10,0,False),('remote_state_dir',1,None,False),('allow_execute',2,0,False)]
 before=assemble(raw).as_dict();seed=copy.deepcopy(before);old={f['name']:f for f in before['functions']}
 assert len(old)==82 and prior['aliases']['query']=='f8'
 retained=copy.deepcopy(old['f8']);retained['name']='f82';seed['functions'].append(retained)
 aliases=dict(prior['aliases'],retained_projection_query='f82')
 block=next(b for b in seed['functions'][0]['blocks'] if b['id']=='b39')
 matches=[(i,op) for i,op in enumerate(block['ops']) if op['out']==[{'name':'v647','type':'u64'}]]
 assert len(matches)==1
 index,op=matches[0];assert op['op']=='const' and op['attrs']=={'value':17};previous=copy.deepcopy(op);op['attrs']={'value':18}
 constants=dict(REQUEST=s.WORD('HRCFGQ01'),RESPONSE=s.WORD('HRCFGM01'),PROJECTION=s.WORD('HHCFT001'),INVALID=0xffffffff,CAPACITY=0xfffffffe,MAXIMUM=0xfffeffff,MODE_VALUE=64*(3-1)+24,TARGET_DATA=64*(4-1)+32,TARGET_LENGTH=64*(4-1)+40,PLATFORM_VALUE=64*(5-1)+24,STATE_DATA=64*(6-1)+32,STATE_LENGTH=64*(6-1)+40,ALLOW_VALUE=64*(7-1)+24)
 result,names,proof=s.compile_delta(api,render(seed).encode(),aliases,(HERE/'config_projection.pseudo').read_text(),constants,'runtime_host_projection_installed_owner')
 after=assemble(result).as_dict();now={f['name']:f for f in after['functions']}
 for name,function in old.items():
  if name not in ['f0','f8']:assert now[name]==function,name
 restored=copy.deepcopy(now['f82']);restored['name']='f8';assert restored==old['f8']
 restored_entry=copy.deepcopy(now['f0']);restored_block=next(b for b in restored_entry['blocks'] if b['id']=='b39')
 assert restored_block['ops'][index]['attrs']=={'value':18};restored_block['ops'][index]=previous;assert restored_entry==old['f0']
 inverse=copy.deepcopy(after);inverse['module']=before['module'];inverse['functions']=[copy.deepcopy(old[f['name']]) if f['name'] in ['f0','f8'] else f for f in after['functions'] if f['name'] in old]
 assert inverse==before and render(inverse).encode()==raw
 proof.update(schema='hepta.runtime.host-config-projection.author.v3',aliases=names,baseline=SOURCE_PIN,base_composition=s.identity(prior_raw),typed_schema=s.identity(schema_raw),whole_original_program_inverse_exact=True,original_queries_0_through_17_preserved=True,raw_configuration_not_reparsed=True,parent_lock_tokens_only=True,real_fd_resolution_owned_by_original_registry=True,new_query=18,projection={'magic':'HHCFT001','header_bytes':64,'words':['magic','platform','execution_mode','allow_execute','ssh_target_bytes','remote_state_dir_bytes','owner_lock_token','legacy_lock_token'],'payload_order':['ssh_target','remote_state_dir'],'unknown_host_status':2},arena_field_layout={'node_bytes':64,'named_host_returns':'first_child_table_offset','string_data_member':32,'string_length_member':40,'enum_and_bool_member':24,'host_fields':{'execution_mode':3,'ssh_target':4,'platform':5,'remote_state_dir':6,'allow_execute':7}},f398_native_jobs_extension_qualified=False,public_handler_qualified=False)
 (out/'host_config_projection_owner.hepta').write_bytes(result);(out/'host_config_projection_owner_composition.json').write_bytes(s.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
