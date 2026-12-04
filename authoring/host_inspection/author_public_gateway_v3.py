#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose original Host error ordering with immutable typed configuration."""
from pathlib import Path
import argparse,copy,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
TOOLS=['hardware_snapshot','service_status','network_inspect','privileged_action','host_processes','host_signal']
def literal(name,text):
 raw=text.encode();source='def '+name+'(w:mutbuf,at:u64) -> u64:\n'
 for i,v in enumerate(raw):source+='    store(w,at+'+str(i)+','+str(v)+')\n'
 return source+'    return '+str(len(raw))+'\n'
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('host_public_gateway_support',r/'authoring/public_publication_v1/source_support.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta)
 old=(r/'native/extract_gateway.hepta').read_bytes();assert s.SHA(old)=='0ef9fb3fb78e03f695ddad302adff0cdcf24d2cef3c2ad3df3a5ae294265eb49'
 names=json.loads((r/'native/extract_gateway_composition.json').read_bytes())['aliases']
 roots={n:names[n] for n in ['region','region_capacity','reserve','request_grow','pending_grow','admit_growth','delivery_again','load','get','put']}
 model=api[3](old).as_dict();before_model=copy.deepcopy(model)
 reserve=next(f for f in model['functions']if f['name']==names['reserve'])
 block=next(b for b in reserve['blocks']if b['id']=='b3')
 guard=block['ops'][0];assert guard['op']=='const'and guard['attrs']=={'value':6}
 guard['attrs']['value']=8
 assert 512+9*32<=1024
 seed=api[4](model).encode()
 restored=copy.deepcopy(model);prior_reserve=next(f for f in restored['functions']if f['name']==names['reserve']);next(b for b in prior_reserve['blocks']if b['id']=='b3')['ops'][0]['attrs']['value']=6
 assert restored==before_model and api[4](restored).encode()==old
 namecode='def name_code(s:readbuf,at:u64,size:u64) -> u64:\n'
 for i,name in enumerate(TOOLS,1):
  raw=name.encode();namecode+='    if size=='+str(len(raw))+':\n        matched=True\n'
  for j,c in enumerate(raw):namecode+='        if byte(s,at+'+str(j)+')!='+str(c)+':\n            matched=False\n'
  namecode+='        if matched:\n            return '+str(i)+'\n'
 namecode+='    return 0\n'
 texts={'error_prefix':'{"code":-32602,"message":"failed to deserialize parameters: ','error_suffix':'"}','result_prefix':'{"content":[{"type":"text","text":"','modern_result_prefix':'{"resultType":"complete","content":[{"type":"text","text":"','success_suffix':'"}],"isError":false}','business_suffix':'"}],"isError":true}'}
 pseudo=(HERE/'public_gateway_v3.pseudo').read_text()+'\n'+namecode
 for name,value in texts.items():pseudo+='\n'+literal(name,value)

 errors=json.loads("{\"1\":[\"\",\"\"],\"2\":[\"unknown host `\",\"`; call host_list for configured names\"],\"3\":[\"host `\",\"` is isolated; operator authority must be configured by its administrator\"],\"4\":[\"operator process inspection is disabled\",\"\"],\"5\":[\"operator signalling is disabled\",\"\"],\"6\":[\"pid must identify exactly one positive host process\",\"\"],\"7\":[\"signal must be in 0..64 and supported by the target OS\",\"\"],\"8\":[\"expected_identity must contain 1..256 bytes\",\"\"],\"9\":[\"privileged action arguments exceed policy limits\",\"\"],\"10\":[\"services must contain 1..64 exact names\",\"\"],\"11\":[\"invalid service name `\",\"`\"]}")
 for which in [0,1]:
  name='business_prefix'if which==0 else'business_suffix_text'
  source='def '+name+'(w:mutbuf,at:u64,kind:u64) -> u64:\n'
  for kind,pair in errors.items():
   text=pair[which]
   if text:
    helper=name+'_'+kind;source+='    if kind=='+kind+':\n        return '+helper+'(w,at)\n';pseudo+='\n'+literal(helper,text)
  pseudo+='\n'+source+'    return 0\n'
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,CALL=0xfffffff0,DELIVERY=0xffffffcd,FIRST_ERROR=0xffff0000,MAXIMUM=2**64-1,
 REQUEST_MAGIC=s.WORD('HRLYRQ01'),RESULT_MAGIC=s.WORD('HRTCRS01'),STATE_MAGIC=s.WORD('HHPSST01'),ACTION_MAGIC=s.WORD('HHPGAC01'),
 TYPED_REQUEST=s.WORD('HPTPRQ01'),TYPED_RESULT=s.WORD('HPTPRS01'),DIAGNOSTIC_RESULT=s.WORD('HPTPDR01'),WORKER_REQUEST=s.WORD('HHPORQ01'),WORKER_RESULT=s.WORD('HHPORS01'),
 CONFIG_REQUEST=s.WORD('HRCFGQ01'),CONFIG_RESULT=s.WORD('HRCFGM01'),PROJECTION=s.WORD('HHPXR001'),CONFIG_PROJECTION=s.WORD('HHCFT001'))
 raw,aliases,proof=s.compile_new(api,seed,roots,pseudo,constants,'runtime_host_public_gateway_v3')
 original_gateway=(r/'native/host_public_gateway.hepta').read_bytes();assert s.SHA(original_gateway)=='21f4b1b78b6ab6faabe7f3598ef437f77d0e922d712656b8c81a401c297298c0'
 prior_pseudo=(HERE/'public_gateway.pseudo').read_bytes();assert s.SHA(prior_pseudo)=='c3571878236adb31d88b57ddbc8d017fca21126a4a90d645901e322a884d1ecb'
 proof.update(schema='hepta.runtime.host-public-gateway.author.v3',aliases=aliases,original_transport=s.identity(old),prior_complete_gateway=s.identity(original_gateway),prior_complete_pseudo=s.identity(prior_pseudo),tools={name:i for i,name in enumerate(TOOLS,1)},
 request=dict(magic='HRLYRQ01',header_bytes=48,payload_order=['canonical_arguments','client_capabilities','decoded_tool_name']),
 response=dict(magic='HRTCRS01',header_bytes=64,entry_return=64,payload_bytes_offset=40,complete_extent='64+payload_bytes'),
 action=dict(magic='HHPGAC01',offset=256,bytes=112,entry_return=0xfffffff0,targets={'0':106,'1':107,'2':108,'3':11},pending_targets=[2]),
 actor_request=dict(magic='HHPORQ01',version=2,header_bytes=96,request_bytes_offset=16,typed_projection_bytes_offset=24,host_projection_bytes_offset=32,owner_token_offset=40,legacy_token_offset=48,tool_method_offset=56,state_path_bytes_offset=64,reserved_zero_offsets=[72,80,88],payload_order=['complete_generic_request','whole_typed_projection','whole_installed_Host_projection','canonical_state_path']),
 original_error_order={'privileged_arguments':'before configuration','service_policy':'after configuration and exact host lookup','operator_permission':'before pid, signal and identity checks'},
 original_reserved_region_maximum=6,private_reserved_region_maximum=8,control_bytes_unchanged=1024,full_transport_inverse_exact=True,compiled_transport=s.identity(seed),configuration_owner=11,host_projection_operation=18,state_path_operation=6,raw_configuration_not_reparsed=True,resource_tokens_are_not_file_descriptors=True,parent_lock_pair_borrow_required=True,original_typed_before_business=True,runtime_python_required=False,runtime_rust_required=False,public_handler_qualified=False,actual_actor_qualified=False)
 (out/'host_public_gateway_v3.hepta').write_bytes(raw);(out/'host_public_gateway_v3_composition.json').write_bytes(s.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations']}))
if __name__=='__main__':main()
