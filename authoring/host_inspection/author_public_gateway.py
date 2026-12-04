#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compose six typed-first Host routes with the original captured configuration owner."""
from pathlib import Path
import argparse,importlib.util,json,sys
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
 namecode='def name_code(s:readbuf,at:u64,size:u64) -> u64:\n'
 for i,name in enumerate(TOOLS,1):
  raw=name.encode();namecode+='    if size=='+str(len(raw))+':\n        matched=True\n'
  for j,c in enumerate(raw):namecode+='        if byte(s,at+'+str(j)+')!='+str(c)+':\n            matched=False\n'
  namecode+='        if matched:\n            return '+str(i)+'\n'
 namecode+='    return 0\n'
 texts={'error_prefix':'{"code":-32602,"message":"failed to deserialize parameters: ','error_suffix':'"}','result_prefix':'{"content":[{"type":"text","text":"','modern_result_prefix':'{"resultType":"complete","content":[{"type":"text","text":"','success_suffix':'"}],"isError":false}','business_suffix':'"}],"isError":true}'}
 pseudo=(HERE/'public_gateway.pseudo').read_text()+'\n'+namecode
 for name,value in texts.items():pseudo+='\n'+literal(name,value)
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,CALL=0xfffffff0,DELIVERY=0xffffffcd,FIRST_ERROR=0xffff0000,MAXIMUM=2**64-1,
 REQUEST_MAGIC=s.WORD('HRLYRQ01'),RESULT_MAGIC=s.WORD('HRTCRS01'),STATE_MAGIC=s.WORD('HHPSST01'),ACTION_MAGIC=s.WORD('HHPGAC01'),
 TYPED_REQUEST=s.WORD('HPTPRQ01'),TYPED_RESULT=s.WORD('HPTPRS01'),DIAGNOSTIC_RESULT=s.WORD('HPTPDR01'),WORKER_REQUEST=s.WORD('HHPORQ01'),WORKER_RESULT=s.WORD('HHPORS01'),
 CONFIG_REQUEST=s.WORD('HRCFGQ01'),CONFIG_RESULT=s.WORD('HRCFGM01'),SNAPSHOT=s.WORD('HRCFLY01'))
 raw,aliases,proof=s.compile_new(api,old,roots,pseudo,constants,'runtime_host_public_gateway')
 proof.update(schema='hepta.runtime.host-public-gateway.author.v1',aliases=aliases,original_source=s.identity(old),tools={name:i for i,name in enumerate(TOOLS,1)},
 request=dict(magic='HRLYRQ01',header_bytes=48,payload_order=['canonical_arguments','client_capabilities','decoded_tool_name']),
 response=dict(magic='HRTCRS01',header_bytes=64,entry_return=64,payload_bytes_offset=40,complete_extent='64+payload_bytes'),
 action=dict(magic='HHPGAC01',offset=256,bytes=112,entry_return=0xfffffff0,targets={'0':106,'1':107,'2':108,'3':11},pending_targets=[2]),
 actor_request=dict(magic='HHPORQ01',header_bytes=96,version=1,request_bytes_offset=16,configuration_bytes_offset=24,state_path_bytes_offset=32,owner_lock_fd_offset=40,legacy_lock_fd_offset=48,tool_method_offset=56,reserved_zero_offsets=[64,72,80,88],payload_order=['complete_generic_request','original_captured_configuration','canonical_state_path']),
 actor_response=dict(magic='HHPORS01',header_bytes=64,entry_return=64,is_error_offset=8,payload_bytes_offset=16,reserved_zero_offsets=[24,32,40,48,56],payload='complete_original_business_text'),
 typed_before_configuration=True,shared_captured_configuration_owner=11,parent_lock_fds_borrowed_only=True,runtime_python_required=False,runtime_rust_required=False,public_handler_qualified=False)
 (out/'host_public_gateway.hepta').write_bytes(raw);(out/'host_public_gateway_composition.json').write_bytes(s.ENCODE(proof))
 print(json.dumps({k:proof[k] for k in ['source','functions','blocks','operations']}))
if __name__=='__main__':main()
