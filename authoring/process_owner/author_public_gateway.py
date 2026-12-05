#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose Process type/key/config/Host/controller/Value paths in native HIA."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
HERE=Path(__file__).resolve().parent
def literal(name,text):
 raw=text.encode();lines=['def '+name+'(w:mutbuf,at:u64) -> u64:']
 for i,v in enumerate(raw):lines.append('    store(w,at+'+str(i)+','+str(v)+')')
 lines.append('    return '+str(len(raw)));return '\n'.join(lines)+'\n'
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--shared-runtime',type=Path)
 a=p.parse_args();r=a.runtime.resolve();shared=(a.shared_runtime or r).resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('process_public_gateway_support',r/'authoring/public_publication_v1/source_support.py');s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta)
 path='native/continuation_certificate_public_gateway.hepta';old=(shared/path).read_bytes();assert s.SHA(old)=='80b3e5f6de07de900165f7af4ccc274de9728663ff35f0e48eda4f963ad61129'
 cp=(shared/'native/continuation_certificate_public_gateway_composition.json').read_bytes();assert s.SHA(cp)=='ae4d59499353d18d1feabd006723af43158f719b14719dab380f9bec05f2fecc';names=json.loads(cp)['aliases']
 roots={n:names[n]for n in ['finish','same_input','region','region_capacity','reserve','request_grow','pending_grow','admit_growth','delivery_again','load','get','put']}
 tool=b'process_start';exact='def exact_name(s:readbuf,at:u64) -> bool:\n'
 for i,v in enumerate(tool):exact+='    if byte(s,at+'+str(i)+')!='+str(v)+':\n        return False\n'
 exact+='    return True\n'
 error='idempotency_key is mandatory and must contain 1..256 nonblank bytes'
 jobs=(r/'src/mcp/runtime/jobs.rs').read_bytes();assert s.SHA(jobs)=='f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c' and error.encode()in jobs
 pseudo=(HERE/'public_gateway.pseudo').read_text()+'\n'+exact+'\n'+literal('key_error',error)
 constants=dict(INVALID=0xffffffff,CAPACITY=0xfffffffe,CALL=0xfffffff0,DELIVERY=0xffffffcd,FIRST_ERROR=0xffff0000,MAXIMUM=2**64-1,NAME_BYTES=len(tool),KEY_ERROR_BYTES=len(error))
 for name,word in [('REQUEST_MAGIC','HRLYRQ01'),('STATE_MAGIC','HPRGST01'),('ACTION_MAGIC','HPRGAC01'),('TYPED_REQUEST','HPRPRQ01'),('TYPED_RESULT','HPRPRS01'),('PROJECT_REQUEST','HPRPPQ02'),('PROJECT_RESULT','HPRPXR02'),('DIAGNOSTIC_RESULT','HPRPDR01'),('CONFIG_REQUEST','HRCFGQ01'),('CONFIG_RESULT','HRCFGM01'),('HOST_SELECTION','HRCFHOST'),('HOST_TOKEN_PROJECTION','HHCFT001'),('HOST_BORROW','HCFHBQ01'),('HOST_NODE_REQUEST','HCFHPQ02'),('HOST_RESULT','HCFHPR01'),('VALUE_REQUEST','HJVJQ001'),('VALUE_RESULT','HJVPRS01'),('WORKER_REQUEST','HPRWQ001'),('WORKER_RESULT','HPRBR001')]:constants[name]=s.WORD(word)
 raw,aliases,proof=s.compile_new(api,old,roots,pseudo,constants,'runtime_process_public_gateway')
 proof.update(schema='hepta.runtime.process-public-gateway.author.v1',aliases=aliases,whole_original_helper_closures_inverse_exact=True,complete_sdk_result_wrapper_retained=dict(path=path,source=s.identity(old),composition=s.identity(cp),finish_function=names['finish']),original_jobs=s.identity(jobs),request=dict(magic='HRLYRQ01',header_bytes=48,versions=[2,3],arguments_offset=16,capabilities_present_offset=24,capabilities_bytes_offset=32,decoded_name_bytes_offset=40,payload='canonical arguments + canonical clientCapabilities + decoded tool name',current_tool='process_start'),response=dict(magic='HRTCRS01',raw_return=64,payload_length_offset=40,header_bytes=64,constructor_policy='request version minus1'),action=dict(magic='HPRGAC01',offset=256,bytes=112,raw_return=0xfffffff0,targets={'0':111,'1':112,'2':110,'3':11,'4':113,'5':114},pending_targets=[2]),config_query_order=[4,18,'113 complete Host','114 known Value compact',6],retained_old_width_profile='batch-plan.v1',validation_order='whole typed declaration then original pre-host key predicate then original host/config then native whole controller policy',known_value_inputs=['complete already typed HostConfig Serialize','original admitted controller Value'],no_arbitrary_rawvalue_parser=True,source_qualified_public_methods=[],public_process_business=False)
 (out/'process_public_gateway.hepta').write_bytes(raw);(out/'process_public_gateway_composition.json').write_bytes(s.ENCODE(proof));print(json.dumps({k:proof[k]for k in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
