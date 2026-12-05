#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author complete controller wire and exec capability in native HIA."""
from pathlib import Path
import argparse,importlib.util,json,sys
sys.dont_write_bytecode=True
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','hepta','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 support=r/'authoring/public_publication_v1/source_support.py';spec=importlib.util.spec_from_file_location('process_frame_support',support);s=importlib.util.module_from_spec(spec);spec.loader.exec_module(s);api=s.tools(a.hepta)
 old=r/'native/serde_json.hepta';raw=old.read_bytes();assert s.SHA(raw)=='ef9dd3a567acf523257c4245c022b8cefa9b3ddb83075e826f129b1a1f341d18'
 pseudo=(Path(__file__).with_name('hub_frames.pseudo')).read_text()
 literals={}
 for name,value in [('program',b'hia-process-controller'),('method',b'"process_start"')]:
  lines=['def '+name+'(o:mutbuf, at:u64) -> u64:']
  for i in range(0,len(value)//8*8,8):lines.append('    put(o, at + '+str(i)+', '+str(int.from_bytes(value[i:i+8],'little'))+')')
  for i in range(len(value)//8*8,len(value)):lines.append('    store(o, at + '+str(i)+', '+str(value[i])+')')
  lines.append('    return at + '+str(len(value)));pseudo+='\n'+'\n'.join(lines)+'\n';literals[name]={'utf8':value.decode(),'bytes':len(value)}
 constants={k:s.WORD(v)for k,v in [('FRAME_REQUEST','HPRFPQ01'),('FRAME_RESPONSE','HPRFPR01'),('PUBLIC_REQUEST','HPRWQ001'),('BANK','HPRBANK1'),('COMMAND','HSDCMD01'),('BRIDGE','HIAMBI01'),('BORROWED','HIAOWN03'),('BUSINESS','HPRJB001'),('CAPABILITY','HPEXFD01'),('GROW_MAGIC','HGRWS002')]}
 constants.update(INVALID=0xffffffff,CAPACITY=0xfffffffe,GROW=0xffffffd0,MAXIMUM=2**64-1)
 source,names,proof=s.compile_new(api,raw,dict(read64='f21',put='f15'),pseudo,constants,'runtime_process_hub_frames')
 proof.update(schema='hepta.runtime.process-hub-frames.author.v1',aliases=names,constants=constants,literals=literals,source_inputs={'native/serde_json.hepta':s.identity(raw),'authoring/public_publication_v1/source_support.py':s.identity(support.read_bytes()),'authoring/process_owner/hub_frames.pseudo':s.identity(Path(__file__).with_name('hub_frames.pseudo').read_bytes())},public_request={'magic':'HPRWQ001','header_bytes':80,'fields':['magic','version1','args_bytes','host_bytes','caps_bytes','state_bytes','owner_token','legacy_token','method1','reserved0'],'payload':'canonical args + complete canonical Host + canonical capabilities (or absent) + actual state path'},internal_request={'magic':'HPRFPQ01','header_bytes':128,'bank_bytes':896,'fields':['magic','version1','actual_parent_PID','owned_duplicate_owner_FD','owned_duplicate_legacy_FD','replay_cache_FD','public_request_bytes','raw_environment_count','raw_environment_bytes','seven_reserved_zero_words'],'payload':'complete bank with actual received FD slots + complete public request + raw length-prefixed nul-terminated environment'},response={'magic':'HPRFPR01','header_bytes':64,'raw_return':64,'fields':['magic','command_bytes','stdin_bytes','capability_bytes','header64','payload_bytes','reserved0','reserved0'],'payload':'HSDCMD01 + HIAMBI01/HIAOWN03/HPRJB001 + HPEXFD01'},growth='HGRWS002 kind2 exact output',state_directory_FD_not_invented=True,parent_FD_0_1_2_requires_mechanical_owned_duplicate=True,original_role_and_parent_lock_admission_remains_in_controller=True,production_python=False,production_rust=False,public_process_business=False)
 (out/'process_hub_frames.hepta').write_bytes(source);(out/'process_hub_frames_composition.json').write_bytes(s.ENCODE(proof));print(json.dumps({k:proof[k]for k in ['source','functions','blocks','operations']}),flush=True)
if __name__=='__main__':main()
