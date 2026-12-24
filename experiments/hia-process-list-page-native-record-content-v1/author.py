#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private actual original record pump stat64 and complete raw bytes projections."""
import argparse,hashlib,json,subprocess,types,sys
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207';CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
BASE='experiments/hia-process-list-page-physical-observation-v1/'
P='hia/authoring/public_process_v1/'
META=P+'staged/public_process_statx_metadata_v1.hepta';BRIDGE=P+'statx_metadata_native_bridge.S';ANCHOR=P+'statx_availability_native_bridge.S'
RECORD='hia/native/public_process_record_io_v1.hepta';RECORD_BRIDGE=P+'record_io_native_bridge.S'
SHA='hia/native/public_hia_raw_config_digest_v1.hepta';SUPPORT='hia/authoring/public_publication_v1/source_support.py'
SOURCE='src/mcp/runtime/jobs_inventory_source.rs';PROGRESS='src/mcp/runtime/jobs_inventory_progress.rs';JOBS='src/mcp/runtime/jobs.rs'
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def git(root,*a):return subprocess.check_output(['git','-C',str(root),*a])
def capture(root,n):
 p=root/n;raw=p.read_bytes();assert p.is_file() and not p.is_symlink() and raw==git(root,'show','HEAD:'+n);return raw
def block(text,marker):
 a=text.index(marker);start=text.index('{',a);depth=0
 for i in range(start,len(text)):
  if text[i]=='{':depth+=1
  elif text[i]=='}':
   depth-=1
   if depth==0:return text[a:i+1]
 raise ValueError(marker)
def derive(r,h,stat,digest):
 assert git(r,'rev-parse','HEAD').strip().decode()==RUNTIME and not git(r,'status','--porcelain')
 assert git(h,'rev-parse','HEAD').strip().decode()==CORE and not git(h,'status','--porcelain')
 inputs={n:capture(r,n) for n in (META,BRIDGE,ANCHOR,RECORD,RECORD_BRIDGE,SHA,SUPPORT,SOURCE,PROGRESS,JOBS,BASE+'descriptor.hepta')}
 assert pin(inputs[RECORD_BRIDGE])['sha256']=='9d5bbdbe4876d2dedc6c25bcf64792a4d4c542918542555cde99f2ce5414f43a'
 assert pin(inputs[SHA])['sha256']=='9693a9e336455993f99fb0018c9ac36320cb4e74c10fa8bad1a3ab8af55bb1ce'
 assert b'const auto' not in inputs[PROGRESS]
 for x in (b'Only a wholly admitted frame can write the original stat64[144].',b'lea rsi,[rsp+136]',b'mov ecx,18',b'mov [r12+rbx+144],rax',b'cmp rbx,512',b'cmp rbx,992',b'cmp rbx,672',b'cmp rbx,832'):
  assert x in inputs[RECORD_BRIDGE]
 assert b'let sha256: [u8; 32] = Sha256::digest(&raw).into();' in inputs[PROGRESS]
 assert b'record_bytes: 4 * 1024 * 1024 + 64 * 1024,' in inputs[JOBS]
 assert b'{"value":4194304}' in inputs[RECORD]
 m=types.ModuleType('source_support');m.__file__=str(r/SUPPORT);exec(compile(inputs[SUPPORT],m.__file__,'exec',dont_inherit=True),m.__dict__)
 const={'SMALL':0xfffffffe,'INVALID':0xffffffff,'WORK_SMALL':0xfffffffc,'RESPONSE':m.WORD('PJIOR001')}
 roots={'sha_feed':'f1','sha_final':'f2','sha_render':'f3','sha_init':'f5'}
 a,alen,ap=m.compile_new(m.tools(h),inputs[RECORD],{},stat.decode(),const,'runtime_inventory_record_stat64_stamp_v1')
 b,blen,bp=m.compile_new(m.tools(h),inputs[SHA],roots,digest.decode(),const,'runtime_inventory_record_content_sha_v1')
 for code,aliases,proof,pseudo,role in ((a,alen,ap,stat,'stat64'),(b,blen,bp,digest,'digest')):
  proof.update(schema='hepta.runtime.private-inventory-record-read-'+role+'.v1',runtime=RUNTIME,core=CORE,aliases=aliases,source_inputs={**{n:pin(v) for n,v in inputs.items()},'pseudo':pin(pseudo)},retained_record_max_bytes=4194304,current_inventory_record_max_bytes=4259840,production_activated=False,public_registration=False)
 return a,ap,b,bp
if __name__=='__main__':
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();d=Path(__file__).parent;a,ap,b,bp=derive(x.runtime.resolve(),x.hepta.resolve(),(d/'stat64.pseudo').read_bytes(),(d/'digest.pseudo').read_bytes());x.output.mkdir(exist_ok=True)
 for name,raw,proof in [('stat64',a,ap),('digest',b,bp)]:
  (x.output/(name+'.hepta')).write_bytes(raw);(x.output/(name.upper()+'_COMPOSITION.json')).write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
  print(json.dumps({'role':name,'source':proof['source'],'stats':{n:proof[n] for n in ('functions','blocks','operations')}}))
