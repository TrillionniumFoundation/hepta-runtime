#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bound real original Linux statx metadata owner response to inventory Stamp."""
import argparse,hashlib,json,subprocess,types,sys
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207'
CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
BASE='experiments/hia-process-list-page-physical-observation-v1/'
P='hia/authoring/public_process_v1/'
META=P+'staged/public_process_statx_metadata_v1.hepta'
BRIDGE=P+'statx_metadata_native_bridge.S'
ANCHOR=P+'statx_availability_native_bridge.S'
RECORD=P+'record_io_native_bridge.S'
SUPPORT='hia/authoring/public_publication_v1/source_support.py'
SOURCE='src/mcp/runtime/jobs_inventory_source.rs'
PROGRESS='src/mcp/runtime/jobs_inventory_progress.rs'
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
def derive(r,h,pseudo):
 assert git(r,'rev-parse','HEAD').strip().decode()==RUNTIME and not git(r,'status','--porcelain')
 assert git(h,'rev-parse','HEAD').strip().decode()==CORE and not git(h,'status','--porcelain')
 meta=capture(r,META);bridge=capture(r,BRIDGE);anchor=capture(r,ANCHOR);record=capture(r,RECORD);src=capture(r,SOURCE);pr=capture(r,PROGRESS);support=capture(r,SUPPORT);desc=capture(r,BASE+'descriptor.hepta')
 assert pin(bridge)['sha256']=='05bc2608466ac86c3ca547240eeaedc213f28d3c5a0d29270cedf49faf929f5e' and pin(anchor)['sha256']=='c35da90361e0658f5a53959f0b4aeea03d4a3a8770e10b75afd8e490f46bab1a'
 assert pin(desc)['sha256']=='a5279016978d9c49ec41289a5c9a5955b205f25e5e310c64baee8a3f77c53f7d'
 assert b'Only a wholly admitted frame can write the original stat64[144].' in record
 for needle in (b'lea rsi,[rsp+136]',b'mov ecx,18',b'cmp qword ptr [rsp+304],0',b'cmp qword ptr [rsp+312],0',b'cmp qword ptr [rsp+320],0',b'cmp qword ptr [rsp+280],0',b'cmp qword ptr [rsp+288],0',b'cmp qword ptr [rsp+296],0'):
  assert needle in record
 assert b'type Stamp = (u64, u64, u32, u32, u64, u64, i64, i64, i64, i64);' in src
 stamp=block(src.decode(),'fn stamp(').encode();names=block(src.decode(),'fn named_stamp(').encode()
 for v in ('dev','ino','uid','mode','nlink','len','mtime','mtime_nsec','ctime','ctime_nsec'):assert ('info.'+v+'()').encode() in stamp
 m=types.ModuleType('source_support');m.__file__=str(r/SUPPORT);exec(compile(support,m.__file__,'exec',dont_inherit=True),m.__dict__)
 raw,aliases,proof=m.compile_new(m.tools(h),meta,{},pseudo.decode(),{'SMALL':0xfffffffe,'INVALID':0xffffffff,'RESPONSE':m.WORD('PJRSMR01')},'runtime_inventory_native_stat_stamp_projection_v1')
 proof.update(schema='hepta.runtime.private-inventory-native-stat-projection.v1',runtime=RUNTIME,core=CORE,aliases=aliases,source_inputs={META:pin(meta),BRIDGE:pin(bridge),ANCHOR:pin(anchor),RECORD:pin(record),SOURCE:pin(src),PROGRESS:pin(pr),SUPPORT:pin(support),BASE+'descriptor.hepta':pin(desc),'original_stamp':pin(stamp),'original_named_stamp':pin(names),'pseudo':pin(pseudo)},frame_bytes=224,stamp_bytes=72,scope='bounded actual original native metadata PJRSMR01 success→Rust Linux/x86-64 Stamp bytes; no open/read/namespace/lease authority, caller is private selected bridge',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();raw,proof=derive(a.runtime.resolve(),a.hepta.resolve(),Path(__file__).with_name('stamp_projection.pseudo').read_bytes());a.output.mkdir(exist_ok=True)
 (a.output/'stamp_projection.hepta').write_bytes(raw);(a.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'source':proof['source'],'stats':{x:proof[x] for x in ('functions','blocks','operations')}}))
