#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Selected original after-final-fence content-watch decision HIA source."""
import argparse,hashlib,json,subprocess,types,sys
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207';CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
SOURCE='src/mcp/runtime/namespace_version.rs';INVENTORY='src/mcp/runtime/jobs_inventory_source.rs';PROGRESS='src/mcp/runtime/jobs_inventory_progress.rs';BASE='hia/native/public_process_record_io_v1.hepta';SUPPORT='hia/authoring/public_publication_v1/source_support.py'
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
 inputs={n:capture(r,n) for n in (SOURCE,INVENTORY,PROGRESS,BASE,SUPPORT)}
 src=inputs[SOURCE].decode();watch=block(inputs[INVENTORY].decode(),'fn content_watch(').encode();same=block(inputs[INVENTORY].decode(),'fn same_content_watch(').encode();content=block(src,'pub(super) fn content_version(').encode()
 assert b'namespace_version::content_version(base).ok().flatten()' in watch
 assert b'matches!(one, Some(namespace_version::Version::Watch(_, _))) && one == other' in same
 assert b'if self.watch.is_some() && !same_content_watch(self.watch, after)' in inputs[PROGRESS] and b'if self.capture.is_none()' in inputs[PROGRESS]
 support=inputs[SUPPORT];m=types.ModuleType('source_support');m.__file__=str(r/SUPPORT);exec(compile(support,m.__file__,'exec',dont_inherit=True),m.__dict__)
 c={'SMALL':0xfffffffe,'INVALID':0xffffffff,'LIMIT':1<<63,'REQUEST':m.WORD('PJWFG001'),'RESULT':m.WORD('PJWFO001')}
 raw,names,proof=m.compile_new(m.tools(h),inputs[BASE],{},pseudo.decode(),c,'runtime_inventory_final_watch_decision_v1')
 proof.update(schema='hepta.runtime.private-inventory-final-watch-decision.v1',runtime=RUNTIME,core=CORE,aliases=names,source_inputs={**{n:pin(v) for n,v in inputs.items()},'content_version':pin(content),'content_watch':pin(watch),'same_content_watch':pin(same),'pseudo':pin(pseudo)},scope='selected original no-capture after full read and final named/membership/directory fence content watch equality; initial unavailable follows full path (never reuse); explicit prior gate, no global cache/lease/public owner',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for k in ('runtime','hepta','output'):p.add_argument('--'+k,type=Path,required=True)
 x=p.parse_args();raw,proof=derive(x.runtime.resolve(),x.hepta.resolve(),Path(__file__).with_name('fence_watch.pseudo').read_bytes());x.output.mkdir(exist_ok=True)
 (x.output/'fence_watch.hepta').write_bytes(raw);(x.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps({'source':proof['source'],'stats':{k:proof[k] for k in ('functions','blocks','operations')}}))
