#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Selected original multi-record final name/stamp/directory fence."""
import argparse,hashlib,json,subprocess,types,sys
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207';CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
SOURCE='src/mcp/runtime/jobs_inventory_source.rs';PROGRESS='src/mcp/runtime/jobs_inventory_progress.rs';JOBS='src/mcp/runtime/jobs.rs';CONFIG='src/mcp/runtime/config.rs'
SHA='hia/native/public_hia_raw_config_digest_v1.hepta';SUPPORT='hia/authoring/public_publication_v1/source_support.py'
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
 inputs={n:capture(r,n) for n in (SOURCE,PROGRESS,JOBS,CONFIG,SHA,SUPPORT)}
 src=inputs[SOURCE].decode();digest=block(src,'fn stamp_digest(').encode();named=block(src,'fn named_stamp(').encode();match=block(src,'fn entries_match(').encode();finish=block(src,'fn finish(').encode(); valid=block(inputs[CONFIG].decode(),'pub fn valid_name(').encode()
 progress=inputs[PROGRESS];st=progress.index(b'if self.read_next != read_before');end=progress.index(b'if self.capture.is_none() {',st);selected=progress[st:end]
 assert selected.count(b'entries_match(&self.directories.jobs, &budget, &self.names)?;')==2
 for z in (b'records.len() != self.names.len()',b'for (index, record) in records.iter().enumerate()',b'stamp_digest(named_stamp(&self.directories.jobs, name)?) != record.stamp',b'self.directories.finish(root)?;'):assert z in selected
 assert b'libc::AT_SYMLINK_NOFOLLOW' in named and b'digest.update(b"hepta-inventory-stat-v1\\0");' in digest
 m=types.ModuleType('source_support');m.__file__=str(r/SUPPORT);exec(compile(inputs[SUPPORT],m.__file__,'exec',dont_inherit=True),m.__dict__)
 code=pseudo.decode()+'\ndef domain(w:mutbuf) -> u64:\n'+''.join('    push(w,'+str(b)+')\n' for b in b'hepta-inventory-stat-v1\0')+'    return 0\n'
 roots={'sha_feed':'f1','sha_final':'f2','sha_render':'f3','sha_init':'f5','sha_compress':'f6','sha_get':'f8','sha_put':'f9'}
 constants={'SMALL':0xfffffffe,'INVALID':0xffffffff,'WORK_SMALL':0xfffffffc,'CALL':0xfffffff0,'NONE':(1<<64)-1,'OPEN_FLAGS':657408,'REQUEST':m.WORD('PJFQ0001'),'STATE':m.WORD('PJFS0001'),'EFFECT':m.WORD('PJFE0001'),'RESULT':m.WORD('PJFR0001')}
 raw,names,proof=m.compile_new(m.tools(h),inputs[SHA],roots,code,constants,'runtime_inventory_final_stamp_fence_v1')
 proof.update(schema='hepta.runtime.private-inventory-final-stamp-fence.v1',runtime=RUNTIME,core=CORE,aliases=names,source_inputs={**{n:pin(v) for n,v in inputs.items()},'original_stamp_digest':pin(digest),'original_named_stamp':pin(named),'original_membership':pin(match),'original_finish':pin(finish),'original_valid_name':pin(valid),'original_final_fragment':pin(selected),'pseudo':pin(pseudo)},names_max=128,request_max=65536,workspace_bytes=2048,scope='selected no-capture multi-record membership before, proof cardinality, all named stamp digest checks, membership after and original directory finish; content watch and source budget outside stage',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();raw,proof=derive(x.runtime.resolve(),x.hepta.resolve(),Path(__file__).with_name('fence.pseudo').read_bytes());x.output.mkdir(exist_ok=True)
 (x.output/'fence.hepta').write_bytes(raw);(x.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps({'source':proof['source'],'stats':{k:proof[k] for k in ('functions','blocks','operations')}}))
