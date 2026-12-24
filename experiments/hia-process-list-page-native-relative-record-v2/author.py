#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Current relative record owner, exact current inventory read/stamp/content lane."""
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
 src=inputs[SOURCE].decode();op=block(src,'fn open_at(').encode();stamp=block(src,'fn stamp(').encode();digest=block(src,'fn stamp_digest(').encode();named=block(src,'fn named_stamp(').encode()
 valid=block(inputs[CONFIG].decode(),'pub fn valid_name(').encode()
 assert b'value.len() <= 128' in valid and b"b'.' | b'_' | b'-' | b'@'" in valid
 assert b'libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC' in op and b'libc::AT_SYMLINK_NOFOLLOW' in named
 for z in (b'!before.is_file()',b'before.uid() != unsafe { libc::geteuid() }',b'before.mode() & 0o7777 != 0o600',b'before.nlink() != 1',b'before.len() == 0',b'before.len() > limits.record_bytes',b'.take(before.len() + 1)',b'raw.len() as u64 != before.5 || before != stamp(&file.metadata()?)',b'Sha256::digest(&raw)',b'stamp_digest(named_stamp(&self.directories.jobs, name)?) != record.stamp'):assert z in inputs[PROGRESS]
 assert b'record_bytes: 4 * 1024 * 1024 + 64 * 1024,' in inputs[JOBS]
 assert b'digest.update(b"hepta-inventory-stat-v1\\0");' in digest
 m=types.ModuleType('source_support');m.__file__=str(r/SUPPORT);exec(compile(inputs[SUPPORT],m.__file__,'exec',dont_inherit=True),m.__dict__)
 code=pseudo.decode()+'\ndef domain(w:mutbuf) -> u64:\n'+''.join('    push(w,'+str(b)+')\n' for b in b'hepta-inventory-stat-v1\0')+'    return 0\n'
 roots={'sha_feed':'f1','sha_final':'f2','sha_render':'f3','sha_init':'f5','sha_compress':'f6','sha_get':'f8','sha_put':'f9'}
 constants={'SMALL':0xfffffffe,'INVALID':0xffffffff,'WORK_SMALL':0xfffffffc,'CALL':0xfffffff0,'NONE':(1<<64)-1,'OPEN_FLAGS':657408,'REQUEST':m.WORD('PJRRQ002'),'STATE':m.WORD('PJRRST02'),'EFFECT':m.WORD('PJRRA002'),'RESULT':m.WORD('PJRRR002')}
 raw,names,proof=m.compile_new(m.tools(h),inputs[SHA],roots,code,constants,'runtime_inventory_relative_record_owner_v2')
 proof.update(schema='hepta.runtime.private-inventory-current-relative-record-owner.v2',runtime=RUNTIME,core=CORE,aliases=names,source_inputs={**{n:pin(v) for n,v in inputs.items()},'original_open_at':pin(op),'original_stamp':pin(stamp),'original_stamp_digest':pin(digest),'original_named_stamp':pin(named),'original_valid_name':pin(valid),'pseudo':pin(pseudo)},record_max_bytes=4259840,name_id_max_bytes=128,private_state_prefix_bytes=2048,output_header_bytes=320,scope='actual private relative owned record read current exact bound/metadata/content SHA; named immediate fence conservative; no final global source/namespace/capture/lease authority',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();raw,proof=derive(x.runtime.resolve(),x.hepta.resolve(),Path(__file__).with_name('record_owner.pseudo').read_bytes());x.output.mkdir(exist_ok=True)
 (x.output/'record_owner.hepta').write_bytes(raw);(x.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps({'source':proof['source'],'stats':{k:proof[k] for k in ('functions','blocks','operations')}}))
