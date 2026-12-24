#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exact original private Directories identity/open/finish state machine source."""
import argparse,hashlib,json,subprocess,types,sys
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207';CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
SOURCE='src/mcp/runtime/jobs_inventory_source.rs';BASE='hia/native/public_process_record_io_v1.hepta';SUPPORT='hia/authoring/public_publication_v1/source_support.py'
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
 src=capture(r,SOURCE);base=capture(r,BASE);support=capture(r,SUPPORT)
 identity=block(src.decode(),'fn directory_identity(').encode();dirs=block(src.decode(),'impl Directories').encode()
 assert b'type DirectoryIdentity = (u64, u64, u32, u32);' in src
 assert b'(info.dev(), info.ino(), info.uid(), info.mode())' in identity
 for z in (b'open_at(Some(&root), "jobs", libc::O_RDONLY | libc::O_DIRECTORY)?',b'info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o022 != 0',b'open_at(Some(&self.root), "jobs", libc::O_RDONLY | libc::O_DIRECTORY)?',b'directory_identity(&held.metadata()?) != self.jobs_identity',b'directory_identity(&self.jobs.metadata()?) != self.jobs_identity',b'directory_identity(&self.root.metadata()?) != self.root_identity',b'directory_identity(&open_root(root)?.metadata()?) != self.root_identity'):assert z in dirs
 m=types.ModuleType('source_support');m.__file__=str(r/SUPPORT);exec(compile(support,m.__file__,'exec',dont_inherit=True),m.__dict__)
 c={'SMALL':0xfffffffe,'INVALID':0xffffffff,'WORK_SMALL':0xfffffffc,'CALL':0xfffffff0,'NONE':(1<<64)-1,'OPEN_FLAGS':722944,'REQUEST':m.WORD('PJDFQ001'),'STATE':m.WORD('PJDFS001'),'EFFECT':m.WORD('PJDFE001'),'RESULT':m.WORD('PJDFR001')}
 raw,names,proof=m.compile_new(m.tools(h),base,{},pseudo.decode(),c,'runtime_inventory_directories_open_finish_v1')
 proof.update(schema='hepta.runtime.private-inventory-directories-open-finish.v1',runtime=RUNTIME,core=CORE,aliases=names,source_inputs={SOURCE:pin(src),BASE:pin(base),SUPPORT:pin(support),'original_directory_identity':pin(identity),'original_directories':pin(dirs),'pseudo':pin(pseudo)},workspace_bytes=256,root_path_max_bytes=4096,scope='original borrowed root/jobs identity: native private open jobs, finish re-open relative and compare held root/jobs/fresh root with cleanup; nested original root owner, no namespace/capture/lease authority',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();raw,proof=derive(x.runtime.resolve(),x.hepta.resolve(),Path(__file__).with_name('directories.pseudo').read_bytes());x.output.mkdir(exist_ok=True)
 (x.output/'directories.hepta').write_bytes(raw);(x.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps({'source':proof['source'],'stats':{k:proof[k] for k in ('functions','blocks','operations')}}))
