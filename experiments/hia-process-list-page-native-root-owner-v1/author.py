#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Bound native root path state machine to exact original Rust root/open_at policy."""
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
 op=block(src.decode(),'fn open_at(').encode();root=block(src.decode(),'fn open_root(').encode()
 for x in (b'libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC',b'libc::openat(',b'File::from_raw_fd(fd)'):assert x in op
 for x in (b'.to_str()',b'!root.is_absolute()',b'raw.split(\'/\').any(|part| matches!(part, "." | ".."))',b'raw.split(\'/\').filter(|part| !part.is_empty())',b'libc::O_RDONLY | libc::O_DIRECTORY',b'info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o077 != 0'):assert x in root
 m=types.ModuleType('source_support');m.__file__=str(r/SUPPORT);exec(compile(support,m.__file__,'exec',dont_inherit=True),m.__dict__)
 constants={'SMALL':0xfffffffe,'INVALID':0xffffffff,'WORK_SMALL':0xfffffffc,'CALL':0xfffffff0,'NONE':(1<<64)-1,'AT_FDCWD':(1<<64)-100,'OPEN_FLAGS':722944,'REQUEST':m.WORD('PJRPQ001'),'STATE':m.WORD('PJRPS001'),'EFFECT':m.WORD('PJRPE001'),'RESULT':m.WORD('PJRPR001')}
 raw,names,proof=m.compile_new(m.tools(h),base,{},pseudo.decode(),constants,'runtime_inventory_root_descriptor_owner_v1')
 proof.update(schema='hepta.runtime.private-inventory-root-descriptor-owner.v1',runtime=RUNTIME,core=CORE,aliases=names,source_inputs={SOURCE:pin(src),BASE:pin(base),SUPPORT:pin(support),'original_open_at':pin(op),'original_open_root':pin(root),'pseudo':pin(pseudo)},frame_path_max=4096,workspace_bytes=128,scope='actual private owner path grammar and explicit original nofollow openat/fstat/close effect state; live final private descriptor transfer only; no production namespace/job owner',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();raw,proof=derive(x.runtime.resolve(),x.hepta.resolve(),Path(__file__).with_name('root_owner.pseudo').read_bytes());x.output.mkdir(exist_ok=True)
 (x.output/'root_owner.hepta').write_bytes(raw);(x.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps({'source':proof['source'],'stats':{k:proof[k] for k in ('functions','blocks','operations')}}))
