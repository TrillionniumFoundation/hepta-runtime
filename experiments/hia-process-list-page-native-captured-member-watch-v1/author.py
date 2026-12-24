#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Selected original captured-membership inotify event discipline."""
import argparse,hashlib,json,subprocess,types,sys
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207';CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
SOURCE='src/mcp/runtime/jobs_inventory_capture.rs';INVENTORY='src/mcp/runtime/jobs_inventory_source.rs';NAMES='src/mcp/runtime/jobs_inventory_names.rs';JOBS='src/mcp/runtime/jobs.rs';BASE='hia/native/public_process_record_io_v1.hepta';SUPPORT='hia/authoring/public_publication_v1/source_support.py'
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
 inputs={n:capture(r,n) for n in (SOURCE,INVENTORY,NAMES,JOBS,BASE,SUPPORT)}
 src=inputs[SOURCE].decode();member=block(src,'impl MemberWatch').encode();check=block(src,'fn check(&mut self, names:').encode()
 for z in (b'[0u8; 8192]',b'budget.check()?',b'ErrorKind::WouldBlock',b'ErrorKind::Interrupted',b'event.wd != self.descriptor',b'libc::IN_Q_OVERFLOW',b'libc::IN_MOVE_SELF',b'event.len == 0',b'std::str::from_utf8(&raw[..nul])',b'(capturing && name.ends_with(".json")) || names.find(name)?.is_some()'):assert z in check
 support=inputs[SUPPORT];m=types.ModuleType('source_support');m.__file__=str(r/SUPPORT);exec(compile(support,m.__file__,'exec',dont_inherit=True),m.__dict__)
 c={'SMALL':0xfffffffe,'INVALID':0xffffffff,'REQUEST':m.WORD('PJCMWQ01'),'RESULT':m.WORD('PJCMWR01')}
 raw,names,proof=m.compile_new(m.tools(h),inputs[BASE],{},pseudo.decode(),c,'runtime_inventory_captured_member_watch_v1')
 proof.update(schema='hepta.runtime.private-inventory-captured-member-watch.v1',runtime=RUNTIME,core=CORE,aliases=names,source_inputs={**{n:pin(v) for n,v in inputs.items()},'member_watch':pin(member),'member_watch_check':pin(check),'pseudo':pin(pseudo)},selected_names_max=128,selected_input_max=65536,original_batch_bytes=8192,scope='selected capture membership event grammar: during capture any JSON event refusal, post-capture retained name refusal only; actual owner/current registration/read gate/global deadlines outside selected lane',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for k in ('runtime','hepta','output'):p.add_argument('--'+k,type=Path,required=True)
 x=p.parse_args();raw,proof=derive(x.runtime.resolve(),x.hepta.resolve(),Path(__file__).with_name('capture_watch.pseudo').read_bytes());x.output.mkdir(exist_ok=True)
 (x.output/'capture_watch.hepta').write_bytes(raw);(x.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps({'source':proof['source'],'stats':{k:proof[k] for k in ('functions','blocks','operations')}}))
