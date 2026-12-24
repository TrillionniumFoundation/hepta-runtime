#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual private inventory membership HIA continuation source bound to original."""
import argparse,hashlib,json,subprocess,types,sys
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207';CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
SOURCE='src/mcp/runtime/jobs_inventory_source.rs';NAMES='src/mcp/runtime/jobs_inventory_names.rs';JOBS='src/mcp/runtime/jobs.rs';BASE='hia/native/public_process_record_io_v1.hepta';SUPPORT='hia/authoring/public_publication_v1/source_support.py'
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
 inputs={n:capture(r,n) for n in (SOURCE,NAMES,JOBS,BASE,SUPPORT)}
 src=inputs[SOURCE].decode();visit=block(src,'fn visit_entries(').encode();entries=block(src,'fn entries(').encode();match=block(src,'fn entries_match(').encode()
 for z in (b'open_at(Some(base), ".", libc::O_RDONLY | libc::O_DIRECTORY)?',b'libc::readdir(',b'.to_str()?',b'matches!(value, "." | "..")'):assert z in visit
 for z in (b'!name.ends_with(".json")',b'names.sort_unstable()',b'Names::from_sorted('):assert z in entries
 for z in (b'!name.ends_with(".json")',b'names.len().div_ceil(64)',b'finder.find(name)?',b'seen[at / 64] & mask != 0',b'count != names.len()'):assert z in match
 support=inputs[SUPPORT];m=types.ModuleType('source_support');m.__file__=str(r/SUPPORT);exec(compile(support,m.__file__,'exec',dont_inherit=True),m.__dict__)
 c={'SMALL':0xfffffffe,'INVALID':0xffffffff,'WORK_SMALL':0xfffffffc,'CALL':0xfffffff0,'NONE':(1<<64)-1,'OPEN_FLAGS':722944,'REQUEST':m.WORD('PJMQ0001'),'STATE':m.WORD('PJMS0001'),'EFFECT':m.WORD('PJME0001'),'RESULT':m.WORD('PJMR0001')}
 raw,names,proof=m.compile_new(m.tools(h),inputs[BASE],{},pseudo.decode(),c,'runtime_inventory_membership_exact_seen_v1')
 proof.update(schema='hepta.runtime.private-inventory-membership-exact-seen.v1',runtime=RUNTIME,core=CORE,aliases=names,source_inputs={**{n:pin(v) for n,v in inputs.items()},'visit_entries':pin(visit),'entries':pin(entries),'entries_match':pin(match),'pseudo':pin(pseudo)},table_max_rows=8192,request_max_bytes=1048576,workspace_bytes=5248,batch_bytes=4096,batch_max_count=4096,scope='actual borrowed jobs FD independent dot getdents64 stream and UTF-8/JSON exact membership/seen/EOF/close; selected original sorted table, no capture/lease authority',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for k in ('runtime','hepta','output'):p.add_argument('--'+k,type=Path,required=True)
 x=p.parse_args();raw,proof=derive(x.runtime.resolve(),x.hepta.resolve(),Path(__file__).with_name('membership.pseudo').read_bytes());x.output.mkdir(exist_ok=True)
 (x.output/'membership.hepta').write_bytes(raw);(x.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps({'source':proof['source'],'stats':{k:proof[k] for k in ('functions','blocks','operations')}}))
