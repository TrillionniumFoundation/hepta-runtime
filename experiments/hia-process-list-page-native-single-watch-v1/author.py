#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Selected original single-directory inotify drain HIA source."""
import argparse,hashlib,json,subprocess,types,sys
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207';CORE='94929879cc198ea2be2e011944dfa471cdd30a37'
SOURCE='src/mcp/runtime/namespace_version.rs';INVENTORY='src/mcp/runtime/jobs_inventory_source.rs';BASE='hia/native/public_process_record_io_v1.hepta';SUPPORT='hia/authoring/public_publication_v1/source_support.py'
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
 inputs={n:capture(r,n) for n in (SOURCE,INVENTORY,BASE,SUPPORT)}
 src=inputs[SOURCE].decode();serial=block(src,'fn serial(').encode();change=block(src,'fn changed(').encode();drain=block(src,'fn drain_with_reader(').encode();version=block(src,'fn version_with_reader(').encode();watch=block(inputs[INVENTORY].decode(),'fn content_watch(').encode()
 for z in (b'const MAX_DRAIN_READS: usize = 64;',b'const MAX_DRAIN_EVENTS: usize = 16_384;',b'const CONTENT_SET_ID: u64 = 1 << 63;'):assert z in inputs[SOURCE]
 for z in (b'checked_add(1)',b'*next < CONTENT_SET_ID'):assert z in serial
 for z in (b'libc::IN_Q_OVERFLOW != 0 || watch.wd == wd',b'watch.generation = next;',b'libc::IN_IGNORED | libc::IN_UNMOUNT',b'libc::IN_DELETE_SELF'):assert z in change
 for z in (b'[0u8; 16 * 1024]',b'0..MAX_DRAIN_READS',b'ErrorKind::WouldBlock => return Ok(())',b'ErrorKind::Interrupted => continue',b'processed == MAX_DRAIN_EVENTS',b'self.changed(event.wd, event.mask)?'):assert z in drain
 assert b'self.changed(-1, libc::IN_Q_OVERFLOW)?;' in version and b'namespace_version::content_version(base).ok().flatten()' in watch
 support=inputs[SUPPORT];m=types.ModuleType('source_support');m.__file__=str(r/SUPPORT);exec(compile(support,m.__file__,'exec',dont_inherit=True),m.__dict__)
 c={'SMALL':0xfffffffe,'INVALID':0xffffffff,'LIMIT':1<<63,'REQUEST':m.WORD('PJWDR001'),'RESULT':m.WORD('PJWDO001')}
 raw,names,proof=m.compile_new(m.tools(h),inputs[BASE],{},pseudo.decode(),c,'runtime_inventory_single_watch_drain_v1')
 proof.update(schema='hepta.runtime.private-inventory-single-watch-drain.v1',runtime=RUNTIME,core=CORE,aliases=names,source_inputs={**{n:pin(v) for n,v in inputs.items()},'serial':pin(serial),'changed':pin(change),'drain':pin(drain),'version_with_reader':pin(version),'content_watch':pin(watch),'pseudo':pin(pseudo)},read_max=64,event_max=16384,batch_bytes=16384,epoch_limit_exclusive=1<<63,scope='selected actual one held jobs directory inotify drain and exact original parser/change/overflow invalidation; no cache/rearm/lease authority',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for k in ('runtime','hepta','output'):p.add_argument('--'+k,type=Path,required=True)
 x=p.parse_args();raw,proof=derive(x.runtime.resolve(),x.hepta.resolve(),Path(__file__).with_name('watch.pseudo').read_bytes());x.output.mkdir(exist_ok=True)
 (x.output/'watch.hepta').write_bytes(raw);(x.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n');print(json.dumps({'source':proof['source'],'stats':{k:proof[k] for k in ('functions','blocks','operations')}}))
