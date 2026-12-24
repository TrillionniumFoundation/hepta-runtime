#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observed private lease transition; original source owner retains commit authority."""
import argparse,hashlib,json,sys,types,subprocess
from pathlib import Path
RUNTIME='a18a0db39a02c1d2ab79e27168cd7b43bcb520d4';CORE='804e19ddb20f96d9b4bcc5eac35ea0e561ba8701'
CACHE='src/mcp/runtime/jobs_inventory_cache.rs';SOURCE='src/mcp/runtime/jobs_inventory_source.rs';JOBS='src/mcp/runtime/jobs.rs'
def pin(b):return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
def require(ok,msg):
 if not ok:raise ValueError(msg)
def git(r,*args):return subprocess.check_output(['git','-C',str(r),*args])
def capture(r,n):
 p=r/n;b=p.read_bytes();require(p.is_file() and not p.is_symlink() and b==git(r,'show','HEAD:'+n),'exact source differs '+n);return b
def block(s,m):
 i=s.index(m);a=s.index('{',i);depth=0
 for n in range(a,len(s)):
  if s[n]=='{':depth+=1
  elif s[n]=='}':
   depth-=1
   if depth==0:return s[i:n+1]
 raise ValueError('unterminated '+m)
def derive(r,h,pseudo):
 require(git(r,'rev-parse','HEAD').decode().strip()==RUNTIME and not git(r,'status','--porcelain'),'exact Runtime')
 require(git(h,'rev-parse','HEAD').decode().strip()==CORE and not git(h,'status','--porcelain'),'exact Core')
 cache=capture(r,CACHE);source=capture(r,SOURCE);jobs=capture(r,JOBS)
 defs={name:block(cache.decode(),marker) for name,marker in [('expired','fn expired(&self'),('lease_status','fn lease_status('),('lease_value','fn lease_value('),('consume_validation','fn consume_validation<T>(')]}
 defs.update({name:block(source.decode(),marker) for name,marker in [('with_lease_fence','fn with_lease_fence<T>('),('budget_check','fn check(&self)')]})
 require(b'const SNAPSHOT_TTL: Duration = Duration::from_secs(300);' in cache,'original lease TTL differs')
 c=defs['consume_validation'];require(c.index('self.expired(now)')<c.index('with_lease_fence(')<c.index('let mut lease')<c.index('checked_add(1)')<c.index('let output = finish(')<c.index('budget.check()?')<c.index('*lease = renewed')<c.index('self.invalidated.store(true'),'original lease refusal/commit order differs')
 path='hia/native/process_list_page_render_v1.hepta';renderer=capture(r,path);comp=capture(r,path.replace('.hepta','_composition.json'));v=json.loads(comp)
 require(v['source']==pin(renderer) and v['source']['sha256']=='3176d6e6afe8acfbbf4d9422fc35b6a7e3043f48f3d331f8051175e38820c2bc','original native scalar helpers differ')
 sp='hia/authoring/public_publication_v1/source_support.py';support=capture(r,sp);m=types.ModuleType('lease_exact_author');m.__file__=str(r/sp);exec(compile(support,m.__file__,'exec',dont_inherit=True),m.__dict__)
 raw,aliases,proof=m.compile_new(m.tools(h),renderer,{n:v['aliases'][n] for n in ('load','put')},pseudo.decode(),{'REQUEST':m.WORD('PJLCQ001'),'RESPONSE':m.WORD('PJLCR001'),'SMALL':0xfffffffe,'INVALID':0xffffffff,'TTL':300000000000,'MAX_U64':(1<<64)-1},'runtime_inventory_lease_observed_transition_v1')
 proof.update(schema='hepta.runtime.private-inventory-lease-observed-transition.v1',runtime=RUNTIME,core=CORE,aliases=aliases,source_inputs={CACHE:pin(cache),SOURCE:pin(source),JOBS:pin(jobs),'original_definitions':{n:pin(s.encode()) for n,s in defs.items()},'native_renderer':pin(renderer),'renderer_composition':pin(comp),'source_support':pin(support),'pseudo':pin(pseudo)},scope='observed typed lease transition, directional validation and original response/failure order on actual supplied times and external gate/lock/finish facts; no physical fence or write to actual owner',production_activated=False,public_registration=False)
 return raw,proof
if __name__=='__main__':
 require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python3 -I -B');p=argparse.ArgumentParser()
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();raw,proof=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),Path(__file__).with_name('lease.pseudo').read_bytes());a.output.mkdir(parents=True,exist_ok=False);(a.output/'lease.hepta').write_bytes(raw);(a.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'source':proof['source'],'stats':{n:proof[n] for n in ('functions','blocks','operations')}},sort_keys=True))
