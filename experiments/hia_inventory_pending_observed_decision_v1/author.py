#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Pure observed pending poll/claim/retire decision; original owner retains custody."""
import argparse,hashlib,json,subprocess,sys,types
from pathlib import Path
RUNTIME='a18a0db39a02c1d2ab79e27168cd7b43bcb520d4';CORE='804e19ddb20f96d9b4bcc5eac35ea0e561ba8701'
PENDING='src/mcp/runtime/jobs_inventory_pending.rs'
CACHE='src/mcp/runtime/jobs_inventory_cache.rs'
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
 pend=capture(r,PENDING);cache=capture(r,CACHE)
 defs={name:block(pend.decode(),marker) for name,marker in [('resume','fn resume('),('worker_body','fn worker_body('),('finished','fn finished('),('retire','fn retire('),('consume_observation','fn consume_observation('),('response','fn response('),('state','enum State')]}
 c=defs['resume'];require(c.index('if step != 0')<c.index('state.prune(')<c.index('if !pending.finished()')<c.index('std::mem::replace(&mut *state, State::Claimed)')<c.index('let result = match completed')<c.index('retire(&mut state, &pending);'),'exact original pending ordering differs')
 path='hia/native/process_list_page_render_v1.hepta';renderer=capture(r,path);comp=capture(r,path.replace('.hepta','_composition.json'));v=json.loads(comp);require(v['source']==pin(renderer) and v['source']['sha256']=='3176d6e6afe8acfbbf4d9422fc35b6a7e3043f48f3d331f8051175e38820c2bc','exact helper source')
 helper='hia/authoring/public_publication_v1/source_support.py';raw=capture(r,helper);m=types.ModuleType('pending_author_support');m.__file__=str(r/helper);exec(compile(raw,m.__file__,'exec',dont_inherit=True),m.__dict__)
 code,aliases,proof=m.compile_new(m.tools(h),renderer,{n:v['aliases'][n] for n in ('load','put')},pseudo.decode(),{'REQUEST':m.WORD('PJPDQ001'),'RESPONSE':m.WORD('PJPDR001'),'SMALL':0xfffffffe,'INVALID':0xffffffff},'runtime_inventory_pending_observed_decision_v1')
 proof.update(schema='hepta.runtime.private-inventory-pending-observed-decision.v1',runtime=RUNTIME,core=CORE,aliases=aliases,source_inputs={PENDING:pin(pend),CACHE:pin(cache),'original_definitions':{n:pin(s.encode()) for n,s in defs.items()},'native_renderer':pin(renderer),'renderer_composition':pin(comp),'source_support':pin(raw),'pseudo':pin(pseudo)},scope='pure observed pending poll/claim/retire continuation decision; actual owner lookup/thread completion/locks/source work/lease remain original caller authority; Ready status means delegate not a result',public_registration=False,production_activated=False)
 return code,proof
if __name__=='__main__':
 require(sys.flags.isolated and sys.dont_write_bytecode and __debug__,'use python3 -I -B')
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','output'):p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();raw,proof=derive(a.runtime.resolve(strict=True),a.hepta.resolve(strict=True),Path(__file__).with_name('pending.pseudo').read_bytes());a.output.mkdir(parents=True,exist_ok=False);(a.output/'pending.hepta').write_bytes(raw);(a.output/'COMPOSITION.json').write_text(json.dumps(proof,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'source':proof['source'],'stats':{n:proof[n] for n in ('functions','blocks','operations')}},sort_keys=True))
