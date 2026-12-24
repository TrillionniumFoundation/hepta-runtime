#!/usr/bin/env python3
"""Disposable original Runtime #579 process page. No external host or user paths."""
import argparse, pathlib, os, time, json, hashlib, gzip, shutil, sys, stat, subprocess
from collections import Counter
PIN='64bb465b7f6cb27b9f888efe994916a8ec2fdc9e16020cc0c8d1e789c969ca08'
def page(result):
 if result.get('isError'): return {'error':result['content'][0]['text']}
 if isinstance(result.get('structuredContent'),dict):return result['structuredContent']
 return json.loads(next(x['text'] for x in result['content'] if x.get('type')=='text'))
def main():
 p=argparse.ArgumentParser()
 for n in ('archive','core','runtime','output'):p.add_argument('--'+n,type=pathlib.Path,required=True)
 a=p.parse_args();d=a.output.resolve();assert d.is_dir() and not list(d.iterdir())
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 runtime=a.runtime.resolve(); core=a.core.resolve(); git=lambda r,*args:subprocess.check_output(['git','-C',str(r),*args])
 assert git(runtime,'rev-parse','HEAD').strip()==b'a18a0db39a02c1d2ab79e27168cd7b43bcb520d4' and not git(runtime,'status','--porcelain')
 assert git(core,'rev-parse','HEAD').strip()==b'804e19ddb20f96d9b4bcc5eac35ea0e561ba8701' and not git(core,'status','--porcelain')
 assert not git(runtime,'diff','--name-only','cf779f4dc0e862adcce853f3e94778cc71d6a454','HEAD','--','src/','Cargo.toml','Cargo.lock','build.rs')
 d.chmod(0o700);binary=d/'runtime';raw=gzip.open(a.archive,'rb').read();assert len(raw)==70335432 and hashlib.sha256(raw).hexdigest()==PIN
 binary.write_bytes(raw);binary.chmod(0o700);del raw
 for n in ('home','cache','workspace','remote','state'):(d/n).mkdir(mode=0o700)
 root=d/'state';jobs=root/'jobs';jobs.mkdir(mode=0o700)
 cfg={'state_dir':str(root),'controller_workspace_roots':[str(d/'workspace')],
 'hosts':{name:{'execution_mode':'operator','ssh_target':'ssh://fixture@127.0.0.1:65534','platform':'linux','remote_state_dir':str(d/'remote'),'allow_execute':False,'allow_write':False} for name in ('main','other')}}
 config=d/'runtime-config.json';config.write_text(json.dumps(cfg));config.chmod(0o600)
 def record(id,host='main',private='PRIVATE_A'):
  return {'id':id,'host':host,'created_unix_ms':0,'execution_mode':'operator','ssh_target':'PRIVATE_TARGET','unit':'PRIVATE_UNIT','remote_job_dir':'/PRIVATE_PATH','executable':'/PRIVATE_EXECUTABLE','args':[private],'cwd':None,'env_keys':[],'idempotency_key':None,'request_fingerprint':0,'launch_state':'launched'}
 def write(id,host='main',private='PRIVATE_A',filename=None):
  f=jobs/((filename or id)+'.json');f.write_text(json.dumps(record(id,host,private)));f.chmod(0o600);return f
 for id,host in [('job-z','main'),('job-a','main'),('job-b','other'),('job-m','main')]:write(id,host)
 sys.path.insert(0,str(a.core));from tools.hia_agent_native_transport import MCPStdio
 env={k:v for k,v in os.environ.items() if not k.startswith(('HEPTA_','HIA_','SSH_','XDG_')) and k not in ('PYTHONPATH','PYTHONHOME')}
 env.update(HOME=str(d/'home'),XDG_CACHE_HOME=str(d/'cache'),XDG_CONFIG_HOME=str(d/'home'),XDG_STATE_HOME=str(d/'state'))
 t=MCPStdio([str(binary),'mcp','--path',str(d/'workspace'),'--runtime-config',str(config)],cwd=a.runtime,env=env,timeout=30)
 raw=[];summary=[]
 def call(label,cursor=None):
  params={'host':'main','limit':1};params.update({'cursor':cursor} if cursor else {})
  wire=t.rpc('tools/call',{'name':'process_list_page','arguments':params});out=page(wire);raw.append({'label':label,'params':params,'result':out,'wire':wire});return out
 def settled(label,cursor=None):
  out=call(label,cursor)
  for n in range(100):
   if not out.get('validation_pending'):return out
   time.sleep(.025)
   out=call(label+'-poll',out['next_cursor'])
  raise RuntimeError('pending bound')
 def add(label,x):
  # Do not expose cursor/token or private text.
  summary.append({'label':label,'error':x.get('error','')[:300], 'ids':[v['id'] for v in x.get('jobs',[])],'total':x.get('total'), 'protocol':x.get('cursor_protocol'),'pending':x.get('validation_pending')})
 def fault(label,setup,cleanup):
  setup()
  try:
   x=settled(label);add(label,x);assert 'error' in x,label
  finally:cleanup()
 try:
  tools=t.list_tools();assert any(x['name']=='process_list_page' for x in tools)
  first=settled('first');add('first',first);assert [i['id'] for i in first['jobs']]==['job-a'] and first['total']==3
  second=settled('second',first['next_cursor']);add('second',second);assert [i['id'] for i in second['jobs']]==['job-m']
  third=settled('third',second['next_cursor']);add('third',third);assert [i['id'] for i in third['jobs']]==['job-z'] and not third['has_more']
  fresh=settled('before-private-change');assert fresh['has_more'];write('job-b','other','PRIVATE_B')
  stale=settled('after-private-change',fresh['next_cursor']);add('after-private-change',stale);assert 'error' in stale
  new=settled('new-after-private-change');add('new-after-private-change',new);assert new['snapshot_sha256']==fresh['snapshot_sha256']
  f=jobs/'job-invalid.json'
  fault('filename-id-mismatch',lambda:write('job-a',filename='job-invalid'),lambda:f.unlink())
  fault('symlink-record',lambda:f.symlink_to(jobs/'job-a.json'),lambda:f.unlink())
  fault('fifo-record',lambda:os.mkfifo(f,0o600),lambda:f.unlink())
  fault('hardlink-record',lambda:os.link(jobs/'job-a.json',f),lambda:f.unlink())
  fault('non-private-record',lambda:(jobs/'job-a.json').chmod(0o644),lambda:(jobs/'job-a.json').chmod(0o600))
  # Directory replacement only in fresh fixture, retaining old held inode through snapshot.
  fresh=settled('before-directory-replacement');old=d/'old-jobs';jobs.rename(old);jobs.mkdir(mode=0o700)
  for f in old.iterdir():shutil.copy2(f,jobs/f.name)
  changed=settled('after-directory-replacement',fresh['next_cursor']);add('after-directory-replacement',changed);assert 'error' in changed
  x=settled('new-directory');add('new-directory',x);assert [r['id'] for r in x['jobs']]==['job-a']
 finally:
  t.close();(d/'raw-private.json').write_text(json.dumps(raw,sort_keys=True,indent=2));(d/'raw-private.json').chmod(0o600)
  (d/'summary.json').write_text(json.dumps({'binary_sha256':PIN,'actual_calls':len(raw),'summary':summary},sort_keys=True,indent=2)+'\n')
  binary.unlink()
 print(json.dumps({'binary_sha256':PIN,'actual_calls':len(raw),'summary':summary},sort_keys=True))
if __name__=='__main__':main()
