#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual private pinned watch stream and original selected drain reference."""
import argparse,ast,ctypes,errno,hashlib,json,os,struct,subprocess,sys,types
from pathlib import Path
SMALL=0xfffffffe;INVALID=0xffffffff;LIMIT=1<<63
FLAGS=os.O_NONBLOCK|os.O_CLOEXEC
MASK=0x100|0x200|0x40|0x80|0x400|0x800|0x1000000|0x2|0x8|0x4
libc=ctypes.CDLL(None,use_errno=True)
for name,args in [('inotify_init1',[ctypes.c_int]),('inotify_add_watch',[ctypes.c_int,ctypes.c_char_p,ctypes.c_uint32]),('inotify_rm_watch',[ctypes.c_int,ctypes.c_int])]:
 f=getattr(libc,name);f.argtypes=args;f.restype=ctypes.c_int
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def mod(p,n):
 m=types.ModuleType(n);m.__file__=str(p);exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__);return m
def frame(wd,state,err,n,raw):
 return b'PJWDR001'+struct.pack('<9Q',wd,*state,err,n,0)+raw
def event(wd,mask,n=0,raw=None):
 if raw is None:raw=bytes(n)
 return struct.pack('<iIII',wd,mask,0,n)+raw
class Original:
 def __init__(self,exe,jobs,mode):
  self.p=subprocess.Popen([str(exe),str(jobs),mode],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(jobs,))
  w=self.p.stdout.readline().split();assert len(w)==4 and w[0]==b'W',w;self.wd,self.epoch,self.gen=map(int,w[1:])
 def invoke(self,command,batches=None,initial=None):
  msg=command+'\n'
  if batches is not None:
   msg='S %d %d %d %d\n'%(*initial,len(batches))
   msg+=''.join(f'{e} {n} {raw.hex()}\n' for e,n,raw in batches)
  self.p.stdin.write(msg.encode());self.p.stdin.flush()
  s=self.p.stdout.readline().split();assert len(s)==6 and s[0]==b'R',s
  st,epoch,gen,dead,count=map(int,s[1:]);out=[]
  for _ in range(count):
   b=self.p.stdout.readline().split();assert len(b) in (3,4) and b[0]==b'B';err,n=map(int,b[1:3]);raw=bytes.fromhex(b[3].decode()) if len(b)==4 else b'';out.append((err,n,raw))
  return (st,epoch,gen,dead),out
 def close(self):
  if self.p.poll() is None:self.p.stdin.write(b'Q\n');self.p.stdin.flush()
  self.p.stdin.close();assert self.p.wait(timeout=15)==0,self.p.stderr.read();self.p.stdout.close();self.p.stderr.close()
def main():
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','compiler-evidence','projection-sources','root-sources','root-evidence','statx-evidence','directories-sources','directories-evidence','reference','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();r=x.runtime.resolve();h=x.hepta.resolve();prior=x.compiler_evidence.resolve();root_src=x.root_sources.resolve();root_e=x.root_evidence.resolve();statx=x.statx_evidence.resolve();dirs_src=x.directories_sources.resolve();dirs_e=x.directories_evidence.resolve();ref=x.reference.resolve();out=x.output.resolve();out.mkdir(mode=0o700)
 here=Path(__file__).resolve().parent;a=mod(here/'author.py','watch_author');src,proof=a.derive(r,h,(here/'watch.pseudo').read_bytes());assert src==(here/'watch.hepta').read_bytes()
 compiler=prior/'B2.image.bin';assert (prior/'B1.image.bin').read_bytes()==compiler.read_bytes() and pin(compiler.read_bytes())==json.loads((prior/'REPORT.json').read_text())['compilers']['fresh_B1_B2']
 assert not a.git(h,'diff','--name-only','804e19ddb20f96d9b4bcc5eac35ea0e561ba8701','HEAD','--','examples/hia_bootstrap/selfhost.hepta','tools/qualify_hia_selfhost.py')
 m=mod(x.projection_sources.resolve()/'qualify.py','native');sys.path.insert(0,str(h));from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 image,_=compile_stage(out,'watch',compiler,src);flat=m.Native.flat(image.read_bytes());checked=assemble_program(src);code=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));so=out/'watch-direct.so';rec=compile_program_machine(code,program=checked,output=so,linker='ld');assert rec['foreign_buffer_exports']==[['f0',1<<20]]
 machines={'selfhost':flat,'direct':m.Native.direct(so)}
 # Reuse exact prior private mechanical acquisition and membership classes.
 for folder,commit,path in [(root_src,'07fb05668e073b5cb15f155bb7ae76071e1df95b','hia-process-list-page-native-root-owner-v1'),(dirs_src,'5ed042a58597c22e180b460daab6a8f58f12e95b','hia-process-list-page-native-directories-fence-v1')]:
  assert (folder/'qualify.py').read_bytes()==a.git(r,'show',commit+':experiments/'+path+'/qualify.py')
 root_report=json.loads((root_e/'RAW_PRIVATE_REPORT.json').read_text());dir_report=json.loads((dirs_e/'RAW_PRIVATE_REPORT.json').read_text());meta_report=json.loads((statx/'RAW_PRIVATE_REPORT.json').read_text())
 assert all(v['runtime']==a.RUNTIME and v['core']==a.CORE for v in (root_report,dir_report,meta_report))
 def pair(f,d,report):
  assert pin(f.read_bytes())==report['selfhost'] and pin(d.read_bytes())==report['direct'];return {'selfhost':m.Native.flat(f.read_bytes()),'direct':m.Native.direct(d)}
 roots=pair(root_e/'root_owner.image.bin',root_e/'root-owner-direct.so',root_report);dirs=pair(dirs_e/'directories.image.bin',dirs_e/'directories-direct.so',dir_report)
 meta=pair(statx/'metadata.image.bin',statx/'metadata-direct.so',meta_report['images']['metadata']);projection=pair(statx/'projection.image.bin',statx/'projection-direct.so',meta_report['images']['projection'])
 
 bridge=statx/'bridge.so';assert pin(bridge.read_bytes())==meta_report['bridge'];lib=ctypes.CDLL(str(bridge));lib.fixture_init.argtypes=[ctypes.c_void_p];lib.fixture_init.restype=ctypes.c_int
 lib.fixture_stat.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_int,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];lib.fixture_stat.restype=ctypes.c_uint32
 anchors={k:(ctypes.c_uint64*4)() for k in machines}
 for v in anchors.values():assert lib.fixture_init(ctypes.byref(v))==0
 dmod=mod(dirs_src/'qualify.py','prior_dirs');rmod=mod(root_src/'qualify.py','prior_root')
 env={**dmod.__dict__,'machines':dirs,'roots':roots,'root_fixture':rmod,'meta':meta,'projection':projection,'lib':lib,'anchors':anchors}
 tree=ast.parse((dirs_src/'qualify.py').read_text());node=next(v for v in tree.body if isinstance(v,ast.FunctionDef) and v.name=='main')
 defs=[v for v in node.body if isinstance(v,(ast.FunctionDef,ast.ClassDef)) and v.name in ('native_identity','root_open','Session')];assert len(defs)==3
 exec(compile(ast.Module(body=defs,type_ignores=[]),str(dirs_src/'qualify.py'),'exec'),env)
 oracle=ref/'reference-rust';rr=json.loads((ref/'RECEIPT.json').read_text());assert rr['runtime']==a.RUNTIME and rr['original_lock_identities'] and pin(oracle.read_bytes())==rr['binary']
 acquired=0
 def acquire(key,path):
  nonlocal acquired
  q=env['root_open'](key,os.fsencode(path));assert q['status']==0
  root=q['fd'];ss=env['Session'](key,1,root)
  try:res=ss.execute();assert res['status']==0
  finally:ss.cleanup()
  jobs=res['jobsfd'];assert dmod.identity(root)==res['rootid'] and dmod.identity(jobs)==res['jobsid'];acquired+=1
  return root,jobs
 def native_call(key,wd,state,batch):
  req=frame(wd,state,*batch);n,raw=machines[key].call(req,71,7,0);assert n==64 and raw[:8]==b'PJWDO001'
  status,reason,epoch,gen,dead,reads,processed=struct.unpack_from('<7Q',raw,8)
  return (status,epoch,gen,dead), (epoch,gen,dead,reads,processed),reason
 def evaluate(key,wd,initial,batches):
  state=(*initial,0,0);status=(0,*initial);trail=[]
  for batch in batches:
   assert status[0]==0
   status,state,reason=native_call(key,wd,state,batch)
   trail.append({'result':status,'state':state,'reason':reason,'err':batch[0],'count':batch[1],'payload':pin(batch[2])})
  assert status[0]!=0
  return status,trail
 def read_actual(fd):
  try:raw=os.read(fd,16384);return (0,len(raw),raw)
  except OSError as e:return (e.errno,0,b'')
 def actual_drain(key,fd,wd,initial):
  state=(*initial,0,0);batches=[];trail=[]
  while True:
   batch=read_actual(fd);batches.append(batch)
   status,state,reason=native_call(key,wd,state,batch)
   trail.append({'result':status,'state':state,'reason':reason,'err':batch[0],'count':batch[1],'payload':pin(batch[2])})
   if status[0]!=0:return status,batches,trail
 def private_root(label):
  parent=out/label;parent.mkdir(mode=0o700);root=parent/'root';root.mkdir(mode=0o700);jobs=root/'jobs';jobs.mkdir(mode=0o700);return root,jobs
 rows=[];synthetic=[];abi=[];raw_rows=[]
 for key in machines:
  root,jobs=private_root(key+'-live'); rf,jf=acquire(key,root);base=dmod.identity(jf);offset=os.lseek(jf,0,os.SEEK_CUR);pinfd=os.dup(jf)
  fd=libc.inotify_init1(FLAGS);assert fd>=0 and fd not in (rf,jf,pinfd)
  wd=libc.inotify_add_watch(fd,os.fsencode(f'/proc/self/fd/{pinfd}'),MASK);assert wd>0 and dmod.identity(pinfd)==base
  orig=Original(oracle,jf,'live');assert orig.wd==wd and orig.epoch==orig.gen==1
  epoch=gen=1;dead=0
  path=jobs/'record.json'
  try:
   def inspect(label,action,changed,expect_dead=False,cmd='D'):
    nonlocal epoch,gen,dead
    action();original,b=orig.invoke(cmd)
    got,actual,trail=actual_drain(key,fd,wd,(epoch,gen,dead))
    assert actual==b and got==original,(label,got,original,actual,b)
    assert got[0]==1 and (got[2]!=gen)==changed and got[3]==int(expect_dead),label
    epoch,gen,dead=got[1:]
    rows.append({'backend':key,'label':label,'drain_result':got[0],'generation_changed':changed,'dead':bool(dead),'actual_reads':len(actual),'actual_events':trail[-1]['state'][-1],'same_actual_original_batches':True,'borrowed_jobs_identity_offset_unchanged':True})
    assert dmod.identity(jf)==base and os.lseek(jf,0,os.SEEK_CUR)==offset
    raw_rows.append({'label':label,'backend':key,'actual_native_batches':[(e,n,raw.hex()) for e,n,raw in actual],'actual_original_batches':[(e,n,raw.hex()) for e,n,raw in b],'trace':trail})
   inspect('initial-eagain',lambda:None,False)
   inspect('create-closewrite',lambda:path.write_bytes(b'private-record-A'),True)
   inspect('unchanged',lambda:None,False)
   inspect('modify-closewrite',lambda:path.write_bytes(b'private-record-B'),True)
   inspect('chmod',lambda:path.chmod(0o400),True)
   inspect('chmod-restored',lambda:path.chmod(0o600),True)
   inspect('rename',lambda:path.rename(jobs/'renamed.json'),True)
   inspect('unlink',lambda:(jobs/'renamed.json').unlink(),True)
   inspect('non-json-change',lambda:(jobs/'ignored.txt').write_bytes(b'private'),True)
   inspect('move-held-directory',lambda:jobs.rename(root/'jobs-renamed'),True)
   inspect('stable-held-after-move',lambda:None,False)
   inspect('explicit-real-watch-removal',lambda:assert_remove(fd,wd),True,True,'X')
  finally:
   orig.close();os.close(fd);dmod.retired(fd);os.close(pinfd);dmod.retired(pinfd);os.close(jf);dmod.retired(jf);os.close(rf);dmod.retired(rf)
  root,jobs=private_root(key+'-synthetic');rf,jf=acquire(key,root);orig=Original(oracle,jf,'synthetic');wd=orig.wd
  try:
   eagain=(11,0,b'');eintr=(4,0,b'');other=(5,0,b'')
   def b(raw):return (0,len(raw),raw)
   ev=event(wd,0x2)
   cases=[
    ('empty-eagain',(1,1,0),[eagain]),
    ('foreign-wd',(1,1,0),[b(event(wd+1,0x2)),eagain]),
    ('real-grammar-overflow-replay',(1,1,0),[b(event(-1,0x4000)),eagain]),
    ('foreign-mask-ignored',(1,1,0),[b(event(wd+1,0x8000)),eagain]),
    ('explicit-lost',(1,1,0),[b(event(wd,0x2000)),eagain]),
    ('epoch-highbit-exhausted',(LIMIT-1,LIMIT-1,0),[b(ev)]),
    ('epoch-highbit-final-success',(LIMIT-2,LIMIT-2,0),[b(ev),eagain]),
    ('epoch-highbit-overflow-refused',(LIMIT-2,LIMIT-2,0),[b(ev+ev)]),
    ('zero-read',(1,1,0),[b(b'')]),
    ('io-error',(1,1,0),[other]),
    ('oversize-count',(1,1,0),[(0,16385,b'')]),
    ('truncated-header',(1,1,0),[b(ev+b'x')]),
    ('truncated-name',(1,1,0),[b(event(wd,0x2,123,b'x'))]),
    ('64th-attempt-eagain',(1,1,0),[eintr]*63+[eagain]),
    ('64th-attempt-eintr',(1,1,0),[eintr]*64),
    ('64th-attempt-positive',(1,1,0),[b(ev)]*64),
    ('16384-event-exact',(1,1,0),[b(ev*1024)]*16+[eagain]),
    ('16385th-event-refused',(1,1,0),[b(ev*1024)]*16+[b(ev)]),
   ]
   for label,initial,batches in cases:
    want,seen=orig.invoke('',batches,initial);assert seen==batches
    got,trail=evaluate(key,wd,initial,batches);assert got==want,(label,got,want)
    synthetic.append({'backend':key,'label':label,'explicit_not_kernel':True,'status':got[0],'attempts':len(batches),'processed':trail[-1]['state'][-1],'epoch':got[1],'generation':got[2],'dead':bool(got[3])})
    raw_rows.append({'backend':key,'label':label,'explicit_synthetic':True,'trace':trail})
   valid=frame(wd,(1,1,0,0,0),11,0,b'')
   for n in range(64):assert machines[key].call(valid,n,0,0)==(SMALL,b'')
   for n in range(80):assert machines[key].call(valid[:n],64,0,0)==(INVALID,b'')
   for at,v in ((8,1<<31),(16,LIMIT),(24,0),(24,2),(32,2),(40,64),(48,16385),(56,4096),(64,1),(72,1)):
    bad=bytearray(valid);struct.pack_into('<Q',bad,at,v);assert machines[key].call(bytes(bad),64,0,0)==(INVALID,b'')
   abi.append({'backend':key,'atomic_controls':154})
  finally:orig.close();os.close(jf);dmod.retired(jf);os.close(rf);dmod.retired(rf)
 assert a.derive(r,h,(here/'watch.pseudo').read_bytes())==(src,proof)
 doc={'schema':'hepta.runtime.private-live-single-watch-drain.v1','runtime':a.RUNTIME,'core':a.CORE,'source':proof['source'],'compiler':pin(compiler.read_bytes()),'selfhost':pin(image.read_bytes()),'direct':pin(so.read_bytes()),'original_reference':pin((ref/'RECEIPT.json').read_bytes()),'actual_root_jobs_acquisitions':acquired,'actual_cases':rows,'explicit_synthetic_cases':synthetic,'abi':abi,'private_receipts':raw_rows,'production_activated':False,'public_registration':False,'shared_lru_cache_qualified':False,'ordinary_owner_qualified':False}
 (out/'RAW_PRIVATE_REPORT.json').write_text(json.dumps(doc,sort_keys=True,indent=2)+'\n')
 print(json.dumps({'actual_cases':len(rows),'actual_kernel_events':sum(x['actual_events'] for x in rows),'actual_reads':sum(x['actual_reads'] for x in rows),'synthetic_cases':len(synthetic),'atomic_controls':sum(x['atomic_controls'] for x in abi),'actual_root_jobs_acquisitions':acquired}))
def assert_remove(fd,wd):assert libc.inotify_rm_watch(fd,wd)==0
if __name__=='__main__':main()
