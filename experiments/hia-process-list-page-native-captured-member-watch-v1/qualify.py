#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual captured-cohort original MemberWatch and selected native physical event discipline."""
import argparse,ast,ctypes,hashlib,json,os,struct,subprocess,sys,types,resource
from pathlib import Path
CALL=0xfffffff0;INVALID=0xffffffff;SMALL=0xfffffffe;WORK_SMALL=0xfffffffc;NONE=(1<<64)-1
FLAGS=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
assert FLAGS==657408
MAX=4259840;DIRECT_MAX=(1<<20)-2049
libc=ctypes.CDLL(None,use_errno=True);libc.read.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_size_t];libc.read.restype=ctypes.c_ssize_t
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def mod(p,n):
 m=types.ModuleType(n);m.__file__=str(p);exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__);return m
def request(fd,name):return b'PJRRQ002'+struct.pack('<5Q',2,fd,len(name),0,0)+name
def main():
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','compiler-evidence','projection-sources','root-sources','root-evidence','statx-evidence','directories-sources','directories-evidence','membership-sources','membership-evidence','membership-reference','reference','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();r=x.runtime.resolve();h=x.hepta.resolve();prior=x.compiler_evidence.resolve();root_src=x.root_sources.resolve();root_e=x.root_evidence.resolve();statx=x.statx_evidence.resolve();dirs_src=x.directories_sources.resolve();dirs_e=x.directories_evidence.resolve();mem_src=x.membership_sources.resolve();mem_e=x.membership_evidence.resolve();mem_ref=x.membership_reference.resolve();ref=x.reference.resolve();out=x.output.resolve();out.mkdir(mode=0o700)
 here=Path(__file__).resolve().parent;a=mod(here/'author.py','capture_watch_author');src,proof=a.derive(r,h,(here/'capture_watch.pseudo').read_bytes());assert src==(here/'capture_watch.hepta').read_bytes()
 compiler=prior/'B2.image.bin';assert (prior/'B1.image.bin').read_bytes()==compiler.read_bytes() and pin(compiler.read_bytes())==json.loads((prior/'REPORT.json').read_text())['compilers']['fresh_B1_B2']
 assert not a.git(h,'diff','--name-only','804e19ddb20f96d9b4bcc5eac35ea0e561ba8701','HEAD','--','examples/hia_bootstrap/selfhost.hepta','tools/qualify_hia_selfhost.py')
 m=mod(x.projection_sources.resolve()/'qualify.py','native');sys.path.insert(0,str(h));from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 image,_=compile_stage(out,'capture_watch',compiler,src);flat=m.Native.flat(image.read_bytes());checked=assemble_program(src);code=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));so=out/'capture-watch-direct.so';rec=compile_program_machine(code,program=checked,output=so,linker='ld');assert rec['foreign_buffer_exports']==[['f0',1<<20]]
 machines={'selfhost':flat,'direct':m.Native.direct(so)}
 # Reuse exact prior private mechanical acquisition and membership classes.
 for folder,commit,path in [(root_src,'07fb05668e073b5cb15f155bb7ae76071e1df95b','hia-process-list-page-native-root-owner-v1'),(dirs_src,'5ed042a58597c22e180b460daab6a8f58f12e95b','hia-process-list-page-native-directories-fence-v1'),(mem_src,'e261631407fd64eab7668882668988920d14ea47','hia-process-list-page-native-membership-v1')]:
  assert (folder/'qualify.py').read_bytes()==a.git(r,'show',commit+':experiments/'+path+'/qualify.py')
 root_report=json.loads((root_e/'RAW_PRIVATE_REPORT.json').read_text());dir_report=json.loads((dirs_e/'RAW_PRIVATE_REPORT.json').read_text());meta_report=json.loads((statx/'RAW_PRIVATE_REPORT.json').read_text());mem_report=json.loads((mem_e/'RAW_PRIVATE_REPORT.json').read_text())
 assert all(v['runtime']==a.RUNTIME and v['core']==a.CORE for v in (root_report,dir_report,meta_report,mem_report))
 def pair(f,d,report):
  assert pin(f.read_bytes())==report['selfhost'] and pin(d.read_bytes())==report['direct'];return {'selfhost':m.Native.flat(f.read_bytes()),'direct':m.Native.direct(d)}
 roots=pair(root_e/'root_owner.image.bin',root_e/'root-owner-direct.so',root_report);dirs=pair(dirs_e/'directories.image.bin',dirs_e/'directories-direct.so',dir_report)
 meta=pair(statx/'metadata.image.bin',statx/'metadata-direct.so',meta_report['images']['metadata']);projection=pair(statx/'projection.image.bin',statx/'projection-direct.so',meta_report['images']['projection'])
 membership=pair(mem_e/'membership.image.bin',mem_e/'membership-direct.so',mem_report)
 bridge=statx/'bridge.so';assert pin(bridge.read_bytes())==meta_report['bridge'];lib=ctypes.CDLL(str(bridge));lib.fixture_init.argtypes=[ctypes.c_void_p];lib.fixture_init.restype=ctypes.c_int
 lib.fixture_stat.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_int,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];lib.fixture_stat.restype=ctypes.c_uint32
 anchors={k:(ctypes.c_uint64*4)() for k in machines}
 for v in anchors.values():assert lib.fixture_init(ctypes.byref(v))==0
 dmod=mod(dirs_src/'qualify.py','prior_dirs');rmod=mod(root_src/'qualify.py','prior_root');mmod=mod(mem_src/'qualify.py','prior_membership')
 env={**dmod.__dict__,'machines':dirs,'roots':roots,'root_fixture':rmod,'meta':meta,'projection':projection,'lib':lib,'anchors':anchors}
 tree=ast.parse((dirs_src/'qualify.py').read_text());node=next(v for v in tree.body if isinstance(v,ast.FunctionDef) and v.name=='main')
 defs=[v for v in node.body if isinstance(v,(ast.FunctionDef,ast.ClassDef)) and v.name in ('native_identity','root_open','Session')];assert len(defs)==3
 exec(compile(ast.Module(body=defs,type_ignores=[]),str(dirs_src/'qualify.py'),'exec'),env)
 mem_oracle=mem_ref/'reference-rust';mer=json.loads((mem_ref/'RECEIPT.json').read_text());assert mer['runtime']==a.RUNTIME and pin(mem_oracle.read_bytes())==mer['binary']
 oracle=ref/'reference-rust';rr=json.loads((ref/'RECEIPT.json').read_text());assert rr['runtime']==a.RUNTIME and rr['original_lock_identities'] and pin(oracle.read_bytes())==rr['binary']
 acquired=0;membership_events=[]
 def acquire(key,path):
  nonlocal acquired
  q=env['root_open'](key,os.fsencode(path));assert q['status']==0
  root=q['fd'];ss=env['Session'](key,1,root)
  try:res=ss.execute();assert res['status']==0
  finally:ss.cleanup()
  jobs=res['jobsfd'];assert dmod.identity(root)==res['rootid'] and dmod.identity(jobs)==res['jobsid'];acquired+=1
  return root,jobs
 def actual_membership(key,jobs,chosen=None):
  raw=subprocess.check_output([str(mem_oracle),'snapshot',str(jobs)],pass_fds=(jobs,),timeout=20);names=mmod.snapshot_names(raw);start=os.lseek(jobs,0,os.SEEK_CUR);s=mmod.Membership(membership[key],mmod.request(jobs,names),jobs)
  try:v=s.run()
  finally:s.cleanup()
  assert v['status']==0 and v['seen']==len(names) and os.lseek(jobs,0,os.SEEK_CUR)==start
  if chosen is not None:assert chosen in names
  membership_events.append({'backend':key,'names':len(names),'snapshot':pin(raw),'actual_batches':len(s.batches)});return names
 MASK=0x2|0x4|0x8|0x100|0x200|0x40|0x80|0x400|0x800|0x1000000
 for name,args in [('inotify_init1',[ctypes.c_int]),('inotify_add_watch',[ctypes.c_int,ctypes.c_char_p,ctypes.c_uint32])]:
  f=getattr(libc,name);f.argtypes=args;f.restype=ctypes.c_int
 class Original:
  def __init__(self,jobs):
   self.p=subprocess.Popen([str(oracle),str(jobs),'watch'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,pass_fds=(jobs,));x=self.p.stdout.readline().split();assert x[0]==b'W' and len(x)==3;self.wd,n=map(int,x[1:]);self.names=[bytes.fromhex(self.p.stdout.readline().strip().decode()) for _ in range(n)]
  def call(self,cap,raw=None):
   msg=('D %d'%cap if raw is None else 'S %d %s'%(cap,raw.hex()))+'\n';self.p.stdin.write(msg.encode());self.p.stdin.flush();x=self.p.stdout.readline().split();assert x[0]==b'R' and len(x)==3;return tuple(map(int,x[1:]))
  def close(self):
   self.p.stdin.write(b'Q\n');self.p.stdin.flush();self.p.stdin.close();assert self.p.wait(timeout=15)==0,self.p.stderr.read();self.p.stdout.close();self.p.stderr.close()
 def frame(wd,cap,names,err,raw):
  head=bytearray(64+16*len(names));data=bytearray()
  for i,n in enumerate(names):struct.pack_into('<2Q',head,64+i*16,len(head)+len(data),len(n));data.extend(n)
  struct.pack_into('<8s7Q',head,0,b'PJCMWQ01',wd,cap,err,len(raw),len(names),len(head)+len(data),0)
  return bytes(head+data+raw)
 def native_call(key,wd,cap,names,err,raw):
  n,out=machines[key].call(frame(wd,cap,names,err,raw),39,7,0);assert n==32 and out[:8]==b'PJCMWR01';return struct.unpack_from('<3Q',out,8)
 def drain(key,fd,wd,cap,names):
  rows=[]
  for _ in range(128):
   try:raw=os.read(fd,8192);err=0
   except OSError as e:raw=b'';err=e.errno
   status,reason,events=native_call(key,wd,cap,names,err,raw);rows.append({'actual_read_bytes':len(raw),'actual_read':pin(raw),'errno':err,'state':status,'reason':reason,'processed_before_refusal_or_end':events})
   if status!=1:return (status,err if err not in (11,4) else 0),rows
  raise AssertionError('selected fixture event step bound exhausted')
 def setup(key,label):
  d=out/label;d.mkdir(mode=0o700);root=d/'root';root.mkdir(mode=0o700);jobs=root/'jobs';jobs.mkdir(mode=0o700)
  for name in ('a.json','b.json','中文.json'):
   pth=jobs/name;pth.write_bytes(b'private-initial');pth.chmod(0o600)
  rf,jf=acquire(key,root);return root,jobs,rf,jf
 def close(root,jobs):os.close(jobs);dmod.retired(jobs);os.close(root);dmod.retired(root)
 def actual_watch(jobs):
  fd=libc.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC);assert fd>=0
  wd=libc.inotify_add_watch(fd,os.fsencode(f'/proc/self/fd/{jobs}'),MASK);assert wd>0;return fd,wd
 def mutate(label,root,jobs):
  a=jobs/'a.json'
  if label in ('capture-new','post-new'):(jobs/'new.json').write_bytes(b'private-new')
  elif label=='post-new-transient':
   q=jobs/'new.json';q.write_bytes(b'private-new');q.unlink()
  elif label in ('capture-ignored','post-ignored'):(jobs/'ignored.tmp').write_bytes(b'private-new')
  elif label in ('post-member-write','capture-member-write'):a.write_bytes(b'private-changed')
  elif label=='post-member-mode':a.chmod(0o400)
  elif label=='post-member-delete':a.unlink()
  elif label=='post-member-rename':a.rename(jobs/'renamed.json')
  elif label=='post-unicode-rename':(jobs/'中文.json').rename(jobs/'joined.json')
  elif label=='invalid-utf8-nonjson':
   q=os.open(os.fsencode(jobs)+b'/\xff.tmp',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.close(q)
  elif label=='scope-move':jobs.rename(root/'moved')
  elif label not in ('stable-capture','stable-post'):raise AssertionError(label)
 def event(wd,mask,name=None,declared=None):
  raw=b'' if name is None else name
  n=len(raw) if declared is None else declared
  return struct.pack('<iIII',wd,mask,0,n)+raw
 rows=[];synthetic=[];raw_receipts=[];abi=[];unavailable=[]
 cases=[('stable-capture',1,0),('stable-post',0,0),('capture-new',1,2),('post-new',0,0),('post-new-transient',0,0),('capture-ignored',1,0),('post-ignored',0,0),('post-member-write',0,2),('capture-member-write',1,2),('post-member-mode',0,2),('post-member-delete',0,2),('post-member-rename',0,2),('post-unicode-rename',0,2),('invalid-utf8-nonjson',0,2),('scope-move',0,2)]
 for key in machines:
  for label,cap,want in cases:
   root,jobs,rf,jf=setup(key,key+'-'+label);o=Original(jf);fd,wd=actual_watch(jf);names=actual_membership(key,jf);assert o.wd==wd and o.names==names;original_id=dmod.identity(jf);off=os.lseek(jf,0,os.SEEK_CUR)
   try:
    mutate(label,root,jobs);expected=o.call(cap);got,trace=drain(key,fd,wd,cap,names);assert got==expected==(want,0),(label,got,expected,trace)
    assert dmod.identity(jf)==original_id and os.lseek(jf,0,os.SEEK_CUR)==off
    rows.append({'backend':key,'label':label,'capturing':bool(cap),'status':got[0],'actual_reads':len(trace),'actual_batch_event_prefix_count':sum(v['processed_before_refusal_or_end'] for v in trace),'terminal_reason':trace[-1]['reason'],'borrowed_jobs_unchanged':True})
    raw_receipts.append({'backend':key,'label':label,'actual_native_read_trace':trace})
   finally:o.close();os.close(fd);dmod.retired(fd);close(rf,jf)
  root,jobs,rf,jf=setup(key,key+'-unavailable')
  try:
   old=resource.getrlimit(resource.RLIMIT_NOFILE)
   try:
    resource.setrlimit(resource.RLIMIT_NOFILE,(3,old[1]));ctypes.set_errno(0);fd=libc.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC);assert fd==-1 and ctypes.get_errno()==24
   finally:resource.setrlimit(resource.RLIMIT_NOFILE,old)
   raw=subprocess.check_output([str(oracle),str(jf),'unavailable'],pass_fds=(jf,),timeout=10).split();assert raw==[b'U',b'24'];unavailable.append({'backend':key,'actual_emfile':True,'original_capture_watch_unavailable_refuses':True,'no_fallback_to_unqualified_capture':True})
  finally:close(rf,jf)
  root,jobs,rf,jf=setup(key,key+'-synthetic');o=Original(jf);names=actual_membership(key,jf);assert o.names==names;wd=o.wd
  try:
   cases2=[('truncated-header',0,b'x'),('scope-wrong-wd',0,event(wd+1,2,b'a.json\0')),('overflow',0,event(-1,0x4000)),('ignored',0,event(wd,0x8000)),('zero-name',0,event(wd,2)),('truncated-name',0,event(wd,2,b'a',32)),('name-no-nul',0,event(wd,2,b'a.json')),('invalid-utf8',0,event(wd,2,b'\xff.tmp\0')),('capture-json',1,event(wd,0x100,b'new.json\0')),('post-foreign-json',0,event(wd,0x100,b'new.json\0')),('post-member',0,event(wd,2,b'a.json\0')),('capture-nonjson',1,event(wd,2,b'x.tmp\0')),('mixed-retained-second',0,event(wd,2,b'x.tmp\0')+event(wd,2,b'b.json\0'))]
   for label,cap,raw in cases2:
    expect=o.call(cap,raw);status,reason,processed=native_call(key,wd,cap,names,0,raw)
    assert (0 if status==1 else status,0)==expect,(label,status,expect)
    synthetic.append({'backend':key,'label':label,'explicit_synthetic_not_kernel':True,'status':status,'reason':reason,'processed_prefix':processed})
   valid=frame(wd,0,names,11,b'')
   for n in range(32):assert machines[key].call(valid,n,0,0)==(SMALL,b'')
   for n in range(64):assert machines[key].call(valid[:n],32,0,0)==(INVALID,b'')
   for at,v in [(8,1<<31),(16,2),(24,4096),(32,8193),(40,129),(48,0),(56,1),(64,0),(72,256)]:
    q=bytearray(valid);struct.pack_into('<Q',q,at,v);assert machines[key].call(bytes(q),32,0,0)==(INVALID,b'')
   abi.append({'backend':key,'atomic_controls':105})
  finally:o.close();close(rf,jf)
 assert a.derive(r,h,(here/'capture_watch.pseudo').read_bytes())==(src,proof)
 report={'schema':'hepta.runtime.private-captured-member-watch-v1','runtime':a.RUNTIME,'core':a.CORE,'source':proof['source'],'compiler':pin(compiler.read_bytes()),'selfhost':pin(image.read_bytes()),'direct':pin(so.read_bytes()),'original_reference':pin((ref/'RECEIPT.json').read_bytes()),'actual_cases':rows,'explicit_synthetic_cases':synthetic,'actual_unavailable':unavailable,'abi':abi,'native_root_jobs_acquisitions':acquired,'actual_original_membership_snapshots':len(membership_events),'private_receipts':raw_receipts,'controller_capture_owner_qualified':False,'publication_gate_registered':False,'original_global_budget_qualified':False,'production_activated':False,'public_registration':False}
 (out/'RAW_PRIVATE_REPORT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'actual_cases':len(rows),'actual_reads':sum(x['actual_reads'] for x in rows),'actual_events_processed_prefix':sum(x['actual_batch_event_prefix_count'] for x in rows),'actual_unavailable':len(unavailable),'synthetic_cases':len(synthetic),'atomic_controls':sum(v['atomic_controls'] for v in abi),'root_jobs_acquisitions':acquired,'membership_snapshots':len(membership_events)}))
if __name__=='__main__':main()
