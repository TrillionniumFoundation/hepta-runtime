#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual native current relative record owner -> raw bytes/stamp/content SHA."""
import argparse,ast,ctypes,hashlib,json,os,struct,subprocess,sys,types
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
 here=Path(__file__).resolve().parent;a=mod(here/'author.py','record_author');src,proof=a.derive(r,h,(here/'record_owner.pseudo').read_bytes());assert src==(here/'record_owner.hepta').read_bytes()
 compiler=prior/'B2.image.bin';assert (prior/'B1.image.bin').read_bytes()==compiler.read_bytes() and pin(compiler.read_bytes())==json.loads((prior/'REPORT.json').read_text())['compilers']['fresh_B1_B2']
 assert not a.git(h,'diff','--name-only','804e19ddb20f96d9b4bcc5eac35ea0e561ba8701','HEAD','--','examples/hia_bootstrap/selfhost.hepta','tools/qualify_hia_selfhost.py')
 m=mod(x.projection_sources.resolve()/'qualify.py','native');sys.path.insert(0,str(h));from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 image,_=compile_stage(out,'record_owner',compiler,src);flat=m.Native.flat(image.read_bytes());checked=assemble_program(src);code=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));so=out/'record-owner-direct.so';rec=compile_program_machine(code,program=checked,output=so,linker='ld');assert rec['foreign_buffer_exports']==[['f0',1<<20]]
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
  membership_events.append({'backend':key,'names':len(names),'snapshot':pin(raw),'actual_batches':len(s.batches)})
 def metadata(key,mode,fd,name=b''):
  b=ctypes.create_string_buffer(b'A'*16+b'\xa5'*224+b'B'*16);cs=ctypes.create_string_buffer(name)
  ret=lib.fixture_stat(ctypes.cast(meta[key].fn,ctypes.c_void_p),ctypes.byref(anchors[key]),mode,fd,cs,len(name),ctypes.addressof(b)+16,224)
  assert ret==224 and b.raw[:16]==b'A'*16 and b.raw[240:]==b'B'*16+b'\0'
  raw=b.raw[16:240];assert raw[:8]==b'PJRSMR01';status,err,variant=struct.unpack_from('<3Q',raw,8)
  if status:assert status==1 and err>0;return {'errno':err,'stamp':bytes(72),'variant':variant,'frame':pin(raw)}
  code,stamp=projection[key].call(raw,79,7,0);assert code==72 and err==0
  return {'errno':0,'stamp':stamp,'variant':variant,'frame':pin(raw)}
 def orig(jobs,name,mutation='none'):
  raw=subprocess.check_output([str(oracle),str(jobs),mutation],input=name,pass_fds=(jobs,),timeout=30);assert len(raw)>=320 and raw[:8]==b'PJRRR002'
  status,err,n=struct.unpack_from('<3Q',raw,8);assert len(raw)==320+n and (status==0 or n==0)
  return raw
 class Session:
  def __init__(self,key,jobs,name,cap):
   self.key=key;self.jobs=jobs;self.raw=request(jobs,name);self.cap=320+cap;self.wcap=2048+cap+1;self.fd=None;self.seq=0;self.events=[]
   self.i=ctypes.create_string_buffer(b'I'*16+self.raw+b'J'*16);self.i0=self.i.raw
   self.o=ctypes.create_string_buffer(b'O'*16+b'\xa5'*self.cap+b'P'*16);self.w=ctypes.create_string_buffer(b'W'*16+bytes(self.wcap)+b'Z'*16)
  def step(self):
   ctypes.memset(ctypes.addressof(self.o)+16,0xa5,320)
   ret=machines[self.key].fn(ctypes.addressof(self.i)+16,len(self.raw),ctypes.addressof(self.o)+16,self.cap,ctypes.addressof(self.w)+16,self.wcap)
   assert self.i.raw==self.i0 and self.o.raw[:16]==b'O'*16 and self.o.raw[16+self.cap:]==b'P'*16+b'\0' and self.w.raw[:16]==b'W'*16 and self.w.raw[16+self.wcap:]==b'Z'*16+b'\0'
   if ret==CALL:
    assert self.o.raw[80:16+self.cap]==b'\xa5'*(self.cap-64);return ret,self.o.raw[16:80]
   if ret>=1<<32:assert self.o.raw[16:16+self.cap]==b'\xa5'*self.cap and self.w.raw[16:16+self.wcap]==bytes(self.wcap);return ret,b''
   assert 320<=ret<=self.cap and self.o.raw[16+ret:16+self.cap]==b'\xa5'*(self.cap-ret)
   return ret,self.o.raw[16:16+ret]
  def run(self,hook=None):
   for _ in range(8200):
    ret,b=self.step()
    if ret!=CALL:
     assert self.fd is None and b[:8]==b'PJRRR002'
     status,err,n=struct.unpack_from('<3Q',b,8);assert ret==320+n and (status==0 or n==0)
     return b
    f=struct.unpack('<8Q',b);assert b[:8]==b'PJRRA002' and f[1]==self.seq+1 and f[7]==0;self.seq=f[1];kind,fd,at,n,flags=f[2:7]
    val=err=euid=0;stamp=bytes(72);row={'kind':kind,'length':n,'at':at}
    if hook is not None:hook(kind,len([v for v in self.events if v['kind']==kind]))
    if kind==1:
     assert fd==self.jobs and self.fd is None and at==48 and n==len(self.raw)-48 and flags==FLAGS
     name=self.raw[at:at+n];assert b'/' not in name and b'\0' not in name
     try:val=os.open(name,FLAGS,dir_fd=fd);assert val!=self.jobs;self.fd=val
     except OSError as z:err=z.errno
    elif kind in (2,5):
     assert flags==0
     if kind==2:assert self.fd==fd and at==n==0;info=metadata(self.key,0,fd)
     else:assert self.fd is None and fd==self.jobs and at==48 and n==len(self.raw)-48;info=metadata(self.key,2,fd,self.raw[at:at+n])
     err=info['errno'];stamp=info['stamp'];euid=os.geteuid();row['actual_metadata']={k:v for k,v in info.items() if k!='stamp'}
    elif kind==3:
     assert self.fd==fd and flags==0 and at>=2048 and n>0 and n<=65536 and at+n<=self.wcap
     addr=ctypes.addressof(self.w)+16+at;ctypes.set_errno(0);v=libc.read(fd,addr,n)
     if v<0:err=ctypes.get_errno()
     else:val=v;row['actual_read']=pin(ctypes.string_at(addr,v))
    elif kind==4:
     assert self.fd==fd and at==n==flags==0
     os.close(fd);self.fd=None;dmod.retired(fd)
    else:raise AssertionError('unexpected record effect')
    row.update(errno=err,value=val);self.events.append(row)
    ctypes.memmove(ctypes.addressof(self.w)+16+1576,struct.pack('<4Q',self.seq,val,err,euid)+stamp,104)
   raise AssertionError('record effect ceiling')
  def cleanup(self):
   if self.fd is not None:os.close(self.fd);self.fd=None
 fixtures=out/'fixtures';fixtures.mkdir(mode=0o700);rows=[];mutations=[];abi=[];raw_receipts=[]
 def setup(key,label,name=b'record.json',data=b'private-content-A',kind='file',mode=0o600):
  d=fixtures/label;d.mkdir(mode=0o700);parent=d/'parent';parent.mkdir(mode=0o700);root=parent/'root';root.mkdir(mode=0o700);jobs=root/'jobs';jobs.mkdir(mode=0o700)
  if kind=='file':
   path=jobs/os.fsdecode(name);path.write_bytes(data);path.chmod(mode);assert path.stat().st_mode&0o7777==mode
  elif kind=='fifo':os.mkfifo(jobs/os.fsdecode(name),0o600)
  elif kind=='directory':(jobs/os.fsdecode(name)).mkdir(mode=0o700)
  elif kind=='hardlink':
   path=jobs/os.fsdecode(name);path.write_bytes(data);path.chmod(mode);os.link(path,jobs/'extra')
  elif kind=='symlink':
   (jobs/'target').write_bytes(data);(jobs/'target').chmod(0o600);(jobs/os.fsdecode(name)).symlink_to('target')
  elif kind!='missing':raise AssertionError(kind)
  rootfd,jobsfd=acquire(key,root);return parent,root,jobs,rootfd,jobsfd
 def close_pair(root,jobs):os.close(jobs);os.close(root);dmod.retired(jobs);dmod.retired(root)
 widths=[('one',1),('sha55',55),('sha56',56),('sha64',64),('page4097',4097),('direct-edge',DIRECT_MAX),('direct-over-edge',DIRECT_MAX+1),('legacy-max',4194304),('legacy-plus-one',4194305),('current-max',MAX),('current-plus-one',MAX+1)]
 cases=[('ordinary',b'@abc-_.json',b'{"id":"@abc-_","host":"main"}\n','file',0o600)]
 cases.extend((label,b'record.json',(bytes(range(256))*((n+255)//256))[:n],'file',0o600) for label,n in widths)
 cases.extend([('empty',b'record.json',b'','file',0o600),('mode0644',b'record.json',b'private','file',0o644),('hardlink',b'record.json',b'private','hardlink',0o600),('fifo',b'record.json',b'','fifo',0o600),('directory',b'record.json',b'','directory',0o600),('final-symlink',b'record.json',b'private','symlink',0o600),('missing',b'record.json',b'','missing',0o600),('unicode-invalid-id','中文.json'.encode(),b'private','file',0o600)])
 for label,name,data,kind,mode in cases:
  keys=('selfhost',) if len(data)>DIRECT_MAX else ('selfhost','direct')
  for key in keys:
   cap=max(65536,min(len(data),MAX));parent,root,path,rootfd,jobsfd=setup(key,key+'-'+label,name,data,kind,mode)
   try:
    actual_membership(key,jobsfd,None if kind=='missing' else name)
    expected=orig(jobsfd,name)
    s=Session(key,jobsfd,name,cap)
    try:actual=s.run()
    finally:s.cleanup()
    assert actual==expected,(key,label,actual[:32].hex(),expected[:32].hex())
    status,err,n=struct.unpack_from('<3Q',actual,8)
    if label in ('legacy-plus-one','current-max','direct-over-edge'):assert status==0 and n==len(data)
    if label in ('empty','mode0644','hardlink','fifo','directory','current-plus-one'):assert status==5
    if label=='unicode-invalid-id':assert status==3 and not s.events
    if label=='final-symlink':assert status==4 and err==40
    if label=='missing':assert status==4 and err==2
    reads=[v for v in s.events if v['kind']==3]
    if status==0:
     assert sum(v['value'] for v in reads)==n and reads[-1]['value']==0
     consumed=0
     for v in reads:
      assert v['length']==min(65536,n+1-consumed)
      consumed+=v['value']
    assert dmod.identity(rootfd) and dmod.identity(jobsfd)
    rows.append({'label':label,'backend':key,'status':status,'errno':err,'raw_bytes':n,'actual_read_requested':sum(v['length'] for v in reads),'actual_read_returned':sum(v['value'] for v in reads),'actual_effects':len(s.events),'raw_content_equal_original':status==0,'actual_header_and_raw':pin(actual),'owned_record_retired':True})
    raw_receipts.append({'label':label,'backend':key,'native_header':actual[:320].hex(),'original_header':expected[:320].hex(),'events':s.events})
    if len(data)>DIRECT_MAX:
     q=Session('direct',jobsfd,name,cap);ret,b=q.step();assert ret==1<<32 and b==b'' and q.fd is None;abi.append({'label':label,'actual_direct_1MiB_extent_refusal':True})
   finally:close_pair(rootfd,jobsfd)
 # Exact current original and native deterministic real private mutations, each
 # on independent disposable but identically initialized fixture roots.
 for key in machines:
  for label in ('grow-before-read','write','truncate','replace','symlink','fifo','hardlink','missing'):
   name=b'record.json';data=b'private-content-A'
   _,_,path,rootfd,jobsfd=setup(key,key+'-mutation-'+label,name,data)
   _,_,refpath,rrfd,rjfd=setup(key,key+'-oracle-mutation-'+label,name,data)
   try:
    actual_membership(key,jobsfd,name);want=orig(rjfd,name,label)
    fired=[]
    def hook(kind,count):
     if fired:return
     p=path/'record.json';old=path/'old-record'
     if label=='grow-before-read' and kind==3 and count==0:
      with p.open('ab') as f:f.write(b'X');f.flush();os.fsync(f.fileno())
     elif label in ('write','truncate') and kind==2 and count==1:
      if label=='write':
       with p.open('r+b') as f:f.write(b'private-content-B');f.flush();os.fsync(f.fileno())
      else:os.truncate(p,3)
     elif label in ('replace','symlink','fifo','hardlink','missing') and kind==5:
      if label=='missing':p.unlink()
      elif label=='hardlink':os.link(p,old)
      else:
       p.rename(old)
       if label=='replace':p.write_bytes(data);p.chmod(0o600)
       elif label=='symlink':p.symlink_to('old-record')
       else:os.mkfifo(p,0o600)
     else:return
     fired.append(True)
    s=Session(key,jobsfd,name,65536)
    try:actual=s.run(hook)
    finally:s.cleanup()
    assert fired and actual==want and len(actual)==320,label
    status,err,n=struct.unpack_from('<3Q',actual,8);assert n==0
    if label in ('grow-before-read','write','truncate'):assert status==6
    elif label=='missing':assert status==4 and err==2
    else:assert status==7
    reads=[v for v in s.events if v['kind']==3]
    if label=='grow-before-read':assert sum(v['value'] for v in reads)==len(data)+1 and sum(v['length'] for v in reads)==len(data)+1
    mutations.append({'label':label,'backend':key,'status':status,'errno':err,'actual_read_requested':sum(v['length'] for v in reads),'actual_read_returned':sum(v['value'] for v in reads),'owned_record_retired':True,'actual_effects':len(s.events)})
    raw_receipts.append({'label':'mutation-'+label,'backend':key,'native_header':actual.hex(),'original_header':want.hex(),'events':s.events})
   finally:close_pair(rootfd,jobsfd);close_pair(rrfd,rjfd)
 # Actual borrowed old jobs path after parent replacement with symlink to
 # another private tree: relative owner uses the held descriptor, not path.
 path_cases=[]
 for key in machines:
  parent,root,path,rf,jf=setup(key,key+'-ancestor-relative',b'record.json',b'old-held-content')
  try:
   actual_membership(key,jf,b'record.json');parent.rename(parent.parent/'old-parent');replacement=parent.parent/'replacement';replacement.mkdir(mode=0o700);(replacement/'root').mkdir(mode=0o700);(replacement/'root'/'jobs').mkdir(mode=0o700);(replacement/'root'/'jobs'/'record.json').write_bytes(b'new-path-content');parent.symlink_to('replacement')
   original=orig(jf,b'record.json');s=Session(key,jf,b'record.json',65536)
   try:actual=s.run()
   finally:s.cleanup()
   assert actual==original and actual[320:]==b'old-held-content'
   fresh=env['root_open'](key,os.fsencode(root));assert fresh['status']!=0
   path_cases.append({'backend':key,'held_relative_old_bytes_exact':True,'fresh_absolute_symlink_refused':True,'final_directory_revalidation_still_required':True})
  finally:close_pair(rf,jf)
 # Malformed/invalid name and real capacity refusal do not publish content.
 for key in machines:
  _,_,path,rf,jf=setup(key,key+'-controls',b'record.json',b'private-content-A')
  try:
   for name in (b'',b'.json',b'../record.json',b'bad/name.json',b'record',b'\xff.json',b'nul\0.json',b'x'*129+b'.json'):
    want=orig(jf,name);s=Session(key,jf,name,65536)
    try:actual=s.run()
    finally:s.cleanup()
    assert actual==want and not s.events and struct.unpack_from('<Q',actual,8)[0]==3;abi.append({'backend':key,'invalid_name_no_effect':True})
   s=Session(key,jf,b'record.json',2)
   try:actual=s.run()
   finally:s.cleanup()
   assert struct.unpack_from('<Q',actual,8)[0]==9 and len(actual)==320 and all(v['kind']!=3 for v in s.events);abi.append({'backend':key,'actual_capacity_close_before_read':True})
   q=request(jf,b'record.json')
   for n in range(320):assert machines[key].call(q,n,2048,0)==(SMALL,b'')
   for n in range(48):assert machines[key].call(q[:n],320,2048,0)==(INVALID,b'')
   for n in (0,1,1024,2047):assert machines[key].call(q,320,n,0)==(WORK_SMALL,b'')
  finally:close_pair(rf,jf)
 assert a.derive(r,h,(here/'record_owner.pseudo').read_bytes())==(src,proof)
 counts={'actual_records':len(rows),'selfhost_complete_current_max':sum(v['backend']=='selfhost' and v['status']==0 and v['raw_bytes']==MAX for v in rows),'actual_mutations':len(mutations),'actual_ancestor_relative_cases':len(path_cases),'native_root_jobs_acquisitions':acquired,'actual_membership_before_read':len(membership_events),'actual_direct_large_abi_refusals':sum('actual_direct_1MiB_extent_refusal' in v for v in abi),'basic_preflight_each':372,'invalid_name_each':8,'capacity_before_read_each':1}
 report={'schema':'hepta.runtime.private-current-relative-record-owner-v2','runtime':a.RUNTIME,'core':a.CORE,'compiler':pin(compiler.read_bytes()),'source':proof['source'],'selfhost':pin(image.read_bytes()),'direct':pin(so.read_bytes()),'original_reference':pin((ref/'RECEIPT.json').read_bytes()),'prior_membership':pin((mem_e/'RAW_PRIVATE_REPORT.json').read_bytes()),'prior_directories':pin((dirs_e/'RAW_PRIVATE_REPORT.json').read_bytes()),'counts':counts,'actual_records':rows,'mutations':mutations,'path_cases':path_cases,'abi':abi,'private_receipts':raw_receipts,'membership_events':membership_events,'scope':'actual private current relative basename owner, before/post/named native stat fences, exact full read len+1 and content/stamp SHA, original nofollow owned FD closed; global namespace/capture/watch/lease ordinary owner still open','production_activated':False,'public_registration':False}
 (out/'RAW_PRIVATE_REPORT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(counts,sort_keys=True))
if __name__=='__main__':main()
