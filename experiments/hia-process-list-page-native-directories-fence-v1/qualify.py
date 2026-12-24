#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual native root/jobs owner and original physical Directories identity fence."""
import argparse,ctypes,hashlib,json,os,struct,subprocess,sys,types
from pathlib import Path
CALL=0xfffffff0;INVALID=0xffffffff;SMALL=0xfffffffe;WORK_SMALL=0xfffffffc;NONE=(1<<64)-1;AT_FDCWD=(1<<64)-100
FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
assert FLAGS==722944
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def mod(p,n):
 m=types.ModuleType(n);m.__file__=str(p);exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__);return m
def request(op,root,jobs=NONE,path=b'',rootid=(0,0,0),jobsid=(0,0,0)):
 return b'PJDFQ001'+struct.pack('<12Q',1,op,root,jobs,len(path),*rootid,*jobsid,0)+path
def identity(fd):
 st=os.fstat(fd);return (st.st_dev,st.st_ino,st.st_uid|(st.st_mode<<32))
def retired(fd):
 try:os.fstat(fd);raise AssertionError('actual owned descriptor not retired')
 except OSError as e:assert e.errno==9
def main():
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','compiler-evidence','projection-sources','root-sources','root-evidence','statx-evidence','reference','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();r=x.runtime.resolve();h=x.hepta.resolve();prior=x.compiler_evidence.resolve();root_e=x.root_evidence.resolve();statx=x.statx_evidence.resolve();ref=x.reference.resolve();out=x.output.resolve();out.mkdir(mode=0o700)
 here=Path(__file__).resolve().parent;a=mod(here/'author.py','dirs_author');src,proof=a.derive(r,h,(here/'directories.pseudo').read_bytes());assert src==(here/'directories.hepta').read_bytes()
 compiler=prior/'B2.image.bin';assert (prior/'B1.image.bin').read_bytes()==compiler.read_bytes() and pin(compiler.read_bytes())==json.loads((prior/'REPORT.json').read_text())['compilers']['fresh_B1_B2']
 assert not a.git(h,'diff','--name-only','804e19ddb20f96d9b4bcc5eac35ea0e561ba8701','HEAD','--','examples/hia_bootstrap/selfhost.hepta','tools/qualify_hia_selfhost.py')
 m=mod(x.projection_sources.resolve()/'qualify.py','native');root_fixture=mod(x.root_sources.resolve()/'qualify.py','root_fixture')
 sys.path.insert(0,str(h));from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 image,_=compile_stage(out,'directories',compiler,src);flat=m.Native.flat(image.read_bytes());checked=assemble_program(src);code=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));so=out/'directories-direct.so';rec=compile_program_machine(code,program=checked,output=so,linker='ld');assert rec['foreign_buffer_exports']==[['f0',1<<20]]
 machines={'selfhost':flat,'direct':m.Native.direct(so)}
 root_report=json.loads((root_e/'RAW_PRIVATE_REPORT.json').read_text());assert root_report['runtime']==a.RUNTIME and root_report['core']==a.CORE
 root_flat=root_e/'root_owner.image.bin';root_direct=root_e/'root-owner-direct.so'
 assert pin(root_flat.read_bytes())==root_report['selfhost'] and pin(root_direct.read_bytes())==root_report['direct']
 roots={'selfhost':m.Native.flat(root_flat.read_bytes()),'direct':m.Native.direct(root_direct)}
 meta_report=json.loads((statx/'RAW_PRIVATE_REPORT.json').read_text());assert meta_report['runtime']==a.RUNTIME and meta_report['core']==a.CORE
 meta={};projection={}
 for k in ('metadata','projection'):
  flatp=statx/(k+'.image.bin');directp=statx/(k+'-direct.so');assert pin(flatp.read_bytes())==meta_report['images'][k]['selfhost'] and pin(directp.read_bytes())==meta_report['images'][k]['direct']
  (meta if k=='metadata' else projection).update({'selfhost':m.Native.flat(flatp.read_bytes()),'direct':m.Native.direct(directp)})
 bridge=statx/'bridge.so';assert pin(bridge.read_bytes())==meta_report['bridge'];lib=ctypes.CDLL(str(bridge));lib.fixture_init.argtypes=[ctypes.c_void_p];lib.fixture_init.restype=ctypes.c_int
 lib.fixture_stat.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_int,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];lib.fixture_stat.restype=ctypes.c_uint32
 anchors={k:(ctypes.c_uint64*4)() for k in machines}
 for v in anchors.values():assert lib.fixture_init(ctypes.byref(v))==0
 def native_identity(key,fd):
  b=ctypes.create_string_buffer(b'A'*16+b'\xa5'*224+b'B'*16)
  ret=lib.fixture_stat(ctypes.cast(meta[key].fn,ctypes.c_void_p),ctypes.byref(anchors[key]),0,fd,None,0,ctypes.addressof(b)+16,224)
  assert ret==224 and b.raw[:16]==b'A'*16 and b.raw[240:]==b'B'*16+b'\0'
  raw=b.raw[16:240];assert raw[:8]==b'PJRSMR01';status,errno,variant=struct.unpack_from('<3Q',raw,8)
  if status!=0:return {'errno':errno,'variant':variant}
  q,stamp=projection[key].call(raw,79,7,0);assert q==72 and errno==0
  ids=struct.unpack('<3Q',stamp[:24]);assert ids==identity(fd)
  return {'errno':0,'identity':ids,'variant':variant,'frame':pin(raw)}
 def root_open(key,path):
  # Exact #606 native machine. This mechanical fixture transfers the successful
  # live FD instead of closing it at the end of the standalone root test.
  q=root_fixture.Session(roots[key],path)
  try:
   for _ in range(4098):
    ret,raw=q.step();assert ret!=INVALID
    f=struct.unpack('<8Q',raw)
    if ret==64:
     assert raw[:8]==b'PJRPR001' and f[4]==q.seq and f[7]==0
     if f[1]:
      assert not q.live and f[3]==NONE
      return {'status':f[1],'errno':f[2],'fd':NONE,'effects':len(q.effects)}
     assert q.live=={f[3]}
     fd=f[3];q.live.remove(fd)
     return {'status':0,'errno':0,'fd':fd,'effects':len(q.effects)}
    assert ret==CALL and raw[:8]==b'PJRPE001';seq,kind,base,at,n,flags,res=f[1:];assert seq==q.seq+1 and res==0;q.seq=seq
    value=errno=uid=mode=euid=0
    if kind==1:
     assert flags==FLAGS and at>=32 and n>0 and n<=len(q.raw)-at
     name=q.raw[at:at+n]
     if base==AT_FDCWD:assert seq==1 and name==b'/'
     else:assert base in q.live and name not in (b'.',b'..') and b'/' not in name and b'\0' not in name
     try:value=os.open(name,FLAGS) if base==AT_FDCWD else os.open(name,FLAGS,dir_fd=base);assert value not in q.live;q.live.add(value)
     except OSError as err:errno=err.errno
    elif kind==2:
     assert base in q.live and flags==at==n==0;os.close(base);q.live.remove(base);retired(base)
    elif kind==3:
     assert base in q.live and flags==at==n==0
     try:z=os.fstat(base);uid,mode,euid=z.st_uid,z.st_mode,os.geteuid()
     except OSError as err:errno=err.errno
    else:raise AssertionError('root effect')
    q.effects.append((kind,errno));q.ack(seq,value,errno,uid,mode,euid)
   raise AssertionError('root effect bound')
  finally:q.cleanup()
 class Session:
  def __init__(self,key,op,root,jobs=NONE,path=b'',rootid=(0,0,0),jobsid=(0,0,0)):
   self.key=key;self.op=op;self.root=root;self.jobs=jobs;self.raw=request(op,root,jobs,path,rootid,jobsid);self.seq=0;self.events=[];self.temp=set()
   self.i=ctypes.create_string_buffer(b'I'*16+self.raw+b'J'*16);self.i0=self.i.raw
   self.o=ctypes.create_string_buffer(b'O'*16+b'\xa5'*112+b'P'*16);self.w=ctypes.create_string_buffer(b'W'*16+bytes(256)+b'Z'*16)
  def step(self):
   ctypes.memset(ctypes.addressof(self.o)+16,0xa5,112);old=self.w.raw;old_o=self.o.raw
   ret=machines[self.key].fn(ctypes.addressof(self.i)+16,len(self.raw),ctypes.addressof(self.o)+16,112,ctypes.addressof(self.w)+16,256)
   assert self.i.raw==self.i0 and self.o.raw[:16]==old_o[:16] and self.o.raw[128:]==old_o[128:] and self.w.raw[:16]==old[:16] and self.w.raw[272:]==old[272:]
   if ret==INVALID:assert self.o.raw==old_o and self.w.raw==old;return ret,b''
   assert ret in (112,CALL);return ret,self.o.raw[16:128]
  def ack(self,seq,val=0,err=0,ids=(0,0,0),euid=0,root_status=0):
   ctypes.memmove(ctypes.addressof(self.w)+16+136,struct.pack('<8Q',seq,val,err,*ids,euid,root_status),64)
  def execute(self):
   for _ in range(32):
    ret,b=self.step();assert ret!=INVALID,'unexpected ABI refusal';f=struct.unpack('<14Q',b)
    if ret==112:
     assert b[:8]==b'PJDFR001' and f[4]==self.root and f[12]==self.seq and f[13]==0
     result={'status':f[1],'errno':f[2],'sub':f[3],'rootid':f[6:9],'jobsid':f[9:12],'jobsfd':f[5]}
     if self.op==1 and f[1]==0:
      assert self.temp=={f[5]};self.temp.remove(f[5])
     else:assert not self.temp and f[5]==self.jobs
     assert identity(self.root)
     if self.op==2:assert identity(self.jobs)
     return result
    assert b[:8]==b'PJDFE001' and f[1]==self.seq+1 and not any(f[7:]);self.seq=f[1];kind,fd,at,n,flags=f[2:7]
    val=err=euid=rs=0;ids=(0,0,0);row={'seq':self.seq,'kind':kind,'fd':fd}
    if kind==1:
     assert fd in {self.root,self.jobs}|self.temp and flags==at==n==0
     info=native_identity(self.key,fd);err=info['errno'];ids=info.get('identity',(0,0,0));euid=os.geteuid();row['actual_metadata']=info
    elif kind==2:
     assert fd==self.root and flags==FLAGS and at==n==0
     try:val=os.open('jobs',FLAGS,dir_fd=fd);assert val not in {self.root,self.jobs}|self.temp;self.temp.add(val)
     except OSError as z:err=z.errno
    elif kind==3:
     assert fd in self.temp and flags==at==n==0
     os.close(fd);self.temp.remove(fd);retired(fd)
    elif kind==4:
     assert fd==NONE and flags==0 and at==104 and n==len(self.raw)-104 and self.op==2
     q=root_open(self.key,self.raw[at:at+n]);rs,err,val=q['status'],q['errno'],q['fd'];row['nested_root_effects']=q['effects']
     if rs==0:assert val not in {self.root,self.jobs}|self.temp;self.temp.add(val)
     else:val=0
    else:raise AssertionError('directory effect')
    row.update(value=val,errno=err,root_status=rs);self.events.append(row);self.ack(self.seq,val,err,ids,euid,rs)
   raise AssertionError('directory effect bound')
  def cleanup(self):
   for fd in list(self.temp):os.close(fd);self.temp.remove(fd)
 oracle=ref/'reference-rust';rr=json.loads((ref/'RECEIPT.json').read_text());assert rr['runtime']==a.RUNTIME and rr['original_lock_identities'] and pin(oracle.read_bytes())==rr['binary']
 def original_open(path):
  line=subprocess.check_output([str(oracle),'open'],input=path,timeout=15).decode().strip().split('\t')
  if line[0]=='OK':
   d,i,u,m,d2,i2,u2,m2=map(int,line[1:]);return {'status':0,'errno':0,'sub':0,'rootid':(d,i,u|(m<<32)),'jobsid':(d2,i2,u2|(m2<<32))}
  assert line[0]=='ERR' and int(line[1])!=99;return {'status':int(line[1]),'errno':int(line[2]),'sub':int(line[3])}
 def original_finish(path,root,jobs,expected):
  args=[]
  for d,i,um in (expected['rootid'],expected['jobsid']):args.extend(map(str,(d,i,um&0xffffffff,um>>32)))
  line=subprocess.check_output([str(oracle),'finish',str(root),str(jobs),*args],input=path,pass_fds=(root,jobs),timeout=15).decode().strip().split('\t')
  if line[0]=='OK':return (0,0,0)
  assert line[0]=='ERR' and int(line[1])!=99;return tuple(map(int,line[1:]))
 fixtures=out/'fixtures';fixtures.mkdir(mode=0o700);events=[];open_rows=[];finish_rows=[]
 def make(base,label):
  root=base/'root';root.mkdir(mode=0o700)
  if label=='missing':pass
  elif label=='symlink':(root/'target').mkdir(mode=0o700);(root/'jobs').symlink_to('target')
  elif label=='file':(root/'jobs').write_bytes(b'fixture')
  else:
   mode={'public':0o755,'readonly':0o555,'group-write':0o770,'other-write':0o702}.get(label,0o700)
   (root/'jobs').mkdir(mode=0o700);(root/'jobs').chmod(mode);assert os.stat(root/'jobs').st_mode&0o7777==mode
  return root
 def opened(key,path):
  rr=original_open(os.fsencode(path));rt=root_open(key,os.fsencode(path))
  if rt['status']!=0:
   # This suite supplies only actual private roots before jobs open.
   raise AssertionError('unexpected root open refusal')
  root=rt['fd'];ss=Session(key,1,root)
  try:q=ss.execute()
  finally:ss.cleanup()
  assert (q['status'],q['errno'],q['sub'])==(rr['status'],rr['errno'],rr['sub'])
  if q['status']==0:assert q['rootid']==rr['rootid']==identity(root) and q['jobsid']==rr['jobsid']==identity(q['jobsfd'])
  events.append({'backend':key,'phase':'open','events':ss.events,'root_effects':rt['effects']})
  return root,q,rr
 for key in machines:
  for label in ('private','public','readonly','group-write','other-write','symlink','file','missing'):
   d=fixtures/(key+'-open-'+label);d.mkdir(mode=0o700);path=make(d,label);root,q,rr=opened(key,path)
   if label in ('group-write','other-write'):assert q['status']==5 and q['errno']==0
   elif label in ('private','public','readonly'):assert q['status']==0
   else:assert q['status']==4 and q['errno'] in (2,20)
   if q['status']==0:os.close(q['jobsfd']);retired(q['jobsfd'])
   os.close(root);retired(root);open_rows.append({'backend':key,'label':label,'status':q['status'],'errno':q['errno'],'sub':q['sub'],'transferred_jobs_fd':q['status']==0})
  for label in ('stable','jobs-replacement','jobs-mode','root-mode','jobs-symlink','jobs-missing','root-replacement','ancestor-replacement','ancestor-symlink','fresh-root-nonprivate'):
   d=fixtures/(key+'-finish-'+label);d.mkdir(mode=0o700);parent=d/'parent';parent.mkdir(mode=0o700);path=make(parent,'private');root,q,expected=opened(key,path);assert q['status']==0;jobs=q['jobsfd']
   try:
    if label=='jobs-replacement':(path/'jobs').rename(path/'old-jobs');(path/'jobs').mkdir(mode=0o700)
    elif label=='jobs-mode':(path/'jobs').chmod(0o755)
    elif label=='root-mode':path.chmod(0o755)
    elif label=='jobs-symlink':(path/'jobs').rename(path/'old-jobs');(path/'jobs').symlink_to('old-jobs')
    elif label=='jobs-missing':(path/'jobs').rename(path/'old-jobs')
    elif label in ('root-replacement','fresh-root-nonprivate'):
     path.rename(parent/'old-root');path.mkdir(mode=0o755 if label=='fresh-root-nonprivate' else 0o700);(path/'jobs').mkdir(mode=0o700)
    elif label in ('ancestor-replacement','ancestor-symlink'):
     parent.rename(d/'old-parent')
     if label=='ancestor-symlink':parent.symlink_to('old-parent')
     else:parent.mkdir(mode=0o700);path.mkdir(mode=0o700);(path/'jobs').mkdir(mode=0o700)
    want=original_finish(os.fsencode(path),root,jobs,expected)
    ss=Session(key,2,root,jobs,os.fsencode(path),q['rootid'],q['jobsid'])
    try:result=ss.execute()
    finally:ss.cleanup()
    assert (result['status'],result['errno'],result['sub'])==want,(key,label,result,want)
    assert result['jobsfd']==jobs and result['rootid']==expected['rootid'] and result['jobsid']==expected['jobsid']
    assert identity(root) and identity(jobs)
    events.append({'backend':key,'phase':'finish','label':label,'events':ss.events})
    finish_rows.append({'backend':key,'label':label,'actual_status':result['status'],'errno':result['errno'],'sub':result['sub'],'relative_reopen_count':sum(v['kind']==2 for v in ss.events),'fresh_root_count':sum(v['kind']==4 for v in ss.events),'borrowed_fds_preserved':True,'temporary_fds_retired':True})
   finally:os.close(jobs);os.close(root);retired(jobs);retired(root)
 # Actual malformed ABI controls never enter effects. A safe actual root FD for
 # valid request preflight only; close it after refusal campaign.
 d=fixtures/'abi';d.mkdir(mode=0o700);fd=os.open(d,FLAGS)
 try:
  q=request(1,fd);controls=[]
  for n in range(112):controls.append((q,n,256,SMALL))
  for n in range(104):controls.append((q[:n],112,256,INVALID))
  for n in (0,1,128,255):controls.append((q,112,n,WORK_SMALL))
  for off,val in ((0,0),(8,2),(16,3),(24,1<<63),(32,0),(40,1),(48,1),(96,1)):
   b=bytearray(q);struct.pack_into('<Q',b,off,val);controls.append((bytes(b),112,256,INVALID))
  for f,o,w,expect in controls:
   for machine in machines.values():assert machine.call(f,o,w,0)==(expect,b'')
 finally:os.close(fd);retired(fd)
 assert a.derive(r,h,(here/'directories.pseudo').read_bytes())==(src,proof)
 counts={'actual_open_cases_each':8,'actual_finish_cases_each':10,'abi_controls_each':len(controls)}
 for key in machines:
  v=[q for q in events if q['backend']==key];all_events=[e for q in v for e in q['events']]
  counts[key+'_physical_directory_effects']=len(all_events);counts[key+'_actual_native_metadata']=sum(e['kind']==1 for e in all_events);counts[key+'_actual_relative_opens']=sum(e['kind']==2 for e in all_events);counts[key+'_actual_temporary_closes']=sum(e['kind']==3 for e in all_events);counts[key+'_actual_fresh_root_calls']=sum(e['kind']==4 for e in all_events)
 raw={'schema':'hepta.runtime.private-native-inventory-directories-open-finish.v1','runtime':a.RUNTIME,'core':a.CORE,'compiler':pin(compiler.read_bytes()),'source':proof['source'],'selfhost':pin(image.read_bytes()),'direct':pin(so.read_bytes()),'original_reference':pin((ref/'RECEIPT.json').read_bytes()),'root_prior':pin((root_e/'RAW_PRIVATE_REPORT.json').read_bytes()),'statx_prior':pin((statx/'RAW_PRIVATE_REPORT.json').read_bytes()),'counts':counts,'open_cases':open_rows,'finish_cases':finish_rows,'private_effects':events,'scope':'actual private original root/jobs owner acquisition, relative reopen, held and fresh root identity ordered compare; actual native root+statx and physical temporary FD closure; no namespace scan, membership/capture/lease or production MCP','production_activated':False,'public_registration':False}
 (out/'RAW_PRIVATE_REPORT.json').write_text(json.dumps(raw,sort_keys=True,indent=2)+'\n');print(json.dumps(counts,sort_keys=True))
if __name__=='__main__':main()
