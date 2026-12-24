#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual held native jobs directory, independent getdents64 stream and exact Names."""
import argparse,ast,ctypes,hashlib,json,os,random,struct,subprocess,sys,types
from pathlib import Path
CALL=0xfffffff0;INVALID=0xffffffff;SMALL=0xfffffffe;WORK_SMALL=0xfffffffc;NONE=(1<<64)-1;AT_FDCWD=(1<<64)-100
FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
assert FLAGS==722944
libc=ctypes.CDLL(None,use_errno=True);libc.syscall.restype=ctypes.c_long
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def mod(p,n):
 m=types.ModuleType(n);m.__file__=str(p);exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__);return m
def sys_getdents(fd,address):
 ctypes.set_errno(0);n=libc.syscall(ctypes.c_long(217),ctypes.c_int(fd),ctypes.c_void_p(address),ctypes.c_uint(4096))
 return (0,ctypes.get_errno()) if n==-1 else (n,0)
def snapshot_names(raw):
 assert raw[:4]==b'OKSN';count=struct.unpack_from('<Q',raw,4)[0];assert count<=8192
 at=12;names=[]
 for _ in range(count):
  n=struct.unpack_from('<Q',raw,at)[0];at+=8;names.append(raw[at:at+n]);at+=n
 assert at==len(raw) and names==sorted(set(names));return names
def request(fd,names):
 raw=bytearray(48+len(names)*16);data=bytearray()
 for i,n in enumerate(names):
  struct.pack_into('<2Q',raw,48+i*16,len(raw)+len(data),len(n));data.extend(n)
 struct.pack_into('<8s5Q',raw,0,b'PJMQ0001',1,fd,len(names),len(data),0)
 return bytes(raw+data)
def real_names(batch):
 p=0;out=[]
 while p<len(batch):
  n=struct.unpack_from('<H',batch,p+16)[0];assert n>=24 and p+n<=len(batch)
  name=batch[p+19:p+n].split(b'\0',1)[0];out.append(name);p+=n
 assert p==len(batch);return out
class Membership:
 def __init__(self,machine,raw,borrowed):
  self.m=machine;self.raw=raw;self.borrowed=borrowed;self.stream=None;self.seq=0;self.trace=[];self.batches=[]
  self.i=ctypes.create_string_buffer(b'I'*16+raw+b'J'*16);self.i0=self.i.raw
  self.o=ctypes.create_string_buffer(b'O'*16+b'\xa5'*64+b'P'*16)
  self.w=ctypes.create_string_buffer(b'W'*16+bytes(5248)+b'Z'*16)
 def step(self):
  ctypes.memset(ctypes.addressof(self.o)+16,0xa5,64);before=self.w.raw;oo=self.o.raw
  ret=self.m.fn(ctypes.addressof(self.i)+16,len(self.raw),ctypes.addressof(self.o)+16,64,ctypes.addressof(self.w)+16,5248)
  assert self.i.raw==self.i0 and self.o.raw[:16]==oo[:16] and self.o.raw[80:]==oo[80:] and self.w.raw[:16]==before[:16] and self.w.raw[5264:]==before[5264:]
  if ret==INVALID:assert self.w.raw==before and self.o.raw==oo;return ret,b''
  assert ret in (CALL,64);return ret,self.o.raw[16:80]
 def ack(self,seq,n,errno):ctypes.memmove(ctypes.addressof(self.w)+16+64,struct.pack('<3Q',seq,n,errno),24)
 def run(self,synthetic=None):
  first_real=None;injected=False
  for _ in range(4100):
   ret,raw=self.step();assert ret!=INVALID;f=struct.unpack('<8Q',raw)
   if ret==64:
    assert raw[:8]==b'PJMR0001' and f[4]==self.seq and f[6]==NONE and f[7]==0 and self.stream is None
    return {'status':f[1],'errno':f[2],'seen':f[3],'batches':f[5],'synthetic_injected':injected}
   assert raw[:8]==b'PJME0001' and f[1]==self.seq+1 and f[7]==0;self.seq=f[1];kind,fd,at,n,flags=f[2:7]
   errno=value=0;row={'kind':kind,'sequence':self.seq}
   if kind==1:
    assert fd==self.borrowed and at==n==0 and flags==FLAGS and self.stream is None
    try:value=os.open(b'.',FLAGS,dir_fd=fd);assert value!=fd;self.stream=value
    except OSError as e:errno=e.errno
   elif kind==2:
    assert fd==self.stream and at==1152 and n==4096 and flags==0
    address=ctypes.addressof(self.w)+16+at
    # Only negative parser/duplicate campaigns inject a previously physically
    # observed batch. No such injection occurs in actual original comparisons.
    if synthetic and first_real is not None and not injected:
     payload=bytearray(first_real)
     if synthetic=='malformed':struct.pack_into('<H',payload,16,0)
     ctypes.memmove(address,bytes(payload),len(payload));value=len(payload);injected=True;row['synthetic_replayed_previously_observed_batch']=True
    else:
     before=self.w.raw;value,errno=sys_getdents(fd,address)
     assert self.w.raw[:16+at]==before[:16+at] and self.w.raw[16+at+4096:]==before[16+at+4096:]
     if value:
      b=ctypes.string_at(address,value);self.batches.append(b)
      if first_real is None:first_real=b
      row['actual_batch']=pin(b)
   elif kind==3:
    assert fd==self.stream and at==n==flags==0
    os.close(fd);self.stream=None
    try:os.fstat(fd);raise AssertionError('independent stream not retired')
    except OSError as e:assert e.errno==9
   else:raise AssertionError('invalid effect')
   row.update(value=value,errno=errno);self.trace.append(row);self.ack(self.seq,value,errno)
  raise AssertionError('membership effect ceiling')
 def cleanup(self):
  if self.stream is not None:os.close(self.stream);self.stream=None
def main():
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for k in ('runtime','hepta','compiler-evidence','projection-sources','root-sources','root-evidence','statx-evidence','directories-sources','directories-evidence','reference','output'):p.add_argument('--'+k,type=Path,required=True)
 x=p.parse_args();r=x.runtime.resolve();h=x.hepta.resolve();prior=x.compiler_evidence.resolve();root_src=x.root_sources.resolve();root_e=x.root_evidence.resolve();statx=x.statx_evidence.resolve();dirs_src=x.directories_sources.resolve();dirs_e=x.directories_evidence.resolve();ref=x.reference.resolve();out=x.output.resolve();out.mkdir(mode=0o700)
 here=Path(__file__).resolve().parent;a=mod(here/'author.py','membership_author');src,proof=a.derive(r,h,(here/'membership.pseudo').read_bytes());assert src==(here/'membership.hepta').read_bytes()
 compiler=prior/'B2.image.bin';assert (prior/'B1.image.bin').read_bytes()==compiler.read_bytes() and pin(compiler.read_bytes())==json.loads((prior/'REPORT.json').read_text())['compilers']['fresh_B1_B2']
 assert not a.git(h,'diff','--name-only','804e19ddb20f96d9b4bcc5eac35ea0e561ba8701','HEAD','--','examples/hia_bootstrap/selfhost.hepta','tools/qualify_hia_selfhost.py')
 m=mod(x.projection_sources.resolve()/'qualify.py','native');sys.path.insert(0,str(h));from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 image,_=compile_stage(out,'membership',compiler,src);flat=m.Native.flat(image.read_bytes());checked=assemble_program(src);code=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));so=out/'membership-direct.so';rec=compile_program_machine(code,program=checked,output=so,linker='ld');assert rec['foreign_buffer_exports']==[['f0',1<<20]]
 machines={'selfhost':flat,'direct':m.Native.direct(so)}
 # Reuse exact prior #610 mechanical acquisition functions and actual native
 # images, not reconstructed root/jobs identities or a replacement open owner.
 root_source=root_src/'qualify.py';dir_source=dirs_src/'qualify.py'
 assert root_source.read_bytes()==a.git(r,'show','07fb05668e073b5cb15f155bb7ae76071e1df95b:experiments/hia-process-list-page-native-root-owner-v1/qualify.py')
 assert dir_source.read_bytes()==a.git(r,'show','5ed042a58597c22e180b460daab6a8f58f12e95b:experiments/hia-process-list-page-native-directories-fence-v1/qualify.py')
 root_report=json.loads((root_e/'RAW_PRIVATE_REPORT.json').read_text());dir_report=json.loads((dirs_e/'RAW_PRIVATE_REPORT.json').read_text());meta_report=json.loads((statx/'RAW_PRIVATE_REPORT.json').read_text())
 assert all(j['runtime']==a.RUNTIME and j['core']==a.CORE for j in (root_report,dir_report,meta_report))
 def pair(flatp,directp,report):
  assert pin(flatp.read_bytes())==report['selfhost'] and pin(directp.read_bytes())==report['direct'];return {'selfhost':m.Native.flat(flatp.read_bytes()),'direct':m.Native.direct(directp)}
 roots=pair(root_e/'root_owner.image.bin',root_e/'root-owner-direct.so',root_report)
 dirs=pair(dirs_e/'directories.image.bin',dirs_e/'directories-direct.so',dir_report)
 meta=pair(statx/'metadata.image.bin',statx/'metadata-direct.so',meta_report['images']['metadata']);projection=pair(statx/'projection.image.bin',statx/'projection-direct.so',meta_report['images']['projection'])
 bridge=statx/'bridge.so';assert pin(bridge.read_bytes())==meta_report['bridge'];lib=ctypes.CDLL(str(bridge));lib.fixture_init.argtypes=[ctypes.c_void_p];lib.fixture_init.restype=ctypes.c_int
 lib.fixture_stat.argtypes=[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_int,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];lib.fixture_stat.restype=ctypes.c_uint32
 anchors={k:(ctypes.c_uint64*4)() for k in machines}
 for q in anchors.values():assert lib.fixture_init(ctypes.byref(q))==0
 dmod=mod(dir_source,'prior_dirs_fixture');rmod=mod(root_source,'prior_root_fixture')
 env={**dmod.__dict__,'machines':dirs,'roots':roots,'root_fixture':rmod,'meta':meta,'projection':projection,'lib':lib,'anchors':anchors}
 tree=ast.parse(dir_source.read_text());main_node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='main')
 defs=[n for n in main_node.body if isinstance(n,(ast.FunctionDef,ast.ClassDef)) and n.name in ('native_identity','root_open','Session')]
 assert {n.name for n in defs}=={'native_identity','root_open','Session'}
 exec(compile(ast.Module(body=defs,type_ignores=[]),str(dir_source),'exec'),env)
 def acquire(key,path):
  q=env['root_open'](key,os.fsencode(path));assert q['status']==0;root=q['fd'];ss=env['Session'](key,1,root)
  try:result=ss.execute();assert result['status']==0
  finally:ss.cleanup()
  jobs=result['jobsfd'];assert result['rootid']==dmod.identity(root) and result['jobsid']==dmod.identity(jobs)
  return root,jobs,len(ss.events)+q['effects']
 oracle=ref/'reference-rust';rr=json.loads((ref/'RECEIPT.json').read_text());assert rr['runtime']==a.RUNTIME and rr['original_lock_identities'] and pin(oracle.read_bytes())==rr['binary']
 def original(fd,mode,expected=None):
  result=subprocess.check_output([str(oracle),mode,str(fd)],input=expected,pass_fds=(fd,),timeout=20)
  if result[:4]==b'OKSN':return result
  if result.strip()==b'OK':return {'status':0,'errno':0}
  v=result.decode().strip().split('\t');assert v[0]=='ERR' and int(v[1])!=99;return {'status':int(v[1]),'errno':int(v[2])}
 def create(fd,name):
  f=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC|os.O_NOFOLLOW,0o600,dir_fd=fd);os.close(f)
 fixtures=out/'fixtures';fixtures.mkdir(mode=0o700);rows=[];synthetic_rows=[];acquisitions=[];valid_for_controls=None
 for key,machine in machines.items():
  for label in ('empty','mixed-order','large-4098','ignored-addition','foreign-added','missing','same-count-substitution','invalid-utf8-nonjson','held-directory-rename'):
   d=fixtures/(key+'-'+label);d.mkdir(mode=0o700);path=d/'root';path.mkdir(mode=0o700);(path/'jobs').mkdir(mode=0o700)
   root,fd,acq=acquire(key,path);acquisitions.append(acq)
   try:
    if label=='empty':names=[]
    elif label=='large-4098':names=[('job-'+str(i).zfill(5)+'.json').encode() for i in range(4098)];random.Random(37).shuffle(names)
    else:names=[b'z.json',b'b.json','中文😀.json'.encode(),b'line\nbreak.json',b'.json',b'first.json']
    for name in names:create(fd,name)
    create(fd,b'ignored.bin')
    if label=='mixed-order':
     os.mkdir(b'directory.json',mode=0o700,dir_fd=fd);os.symlink(b'ignored.bin',b'link.json',dir_fd=fd)
    # Seed the caller's actual descriptor offset using a real independent
    # prior caller getdents, then preserve that live offset over all scans.
    scratch=ctypes.create_string_buffer(4096);n,err=sys_getdents(fd,ctypes.addressof(scratch));assert err==0
    offset=os.lseek(fd,0,os.SEEK_CUR);ident=dmod.identity(fd)
    baseline=original(fd,'snapshot');assert isinstance(baseline,bytes);expected=snapshot_names(baseline);assert os.lseek(fd,0,os.SEEK_CUR)==offset and dmod.identity(fd)==ident
    if label=='ignored-addition':create(fd,b'other.txt')
    elif label=='foreign-added':create(fd,b'new.json')
    elif label=='missing':os.unlink(names[0],dir_fd=fd)
    elif label=='same-count-substitution':os.unlink(names[0],dir_fd=fd);create(fd,b'new.json')
    elif label=='invalid-utf8-nonjson':create(fd,b'invalid-\xff.txt')
    elif label=='held-directory-rename':(path/'jobs').rename(path/'old-jobs');(path/'jobs').mkdir(mode=0o700);(path/'jobs'/'new.json').write_bytes(b'fixture')
    want=original(fd,'match',baseline);assert isinstance(want,dict)
    req=request(fd,expected);s=Membership(machine,req,fd)
    try:actual=s.run()
    finally:s.cleanup()
    assert {k:actual[k] for k in ('status','errno')}==want,(key,label,actual,want)
    if actual['status']==0:assert actual['seen']==len(expected)
    assert os.lseek(fd,0,os.SEEK_CUR)==offset and dmod.identity(fd)==ident
    order=[name for batch in s.batches for name in real_names(batch) if name.endswith(b'.json')]
    if label=='large-4098':assert len(s.batches)>1 and len(order)==4098 and order!=expected
    rows.append({'backend':key,'label':label,'actual_expected_names':len(expected),'original_snapshot':pin(baseline),'status':actual['status'],'errno':actual['errno'],'native_seen':actual['seen'],'actual_batch_count':len(s.batches),'actual_json_order_differs_from_sorted':order!=expected,'borrowed_offset_preserved':True,'borrowed_identity_preserved':True,'trace':s.trace,'actual_raw_batches':[b.hex() for b in s.batches]})
    if label=='mixed-order':
     for fault,want_status in [('duplicate',3),('malformed',7)]:
      q=Membership(machine,req,fd)
      try:got=q.run(fault)
      finally:q.cleanup()
      assert got['status']==want_status and got['synthetic_injected'] and os.lseek(fd,0,os.SEEK_CUR)==offset and dmod.identity(fd)==ident
      synthetic_rows.append({'backend':key,'label':fault,'status':got['status'],'actual_first_batch':pin(q.batches[0]),'synthetic_replay_explicit':True,'actual_stream_closed':True})
     if valid_for_controls is None:valid_for_controls=(req,expected)
   finally:os.close(fd);os.close(root);dmod.retired(fd);dmod.retired(root)
 # Initial malformed tables verified with zero workspace; preflight must not
 # issue an actual effect, independent from the deliberately synthetic batches.
 req,expected=valid_for_controls;controls=[]
 for key,machine in machines.items():
  for label,f in [('duplicate-table',request(3,[b'a.json',b'a.json'])),('reordered-table',request(3,[b'z.json',b'a.json'])),('non-json',request(3,[b'a.txt'])),('invalid-utf8',request(3,[b'\xff.json'])),('slash-name',request(3,[b'a/b.json'])),('nul-name',request(3,[b'a\0.json']))]:
   q=Membership(machine,f,3);assert q.step()==(INVALID,b'');controls.append({'backend':key,'label':label})
  for off,val in ((0,0),(8,2),(16,1<<63),(24,8193),(32,1<<63),(40,1),(48,0)):
   v=bytearray(req);struct.pack_into('<Q',v,off,val);q=Membership(machine,bytes(v),3);assert q.step()==(INVALID,b'');controls.append({'backend':key,'label':'field-'+str(off)})
  for n in range(64):assert machine.call(req,n,5248,0)==(SMALL,b'');controls.append({'backend':key,'label':'short-output'})
  for n in range(48):assert machine.call(req[:n],64,5248,0)==(INVALID,b'');controls.append({'backend':key,'label':'short-input'})
  for n in (0,1,1024,5247):assert machine.call(req,64,n,0)==(WORK_SMALL,b'');controls.append({'backend':key,'label':'short-work'})
 assert all(q['status']==({'foreign-added':2,'missing':2,'same-count-substitution':2,'invalid-utf8-nonjson':1}.get(q['label'],0)) for q in rows)
 assert a.derive(r,h,(here/'membership.pseudo').read_bytes())==(src,proof)
 counts={'actual_membership_cases_each':9,'native_root_jobs_acquisitions':len(acquisitions),'synthetic_parser_negative_cases_each':2,'abi_controls_each':len(controls)//2}
 for key in machines:
  selected=[v for v in rows if v['backend']==key];counts[key+'_actual_batches']=sum(v['actual_batch_count'] for v in selected);counts[key+'_actual_membership_effects']=sum(len(v['trace']) for v in selected);counts[key+'_matched_original_names']=sum(v['native_seen'] for v in selected if v['status']==0)
 report={'schema':'hepta.runtime.private-native-inventory-membership-exact-seen.v1','runtime':a.RUNTIME,'core':a.CORE,'compiler':pin(compiler.read_bytes()),'source':proof['source'],'selfhost':pin(image.read_bytes()),'direct':pin(so.read_bytes()),'original_reference':pin((ref/'RECEIPT.json').read_bytes()),'prior_root':pin((root_e/'RAW_PRIVATE_REPORT.json').read_bytes()),'prior_directories':pin((dirs_e/'RAW_PRIVATE_REPORT.json').read_bytes()),'prior_statx':pin((statx/'RAW_PRIVATE_REPORT.json').read_bytes()),'counts':counts,'actual_membership':rows,'synthetic_parser_negatives':synthetic_rows,'abi_controls':controls,'namespace_or_capture_owner':False,'production_activated':False,'public_registration':False}
 (out/'RAW_PRIVATE_REPORT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(counts,sort_keys=True))
if __name__=='__main__':main()
