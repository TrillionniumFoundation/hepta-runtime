#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Selected real final named stamp/membership/directory fence (no watch/capture)."""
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
 for n in ('runtime','hepta','compiler-evidence','projection-sources','root-sources','root-evidence','statx-evidence','directories-sources','directories-evidence','membership-sources','membership-evidence','membership-reference','record-sources','record-evidence','record-reference','reference','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();r=x.runtime.resolve();h=x.hepta.resolve();prior=x.compiler_evidence.resolve();root_src=x.root_sources.resolve();root_e=x.root_evidence.resolve();statx=x.statx_evidence.resolve();dirs_src=x.directories_sources.resolve();dirs_e=x.directories_evidence.resolve();mem_src=x.membership_sources.resolve();mem_e=x.membership_evidence.resolve();mem_ref=x.membership_reference.resolve();ref=x.reference.resolve();out=x.output.resolve();out.mkdir(mode=0o700);record_src=x.record_sources.resolve();record_e=x.record_evidence.resolve();record_ref=x.record_reference.resolve()
 here=Path(__file__).resolve().parent;a=mod(here/'author.py','fence_author');src,proof=a.derive(r,h,(here/'fence.pseudo').read_bytes());assert src==(here/'fence.hepta').read_bytes()
 compiler=prior/'B2.image.bin';assert (prior/'B1.image.bin').read_bytes()==compiler.read_bytes() and pin(compiler.read_bytes())==json.loads((prior/'REPORT.json').read_text())['compilers']['fresh_B1_B2']
 assert not a.git(h,'diff','--name-only','804e19ddb20f96d9b4bcc5eac35ea0e561ba8701','HEAD','--','examples/hia_bootstrap/selfhost.hepta','tools/qualify_hia_selfhost.py')
 m=mod(x.projection_sources.resolve()/'qualify.py','native');sys.path.insert(0,str(h));from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 image,_=compile_stage(out,'fence',compiler,src);flat=m.Native.flat(image.read_bytes());checked=assemble_program(src);code=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));so=out/'fence-direct.so';rec=compile_program_machine(code,program=checked,output=so,linker='ld');assert rec['foreign_buffer_exports']==[['f0',1<<20]]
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
 oracle=record_ref/'reference-rust';rr=json.loads((record_ref/'RECEIPT.json').read_text());assert rr['runtime']==a.RUNTIME and rr['original_lock_identities'] and pin(oracle.read_bytes())==rr['binary']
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
 # Prior actual record source and machine identity; extraction of exact tested
 # fixture class from the immutable published source, no replacement semantics.
 assert (record_src/'qualify.py').read_bytes()==a.git(r,'show','6111a3e38854b90e84dadf062697e42f99d12ca2:experiments/hia-process-list-page-native-relative-record-v2/qualify.py')
 record_report=json.loads((record_e/'RAW_PRIVATE_REPORT.json').read_text());assert record_report['runtime']==a.RUNTIME and record_report['core']==a.CORE
 record_machines=pair(record_e/'record_owner.image.bin',record_e/'record-owner-direct.so',record_report)
 record_mod=mod(record_src/'qualify.py','record_fixture')
 rt=ast.parse((record_src/'qualify.py').read_text());rn=next(v for v in rt.body if isinstance(v,ast.FunctionDef) and v.name=='main');rc=next(v for v in rn.body if isinstance(v,ast.ClassDef) and v.name=='Session')
 renv={**record_mod.__dict__,'machines':record_machines,'metadata':metadata,'dmod':dmod}
 exec(compile(ast.Module(body=[rc],type_ignores=[]),str(record_src/'qualify.py'),'exec'),renv)
 final_oracle=ref/'reference-rust';fr=json.loads((ref/'RECEIPT.json').read_text());assert fr['runtime']==a.RUNTIME and fr['original_lock_identities'] and pin(final_oracle.read_bytes())==fr['binary']
 records=[];proof_count=0
 def acquire_fixture(key,label,count):
  nonlocal proof_count
  d=out/label;d.mkdir(mode=0o700);parent=d/'parent';parent.mkdir(mode=0o700);root=parent/'root';root.mkdir(mode=0o700);jobs=root/'jobs';jobs.mkdir(mode=0o700)
  if count==3:names=[b'a.json',b'b.json',b'c.json']
  else:names=[f'{i:03}.json'.encode() for i in range(count)]
  for name in reversed(names):
   path=jobs/os.fsdecode(name);path.write_bytes(b'private-'+name[:1].upper());path.chmod(0o600)
  rf,jf=acquire(key,root);got=actual_membership(key,jf);assert got==names,(got,names)
  proofs=[]
  for name in got:
   owner=renv['Session'](key,jf,name,65536)
   try:raw=owner.run()
   finally:owner.cleanup()
   exact=orig(jf,name);assert raw==exact and raw[8:16]==bytes(8);proofs.append(raw[32:64]);proof_count+=1
  return root,rf,jf,dmod.identity(rf),dmod.identity(jf),got,proofs
 def close_pair(f):
  _,rf,jf,*_=f;os.close(jf);dmod.retired(jf);os.close(rf);dmod.retired(rf)
 def mutate(root,label,kind,index):
  jobs=root/'jobs';aa=jobs/'a.json';cc=jobs/'c.json'
  if (label,kind,index)==('before-add',1,0):(jobs/'new.json').write_bytes(b'new')
  elif (label,kind,index)==('before-delete',1,0):aa.unlink()
  elif (label,kind,index)==('before-replace',1,0):aa.rename(jobs/'backup');aa.write_bytes(b'private-A')
  elif (label,kind,index)==('before-mode',1,0):aa.chmod(0o644)
  elif (label,kind,index)==('before-symlink',1,0):aa.rename(jobs/'backup');aa.symlink_to('backup')
  elif (label,kind,index)==('before-hardlink',1,0):os.link(aa,jobs/'backup')
  elif (label,kind,index)==('later-mutation',2,0):cc.write_bytes(b'mutated-C')
  elif (label,kind,index)==('after-membership-add',2,2):(jobs/'new.json').write_bytes(b'new')
  elif (label,kind,index)==('after-membership-remove',2,2):aa.unlink()
  elif (label,kind,index)==('late-same-name',2,2):aa.rename(jobs/'backup');aa.write_bytes(b'private-A')
  elif (label,kind,index)==('final-ancestor-replace',2,2):
   parent=root.parent;parent.rename(parent.with_name('old-parent'));parent.mkdir();root.mkdir();(root/'jobs').mkdir()
  elif (label,kind,index)==('final-jobs-replace',2,2):jobs.rename(root/'old-jobs');jobs.mkdir()
  elif (label,kind,index)==('named-missing',2,0):cc.unlink()
 def original_final(f,pcount,label):
  root,rf,jf,rid,jid,names,proofs=f
  data=struct.pack('<2Q',len(names),pcount)+b''.join(struct.pack('<Q',len(n))+n+d for n,d in zip(names,proofs))
  b=subprocess.check_output([str(final_oracle),str(rf),str(jf),str(root),label],input=data,pass_fds=(rf,jf),timeout=30).split()
  assert b[0]==b'R' and len(b)==4;return tuple(map(int,b[1:]))
 def frame(f,pcount):
  root,rf,jf,rid,jid,names,proofs=f
  raw=bytearray(b'PJFQ0001'+struct.pack('<7Q',1,rf,jf,len(names),pcount,0,0)+bytes(48*len(names)))
  for i,(name,digest) in enumerate(zip(names,proofs)):
   at=len(raw);raw.extend(name);struct.pack_into('<2Q32s',raw,64+48*i,at,len(name),digest)
  return bytes(raw)
 def native_final(key,f,pcount,label):
  root,rf,jf,rid,jid,names,proofs=f
  req=frame(f,pcount);i=ctypes.create_string_buffer(b'I'*16+req+b'J'*16);i0=i.raw
  o=ctypes.create_string_buffer(b'O'*16+b'\xa5'*64+b'P'*16);w=ctypes.create_string_buffer(b'W'*16+bytes(2048)+b'Z'*16);seq=0;trace=[];last=None
  for _ in range(140):
   ret=machines[key].fn(ctypes.addressof(i)+16,len(req),ctypes.addressof(o)+16,64,ctypes.addressof(w)+16,2048)
   assert i.raw==i0 and o.raw[:16]==b'O'*16 and o.raw[80:]==b'P'*16+b'\0' and w.raw[:16]==b'W'*16 and w.raw[2064:]==b'Z'*16+b'\0'
   if ret==64:
    raw=o.raw[16:80];assert raw[:8]==b'PJFR0001';s,e,n,lastseq,*z=struct.unpack_from('<7Q',raw,8);assert lastseq==seq and not any(z)
    return (s,e,n),trace
   assert ret==CALL
   raw=o.raw[16:80];assert raw[:8]==b'PJFE0001';q,kind,fd,at,n,index,reserved=struct.unpack_from('<7Q',raw,8);assert q==seq+1 and reserved==0;seq=q
   if last is not None:mutate(root,label,2,last);last=None
   status=err=0;stamp=bytes(72);info={'kind':kind,'index':index}
   if kind in (1,3):
    assert fd==jf and at==n==index==0
    if kind==1:mutate(root,label,1,0)
    off=os.lseek(jf,0,os.SEEK_CUR);s=mmod.Membership(membership[key],mmod.request(jf,names),jf)
    try:v=s.run()
    finally:s.cleanup()
    status=v['status'];err=v['errno'];assert os.lseek(jf,0,os.SEEK_CUR)==off
    info.update(actual_membership_status=status,actual_batches=len(s.batches),actual_seen=v['seen'])
   elif kind==2:
    assert fd==jf and index<len(names) and req[at:at+n]==names[index]
    stat=metadata(key,2,jf,names[index]);err=stat['errno'];status=int(err!=0);stamp=stat['stamp']
    info.update(actual_stat={k:v for k,v in stat.items() if k!='stamp'})
    if not err and hashlib.sha256(b'hepta-inventory-stat-v1\0'+stamp).digest()==proofs[index]:last=index
   elif kind==4:
    assert fd==rf and at==jf and n==index==0
    f0=env['Session'](key,2,rf,jf,os.fsencode(root),rid,jid)
    try:v=f0.execute()
    finally:f0.cleanup()
    status=v['status'];err=v['errno'];info.update(actual_directory_status=status,actual_directory_effects=len(f0.events))
   else:raise AssertionError('unknown fence effect')
   trace.append(info);ctypes.memmove(ctypes.addressof(w)+16+1576,struct.pack('<4Q',q,status,err,0)+stamp,104)
  raise AssertionError('fence effect bound')
 rows=[];abi=[];raw_receipts=[]
 cases=[('stable-empty',0,0,0),('stable-three',3,3,0),('stable-128',128,128,0),('cardinality',3,2,3),('before-add',3,3,2),('before-delete',3,3,2),('before-replace',3,3,5),('before-mode',3,3,5),('before-symlink',3,3,5),('before-hardlink',3,3,5),('later-mutation',3,3,5),('after-membership-add',3,3,6),('after-membership-remove',3,3,6),('named-missing',3,3,4),('final-ancestor-replace',3,3,7),('final-jobs-replace',3,3,7),('late-same-name',3,3,0)]
 for key in machines:
  for label,count,pcount,expect in cases:
   f=acquire_fixture(key,key+'-native-'+label,count)
   q=f if label.startswith('stable') or label=='cardinality' else acquire_fixture(key,key+'-original-'+label,count)
   try:
    expected=original_final(q,pcount,label);got,trace=native_final(key,f,pcount,label)
    assert got==expected and got[0]==expect,(key,label,expected,got,trace)
    if expect==0:assert [t['kind'] for t in trace]==[1]+[2]*count+[3,4]
    rows.append({'backend':key,'label':label,'records':count,'proof_count':pcount,'status':got[0],'errno':got[1],'checked':got[2],'actual_membership_calls':sum(t['kind'] in (1,3) for t in trace),'actual_named_metadata_calls':sum(t['kind']==2 for t in trace),'actual_directory_finish_calls':sum(t['kind']==4 for t in trace),'selected_stage_not_complete_source_authority':True})
    raw_receipts.append({'backend':key,'label':label,'trace':trace})
   finally:
    close_pair(f)
    if q is not f:close_pair(q)
  f=acquire_fixture(key,key+'-controls',3)
  try:
   req=frame(f,3)
   for n in range(64):assert machines[key].call(req,n,2048,0)==(SMALL,b'')
   for n in range(64):assert machines[key].call(req[:n],64,2048,0)==(INVALID,b'')
   for n in (0,1,1024,2047):assert machines[key].call(req,64,n,0)==(WORK_SMALL,b'')
   for at,v in [(8,2),(16,1<<31),(24,1<<31),(32,129),(40,129),(48,1),(56,1),(64,0),(72,134)]:
    bad=bytearray(req);struct.pack_into('<Q',bad,at,v);assert machines[key].call(bytes(bad),64,2048,0)==(INVALID,b'')
   abi.append({'backend':key,'atomic_controls':141})
  finally:close_pair(f)
 assert a.derive(r,h,(here/'fence.pseudo').read_bytes())==(src,proof)
 report={'schema':'hepta.runtime.private-current-final-stamp-fence-v1','runtime':a.RUNTIME,'core':a.CORE,'compiler':pin(compiler.read_bytes()),'source':proof['source'],'selfhost':pin(image.read_bytes()),'direct':pin(so.read_bytes()),'original_reference':pin((ref/'RECEIPT.json').read_bytes()),'prior_record_evidence':pin((record_e/'RAW_PRIVATE_REPORT.json').read_bytes()),'prior_membership':pin((mem_e/'RAW_PRIVATE_REPORT.json').read_bytes()),'prior_directories':pin((dirs_e/'RAW_PRIVATE_REPORT.json').read_bytes()),'actual_cases':rows,'actual_prior_raw_record_proofs':proof_count,'native_root_jobs_acquisitions':acquired,'abi':abi,'private_receipts':raw_receipts,'initial_membership_events':membership_events,'watch_outside_selected_stage':True,'late_same_name_requires_original_watch':True,'production_activated':False,'public_registration':False}
 (out/'RAW_PRIVATE_REPORT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'actual_prior_raw_record_proofs':proof_count,'acquisitions':acquired,'actual_final_membership_calls':sum(r['actual_membership_calls'] for r in rows),'actual_final_named_calls':sum(r['actual_named_metadata_calls'] for r in rows),'actual_finish_calls':sum(r['actual_directory_finish_calls'] for r in rows),'atomic_controls':sum(v['atomic_controls'] for v in abi)}))
if __name__=='__main__':main()
