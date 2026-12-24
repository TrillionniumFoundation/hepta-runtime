#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual isolated original controller two-lock physical binding and native verifier."""
import argparse,ast,ctypes,errno,hashlib,json,os,struct,subprocess,sys,types,fcntl
from pathlib import Path
SMALL=0xfffffffe;INVALID=0xffffffff;LIMIT=1<<63
def pin(raw):return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
def mod(p,n):
 m=types.ModuleType(n);m.__file__=str(p);exec(compile(p.read_bytes(),str(p),'exec',dont_inherit=True),m.__dict__);return m
def main():
 assert sys.flags.isolated and sys.dont_write_bytecode and __debug__
 p=argparse.ArgumentParser()
 for n in ('runtime','hepta','compiler-evidence','projection-sources','root-sources','root-evidence','statx-evidence','directories-sources','directories-evidence','reference','output'):p.add_argument('--'+n,type=Path,required=True)
 x=p.parse_args();r=x.runtime.resolve();h=x.hepta.resolve();prior=x.compiler_evidence.resolve();root_src=x.root_sources.resolve();root_e=x.root_evidence.resolve();statx=x.statx_evidence.resolve();dirs_src=x.directories_sources.resolve();dirs_e=x.directories_evidence.resolve();ref=x.reference.resolve();out=x.output.resolve();out.mkdir(mode=0o700)
 here=Path(__file__).resolve().parent;a=mod(here/'author.py','physical_owner_author');src,proof=a.derive(r,h,(here/'owner.pseudo').read_bytes());assert src==(here/'owner.hepta').read_bytes()
 compiler=prior/'B2.image.bin';assert (prior/'B1.image.bin').read_bytes()==compiler.read_bytes() and pin(compiler.read_bytes())==json.loads((prior/'REPORT.json').read_text())['compilers']['fresh_B1_B2']
 assert not a.git(h,'diff','--name-only','804e19ddb20f96d9b4bcc5eac35ea0e561ba8701','HEAD','--','examples/hia_bootstrap/selfhost.hepta','tools/qualify_hia_selfhost.py')
 m=mod(x.projection_sources.resolve()/'qualify.py','native');sys.path.insert(0,str(h));from tools.qualify_hia_selfhost import compile_stage
 from hepta.hia_agent_assembly import assemble_program
 from hepta.hia_program_native import emit_program_machine,compile_program_machine
 image,_=compile_stage(out,'owner',compiler,src);flat=m.Native.flat(image.read_bytes());checked=assemble_program(src);code=emit_program_machine(checked,foreign_buffer_exports=(('f0',1<<20),));so=out/'owner-direct.so';rec=compile_program_machine(code,program=checked,output=so,linker='ld');assert rec['foreign_buffer_exports']==[['f0',1<<20]]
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
 def metadata(key,mode,fd,name=b''):
  b=ctypes.create_string_buffer(b'A'*16+b'\xa5'*224+b'B'*16);cs=ctypes.create_string_buffer(name)
  ret=lib.fixture_stat(ctypes.cast(meta[key].fn,ctypes.c_void_p),ctypes.byref(anchors[key]),mode,fd,cs,len(name),ctypes.addressof(b)+16,224)
  assert ret==224 and b.raw[:16]==b'A'*16 and b.raw[240:]==b'B'*16+b'\0'
  raw=b.raw[16:240];assert raw[:8]==b'PJRSMR01';status,err,variant=struct.unpack_from('<3Q',raw,8)
  if status:assert status==1 and err>0;return {'errno':err,'stamp':bytes(72),'variant':variant,'frame':pin(raw)}
  code,stamp=projection[key].call(raw,79,7,0);assert code==72 and err==0
  return {'errno':0,'stamp':stamp,'variant':variant,'frame':pin(raw)}
 names=('controller.owner.lock','controller.lock')
 def private(label,legacy_mode=False):
  d=out/label;d.mkdir(mode=0o700);root=d/'root';root.mkdir(mode=0o700)
  if legacy_mode:
   p=root/names[1];p.write_bytes(b'legacy');p.chmod(0o644)
  return root
 def orig(root,label):
  raw=subprocess.check_output([str(oracle),str(root),label],timeout=15).splitlines();assert raw[0]==b'C 0' and len(raw)==2;got=raw[1].split();assert got[0]==b'R';return tuple(map(int,got[1:]))
 def claim(key,root):
  nonlocal acquired
  q=env['root_open'](key,os.fsencode(root));assert q['status']==0;rf=q['fd'];acquired+=1
  parent=os.open(root.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC|os.O_NOFOLLOW)
  locks=[]
  for i,n in enumerate(names):
   fd=os.open(n,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,0o600,dir_fd=rf);assert fd!=rf
   info=os.fstat(fd);assert stat_is_file(info.st_mode) and info.st_nlink==1 and info.st_uid==os.geteuid()
   if info.st_mode&0o077:
    assert i==1;os.fchmod(fd,0o600)
   fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);locks.append(fd)
   conflict=os.open(n,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=rf)
   try:
    try:fcntl.flock(conflict,fcntl.LOCK_EX|fcntl.LOCK_NB);raise AssertionError('actual competing owner acquired lock')
    except BlockingIOError:pass
   finally:os.close(conflict);dmod.retired(conflict)
   dup=os.dup(fd)
   try:fcntl.flock(dup,fcntl.LOCK_EX|fcntl.LOCK_NB)
   finally:os.close(dup);dmod.retired(dup)
   # Closing a duplicate must not release the original OFD lock.
   conflict=os.open(n,os.O_RDWR|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=rf)
   try:
    try:fcntl.flock(conflict,fcntl.LOCK_EX|fcntl.LOCK_NB);raise AssertionError('original owner lock released by duplicate close')
    except BlockingIOError:pass
   finally:os.close(conflict);dmod.retired(conflict)
  return rf,parent,locks,os.getpid()
 def stat_is_file(mode):return mode&0o170000==0o100000
 def mutate(root,label):
  lock_name=names[1] if label.endswith('legacy') else names[0];path=root/lock_name;backup=root/'retained-original'
  if label.startswith('replace-'):path.rename(backup);path.write_bytes(b'replacement');path.chmod(0o600)
  if label.startswith('symlink-'):path.rename(backup);path.symlink_to(backup)
  if label.startswith('hardlink-'):os.link(path,backup)
  if label.startswith('mode-'):path.chmod(0o644)
  if label.startswith('missing-'):path.rename(backup)
  if label=='root-replace':root.rename(root.with_name('old-root'));root.mkdir(mode=0o700)
  if label=='root-symlink':
   old=root.with_name('old-root');root.rename(old);root.symlink_to(old)
  if label=='root-mode':root.chmod(0o755)
 def gather(key,root,rf,parent,locks,pid):
  infos=[];errors=[]
  for held,base,name in ((rf,parent,os.fsencode(root.name)),(locks[0],rf,names[0].encode()),(locks[1],rf,names[1].encode())):
   a0=metadata(key,0,held);b0=metadata(key,2,base,name)
   errors.append(a0['errno'] or b0['errno']);infos.extend([a0,b0])
  raw=b'PJCOQ001'+struct.pack('<7Q',pid,os.getpid(),os.geteuid(),*errors,0)+b''.join(x['stamp'] for x in infos)
  return raw,infos
 def native(key,raw):
  n,out=machines[key].call(raw,39,7,0);assert n==32 and out[:8]==b'PJCOR001';status,index,res=struct.unpack_from('<3Q',out,8);assert res==0;return status,index
 def release(rf,parent,locks):
  for f in locks:os.close(f);dmod.retired(f)
  os.close(rf);dmod.retired(rf);os.close(parent);dmod.retired(parent)
 cases=[('stable',0,0),('legacy-private-repair',0,0),('replace-owner',4,0),('replace-legacy',4,1),('symlink-owner',4,0),('symlink-legacy',4,1),('hardlink-owner',4,0),('hardlink-legacy',4,1),('mode-owner',4,0),('mode-legacy',4,1),('missing-owner',2,2),('missing-legacy',2,2),('root-replace',3,0),('root-symlink',3,0),('root-mode',5,0),('inherited-process',3,0)]
 rows=[];abi=[];raw_receipts=[];synthetic=[]
 for key in machines:
  for label,status,index in cases:
   root=private(key+'-native-'+label,label=='legacy-private-repair');other=private(key+'-original-'+label,label=='legacy-private-repair')
   rf,parent,locks,pid=claim(key,root)
   try:
    want=orig(other,label);assert want==(status,index),(label,want,status,index)
    if label=='inherited-process':
     rd,wd=os.pipe();child=os.fork()
     if child==0:
      os.close(rd)
      try:
       raw,infos=gather(key,root,rf,parent,locks,pid);res=native(key,raw);os.write(wd,struct.pack('<2Q',*res));os.close(wd);os._exit(0)
      except BaseException:os._exit(99)
     os.close(wd);b=os.read(rd,16);os.close(rd);_,st=os.waitpid(child,0);assert st==0 and len(b)==16;got=struct.unpack('<2Q',b);assert got==want
     info={'actual_fork_inherited_owner_refused':True}
    else:
     mutate(root,label);raw,infos=gather(key,root,rf,parent,locks,pid);got=native(key,raw);assert got==want,(label,got,want);info={'actual_metadata':[{'errno':v['errno'],'variant':v['variant'],'frame':v['frame']} for v in infos]}
    rows.append({'backend':key,'label':label,'status':got[0],'detail':got[1],'actual_exclusive_lock_conflicts':4,'actual_same_ofd_duplication':2,'owned_private_lock_retired':True})
    raw_receipts.append({'backend':key,'label':label,**info})
   finally:release(rf,parent,locks)
  root=private(key+'-controls');rf,parent,locks,pid=claim(key,root)
  try:
   raw,_=gather(key,root,rf,parent,locks,pid)
   for n in range(32):assert machines[key].call(raw,n,0,0)==(SMALL,b'')
   for n in range(496):assert machines[key].call(raw[:n],32,0,0)==(INVALID,b'')
   for at,v in ((8,1<<32),(16,1<<32),(24,1<<32),(32,4096),(40,4096),(48,4096),(56,1)):
    q=bytearray(raw);struct.pack_into('<Q',q,at,v);assert machines[key].call(bytes(q),32,0,0)==(INVALID,b'')
   # Explicit synthetic owner UID/metadata and failure priority controls only;
   # this account cannot create a physically foreign-owned lock.
   euid=os.geteuid();foreign=(euid+1)&0xffffffff
   for label,offsets,expect in [('foreign-held-and-named-root-uid',(64+16,136+16),(5,0)),('foreign-held-and-named-owner-uid',(208+16,280+16),(4,0)),('foreign-held-and-named-legacy-uid',(352+16,424+16),(4,1))]:
    q=bytearray(raw)
    for at in offsets:
     original=struct.unpack_from('<Q',q,at)[0];struct.pack_into('<Q',q,at,(original&0xffffffff00000000)|foreign)
    assert native(key,bytes(q))==expect;synthetic.append({'backend':key,'label':label,'explicit_synthetic_not_foreign_physical':True,'status':expect[0],'detail':expect[1]})
   q=bytearray(raw);struct.pack_into('<Q',q,8,pid+1);struct.pack_into('<Q',q,40,2);assert native(key,bytes(q))==(3,0);synthetic.append({'backend':key,'label':'root-owner-mismatch-before-later-lock-error','explicit_synthetic_not_foreign_physical':True,'status':3,'detail':0})
   abi.append({'backend':key,'atomic_controls':535})
  finally:release(rf,parent,locks)
 assert a.derive(r,h,(here/'owner.pseudo').read_bytes())==(src,proof)
 report={'schema':'hepta.runtime.private-current-controller-physical-lock-binding-v1','runtime':a.RUNTIME,'core':a.CORE,'source':proof['source'],'compiler':pin(compiler.read_bytes()),'selfhost':pin(image.read_bytes()),'direct':pin(so.read_bytes()),'original_reference':pin((ref/'RECEIPT.json').read_bytes()),'actual_cases':rows,'actual_root_acquisitions':acquired,'abi':abi,'private_receipts':raw_receipts,'explicit_synthetic_owner_controls':synthetic,'native_acquisition_carrier_not_hia_policy':True,'current_runtime_config_installed':False,'native_inventory_owner_is_current_qualified':False,'production_activated':False,'public_registration':False}
 (out/'RAW_PRIVATE_REPORT.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'actual_cases':len(rows),'actual_root_acquisitions':acquired,'actual_lock_conflicts':sum(x['actual_exclusive_lock_conflicts'] for x in rows),'actual_same_ofd_duplications':sum(x['actual_same_ofd_duplication'] for x in rows),'atomic_controls':sum(x['atomic_controls'] for x in abi),'synthetic_owner_controls':len(synthetic)}))
if __name__=='__main__':main()
