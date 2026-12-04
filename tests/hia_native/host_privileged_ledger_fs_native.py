#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare actual HIA ledger filesystem state with whole unchanged original."""
from pathlib import Path
from hashlib import sha256
import argparse,ctypes,json,os,resource,shutil,signal,socket,stat,struct,subprocess,sys,time
sys.dont_write_bytecode=True
def pin(raw):return {'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def encode(v):return json.dumps(v,ensure_ascii=False,separators=(',',':')).encode()
def words(raw):return struct.unpack('<8Q',raw[:64])
IDENTITY=b'0123456789abcdef'*4
BASE={'version':2,'host':'host','action':'restart','idempotency_key':'stable','request_digest':'a'*64,'state':'entered','result':None}
def record_size(n):
 value=dict(BASE,result='')
 raw=encode(value)
 assert n>=len(raw)
 value['result']='x'*(n-len(raw))
 raw=encode(value);assert len(raw)==n
 return raw
def wire(root,mode,raw=b''):
 return b'HPLFQ001'+struct.pack('<11Q',1,mode,len(root),64,len(raw),0,0,0,0,0,0)+root+IDENTITY+raw
class Store:
 def __init__(self,path):self.path=path;path.mkdir()
 def save(self,raw):
  info=pin(raw);p=self.path/info['sha256']
  if p.exists():assert p.read_bytes()==raw
  else:p.write_bytes(raw)
  return info
class Native:
 def __init__(self,library,manifest,children,probes=False):
  from hia_native_loader import NativeModule
  self.modules=[];self.context=0;self.probes=probes
  build=json.loads((library.parent/'BUILD.json').read_bytes())
  assert build['test_only_effect_probes']==probes and pin(library.read_bytes())==build['library_pin']
  paths=[manifest]
  rows=json.loads(children.read_bytes())
  for role in['canonical','sha','namespace','errno']:
   matches=[x for x in rows if x['name'].startswith('jobs_audit_'+role+'_')];assert len(matches)==1
   p=Path(matches[0]['manifest']);assert sha256(p.read_bytes()).hexdigest()==matches[0]['manifest_sha256'];paths.append(p)
  for p in paths:self.modules.append(NativeModule(p,manifest_sha256=sha256(p.read_bytes()).hexdigest()))
  self.lib=ctypes.CDLL(str(library))
  for name,args,result in[
   ('create',[ctypes.c_void_p]*5+[ctypes.c_uint64],ctypes.c_int64),
   ('invoke',[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_uint64],ctypes.c_uint64),
   ('output',[ctypes.c_void_p],ctypes.c_void_p),
   ('release',[ctypes.c_void_p],ctypes.c_int64),
   ('destroy',[ctypes.c_void_p],ctypes.c_int64)]:
   f=getattr(self.lib,'host_ledger_fs_'+name);f.argtypes=args;f.restype=result;setattr(self,name,f)
  self.context=self.create(*(m._address for m in self.modules),0);assert self.context>0
 def configure(self,opcode=0,ordinal=0,error=5):
  assert self.probes and ctypes.c_uint64.from_address(self.context+64).value==0
  ctypes.memset(self.context+768,0,176);ctypes.memset(self.context+968,0,8)
  ctypes.memmove(self.context+944,struct.pack('<3Q',opcode,ordinal,error),24)
 def call(self,raw,store,retain=False):
  q=ctypes.create_string_buffer(raw,max(1,len(raw)))
  code=self.invoke(self.context,q,len(raw));assert q.raw==(raw or b'\0')
  ptr=self.output(self.context);h=struct.unpack('<34Q',ctypes.string_at(self.context,272))
  output=ctypes.string_at(h[15],h[16])if h[15]else b''
  work=ctypes.string_at(h[13],h[14])if h[13]else b''
  frame=ctypes.string_at(ptr,code)if ptr and code<0xffff0000 else b''
  info={'code':code,'whole_output':store.save(output),'whole_workspace':store.save(work),'context_header':store.save(ctypes.string_at(self.context,272)),'frame':store.save(frame),'lease':h[8],'live_handles':h[20],'poison':h[21]}
  if self.probes:info['effect_counts']=list(struct.unpack('<22Q',ctypes.string_at(self.context+768,176)))+[ctypes.c_uint64.from_address(self.context+968).value]
  if ptr and not retain:assert self.release(self.context)==0
  return frame,info
 def close(self):
  if self.context:assert self.destroy(self.context)==0;self.context=0
  for m in self.modules:m.close()
  self.modules=[]
def tree(root,store):
 result={}
 def walk(p,rel):
  s=os.lstat(p);kind=stat.S_IFMT(s.st_mode)
  row={'mode':stat.S_IMODE(s.st_mode),'type':kind,'uid':s.st_uid,'gid':s.st_gid,'nlink':s.st_nlink}
  if stat.S_ISREG(s.st_mode):
   mode=stat.S_IMODE(s.st_mode)
   try:
    if mode&0o400==0:os.chmod(p,mode|0o400)
    row['data']=store.save(Path(os.fsdecode(p)).read_bytes())
   finally:
    if mode&0o400==0:os.chmod(p,mode)
  elif stat.S_ISLNK(s.st_mode):row['target']=os.readlink(p).hex()
  result[rel.hex()]=row
  if stat.S_ISDIR(s.st_mode):
   mode=stat.S_IMODE(s.st_mode)
   try:
    if mode&0o500!=0o500:os.chmod(p,mode|0o500)
    for name in sorted(os.listdir(p)):walk(p+b'/'+name,rel+b'/'+name)
   finally:
    if mode&0o500!=0o500:os.chmod(p,mode)
 walk(root,b'')
 return result
def cleanup(root):
 if os.path.lexists(root):
  def remove(p):
   if stat.S_ISDIR(os.lstat(p).st_mode):
    os.chmod(p,0o700)
    for name in os.listdir(p):remove(p+b'/'+name)
    os.rmdir(p)
   else:os.unlink(p)
  remove(root)
def setup(case,root):
 os.mkdir(root,0o700);sockets=[]
 state=root+b'/state'
 if case.get('nested'):state+=b'/a/b/c'
 if case.get('nonutf'):state=root+b'/state-\xff\xf0\x80\x80'
 directory=state+b'/privileged-actions';path=directory+b'/'+IDENTITY+b'.json';temp=path+b'.tmp'
 fixture=case['fixture'];data=case.get('data',encode(BASE))
 def mkdir(p,mode=0o700):os.makedirs(p,mode=0o700,exist_ok=True);os.chmod(p,mode)
 def file(p,raw,mode=0o600):
  with open(p,'xb')as f:f.write(raw)
  os.chmod(p,mode)
 if fixture not in['missing','parent-file','parent-symlink']:
  mkdir(directory)
 if fixture=='parent-file':file(state,b'parent')
 elif fixture=='parent-symlink':
  target=root+b'/real-state';mkdir(target);os.symlink(target,state)
 elif fixture=='directory-symlink':
  os.rmdir(directory);target=root+b'/actual';mkdir(target);os.symlink(target,directory)
 elif fixture=='directory-dangling':
  os.rmdir(directory);os.symlink(root+b'/absent',directory)
 elif fixture=='directory-file':
  os.rmdir(directory);file(directory,b'not a directory')
 elif fixture=='directory-public':os.chmod(directory,case.get('modebits',0o755))
 elif fixture=='directory-unreadable':os.chmod(directory,0o400)
 elif fixture in['record','record-no-access']:file(path,data,0o000 if fixture=='record-no-access'else case.get('modebits',0o600))
 elif fixture=='record-link':
  target=root+b'/linked';file(target,data);os.symlink(target,path)
 elif fixture=='record-hardlink':
  target=root+b'/linked';file(target,data);os.link(target,path)
 elif fixture=='record-dangling':os.symlink(root+b'/absent',path)
 elif fixture=='record-directory':mkdir(path)
 elif fixture=='record-fifo':os.mkfifo(path,0o600)
 elif fixture=='record-socket':
  sock=socket.socket(socket.AF_UNIX);cwd=os.open('.',os.O_RDONLY|os.O_DIRECTORY)
  try:os.chdir(directory);sock.bind(IDENTITY+b'.json')
  finally:os.fchdir(cwd);os.close(cwd)
  sockets.append(sock)
 elif fixture in['tmp','tmp-symlink','tmp-directory','tmp-fifo']:
  if fixture=='tmp':file(temp,b'leftover never overwrite')
  elif fixture=='tmp-symlink':file(root+b'/linked',b'leftover never overwrite');os.symlink(root+b'/linked',temp)
  elif fixture=='tmp-directory':mkdir(temp)
  else:os.mkfifo(temp,0o600)
 return state,sockets
def original(binary,raw,trace=None,inject=None,limit=None):
 argv=[str(binary)]
 if trace is not None:
  argv=['strace','-qq','-xx','-o',str(trace),'-e','trace=mkdir,newfstatat,openat,fstat,read,write,fsync,close,rename']
  if inject:argv+=['-e','inject='+inject]
  argv+=[str(binary)]
 def preexec():
  if limit is not None:
   current=resource.getrlimit(resource.RLIMIT_FSIZE);resource.setrlimit(resource.RLIMIT_FSIZE,(limit,current[1]));signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
 run=subprocess.run(argv,input=raw,capture_output=True,preexec_fn=preexec if limit is not None else None,timeout=30)
 assert run.returncode==0,(argv,run.returncode,run.stderr)
 assert run.stdout[:8]==b'HPLFOR01'and len(run.stdout)>=64
 assert words(run.stdout)[1]==1 and words(run.stdout)[3]==len(run.stdout)-64 and words(run.stdout)[4:]==(0,0,0,0)
 return run.stdout,run.stderr
def native_controls(module,store,out):
 raw=wire(b'/owned-state',1)
 bad=[raw[:n]for n in range(len(raw))]
 for at,values in[(0,[0,1,2**64-1]),(8,[0,2,2**64-1]),(16,[0,3,2**64-1]),(24,[0,12,2**64-1]),(32,[0,63,65,2**64-1]),(40,[1,2**64-1])]:
  for value in values:
   changed=bytearray(raw);struct.pack_into('<Q',changed,at,value)
   if bytes(changed)!=raw:bad.append(bytes(changed))
 for at in range(48,96,8):
  for value in[1,2**64-1]:
   changed=bytearray(raw);struct.pack_into('<Q',changed,at,value);bad.append(bytes(changed))
 for root in[b'',b'no-root',b'/a\0b',b'/a//b',b'/a/',b'//']:bad.append(wire(root,1))
 for at in range(len(raw)-64,len(raw)):
  changed=bytearray(raw);changed[at]=ord('G');bad.append(bytes(changed))
 bad.append(wire(b'/a',1,b'not-empty'))
 rows=[]
 for q in bad:
  code,output,work=module.invoke_raw(q,output_capacity=256,workspace_capacity=8192,output_fill=0xa5,workspace_fill=0)
  assert code==0xffffffff and output==b'\xa5'*256
  assert work[:8]==b'HPLFW001'and work[8:]==b'\0'*(len(work)-8)
  rows.append({'request':store.save(q),'code':code,'whole_output':store.save(output),'whole_workspace':store.save(work)})
 for capacity in[0,1,7,8,4096,8191]:
  code,output,work=module.invoke_raw(raw,output_capacity=256,workspace_capacity=capacity,output_fill=0xa5,workspace_fill=0x5a)
  assert code==0xfffffffe and output==b'\xa5'*256 and work==b'\x5a'*capacity
  rows.append({'workspace_capacity':capacity,'code':code,'whole_output':store.save(output),'whole_workspace':store.save(work)})
 code,output,work=module.invoke_raw(raw,output_capacity=256,workspace_capacity=8192,output_fill=0xa5)
 assert code==0xffffffef and output==b'\xa5'*256
 needed=struct.unpack_from('<Q',work,208)[0];assert 3145729<needed<4*1024*1024
 rows.append({'growth_request':store.save(raw),'code':code,'whole_output':store.save(output),'whole_workspace':store.save(work)})
 for cap in[8192,needed-1]:
  code,output,work=module.invoke_raw(raw,output_capacity=0,workspace_capacity=cap)
  assert code==0xffffffef and not output and struct.unpack_from('<Q',work,208)[0]==needed
  rows.append({'growth_capacity':cap,'code':code,'whole_output':store.save(output),'whole_workspace':store.save(work)})
 with module.session(output_capacity=256,workspace_capacity=needed)as s:
  ctypes.memset(s._output,0xa5,256);code,output,work=s.invoke_raw(raw)
  assert code==0xfffffff0 and output==b'\xa5'*256
  assert struct.unpack_from('<Q',work,8)[0]==11 and struct.unpack_from('<Q',work,272)[0]==2
  rows.append({'first_effect':True,'code':code,'whole_output':store.save(output),'whole_workspace':store.save(work)})
  # No syscall occurs here. Forge each acknowledgement independently in the cloned whole state.
  for at,value in[(256,0),(264,0),(320,0),(320,2)]:
   altered=bytearray(work);struct.pack_into('<Q',altered,at,value)
   ctypes.memmove(s._workspace,bytes(altered),len(altered))
   code,actual_output,actual_work=s.invoke_raw(raw)
   assert code==0xffffffff and actual_output==output and actual_work==bytes(altered)
   rows.append({'bad_ack_offset':at,'value':value,'code':code,'whole_output':store.save(actual_output),'whole_workspace':store.save(actual_work)})
 result={'negative_source_cases':len(bad),'capacity_and_ack_cases':len(rows)-len(bad),'calls':len(rows),'rows':rows,'no_effect_boundary_invoked':True}
 (out/'native-controls.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
 return {k:v for k,v in result.items()if k!='rows'}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in['runtime','library','probe-library','manifest','children','original','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();sys.path.insert(0,str(a.runtime/'scripts'));os.umask(0o022)
 out=a.output;out.mkdir(parents=True,exist_ok=False);data=Store(out/'blobs')
 # The short private root keeps actual AF_UNIX fixtures within their original domain.
 work=Path('/home/qq')/('hlf-'+out.name.rsplit('-',1)[-1]+'-'+str(os.getpid()))
 work.mkdir(mode=0o700,exist_ok=False)
 cases=[]
 def add(name,mode,fixture,**kw):cases.append(dict(name=name,operation=mode,fixture=fixture,**kw))
 for mode in[1,2]:
  for fixture in['missing','parent-file','parent-symlink','directory-symlink','directory-dangling','directory-file','directory-public','directory-unreadable','record','record-link','record-hardlink','record-dangling','record-directory','record-fifo','record-socket','record-no-access','tmp','tmp-symlink','tmp-directory','tmp-fifo']:
   add(str(mode)+'-'+fixture,mode,fixture)
  add(str(mode)+'-nested',mode,'missing',nested=True)
  add(str(mode)+'-nonutf-nonregular',mode,'record-directory',nonutf=True)
  for permissions in[0o000,0o400,0o500,0o600,0o700,0o701,0o710,0o711,0o770,0o777]:
   add(str(mode)+'-dir-mode-'+oct(permissions),mode,'directory-public',modebits=permissions)
  for n in[3145727,3145728,3145729]:
   add(str(mode)+'-record-size-'+str(n),mode,'record'if mode==1 else'missing',data=record_size(n))
 for permissions in[0o000,0o400,0o444,0o600,0o644,0o666,0o777]:
  add('write-replace-mode-'+oct(permissions),2,'record',modebits=permissions)
 for limit in[0,1,128,255]:
  add('write-fsize-'+str(limit),2,'missing',limit=limit,data=record_size(512))
 for opcode,syscall in[(8,'write'),(10,'fsync'),(23,'rename')]:
  for error in[4,5,28]:
   for ordinal in([1,2]if opcode==10 else[1]):
    add('fault-'+syscall+'-'+str(ordinal)+'-'+str(error),2,'missing',fault=[opcode,ordinal,error],inject=syscall+':error='+{4:'EINTR',5:'EIO',28:'ENOSPC'}[error]+':when='+str(ordinal))
 rows=[];started=time.monotonic();fd_before=len(os.listdir('/proc/self/fd'))
 production=Native(a.library,a.manifest,a.children);probe=Native(a.probe_library,a.manifest,a.children,True)
 try:
  for i,case in enumerate(cases):
   root=os.fsencode(work/str(i));state,socks=setup(case,root)
   payload=case.get('data',encode(BASE))if case['operation']==2 else b''
   raw=wire(state,case['operation'],payload);before=tree(root,data)
   trace=out/(str(i)+'.original.strace')
   expected,stderr=original(a.original,raw,trace,case.get('inject'),case.get('limit'))
   original_after=tree(root,data)
   for sock in socks:sock.close()
   cleanup(root);state2,socks=setup(case,root);assert state2==state and tree(root,data)==before
   owner=probe if case.get('fault')else production
   if owner.probes:owner.configure(*case['fault'])
   lim=resource.getrlimit(resource.RLIMIT_FSIZE);sig=signal.getsignal(signal.SIGXFSZ)
   try:
    if 'limit'in case:resource.setrlimit(resource.RLIMIT_FSIZE,(case['limit'],lim[1]));signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
    # Capture after restoring the task-only file limit; no evidence write is performed under it.
    source=ctypes.create_string_buffer(raw,len(raw));code=owner.invoke(owner.context,source,len(raw));assert source.raw==raw
   finally:
    resource.setrlimit(resource.RLIMIT_FSIZE,lim);signal.signal(signal.SIGXFSZ,sig)
   ptr=owner.output(owner.context);h=struct.unpack('<34Q',ctypes.string_at(owner.context,272))
   frame=ctypes.string_at(ptr,code)if ptr and code<0xffff0000 else b''
   diagnostic={'code':code,'whole_output':data.save(ctypes.string_at(h[15],h[16])),'whole_workspace':data.save(ctypes.string_at(h[13],h[14])),'context_header':data.save(ctypes.string_at(owner.context,272)),'lease':h[8],'live_handles':h[20],'poison':h[21]}
   if owner.probes:diagnostic['effect_counts']=list(struct.unpack('<22Q',ctypes.string_at(owner.context+768,176)))+[ctypes.c_uint64.from_address(owner.context+968).value]
   if ptr:assert owner.release(owner.context)==0
   actual_after=tree(root,data)
   row={'case':{k:v for k,v in case.items()if k!='data'},'request':data.save(raw),'original':data.save(expected),'native':data.save(frame),'original_stderr':data.save(stderr),'before':before,'original_after':original_after,'native_after':actual_after,'diagnostic':diagnostic,'passed':frame[:8]==b'HPLFR001'and frame[8:]==expected[8:]and actual_after==original_after and h[20]==0 and h[21]==0}
   (out/(str(i)+'.json')).write_text(json.dumps(row,sort_keys=True,indent=2)+'\n');rows.append({'name':case['name'],'passed':row['passed'],'index':i})
   for sock in socks:sock.close()
   if not row['passed']:print(json.dumps({'failed':case['name'],'code':code,'expected':expected[8:512].hex(),'actual':frame[8:512].hex(),'state_equal':actual_after==original_after,'path':str(out/(str(i)+'.json'))}),flush=True);raise AssertionError(case['name'])
   cleanup(root)
  controls=native_controls(production.modules[0],data,out)
  # A leased result retains full bytes and rejects destruction/reentry until release.
  root=os.fsencode(work/'lease');state,socks=setup({'fixture':'missing'},root);raw=wire(state,1)
  frame,info=production.call(raw,data,retain=True);saved=ctypes.string_at(production.output(production.context),len(frame))
  assert production.destroy(production.context)==-16
  q=ctypes.create_string_buffer(raw,len(raw));busy=production.invoke(production.context,q,len(raw));assert busy>=0xffff0000 and ctypes.string_at(production.output(production.context),len(frame))==saved
  assert production.release(production.context)==0
  cleanup(root)
 finally:production.close();probe.close()
 fd_after=len(os.listdir('/proc/self/fd'));assert fd_after==fd_before
 report={'schema':'hepta.runtime.host-privileged-ledger-fs.physical.v1','passed':True,'cases':rows,'whole_original_file_unchanged':pin((a.runtime/'src/mcp/runtime/privileged_ledger.rs').read_bytes()),'complete_input_output_workspace_and_filesystem_states_retained':True,'comparison_excludes_clock_inode_numbers_but_includes_link_counts_modes_owners_and_all_bytes':True,'read_success_domain_original_typed_canonical_record_files':True,'raw_record_parser_qualified':False,'public_host_and_shard_lifetime_qualified':False,'borrow_busy_controls':2,'native_protocol_controls':controls,'fd_before':fd_before,'fd_after':fd_after,'elapsed_seconds':time.monotonic()-started}
 (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True);work.rmdir()
if __name__=='__main__':main()
