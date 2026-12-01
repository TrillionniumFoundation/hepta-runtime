# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual shared Archive content watches; preserve the complete prior FS controls."""
from pathlib import Path
from contextlib import ExitStack
import argparse,ast,ctypes,errno,fcntl,hashlib,json,os,stat,struct,sys,threading,time,types
SELF=Path(__file__).resolve(strict=True);EXECUTED=SELF.read_bytes()
SHA=lambda v:hashlib.sha256(v).hexdigest()
U=lambda v,n=0:struct.unpack_from("<Q",v,n)[0]
P=ctypes.c_void_p;Q=ctypes.c_uint64;I=ctypes.c_int64
PINS={
 "binding":"9cf74f6eeb456298f659ed5f2a785b5df07609a64c1bd4e1c8e497b491d63d39",
 "owner":"228eb8d48af73d02626e698e6e734b1a187c71be267bd5ef9e37c8af66fb25f6",
 "base":"7c07b44e8b68d47fed33dff57f5cad2910cf88321006db3edbaf34d13913e4ad",
 "boundaries":"54fd70344c136d80f78660a11ac177d49f50bd6e005994507dea32e6dcc79e89",
 "watch":"bb50941ca6ecba7ac47ed5054bb4a2fe6bdc89982fad5d2d6a153a6b0f3db1ae"}
FAMILIES=(
 (1,"manager","durable_audit_archive_watch",("create","invoke","destroy")),
 (2,"layout","durable_audit_archive_watched_layout",("create","step","child_ack","take","destroy","scope_take")),
 (3,"owner","durable_audit_archive_watched_owner",("create","invoke","destroy")),
 (4,"binding","durable_audit_archive_watched_binding",("create","open","clone","drop","invoke","inspect","destroy","content_version")))
def bound(path):
 a=path.lstat();assert stat.S_ISREG(a.st_mode)and not path.is_symlink()
 with path.open("rb")as f:x=os.fstat(f.fileno());raw=f.read();y=os.fstat(f.fileno())
 z=path.lstat();sig=lambda t:[t.st_dev,t.st_ino,t.st_mode,t.st_uid,t.st_gid,t.st_nlink,t.st_size,t.st_mtime_ns,t.st_ctime_ns]
 assert sig(a)==sig(x)==sig(y)==sig(z)
 return dict(bytes=len(raw),sha256=SHA(raw),physical=sig(a))
def captured(path,pin=None):
 raw=path.read_bytes()
 if pin is not None:assert SHA(raw)==pin,(path,SHA(raw),pin)
 m=types.ModuleType("_captured_watched_"+path.stem);m.__file__=str(path);exec(compile(raw,str(path),"exec"),m.__dict__)
 assert path.read_bytes()==raw
 if hasattr(m,"EXECUTED"):assert m.EXECUTED==raw
 return m,raw
def addr(cap,name):return cap.address+cap.exports[name]
class Cap:
 def __init__(self,raw,record,role,names,arguments):
  assert raw[:8]==b"HRAAWPK2"and U(raw,8)==len(raw)==128+U(raw,16)
  assert U(raw,24)==role and U(raw,32)==len(names)
  assert raw[40+8*len(names):128]==bytes(88-8*len(names))
  self.exports=dict(zip(names,struct.unpack_from("<"+str(len(names))+"Q",raw,40)))
  self.flat=raw[128:];assert self.exports==record["exports"]
  assert len(self.flat)==record["flat_bytes"]and SHA(self.flat)==record["flat_sha256"]and self.flat==bytes.fromhex(record["flat_hex"])
  self.fd=os.memfd_create("hia-archive-watched-cap",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING);self.address=None
  self.libc=ctypes.CDLL(None,use_errno=True);self.libc.mmap.argtypes=[P,Q,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long];self.libc.mmap.restype=P
  self.libc.munmap.argtypes=[P,Q];self.libc.munmap.restype=ctypes.c_int
  try:
   done=0
   while done<len(self.flat):n=os.write(self.fd,self.flat[done:]);assert n>0;done+=n
   fcntl.fcntl(self.fd,fcntl.F_ADD_SEALS,15);assert fcntl.fcntl(self.fd,fcntl.F_GET_SEALS)==15
   assert os.pread(self.fd,len(self.flat),0)==self.flat
   self.address=self.libc.mmap(None,len(self.flat),5,2,self.fd,0);assert self.address not in(None,ctypes.c_void_p(-1).value)
   for n,args in arguments.items():setattr(self,n,ctypes.CFUNCTYPE(I,*args)(addr(self,n)))
  except BaseException:self.close();raise
 def state(self,ctx):
  assert hasattr(self,"scope_take")
  raw=ctypes.string_at(ctx,4360);assert raw[:8]==b"HRAALG02"
  return dict(sequence=U(raw,32),pending=U(raw,40),fds=list(struct.unpack_from("<264q",raw,64)),
   owned=[i for i in range(264)if raw[4096+i]],query=ctypes.string_at(ctx+2368,32).hex(),snapshot=ctypes.string_at(ctx+2304,64).hex())
 def close(self):
  if self.fd is None:return
  assert os.pread(self.fd,len(self.flat),0)==self.flat and fcntl.fcntl(self.fd,fcntl.F_GET_SEALS)==15
  if self.address not in(None,ctypes.c_void_p(-1).value):assert self.libc.munmap(self.address,len(self.flat))==0
  os.close(self.fd);self.fd=None
 def __enter__(self):return self
 def __exit__(self,*args):self.close()
def scope_table(c):
 e=c["watch_engine"]
 values=[c["manager"]._address,c["watch"]._address]
 values += [e.address+e.offsets[n]for n in("create","invoke","destroy","counter_allocate")]
 return b"HRAAWMT1"+struct.pack("<3Q",96,1,0)+struct.pack("<6Q",*values)+bytes(16)
def owner_table(c):
 values=[c[n]._address for n in("layout","anchor","metadata","publication","records")]
 for key in("layout","anchor","metadata","publication"):
  values += [addr(c[key+"_engine"],n)for n in("create","step","child_ack","take","destroy")]
 assert len(values)==25
 m=c["manager_engine"]
 raw=b"HRAAOT02"+struct.pack("<3Q",384,2,0)+struct.pack("<25Q",*values)
 raw+=struct.pack("<3Q",*(addr(m,n)for n in("create","invoke","destroy")))+scope_table(c)
 raw+=struct.pack("<4Q",0,addr(c["layout_engine"],"scope_take"),0,0)
 assert len(raw)==384
 return raw
def binding_table(c):
 values=[c["registry"]._address,c["identity"]._address]
 values += [addr(c["registry_engine"],n)for n in("create","apply","sequence","wait","destroy")]
 values += [addr(c["owner_engine"],n)for n in("create","invoke","destroy")]
 e=c["watch_engine"];values +=[e.address+e.offsets[n]for n in("counter_create","counter_destroy")]
 assert len(values)==12
 raw=b"HRAABT02"+struct.pack("<3Q",512,2,0)+struct.pack("<12Q",*values)+owner_table(c);assert len(raw)==512
 return raw
def projected_classes(binding,owner,owner_raw):
 prior=binding.Instance
 class CurrentInstance(prior):
  def __init__(self,c,q):
   self.c=c;self.q=q;self.engine=c["binding_engine"];self.handles={};self.lock=threading.Lock();self.calls=[];self.closed=False
   q.mkdir(parents=True,exist_ok=True);self.journal=(q/"native-calls.jsonl").open("x")
   self.table=ctypes.create_string_buffer(binding_table(c));self.table_bytes=self.table.raw
   self.ctx=self.engine.create(ctypes.addressof(self.table));assert self.ctx>0,self.ctx
   head=ctypes.string_at(self.ctx,72);assert head[:8]==b"HRAABG02"and U(head,24)==0 and U(head,56)>0 and U(head,64)>0
  def direct_content(self,fd):
   out=ctypes.create_string_buffer(b"\xA7"*64+b"\xD2"*16)
   result=self.engine.content_version(self.ctx,fd,ctypes.addressof(out),64)
   assert result==64 and out.raw[64:80]==b"\xD2"*16,(result,fd)
   self.record("direct-content",result,out.raw[:64],borrowed_fd=fd)
   assert self.table.raw==self.table_bytes
   return manager_result(out.raw[:64],2,0)
 # Original 21 assertions and concurrency function bodies are untouched; only
 # the format-specific constructor is this explicit current mechanical adapter.
 binding.Instance=CurrentInstance
 tree=ast.parse(owner_raw);cls=next(x for x in tree.body if isinstance(x,ast.ClassDef)and x.name=="NativeLayout")
 method=next(x for x in cls.body if isinstance(x,ast.FunctionDef)and x.name=="call")
 old=ast.dump(method,include_attributes=False);changes=0
 for node in ast.walk(method):
  if isinstance(node,ast.Constant)and node.value==b"HRAAOG01":node.value=b"HRAAOG02";changes+=1
 assert changes==1
 ns={};exec(compile(ast.fix_missing_locations(ast.Module(body=[method],type_ignores=[])),owner.__file__,"exec"),owner.__dict__,ns)
 class CurrentLayout(owner.NativeLayout):pass
 CurrentLayout.call=ns["call"];owner.NativeLayout=CurrentLayout
 owner.table=lambda c:c["standalone_owner_table"]
 return CurrentInstance,CurrentLayout,dict(original_call_ast_sha256=SHA(old.encode()),current_call_ast_sha256=SHA(ast.dump(method,include_attributes=False).encode()),
  changes=[dict(kind="versioned owner context observation",before="HRAAOG01",after="HRAAOG02")],all_original_control_bodies_preserved=True)
def manager_result(raw,op,mode):
 assert len(raw)==64 and raw[:8]==b"HRAAWMR1"and U(raw,8)in(0,1)and U(raw,16)==0
 assert U(raw,24)==op and U(raw,32)==mode and U(raw,56)==mode
 ident,gen=struct.unpack_from("<2Q",raw,40)
 if U(raw,8):assert ident==gen==0;return None
 assert gen>0 and gen<1<<63
 assert (1<<63)<ident<(1<<64)-1 if mode else 0<ident<(1<<63)
 return ident,gen
def layout_content(instance,token):
 raw=instance.invoke(token,6);assert U(raw,8)==0 and U(raw,208)in(0,1)
 identity,generation=struct.unpack_from("<2Q",raw,216)
 if U(raw,208)==0:assert identity==generation==0;return None
 assert identity>0 and generation>0
 return identity,generation
def watch_controls(c,original,CurrentInstance,fixtures,q):
 fixtures.mkdir(mode=0o700);q.mkdir();rows=[]
 def yes(name,**fields):rows.append(dict(name=name,passed=True,**fields))
 root=fixtures/"one";original.create(root)
 baseline=set(os.listdir("/proc/self/fd"))
 with CurrentInstance(c,q/"runtime")as runtime:
  r=runtime.opened(root);assert r["accepted"];token=r["token"];runtime.handles[0]=token
  first=layout_content(runtime,token);assert first is not None and first[0]<(1<<63)
  fd=os.open(root/c["base"].LEGACY,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
  try:
   direct=runtime.direct_content(fd);assert direct==first
   yes("flat Archive and public-private CONTENT seam use the same real watcher",token=list(first))
   again=layout_content(runtime,token);assert again==first
   yes("no-change flat token is stable")
   touch=root/c["base"].LEGACY/"watch-test"
   with touch.open("xb")as f:f.write(b"a");f.flush();os.fsync(f.fileno())
   changed=layout_content(runtime,token);assert changed and changed[0]==first[0]and changed[1]>first[1]
   assert runtime.direct_content(fd)==changed
   yes("real flat filesystem change is shared with direct CONTENT",token=list(changed))
   touch.unlink()
   after=runtime.direct_content(fd);assert after and after[0]==first[0]and after[1]>changed[1]
   yes("real unlink advances the same flat generation")
  finally:os.close(fd)
  # Reopen exactly the same physical root; the original root policy is unchanged.
  duplicate=runtime.opened(root);assert duplicate["accepted"]and duplicate["token"]==token;runtime.handles[1]=token
  assert runtime.state(token)["strong"]==2
  assert layout_content(runtime,token)==after
  yes("another live ticket shares the original flat scope")
  initialized=runtime.invoke(token,2);assert U(initialized,8)==0 and runtime.state(token)["loaded"]
  composite=layout_content(runtime,token);assert composite and composite[0]>(1<<63)and composite[1]>=258
  assert layout_content(runtime,token)==composite
  owner=U(ctypes.string_at(runtime.node(token),24),16);scope=U(ctypes.string_at(owner,104),96)
  assert scope>0
  manager=ctypes.string_at(scope,112);watchctx=U(manager,56);assert watchctx>0 and U(manager,32)==258
  work=ctypes.string_at(scope+4096,4096);assert U(work,56)==1 and U(work,64)==0 and U(work,48)==1
  yes("all existing tickets observe one actual 258-directory composite",token=list(composite),scope=scope)
  rootfd=os.open(root/c["base"].ROOT,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
  try:
   name="00";f=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=rootfd)
   try:
    wfd=os.open("watch-only.tmp",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600,dir_fd=f);os.write(wfd,b"x");os.close(wfd)
    changed=layout_content(runtime,token);assert changed and changed[0]==composite[0]and changed[1]>composite[1]
    os.unlink("watch-only.tmp",dir_fd=f)
    removed=layout_content(runtime,token);assert removed and removed[0]==composite[0]and removed[1]>changed[1]
   finally:os.close(f)
  finally:os.close(rootfd)
  yes("actual shard creation and removal advance the retained composite")
  observed=[];errors=[];barrier=threading.Barrier(32)
  # 32 genuine holders, not unretained parallel borrows.
  for _ in range(30):assert runtime.reference("clone",token)["status"]==0
  assert runtime.state(token)["strong"]==32
  def worker():
   try:barrier.wait(timeout=10);observed.append(layout_content(runtime,token))
   except BaseException as e:errors.append(repr(e))
  threads=[threading.Thread(target=worker)for _ in range(32)]
  for t in threads:t.start()
  for t in threads:
   t.join(timeout=10)
   if t.is_alive():
    errors.append("same-owner content query exceeded original ten-second thread ceiling")
    for live in threads:live.join()
    raise AssertionError(errors)
  assert not errors and len(observed)==32 and all(x==removed for x in observed),(errors,observed)
  for _ in range(30):assert runtime.reference("drop",token)["status"]==0
  yes("32 retained concurrent tickets query one composite without EBUSY")
  # All actual inotify/retained FD state is observed before the final release;
  # final-drop checks in the unchanged adapter also cover every archive FD.
  ino_fd=struct.unpack("<q",ctypes.string_at(watchctx+48,8))[0];assert ino_fd>=0;os.fstat(ino_fd)
  runtime.step("drop",handle=1);assert runtime.state(token)["strong"]==1
  runtime.step("drop",handle=0)
  try:os.fstat(ino_fd)
  except OSError as e:assert e.errno==errno.EBADF
  else:raise AssertionError("retired composite inotify FD is still open")
  yes("actual last holder retires the scope before its borrowed directories")
  reopened=runtime.opened(root);assert reopened["accepted"];token2=reopened["token"];runtime.handles[2]=token2
  fresh=layout_content(runtime,token2);assert fresh and fresh[0]>(1<<63)and fresh[0]!=composite[0]
  yes("a new physical owner receives a new shared-counter serial",token=list(fresh))
  # Private shape refusals do not change the stored table or valid owner.
  out=ctypes.create_string_buffer(80);yes("direct CONTENT rejects invalid borrowed fd",result=runtime.engine.content_version(runtime.ctx,-1,ctypes.addressof(out),64))
  assert rows[-1]["result"]==-errno.EINVAL
  assert runtime.engine.content_version(runtime.ctx,0,ctypes.addressof(out),63)==-errno.EINVAL
  assert layout_content(runtime,token2)==fresh
  yes("valid composite remains usable after private shape refusal")
 assert set(os.listdir("/proc/self/fd"))==baseline
 yes("all runtime watcher/counter/registry descriptors are released after join")
 (q/"results.json").write_text(json.dumps(rows,sort_keys=True,indent=2)+"\n")
 return rows
def main():
 p=argparse.ArgumentParser()
 for n in("source","modules","registry-oracle","registry-provenance","layout-oracle","layout-provenance","fixtures","output"):
  p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();s=a.source.resolve(strict=True);q=a.output;q.mkdir(parents=True,exist_ok=False)
 a.fixtures.mkdir(parents=True,mode=0o700,exist_ok=False);a.fixtures.chmod(0o700)
 assert(s/"scripts/qualify_durable_audit_archive_watched.py").read_bytes()==EXECUTED
 paths={str(x.relative_to(s)):x for x in sorted(s.rglob("*"))if x.is_file()}
 paths.update(modules=a.modules,registry_oracle=a.registry_oracle,registry_provenance=a.registry_provenance,layout_oracle=a.layout_oracle,layout_provenance=a.layout_provenance)
 before={n:bound(x)for n,x in paths.items()};(q/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n")
 sys.path.insert(0,str(s/"scripts"));loader,_=captured(s/"scripts/hia_native_loader.py");sys.modules["hia_native_loader"]=loader
 binding,braw=captured(s/"scripts/qualify_durable_audit_archive_binding.py",PINS["binding"])
 owner,oraw=captured(s/"scripts/qualify_durable_audit_archive_owner.py",PINS["owner"])
 base,_=captured(s/"scripts/qualify_durable_audit_archive_layout.py",PINS["base"])
 boundaries,_=captured(s/"scripts/qualify_durable_audit_archive_layout_boundaries.py",PINS["boundaries"])
 watch,_=captured(s/"scripts/qualify_durable_audit_content_watch.py",PINS["watch"])
 original,original_raw=captured(s/"scripts/qualify_durable_audit_archive_registry_original.py",binding.ORIGINAL_PIN)
 registry,_=captured(s/"scripts/qualify_durable_audit_archive_registry_engine.py",binding.REGISTRY_PIN)
 pub,_=captured(s/"scripts/qualify_durable_audit_archive_publication.py","dca32d7674518ac0a3ffef164459a56aa076239f475eb964767f1b9cf0c710e2")
 anchor,_=captured(s/"scripts/qualify_durable_audit_anchor.py","efdf5180ee7bac264e4cf561bf3ecbd82c8c61ffbb6777a909fc1929258ac012")
 metadata,_=pub.captured_metadata_module(s);descriptor,_=captured(s/"scripts/qualify_durable_audit_descriptor_engine.py")
 proof=json.loads(a.registry_provenance.read_bytes());assert SHA(a.registry_provenance.read_bytes())==binding.ORIGINAL_PROVENANCE
 assert proof["state"]=="PASS"and proof["original_default_features"]and proof["original_release_profile"]and proof["locked_registry_archives"]==360
 assert before["registry_oracle"]["sha256"]==original.BINARY
 proof=json.loads(a.layout_provenance.read_bytes());assert proof["state"]=="PASS"and proof["original_default_features"]and proof["original_release_profile"]and proof["locked_registry_archives"]==360
 assert proof["original_archive_store_methods"]==29 and proof["binary_record"]["sha256"]==before["layout_oracle"]["sha256"]
 modules=json.loads(a.modules.read_bytes())
 expected=set(binding.ROLES)|{"watch","watch-packer","manager","manager-packer"};assert set(modules)==expected,(sorted(modules),sorted(expected))
 CurrentInstance,CurrentLayout,projection=projected_classes(binding,owner,oraw)
 (q/"qualification-projection.json").write_text(json.dumps(projection,sort_keys=True,indent=2)+"\n")
 result=dict(passed=False);started=time.monotonic()
 try:
  with ExitStack()as stack:
   c={n:stack.enter_context(loader.NativeModule(Path(v["path"]),manifest_sha256=v["sha256"]))for n,v in modules.items()}
   c.update(base=base,owner_qa=owner,registry_qa=registry,descriptor_qa=descriptor)
   code=json.loads((s/"scripts/durable_audit_content_watch_code.json").read_bytes())
   composition=json.loads((s/"native/durable_audit_content_watch_packer_composition.json").read_bytes())
   leaf=watch.Engine(c["watch"],c["watch-packer"],composition,code);stack.callback(leaf.close);c["watch_engine"]=leaf
   (q/"actual-watch-capability.bin").write_bytes(leaf.packed)
   args={
    "manager":dict(create=[P,Q,P,Q],invoke=[P,Q,I,P,Q],destroy=[P]),
    "layout":dict(create=[Q,P,Q,I,I],step=[P],child_ack=[P,Q,Q],take=[P,Q],destroy=[P],scope_take=[P,P,Q]),
    "owner":dict(create=[P,I,I],invoke=[P,Q,P,Q,P,Q],destroy=[P]),
    "binding":dict(create=[P],open=[P,I,I,P,Q],clone=[P,Q,P,Q],drop=[P,Q,P,Q],invoke=[P,Q,Q,P,Q],inspect=[P,Q,P,Q],destroy=[P],content_version=[P,I,P,Q])}
   for role,key,stem,names in FAMILIES:
    record=json.loads((s/("scripts/"+stem+("_code_v2.json"if role in(2,4)else"_code.json"))).read_bytes())
    assert record["source_sha256"]==before["scripts/"+stem+"_engine.S"]["sha256"]and record["reference_execution"]is False
    comp=json.loads((s/("native/"+stem+"_packer_composition.json")).read_bytes())
    raw=c[key+"-packer"].invoke(bytes.fromhex(comp["request_hex"]),output_capacity=comp["expected_output_bytes"],workspace_capacity=4096)
    assert SHA(raw)==comp["expected_output_sha256"]
    (q/("actual-"+key+"-capability.bin")).write_bytes(raw)
    c[key+"_engine"]=stack.enter_context(Cap(raw,record,role,names,args[key]))
   for key,magic,stem,cls in[("anchor","HRAAPQ01","durable_audit_anchor",anchor.Engine),("metadata","HRAMPQ01","durable_audit_archive_metadata",metadata.Engine),
    ("publication","HRAWPQ01","durable_audit_archive_publication",pub.Engine),("registry","HRARPQ01","durable_audit_archive_registry",registry.Engine)]:
    record=json.loads((s/("scripts/"+stem+"_code.json")).read_bytes());assert record["source_sha256"]==before["scripts/"+stem+"_engine.S"]["sha256"]
    raw=c[key+"-packer"].invoke(magic.encode()+struct.pack("<QQ",1,0),output_capacity=64+record["flat_bytes"],workspace_capacity=4096)
    (q/("actual-"+key+"-capability.bin")).write_bytes(raw);c[key+"_engine"]=stack.enter_context(cls(raw,record))
   record=json.loads((s/"scripts/durable_audit_descriptor_code.json").read_bytes());assert record["source_sha256"]==before["scripts/durable_audit_descriptor_engine.S"]["sha256"]
   raw=c["descriptor-packer"].invoke(b"HRAEPQ01"+struct.pack("<QQ",1,0),output_capacity=64+record["flat_bytes"],workspace_capacity=4096)
   (q/"actual-root-descriptor.bin").write_bytes(raw)
   mapping=stack.enter_context(binding.Code(raw,record,b"HRAEPK01",64,("create","step","child_ack","take","destroy"),dict(create=[Q,P,Q,I],step=[P],child_ack=[P,Q,Q],take=[P,Q],destroy=[P])))
   class ActualDescriptor(descriptor.Engine):
    def __init__(self):
     self.mapping=mapping.address;self.address=mapping.address;self.exports=mapping.exports
     for n in("create","step","child_ack","take","destroy"):setattr(self,n,getattr(mapping,n))
   descriptor.ENGINE=ActualDescriptor()
   lanes=[]
   for native in(False,True):
    label="native"if native else"original";lanes.append(binding.run_lane(original,original_raw,c,a.registry_oracle,a.fixtures/label,q/label,native))
   assert lanes[0]["original_complete_control_body_sha256"]==lanes[1]["original_complete_control_body_sha256"]
   assert [x["name"]for x in lanes[0]["controls"]]==[x["name"]for x in lanes[1]["controls"]]
   threads=binding.concurrency(c,original,a.fixtures/"concurrency",q/"concurrency")
   happy=[];fs=[];private=[]
   with CurrentInstance(c,q/"standalone-owner-runtime")as holder:
    c["standalone_owner_table"]=ctypes.string_at(holder.ctx+384,384)
    for label,complete,operations in[("flat",False,[5,3,1,4,5]),("initialize",False,[2,5,3,4,2]),("preexisting",True,[5,3,4,1,2])]:
     row=owner.happy(base,c,a.layout_oracle,q,a.fixtures,"fs-"+label,complete,operations);happy.append(row);print(json.dumps(row),flush=True)
    base.Layout=CurrentLayout
    for spec in boundaries.cases():
     row=boundaries.pair_case(base,c,a.layout_oracle,q,a.fixtures,spec);fs.append(row);print(json.dumps(row),flush=True)
    assert len(fs)==53
    private=owner.native_boundaries(c,base,q/"private",a.fixtures)
   content=watch_controls(c,original,CurrentInstance,a.fixtures/"content",q/"content")
   result.update(passed=True,lanes=lanes,concurrency=threads,happy=happy,filesystem=fs,private=private,content=content)
 finally:
  after={n:bound(x)for n,x in paths.items()};same=before==after
  (q/"source-after.json").write_text(json.dumps(after,sort_keys=True,indent=2)+"\n")
  result.update(schema="hepta.runtime.durable-archive-watched-native.v1",source_unchanged=same,elapsed_seconds=time.monotonic()-started,
   actual_hia_content_watches=True,actual_shared_counter=True,python_effect_callbacks=False,redb_qualified=False,public_durable_qualified=False)
  result["passed"]=result["passed"]and same
  (q/"report.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
  print(json.dumps({k:result[k]for k in("passed","source_unchanged","elapsed_seconds")}),flush=True);assert same
if __name__=="__main__":main()
