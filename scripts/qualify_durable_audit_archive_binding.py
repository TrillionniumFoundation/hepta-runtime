# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Unchanged original physical sharing controls on the actual native binding."""
from pathlib import Path
from contextlib import ExitStack
import argparse,ast,ctypes,errno,fcntl,hashlib,json,os,stat,struct,sys,threading,time,types
SELF=Path(__file__).resolve(strict=True);EXECUTED=SELF.read_bytes();SHA=lambda v:hashlib.sha256(v).hexdigest()
U=lambda b,n:struct.unpack_from("<Q",b,n)[0]
ROLES=("layout","layout-packer","anchor","anchor-packer","metadata","metadata-packer","publication","publication-packer","records","owner-packer","identity","registry","registry-packer","binding-packer","root","descriptor-packer")
ORIGINAL_PIN="3a0c4c802d5339cf6bf9d83dcbb0dc88091cddab4e1469a9bf371cbe191d8fe5"
OWNER_PIN="228eb8d48af73d02626e698e6e734b1a187c71be267bd5ef9e37c8af66fb25f6"
REGISTRY_PIN="64c44c9d1bd523c8a1ac732a8d1a0f1d7e0f68341c25258cf707e3a4349c259e"
ORIGINAL_PROVENANCE="d2926dd09fdf9cdc6366c48393bf4ec3b25112aeb66c318d77194f38baf524df"
def captured(path,expected=None):
 raw=path.read_bytes()
 if expected is not None:assert SHA(raw)==expected,(path,SHA(raw),expected)
 m=types.ModuleType("_captured_binding_"+path.stem);m.__file__=str(path);exec(compile(raw,str(path),"exec"),m.__dict__)
 assert path.read_bytes()==raw
 if hasattr(m,"EXECUTED"):assert m.EXECUTED==raw
 return m,raw
def bound(path):
 a=path.lstat();assert stat.S_ISREG(a.st_mode)and not path.is_symlink()
 with path.open("rb")as f:x=os.fstat(f.fileno());raw=f.read();y=os.fstat(f.fileno())
 z=path.lstat();sig=lambda t:[t.st_dev,t.st_ino,t.st_mode,t.st_uid,t.st_gid,t.st_nlink,t.st_size,t.st_mtime_ns,t.st_ctime_ns]
 assert sig(a)==sig(x)==sig(y)==sig(z)
 return dict(bytes=len(raw),sha256=SHA(raw),physical=sig(a))
class Code:
 def __init__(self,raw,record,magic,header,names,arguments):
  assert raw[:8]==magic and U(raw,8)==len(raw)==header+U(raw,16)
  self.flat=raw[header:];assert len(self.flat)==record["flat_bytes"]and SHA(self.flat)==record["flat_sha256"]
  self.exports=dict(zip(names,struct.unpack_from("<"+str(len(names))+"Q",raw,24)));assert self.exports==record["exports"]
  assert not any(raw[24+8*len(names):header])
  self.fd=os.memfd_create("hia-audit-archive-binding",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING);self.address=None
  self.libc=ctypes.CDLL(None,use_errno=True);self.libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long];self.libc.mmap.restype=ctypes.c_void_p
  self.libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t];self.libc.munmap.restype=ctypes.c_int
  try:
   at=0
   while at<len(self.flat):n=os.write(self.fd,self.flat[at:]);assert n>0;at+=n
   fcntl.fcntl(self.fd,fcntl.F_ADD_SEALS,15);assert fcntl.fcntl(self.fd,fcntl.F_GET_SEALS)==15 and os.pread(self.fd,len(self.flat),0)==self.flat
   self.address=self.libc.mmap(None,len(self.flat),5,2,self.fd,0);assert self.address not in(None,ctypes.c_void_p(-1).value)
   for name,args in arguments.items():setattr(self,name,ctypes.CFUNCTYPE(ctypes.c_int64,*args)(self.address+self.exports[name]))
  except BaseException:self.close();raise
 def close(self):
  if self.fd is not None:
   assert fcntl.fcntl(self.fd,fcntl.F_GET_SEALS)==15 and os.pread(self.fd,len(self.flat),0)==self.flat
   if self.address not in(None,ctypes.c_void_p(-1).value):assert self.libc.munmap(self.address,len(self.flat))==0
   os.close(self.fd);self.fd=None
 def __enter__(self):return self
 def __exit__(self,*args):self.close()
def make_table(c):
 r=c["registry_engine"];o=c["owner_engine"]
 values=[c["registry"]._address,c["identity"]._address]
 values += [r.address+r.exports[n]for n in("create","apply","sequence","wait","destroy")]
 values += [o.address+o.exports[n]for n in("create","invoke","destroy")]
 assert len(values)==10
 return b"HRAABT01"+struct.pack("<3Q",384,1,0)+struct.pack("<10Q",*values)+bytes(16)+c["owner_qa"].table(c)
class Instance:
 def __init__(self,c,q):
  self.c=c;self.q=q;self.engine=c["binding_engine"];self.handles={};self.lock=threading.Lock();self.calls=[];self.closed=False
  q.mkdir(parents=True,exist_ok=True)
  self.journal=(q/"native-calls.jsonl").open("x")
  self.table=ctypes.create_string_buffer(make_table(c));self.table_bytes=self.table.raw
  self.ctx=self.engine.create(ctypes.addressof(self.table));assert self.ctx>0,self.ctx
  assert ctypes.string_at(self.ctx,8)==b"HRAABG01"and U(ctypes.string_at(self.ctx,64),24)==0
 def record(self,kind,code,raw,**kw):
  with self.lock:
   row=dict(kind=kind,code=code,raw=raw.hex(),**kw);self.calls.append(row)
   self.journal.write(json.dumps(row,sort_keys=True)+"\n");self.journal.flush()
 def node(self,token):
  at=U(ctypes.string_at(self.ctx,64),32);seen=set()
  while at:
   assert at not in seen;seen.add(at);v=ctypes.string_at(at,96)
   if U(v,8)==token:return at
   at=U(v,0)
  raise AssertionError(("live token missing physical node",token))
 def registry(self):
  # Read-only original observer equivalent, after a real HIA inspect call.
  self.reference("inspect",0)
  reg=U(ctypes.string_at(self.ctx,64),48);header=ctypes.string_at(reg,304);work=U(header,32);cap=U(header,40);raw=ctypes.string_at(work,cap)
  assert raw[:8]==b"HRAARW01"and cap>=128+64*U(raw,8)
  rows=[dict(key=list(struct.unpack_from("<4Q",raw,136+i*64)),strong=U(raw,168+i*64))for i in range(U(raw,8))]
  rows.sort(key=lambda r:r["key"])
  return dict(poisoned=bool(U(raw,24)),entries=rows)
 def reference(self,operation,token):
  out=ctypes.create_string_buffer(b"\xA7"*112+b"\xD2"*16)
  code=getattr(self.engine,operation)(self.ctx,token,ctypes.addressof(out),112)
  self.record(operation,code,out.raw[:112],token=token);assert out.raw[112:128]==b"\xD2"*16 and code==112,(operation,token,code)
  return self.c["registry_qa"].response(out.raw[:112])
 def state(self,token):
  state=self.reference("inspect",token);assert state["status"]==0 and state["refs"]>0
  node=self.node(token);n=ctypes.string_at(node,96);owner=U(n,16);raw=ctypes.string_at(owner+4477056,4480)
  assert raw[:8]==b"HRAALR01";loaded=bool(U(raw,48));layout=None
  if loaded:
   decoded=self.c["base"].decode_record(raw[256:4480])
   layout=dict(archive=decoded["archive"],shards=decoded["shards"])
   lctx=U(ctypes.string_at(owner,64),32);held=self.c["layout_engine"].state(lctx)
   assert held["owned"]==[2,*range(8,264)]
   assert layout["archive"]==[os.fstat(held["fds"][2]).st_dev,os.fstat(held["fds"][2]).st_ino]
   assert layout["shards"]==[[os.fstat(held["fds"][i]).st_dev,os.fstat(held["fds"][i]).st_ino]for i in range(8,264)]
  return dict(key=list(struct.unpack_from("<4Q",n,64)),strong=state["refs"],loaded=loaded,layout=layout)
 def owner_fds(self,token):
  node=self.node(token);owner=U(ctypes.string_at(node,24),16);head=ctypes.string_at(owner,80)
  fds=list(struct.unpack_from("<2q",head,64))
  lc=U(head,32);ac=U(head,40)
  if lc:
   state=self.c["layout_engine"].state(lc);fds += [state["fds"][i]for i in state["owned"]]
  if ac:
   state=self.c["anchor_engine"].state(ac)
   if state["owned"]:fds.append(state["anchor"])
  return sorted(set(x for x in fds if x>=0))
 def opened(self,path,*,observe=True):
  root_result,root=self.c["descriptor_qa"].EngineRoot(self.c["root"]).retained(os.fsencode(path),1)
  self.record("actual-root",160,bytes.fromhex(root_result["raw"]),path=str(path),effect_count=len(root_result["trace"]))
  if root is None:
   assert root_result["diagnostic"]!=0
   return dict(accepted=False,error=dict(text="invalid request audit root",io_errno=root_result["errno"]or None,io_kind=None))
  legacy=None
  try:
   # Explicit borrowed legacy FD transport for this private binding's scope;
   # no Python metadata/path/hash policy supplies the identity or open result.
   legacy=os.open(self.c["base"].LEGACY,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root)
   output=ctypes.create_string_buffer(b"\xA7"*4512+b"\xD2"*16)
   code=self.engine.open(self.ctx,root,legacy,ctypes.addressof(output),4512)
   assert output.raw[4512:4528]==b"\xD2"*16 and self.table.raw==self.table_bytes
   self.record("physical-open",code,output.raw[:max(0,min(code,4512))],path=str(path))
   assert 32<=code<=4512 and output.raw[:8]==b"HRAABR01"and U(output.raw,24)==code,code
   kind=U(output.raw,8);token=U(output.raw,16);body=output.raw[32:code]
   if kind:
    assert kind in(1,2,3,4)and token==0
    return dict(accepted=False,error=dict(text="native archive refusal "+str(kind),io_errno=U(body,16)or None,io_kind=None),native_kind=kind,actual=body.hex())
   assert token>0 and body[:8]==b"HRAALR01"and U(body,8)==0
   return dict(accepted=True,token=token,value=self.state(token)if observe else None)
  finally:
   if legacy is not None:os.fstat(legacy);os.close(legacy)
   os.fstat(root);os.close(root)
 def invoke(self,token,operation):
  out=ctypes.create_string_buffer(b"\xA7"*4480+b"\xD2"*16);code=self.engine.invoke(self.ctx,token,operation,ctypes.addressof(out),4480)
  assert out.raw[4480:4496]==b"\xD2"*16
  self.record("physical-invoke",code,out.raw[:max(0,min(code,4480))],token=token,operation=operation)
  assert code in(256,4480)and out.raw[:8]==b"HRAALR01"and U(out.raw,32)==operation and U(out.raw,40)==code,code
  return out.raw[:code]
 def drop(self,token):
  before=self.reference("inspect",token);fds=self.owner_fds(token)
  row=self.reference("drop",token);assert row["status"]==0
  if row["destroyed"]:
   assert before["refs"]==1
   for fd in fds:
    try:os.fstat(fd)
    except OSError as e:assert e.errno==errno.EBADF
    else:raise AssertionError(("actual last-drop descriptor still open",fd))
  return row
 def step(self,operation,**kw):
  handle=kw.get("handle",0)
  try:
   if operation=="open":
    assert handle not in self.handles
    result=self.opened(kw["root"])
    if result["accepted"]:self.handles[handle]=result["token"];value=result["value"]
    else:return dict(result,registry=self.registry())
   elif operation=="clone":
    target=kw["target"];assert target not in self.handles and handle in self.handles
    token=self.handles[handle];row=self.reference("clone",token);assert row["status"]==0
    self.handles[target]=token;value=self.state(token)
   elif operation=="drop":
    token=self.handles.pop(handle,None)
    if token is not None:self.drop(token)
    value=dict(dropped=token is not None)
   elif operation=="same":
    a=self.handles[handle];b=self.handles[kw["other"]]
    value=dict(same=self.node(a)==self.node(b))
   elif operation=="state":
    if handle not in self.handles:return dict(accepted=False,error=dict(text="qualification handle absent",io_errno=None,io_kind=None),registry=self.registry())
    value=self.state(self.handles[handle])
   elif operation in("initialize","fence","exclusive"):
    token=self.handles[handle];raw=self.invoke(token,{"initialize":2,"fence":3,"exclusive":5}[operation])
    if U(raw,8):return dict(accepted=False,error=dict(text="native layout refusal",io_errno=U(raw,16)or None,io_kind=None),registry=self.registry())
    value=dict(exclusive=bool(U(raw,112)))if operation=="exclusive"else self.state(token)
   elif operation=="registry":value={}
   else:raise AssertionError(("unsupported original QA operation",operation))
   return dict(accepted=True,value=value,registry=self.registry())
  finally:assert self.table.raw==self.table_bytes
 def close(self):
  if self.closed:return
  for token in list(self.handles.values()):self.drop(token)
  self.handles.clear();before=self.registry();assert all(x["strong"]==0 for x in before["entries"])
  try:
   assert self.engine.destroy(self.ctx)==0;self.closed=True
  finally:
   (self.q/"native-calls.json").write_text(json.dumps(self.calls,sort_keys=True,indent=2)+"\n");self.journal.close()
 def __enter__(self):return self
 def __exit__(self,*args):self.close()

def original_control_body(module,raw):
 main=next(n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef)and n.name=="main")
 first=next(i for i,n in enumerate(main.body)if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id=="keys"for t in n.targets))
 trial=next(n for n in main.body[first:]if isinstance(n,ast.Try))
 # The complete unchanged 21 control assertions and their fixture mutations
 # are reused from the fixed original source. Only the Original adapter global
 # differs in the second lane; no body/assertion/ten-second deadline is edited.
 prefix=main.body[first:main.body.index(trial)]
 tree=ast.Module(body=prefix+trial.body,type_ignores=[])
 return ast.fix_missing_locations(tree),SHA(ast.dump(tree,include_attributes=False).encode())
def run_lane(original,raw,c,oracle,fixtures,q,native):
 fixtures.mkdir(parents=True,mode=0o700,exist_ok=False);q.mkdir(parents=True,exist_ok=False)
 tree,body_sha=original_control_body(original,raw)
 scope=dict(original.__dict__);scope.update(a=types.SimpleNamespace(fixtures=fixtures,oracle=oracle),q=q)
 instances=[]
 if native:
  def factory(path,output):
   assert path==oracle
   instance=Instance(c,output);instances.append(instance);return instance
  scope["Original"]=factory
 exec(compile(tree,original.__file__,"exec"),scope)
 assert scope["passed"]and len(scope["controls"])==21
 result=dict(passed=True,native=native,controls=scope["controls"],observations=scope["observations"],actual_interface_calls=len(scope["observations"]),original_complete_control_body_sha256=body_sha,
  original_controls_rewritten=False,mechanical_adapter="actual native binder"if native else"unchanged full graph original oracle")
 (q/"controls.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
 return result
def concurrency(c,original,fixtures,q):
 q.mkdir();fixtures.mkdir(mode=0o700);root=fixtures/"shared";original.create(root)
 rows=[];errors=[];tokens=[];barrier=threading.Barrier(32)
 with Instance(c,q/"instance")as instance:
  def worker():
   try:
    barrier.wait(timeout=10);r=instance.opened(root,observe=False);assert r["accepted"];tokens.append(r["token"])
   except BaseException as e:errors.append(repr(e))
  threads=[threading.Thread(target=worker)for _ in range(32)]
  for t in threads:t.start()
  for t in threads:
   t.join(timeout=10)
   if t.is_alive():
    errors.append("native qualification thread exceeded its 10-second join ceiling")
    # Retain every image/context until the real call returns. The unchanged
    # outer 180-second owner remains responsible for a stuck process.
    instance.record("thread-join-deadline",-1,b"")
    for live in threads:live.join()
    raise AssertionError(errors)
  assert not errors and len(tokens)==32 and len(set(tokens))==1,(errors,tokens)
  token=tokens[0];assert instance.state(token)["strong"]==32
  nodes={instance.node(t)for t in tokens};assert len(nodes)==1
  rows.append(dict(name="32 actual threads share one retained physical owner",passed=True,strong=32))
  raw=instance.invoke(token,2);assert U(raw,8)==0
  assert instance.state(token)["loaded"]
  rows.append(dict(name="all old tickets observe activation in that same owner",passed=True))
  barrier=threading.Barrier(32)
  def fence():
   try:barrier.wait(timeout=10);r=instance.invoke(token,3);assert U(r,8)==0
   except BaseException as e:errors.append(repr(e))
  threads=[threading.Thread(target=fence)for _ in range(32)]
  for t in threads:t.start()
  for t in threads:
   t.join(timeout=10)
   if t.is_alive():
    errors.append("native qualification thread exceeded its 10-second join ceiling")
    # Retain every image/context until the real call returns. The unchanged
    # outer 180-second owner remains responsible for a stuck process.
    instance.record("thread-join-deadline",-1,b"")
    for live in threads:live.join()
    raise AssertionError(errors)
  assert not errors,errors
  rows.append(dict(name="32 same-owner valid fences serialize without EBUSY",passed=True))
  # The final drop is deliberately observed after the other holders retire,
  # so QA's FD inspection itself never races a legitimate sibling close.
  for _ in range(31):
   row=instance.reference("drop",token);assert row["status"]==0 and row["destroyed"]==0
  instance.drop(token);assert all(x["strong"]==0 for x in instance.registry()["entries"])
  rows.append(dict(name="actual final holder closes all retained physical descriptors",passed=True))
 (q/"results.json").write_text(json.dumps(rows,sort_keys=True,indent=2)+"\n");return rows
def main():
 parser=argparse.ArgumentParser()
 for n in("source","modules","oracle","original-provenance","fixtures","output"):parser.add_argument("--"+n,type=Path,required=True)
 a=parser.parse_args();s=a.source.resolve(strict=True);q=a.output;q.mkdir(parents=True,exist_ok=False)
 assert(s/"scripts/qualify_durable_audit_archive_binding.py").read_bytes()==EXECUTED
 sys.path.insert(0,str(s/"scripts"))
 paths={str(p.relative_to(s)):p for p in sorted(s.rglob("*"))if p.is_file()}
 paths.update(oracle=a.oracle,original_provenance=a.original_provenance,modules=a.modules)
 before={n:bound(p)for n,p in paths.items()}
 original,oraw=captured(s/"scripts/qualify_durable_audit_archive_registry_original.py",ORIGINAL_PIN)
 owner,_=captured(s/"scripts/qualify_durable_audit_archive_owner.py",OWNER_PIN)
 registry,_=captured(s/"scripts/qualify_durable_audit_archive_registry_engine.py",REGISTRY_PIN)
 base,_=owner.captured(s/"scripts/qualify_durable_audit_archive_layout.py",owner.BASE_PIN)
 pub,_=owner.captured(s/"scripts/qualify_durable_audit_archive_publication.py","dca32d7674518ac0a3ffef164459a56aa076239f475eb964767f1b9cf0c710e2")
 anchor,_=owner.captured(s/"scripts/qualify_durable_audit_anchor.py","efdf5180ee7bac264e4cf561bf3ecbd82c8c61ffbb6777a909fc1929258ac012")
 metadata,_=pub.captured_metadata_module(s)
 descriptor,_=captured(s/"scripts/qualify_durable_audit_descriptor_engine.py")
 loader,_=captured(s/"scripts/hia_native_loader.py")
 modules=json.loads(a.modules.read_bytes());assert set(modules)==set(ROLES)
 proof_raw=a.original_provenance.read_bytes();assert SHA(proof_raw)==ORIGINAL_PROVENANCE
 proof=json.loads(proof_raw);assert proof["state"]=="PASS"and before["oracle"]["sha256"]==original.BINARY
 assert proof["original_default_features"]and proof["original_release_profile"]and proof["locked_registry_archives"]==360 and proof["original_functions_and_tests_whole_bytes_preserved"]
 P=ctypes.c_void_p;Q=ctypes.c_uint64;I=ctypes.c_int64
 (q/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n")
 passed=False;start=time.monotonic();lanes=[];threads=[]
 try:
  with ExitStack()as stack:
   c={}
   for role,row in modules.items():
    path=Path(row["path"]);c[role]=stack.enter_context(loader.NativeModule(path,manifest_sha256=row["sha256"]))
   c.update(base=base,owner_qa=owner,registry_qa=registry,descriptor_qa=descriptor)
   for key,magic,stem,cls in[("layout","HRALPQ01","durable_audit_archive_layout",base.Engine),("anchor","HRAAPQ01","durable_audit_anchor",anchor.Engine),
    ("metadata","HRAMPQ01","durable_audit_archive_metadata",metadata.Engine),("publication","HRAWPQ01","durable_audit_archive_publication",pub.Engine),
    ("owner","HRAOPQ01","durable_audit_archive_owner",owner.Engine),("registry","HRARPQ01","durable_audit_archive_registry",registry.Engine)]:
    record=json.loads((s/("scripts/"+stem+"_code.json")).read_bytes());assert record["source_sha256"]==before["scripts/"+stem+"_engine.S"]["sha256"]
    raw=c[key+"-packer"].invoke(magic.encode()+struct.pack("<QQ",1,0),output_capacity=64+record["flat_bytes"],workspace_capacity=4096)
    (q/("actual-"+key+"-capability.bin")).write_bytes(raw);c[key+"_engine"]=stack.enter_context(cls(raw,record))
   record=json.loads((s/"scripts/durable_audit_archive_binding_code.json").read_bytes())
   assert record["source_sha256"]==before["scripts/durable_audit_archive_binding_engine.S"]["sha256"]
   raw=c["binding-packer"].invoke(b"HRAABPQ1"+struct.pack("<QQ",1,0),output_capacity=96+record["flat_bytes"],workspace_capacity=4096)
   (q/"actual-binding-capability.bin").write_bytes(raw)
   names=("create","open","clone","drop","invoke","inspect","destroy")
   args=dict(create=[P],open=[P,I,I,P,Q],clone=[P,Q,P,Q],drop=[P,Q,P,Q],invoke=[P,Q,Q,P,Q],inspect=[P,Q,P,Q],destroy=[P])
   c["binding_engine"]=stack.enter_context(Code(raw,record,b"HRAABPK1",96,names,args))
   record=json.loads((s/"scripts/durable_audit_descriptor_code.json").read_bytes());assert record["source_sha256"]==before["scripts/durable_audit_descriptor_engine.S"]["sha256"]
   raw=c["descriptor-packer"].invoke(b"HRAEPQ01"+struct.pack("<QQ",1,0),output_capacity=64+record["flat_bytes"],workspace_capacity=4096)
   (q/"actual-root-descriptor-capability.bin").write_bytes(raw)
   args=dict(create=[Q,P,Q,I],step=[P],child_ack=[P,Q,Q],take=[P,Q],destroy=[P])
   code=stack.enter_context(Code(raw,record,b"HRAEPK01",64,("create","step","child_ack","take","destroy"),args))
   class PackedDescriptor(descriptor.Engine):
    def __init__(self):
     self.mapping=code.address;self.address=code.address;self.exports=code.exports
     for n in args:setattr(self,n,getattr(code,n))
   descriptor.ENGINE=PackedDescriptor()
   for native in(False,True):
    label="native"if native else"original";lanes.append(run_lane(original,oraw,c,a.oracle,a.fixtures/label,q/label,native))
   assert lanes[0]["original_complete_control_body_sha256"]==lanes[1]["original_complete_control_body_sha256"]
   assert [r["name"]for r in lanes[0]["controls"]]==[r["name"]for r in lanes[1]["controls"]]
   threads=concurrency(c,original,a.fixtures/"concurrency",q/"concurrency")
  passed=True
 finally:
  after={n:bound(p)for n,p in paths.items()};same=before==after
  (q/"source-after.json").write_text(json.dumps(after,sort_keys=True,indent=2)+"\n")
  report=dict(schema="hepta.runtime.durable-archive-physical-binding.v1",passed=passed and same,source_unchanged=same,
   elapsed_seconds=time.monotonic()-start,lanes=lanes,concurrency=threads,actual_hia_registry_and_held_owners=True,
   root_policy_actual_hia=True,borrowed_legacy_fd_transport="private qualification only; no public FD authority",content_watch_qualified=False,redb_qualified=False,public_archive_qualified=False)
  (q/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("passed","source_unchanged","elapsed_seconds")}),flush=True);assert same
if __name__=="__main__":main()
