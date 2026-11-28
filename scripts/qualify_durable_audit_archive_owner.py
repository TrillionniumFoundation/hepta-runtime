# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual closed native Archive relay; unchanged filesystem case assertions."""
from pathlib import Path
from contextlib import ExitStack
import argparse,ctypes,errno,fcntl,hashlib,json,os,stat,struct,sys,time,types
SELF=Path(__file__).resolve(strict=True);EXECUTED=SELF.read_bytes();SHA=lambda b:hashlib.sha256(b).hexdigest()
U=lambda b,n:struct.unpack_from("<Q",b,n)[0]
BASE_PIN="7c07b44e8b68d47fed33dff57f5cad2910cf88321006db3edbaf34d13913e4ad"
BOUNDARY_PIN="54fd70344c136d80f78660a11ac177d49f50bd6e005994507dea32e6dcc79e89"
OWN=("scripts/qualify_durable_audit_archive_owner.py","scripts/durable_audit_archive_owner_engine.S",
 "scripts/durable_audit_archive_owner_code.json","scripts/author_durable_audit_archive_owner_packer.py",
 "scripts/durable_audit_archive_owner_packer_source.py.txt","native/durable_audit_archive_owner_packer.hepta",
 "native/durable_audit_archive_owner_packer_composition.json","native/durable_audit_archive_owner_abi.md",
 "scripts/hia_native_loader.py","scripts/hia_native_build.py","scripts/author_durable_common.py")
ROLES=("layout","layout-packer","anchor","anchor-packer","metadata","metadata-packer","publication","publication-packer","records","owner-packer")
def captured(path,expected):
 raw=path.read_bytes();assert SHA(raw)==expected,(str(path),SHA(raw),expected)
 m=types.ModuleType("_captured_owner_"+path.stem);m.__file__=str(path)
 exec(compile(raw,str(path),"exec"),m.__dict__)
 assert path.read_bytes()==raw
 if hasattr(m,"EXECUTED"):assert m.EXECUTED==raw
 return m,raw
def bound(path):
 a=path.lstat();assert stat.S_ISREG(a.st_mode)and not path.is_symlink()
 with path.open("rb")as f:x=os.fstat(f.fileno());v=f.read();y=os.fstat(f.fileno())
 z=path.lstat();sig=lambda t:[t.st_dev,t.st_ino,t.st_mode,t.st_uid,t.st_gid,t.st_nlink,t.st_size,t.st_mtime_ns,t.st_ctime_ns]
 assert sig(a)==sig(x)==sig(y)==sig(z)
 return dict(bytes=len(v),sha256=SHA(v),physical=sig(a))
class Engine:
 def __init__(self,raw,record):
  assert raw[:8]==b"HRAOPK01"and U(raw,8)==len(raw)==64+U(raw,16)and raw[48:64]==bytes(16)
  self.flat=raw[64:];assert len(self.flat)==record["flat_bytes"]and SHA(self.flat)==record["flat_sha256"]
  self.exports=dict(zip(("create","invoke","destroy"),struct.unpack_from("<3Q",raw,24)));assert self.exports==record["exports"]
  self.fd=os.memfd_create("hia-audit-archive-closed-owner",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
  self.libc=ctypes.CDLL(None,use_errno=True);self.libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long];self.libc.mmap.restype=ctypes.c_void_p
  self.libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t];self.libc.munmap.restype=ctypes.c_int;self.address=None
  try:
   at=0
   while at<len(self.flat):n=os.write(self.fd,self.flat[at:]);assert n>0;at+=n
   fcntl.fcntl(self.fd,fcntl.F_ADD_SEALS,15);assert fcntl.fcntl(self.fd,fcntl.F_GET_SEALS)==15 and os.pread(self.fd,len(self.flat),0)==self.flat
   self.address=self.libc.mmap(None,len(self.flat),5,2,self.fd,0);assert self.address not in(None,ctypes.c_void_p(-1).value)
   P=ctypes.c_void_p;Q=ctypes.c_uint64;I=ctypes.c_int64
   for name,args in[("create",[P,I,I]),("invoke",[P,Q,P,Q,P,Q]),("destroy",[P])]:
    setattr(self,name,ctypes.CFUNCTYPE(I,*args)(self.address+self.exports[name]))
  except BaseException:
   if self.address not in(None,ctypes.c_void_p(-1).value):self.libc.munmap(self.address,len(self.flat))
   os.close(self.fd);self.fd=None;raise
 def close(self):
  if self.fd is not None:
   assert fcntl.fcntl(self.fd,fcntl.F_GET_SEALS)==15 and os.pread(self.fd,len(self.flat),0)==self.flat
   assert self.libc.munmap(self.address,len(self.flat))==0;os.close(self.fd);self.fd=None
 def __enter__(self):return self
 def __exit__(self,*args):self.close()
def table(c):
 values=[int(c[n]._address)for n in("layout","anchor","metadata","publication","records")]
 for n in("layout","anchor","metadata","publication"):
  e=c[n+"_engine"];values += [e.address+e.exports[x]for x in("create","step","child_ack","take","destroy")]
 assert len(values)==25 and all(v>0 for v in values)
 return b"HRAAOT01"+struct.pack("<3Q",256,1,0)+struct.pack("<25Q",*values)+bytes(24)
class NativeLayout:
 def __init__(self,c,root,trace_path):
  self.c=c;self.engine=c["owner_engine"];self.ctx=None;self.root=None;self.legacy=None
  self.trace_path=trace_path;self.trace=trace_path.open("x");self.query=0;self.top_calls=0;self.steps=0
  self.root=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
  try:
   self.legacy=os.open(c["base"].LEGACY,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.root)
   self.table=ctypes.create_string_buffer(table(c));self.table_bytes=self.table.raw
   self.ctx=self.engine.create(ctypes.addressof(self.table),self.root,self.legacy);assert self.ctx>0,self.ctx
   initial=self.call(1,b"HRAANQ01"+struct.pack("<3Q",1,0,0),192)
   assert initial[:8]==b"HRAANR01"and U(initial,8)==0 and U(initial,48)==1,initial.hex()
   assert struct.unpack_from("<2q",ctypes.string_at(self.ctx,80),64)!=(self.root,self.legacy)
  except BaseException:self.close();raise
 def call(self,role,request,capacity):
  request_buffer=ctypes.create_string_buffer(request);output=ctypes.create_string_buffer(capacity)
  code=self.engine.invoke(self.ctx,role,ctypes.addressof(request_buffer),len(request),ctypes.addressof(output),capacity)
  self.top_calls+=1
  head=ctypes.string_at(self.ctx,104);assert head[:8]==b"HRAAOG01"and U(head,8)==os.getpid()and U(head,16)==0
  self.steps=U(head,80)-self.top_calls-U(head,88);assert self.steps>=0
  row=dict(role=role,request_hex=request.hex(),code=code,native_actor_calls=U(head,80),native_child_calls=U(head,88),native_effect_steps=self.steps)
  if 0<=code<=capacity:row["response_hex"]=output.raw[:code].hex()
  self.trace.write(json.dumps(row,sort_keys=True)+"\n");self.trace.flush()
  assert self.table.raw==self.table_bytes and request_buffer.raw[:len(request)]==request
  assert 0<=code<=capacity,(code,row,head.hex())
  return output.raw[:code]
 def drive(self,op,**kw):
  assert not kw or all(v is None for v in kw.values()),"this native relay has no QA child callback"
  self.query+=1;raw=self.call(0,b"HRAALQ01"+struct.pack("<3Q",op,self.query,0),4480)
  assert len(raw)in(256,4480)and raw[:8]==b"HRAALR01"and U(raw,32)==op and U(raw,40)==len(raw)and U(raw,56)==self.query
  result=dict(diagnostic=U(raw,8),errno=U(raw,16),point=U(raw,24),operation=op,loaded=bool(U(raw,48)),
   root=list(struct.unpack_from("<2Q",raw,64)),legacy=list(struct.unpack_from("<2Q",raw,80)),child_diagnostic=U(raw,96),child_point=U(raw,104),
   exclusive=bool(U(raw,112)),raw=raw.hex(),checkpoints=[])
  ctx=U(ctypes.string_at(self.ctx,64),32);state=self.c["layout_engine"].state(ctx)
  if result["loaded"]:
   result["anchor"]=self.c["base"].decode_record(raw[256:4480]);result["anchor_stamp"]=list(struct.unpack_from("<10Q",raw,128))
   assert state["owned"]==[2,*range(8,264)]
   result["held_root"]=[os.fstat(state["fds"][2]).st_dev,os.fstat(state["fds"][2]).st_ino]
   result["held_shards"]=[[os.fstat(state["fds"][i]).st_dev,os.fstat(state["fds"][i]).st_ino]for i in range(8,264)]
  else:assert state["owned"]==[]
  return result
 def close(self):
  if self.ctx is not None and self.ctx>0:
   head=ctypes.string_at(self.ctx,80);fds=list(struct.unpack_from("<2q",head,64));l=U(head,32);a=U(head,40)
   if l:
    state=self.c["layout_engine"].state(l);fds += [state["fds"][i]for i in state["owned"]]
   if a:
    state=self.c["anchor_engine"].state(a)
    if state["owned"]:fds.append(state["anchor"])
   assert self.engine.destroy(self.ctx)==0;self.ctx=None
   for fd in set(x for x in fds if x>=0):
    try:os.fstat(fd)
    except OSError as e:assert e.errno==errno.EBADF
    else:raise AssertionError("closed owner leaked descriptor "+str(fd))
  if self.legacy is not None:os.fstat(self.legacy);os.close(self.legacy);self.legacy=None
  if self.root is not None:os.fstat(self.root);os.close(self.root);self.root=None
  if self.trace is not None:self.trace.close();self.trace=None
 def __enter__(self):return self
 def __exit__(self,*args):self.close()
def happy(b,c,oracle,q,fixtures,label,complete,operations):
 cq=q/label;cq.mkdir();fq=fixtures/label;fq.mkdir(mode=0o700)
 ro=fq/"original";rn=fq/"native";b.create_root(ro,complete);b.create_root(rn,complete)
 observations=[]
 with b.Original(oracle,cq/"oracle")as old:
  with NativeLayout(c,rn,cq/"native.jsonl")as new:
   for index,op in enumerate([1,*operations]):
    if op==1:
     ref=old.step("open",root=str(ro),handle=0 if index==0 else 1)
     if index!=0:assert old.step("drop",handle=1)["value"]=={"dropped":True}
    else:ref=old.step({2:"initialize",3:"fence",4:"full_layout",5:"exclusive"}[op],handle=0)
    actual=new.drive(op);assert ref["accepted"]and actual["diagnostic"]==0,(label,op,ref,actual)
    b.verify_success(ref,actual,ro);b.native_topology(actual,rn)
    same,files=b.compare_files(ro,rn);assert same,(label,op,files)
    observations.append(dict(operation=op,original=ref,native=actual))
   assert old.step("drop",handle=0)["value"]=={"dropped":True}
  with NativeLayout(c,rn,cq/"restart.jsonl")as new:
   ref=old.step("open",root=str(ro));actual=new.drive(1)
   assert ref["accepted"]and actual["diagnostic"]==0
   b.verify_success(ref,actual,ro);b.native_topology(actual,rn)
   same,files=b.compare_files(ro,rn);assert same
   observations.append(dict(operation="restart",original=ref,native=actual))
  assert old.step("drop")["value"]=={"dropped":True}
 (cq/"result.json").write_text(json.dumps(dict(passed=True,observations=observations,physical=files),sort_keys=True,indent=2)+"\n")
 return dict(label=label,passed=True,calls=len(observations))
def native_boundaries(c,b,q,fixtures):
 q.mkdir();root=fixtures/"private-boundaries";b.create_root(root);rows=[]
 with NativeLayout(c,root,q/"native.jsonl")as owner:
  out=ctypes.create_string_buffer(4480);wire=ctypes.create_string_buffer(b"HRAALQ01"+struct.pack("<3Q",1,1,0));ctx=owner.ctx
  def yes(label,value,expected):assert value==expected,(label,value,expected);rows.append(dict(label=label,passed=True,result=value))
  calls=[("role-two",2,ctypes.addressof(wire),32,ctypes.addressof(out),4480),
   ("short-input",0,ctypes.addressof(wire),31,ctypes.addressof(out),4480),
   ("short-output",0,ctypes.addressof(wire),32,ctypes.addressof(out),4479),
   ("input-overlap",0,ctx+512,32,ctypes.addressof(out),4480),
   ("output-overlap",0,ctypes.addressof(wire),32,ctx+1024,4480)]
  for label,role,p,n,o,z in calls:yes(label,owner.engine.invoke(ctx,role,p,n,o,z),-errno.EINVAL)
  lock=ctypes.c_uint32.from_address(ctx+16);lock.value=1
  yes("busy-invoke",owner.engine.invoke(ctx,0,ctypes.addressof(wire),32,ctypes.addressof(out),4480),-errno.EBUSY)
  yes("busy-destroy",owner.engine.destroy(ctx),-errno.EBUSY);lock.value=0
  before=b.snapshot(root);result=owner.drive(1);assert result["diagnostic"]==0 and b.snapshot(root)==before
  rows.append(dict(label="unchanged-valid-call-after-private-refusals",passed=True))
 (q/"results.json").write_text(json.dumps(rows,sort_keys=True,indent=2)+"\n");return rows
def main():
 p=argparse.ArgumentParser()
 for n in("source",*ROLES,"oracle","provenance","fixtures","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--smoke",action="store_true");a=p.parse_args();a.source=a.source.resolve(strict=True);q=a.output;q.mkdir(parents=True,exist_ok=False)
 a.fixtures.mkdir(parents=True,mode=0o700,exist_ok=False);a.fixtures.chmod(0o700)
 b,braw=captured(a.source/"scripts/qualify_durable_audit_archive_layout.py",BASE_PIN)
 boundaries,boundraw=captured(a.source/"scripts/qualify_durable_audit_archive_layout_boundaries.py",BOUNDARY_PIN)
 pub,pubraw=captured(a.source/"scripts/qualify_durable_audit_archive_publication.py","dca32d7674518ac0a3ffef164459a56aa076239f475eb964767f1b9cf0c710e2")
 anchor,anchorraw=captured(a.source/"scripts/qualify_durable_audit_anchor.py","efdf5180ee7bac264e4cf561bf3ecbd82c8c61ffbb6777a909fc1929258ac012")
 metadata,metaraw=pub.captured_metadata_module(a.source)
 names=tuple(dict.fromkeys((*OWN,*b.OWN,*pub.OWN,*metadata.PATHS,*anchor.PATHS,"scripts/qualify_durable_audit_archive_layout_boundaries.py")))
 before={n:bound(a.source/n)for n in names};assert(a.source/OWN[0]).read_bytes()==EXECUTED
 original=a.oracle.read_bytes();proof_raw=a.provenance.read_bytes();proof=json.loads(proof_raw)
 assert proof["state"]=="PASS"and proof["original_release_profile"]and proof["original_default_features"]and proof["locked_registry_archives"]==360
 assert proof["original_archive_store_methods"]==29 and proof["binary_record"]["sha256"]==SHA(original)
 paths={n:getattr(a,n.replace("-","_"))for n in ROLES};manifests={n:path.read_bytes()for n,path in paths.items()}
 sys.path.insert(0,str(a.source/"scripts"));from hia_native_loader import NativeModule
 (q/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n")
 # Only the mechanical Layout class binding changes. All 53 existing case
 # specifications and pair_case body/metadata/error/unchanged-file assertions
 # execute from their exact captured original module bytes.
 (q/"qualification-projection.json").write_text(json.dumps(dict(base_sha256=SHA(braw),boundaries_sha256=SHA(boundraw),
  binding="base.Layout = NativeLayout",unchanged_cases_and_pair_case=True,qa_children_replaced_by_fixed_native_calls=True),sort_keys=True,indent=2)+"\n")
 start=time.monotonic();passed=False;happy_rows=[];fs_rows=[];private_rows=[]
 try:
  with ExitStack()as stack:
   c={n:stack.enter_context(NativeModule(path,manifest_sha256=SHA(manifests[n])))for n,path in paths.items()};c["base"]=b
   for key,magic,stem,cls in[("layout","HRALPQ01","durable_audit_archive_layout",b.Engine),
    ("anchor","HRAAPQ01","durable_audit_anchor",anchor.Engine),("metadata","HRAMPQ01","durable_audit_archive_metadata",metadata.Engine),
    ("publication","HRAWPQ01","durable_audit_archive_publication",pub.Engine),("owner","HRAOPQ01","durable_audit_archive_owner",Engine)]:
    record=json.loads((a.source/("scripts/"+stem+"_code.json")).read_bytes());assert record["source_sha256"]==SHA((a.source/("scripts/"+stem+"_engine.S")).read_bytes())
    raw=c[key+"-packer"].invoke(magic.encode()+struct.pack("<QQ",1,0),output_capacity=64+record["flat_bytes"],workspace_capacity=16)
    (q/("actual-hia-"+key+"-engine.pack")).write_bytes(raw);c[key+"_engine"]=stack.enter_context(cls(raw,record))
   for label,complete,operations in[("flat",False,[5,3,1,4,5]),("initialize",False,[2,5,3,4,2]),("preexisting",True,[5,3,4,1,2])]:
    row=happy(b,c,a.oracle,q,a.fixtures,label,complete,operations);happy_rows.append(row);print(json.dumps(row),flush=True)
   if not a.smoke:
    b.Layout=NativeLayout
    for spec in boundaries.cases():
     row=boundaries.pair_case(b,c,a.oracle,q,a.fixtures,spec);fs_rows.append(row);print(json.dumps(row),flush=True)
   private_rows=native_boundaries(c,b,q/"private-controls",a.fixtures)
  passed=True
 finally:
  after={n:bound(a.source/n)for n in names};same=before==after
  assert a.oracle.read_bytes()==original and a.provenance.read_bytes()==proof_raw and all(paths[n].read_bytes()==raw for n,raw in manifests.items())
  (q/"source-after.json").write_text(json.dumps(after,sort_keys=True,indent=2)+"\n")
  result=dict(schema="hepta.runtime.durable-archive-owner-native.v1",passed=passed and same,source_unchanged=same,elapsed_seconds=time.monotonic()-start,
   happy=happy_rows,filesystem=fs_rows,private=private_rows,happy_count=len(happy_rows),filesystem_count=len(fs_rows),private_count=len(private_rows),
   actual_native_child_relay=True,python_child_callbacks=False,shared_registry_qualified=False,content_watch_qualified=False,redb_qualified=False,public_archive_qualified=False)
  (q/"report.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
  print(json.dumps({k:result[k]for k in("passed","source_unchanged","elapsed_seconds","happy_count","filesystem_count","private_count")}),flush=True);assert same
if __name__=="__main__":main()
