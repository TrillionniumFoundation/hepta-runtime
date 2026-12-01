# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Private watch mechanism qualification, not the unchanged original methods.

All watch decisions and counters below are produced by the actual HIA image.
The optional reader supplies only the original read effect's bytes/result/error.
The real-effects lane uses only the HIA-emitted syscall engine.
"""
from pathlib import Path
from contextlib import ExitStack
import argparse,ctypes,fcntl,hashlib,json,os,struct,sys,tempfile,threading,time
from concurrent.futures import ThreadPoolExecutor
from hia_native_loader import NativeModule
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
U=lambda raw,at=0:struct.unpack_from("<Q",raw,at)[0]
Q64=lambda *x:struct.pack("<"+"Q"*len(x),*x)
YIELD=0xffffffe0
HIGH=1<<63
ENTRIES=("create","invoke","read_start","read_ack","destroy","counter_create","counter_allocate","counter_destroy")
class Engine:
 def __init__(self,policy,packer,composition,code):
  self.policy=policy;self.packer=packer
  self.packed=packer.invoke(bytes.fromhex(composition["request_hex"]),output_capacity=composition["expected_output_bytes"],workspace_capacity=4096)
  assert SHA(self.packed)==composition["expected_output_sha256"]and self.packed[:8]==b"HRAAWPK1"
  assert U(self.packed,8)==len(self.packed)and U(self.packed,16)==len(self.packed)-112 and self.packed[88:112]==bytes(24)
  self.flat=self.packed[112:];assert SHA(self.flat)==code["flat_sha256"]and self.flat==bytes.fromhex(code["flat_hex"])
  self.offsets=dict(zip(ENTRIES,struct.unpack_from("<8Q",self.packed,24)));assert self.offsets==code["exports"]
  self.libc=ctypes.CDLL(None,use_errno=True);self.libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long];self.libc.mmap.restype=ctypes.c_void_p
  self.libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t];self.libc.munmap.restype=ctypes.c_int
  self.fd=os.memfd_create("durable-watch-hia-emission",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING);self.address=None;self.contexts=set();self.counters=set();self.calls=0
  at=0
  while at<len(self.flat):
   n=os.write(self.fd,self.flat[at:]);assert n>0;at+=n
  fcntl.fcntl(self.fd,1033,15);assert fcntl.fcntl(self.fd,1034)==15
  self.address=self.libc.mmap(None,len(self.flat),5,2,self.fd,0);assert self.address not in(None,ctypes.c_void_p(-1).value)
  counts=dict(create=1,invoke=6,read_start=6,read_ack=5,destroy=1,counter_create=1,counter_allocate=4,counter_destroy=1)
  for n in ENTRIES:setattr(self,n,ctypes.CFUNCTYPE(ctypes.c_int64,*([ctypes.c_uint64]*counts[n]))(self.address+self.offsets[n]))
  self.policy_entry=ctypes.cast(policy._entry,ctypes.c_void_p).value
 def close(self):
  assert not self.contexts and not self.counters,(self.contexts,self.counters)
  assert os.pread(self.fd,len(self.flat),0)==self.flat and fcntl.fcntl(self.fd,1034)==15
  assert self.libc.munmap(self.address,len(self.flat))==0
  os.close(self.fd)
 def counter(self):
  p=self.counter_create(self.policy_entry);assert p>0;p=int(p);self.counters.add(p);return p
 def release_counter(self,p):
  assert self.counter_destroy(p)==0;self.counters.remove(p)
 def allocate(self,p,count):
  out=ctypes.create_string_buffer(48);ctypes.memset(ctypes.addressof(out)+32,0xa5,16)
  result=self.counter_allocate(p,count,ctypes.addressof(out),32);assert result==32,result
  assert out.raw[32:]==b"\xa5"*16 and out.raw[:8]==b"HRAAWN02";self.calls+=1
  return struct.unpack_from("<3Q",out.raw,8)
class Watch:
 def __init__(self,engine,limit=4,content=0,scope=0):
  self.e=engine;self.context=engine.create(engine.policy_entry);assert self.context>0;engine.contexts.add(self.context)
  self.initial=self.call(0,limit=limit,content=content,scope=scope)
 def close(self):
  if self.context:
   assert self.e.destroy(self.context)==0
   self.e.contexts.remove(self.context);self.context=0
 def __enter__(self):return self
 def __exit__(self,*args):self.close()
 def state(self):return ctypes.string_at(self.context+8192,65536)
 def fields(self):
  w=self.state();rows=[]
  for i in range(U(w,24)):
   x=struct.unpack_from("<8Q",w,18432+i*64);fd,owned=struct.unpack("<qQ",ctypes.string_at(self.context+1024+x[6]*16,16))
   rows.append(dict(dev=x[0],ino=x[1],wd=x[2],id=x[3],generation=x[4],dead=x[5],slot=x[6],fd=fd,ownership=owned))
  return rows
 def call(self,operation,*,directory=-1,limit=0,content=0,scope=0,wd=0,mask=0,reader=None):
  wire=b"HRAAWQ01"+Q64(operation,limit,content,scope,wd&0xffffffff,mask,0)
  buf=ctypes.create_string_buffer(wire);out=ctypes.create_string_buffer(128);ctypes.memset(ctypes.addressof(out)+112,0xa5,16)
  entry=self.e.invoke if reader is None else self.e.read_start
  result=entry(self.context,ctypes.addressof(buf),64,ctypes.addressof(out),112,directory&((1<<64)-1));self.e.calls+=1
  reads=0;trace=[]
  while result==YIELD:
   assert reader is not None;reads+=1
   action=ctypes.string_at(self.context+8192+256,96);assert U(action,16)==2 and U(action,32)==2048 and U(action,40)==16384
   fd=struct.unpack("<q",ctypes.string_at(self.context+48,8))[0];data,n,error=reader(reads,fd)
   assert type(data)is bytes and len(data)<=16384
   if data:ctypes.memmove(self.context+8192+2048,data,len(data))
   trace.append(dict(sequence=U(action,8),result=n,errno=error,payload_sha256=SHA(data),payload_bytes=len(data)))
   result=self.e.read_ack(self.context,ctypes.addressof(out),112,n,error);self.e.calls+=1
  assert result==112,("watch non-length",result,operation,trace)
  assert buf.raw==wire+b"\0"and out.raw[112:]==b"\xa5"*16
  raw=out.raw[:112];assert raw[:8]==b"HRAAWR01"
  values=struct.unpack_from("<13Q",raw,8)
  return dict(zip(("status","errno","operation","id","generation","count","next","dead","reads","events","reason","invalid","finalized"),values))|dict(raw=raw.hex(),reader_calls=reads,read_trace=trace)
def fdopen(path):return os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
def main():
 p=argparse.ArgumentParser();p.add_argument("--source",type=Path,required=True);p.add_argument("--policy",type=Path,required=True);p.add_argument("--packer",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args();root=a.source.resolve(strict=True);q=a.output;q.mkdir(parents=True,exist_ok=False)
 comp=json.loads((root/"native/durable_audit_content_watch_packer_composition.json").read_bytes());code=json.loads((root/"scripts/durable_audit_content_watch_code.json").read_bytes())
 files=[root/n for n in["scripts/qualify_durable_audit_content_watch.py","scripts/durable_audit_content_watch_engine.S","scripts/durable_audit_content_watch_source.py.txt","scripts/author_durable_audit_content_watch.py","scripts/author_durable_audit_content_watch_packer.py","scripts/durable_audit_content_watch_code.json","native/durable_audit_content_watch.hepta","native/durable_audit_content_watch_packer.hepta","native/durable_audit_content_watch_composition.json","native/durable_audit_content_watch_packer_composition.json","scripts/hia_native_loader.py"]]
 for m in [a.policy,a.packer]:
  d=json.loads(m.read_bytes());files.extend([m,m.parent/d["image"],m.parent/d["source"]])
 def capture():
  values={}
  sig=lambda t:[t.st_dev,t.st_ino,t.st_mode,t.st_uid,t.st_gid,t.st_nlink,t.st_size,t.st_mtime_ns,t.st_ctime_ns]
  for x in files:
   a=x.lstat();assert not x.is_symlink()
   with x.open("rb")as f:b=os.fstat(f.fileno());v=f.read();c=os.fstat(f.fileno())
   d=x.lstat();assert sig(a)==sig(b)==sig(c)==sig(d)
   values[str(x)]=dict(bytes=len(v),sha256=SHA(v),physical=sig(a))
  return values
 before=capture();(q/"source-before.json").write_text(json.dumps(before,sort_keys=True,indent=2)+"\n");rows=[];start=time.monotonic()
 def check(name,fn):
  tick=time.monotonic();value=fn();rows.append(dict(name=name,passed=True,elapsed_seconds=time.monotonic()-tick,result=value))
  with(q/"observations.jsonl").open("a")as f:f.write(json.dumps(rows[-1],sort_keys=True)+"\n");f.flush()
 report={"passed":False}
 try:
  with ExitStack()as stack:
   policy=stack.enter_context(NativeModule(a.policy,manifest_sha256=SHA(a.policy.read_bytes())))
   packer=stack.enter_context(NativeModule(a.packer,manifest_sha256=SHA(a.packer.read_bytes())))
   engine=Engine(policy,packer,comp,code);stack.callback(engine.close)
   counter=engine.counter();stack.callback(engine.release_counter,counter)
   def counter_shapes():
    before=ctypes.string_at(counter+128,32);assert engine.allocate(counter,0)[0]==1 and engine.allocate(counter,259)[0]==1;assert ctypes.string_at(counter+128,32)==before
    one=engine.allocate(counter,1);all_=engine.allocate(counter,258);assert one==(0,HIGH|1,2)and all_==(0,HIGH|2,3)
    return dict(empty_and_259_refused=True,one=one,complete=all_)
   check("original-cardinality-and-distinct-counter-domain",counter_shapes)
   def shared_counter():
    barrier=threading.Barrier(32)
    def run(_):barrier.wait();return engine.allocate(counter,1)
    with ThreadPoolExecutor(max_workers=32)as pool:values=list(pool.map(run,range(32)))
    ids=[x[1]for x in values];assert len(set(ids))==32 and sorted(ids)==list(range(HIGH|3,HIGH|35))and all(x[0]==0 for x in values)
    return dict(threads=32,ids=ids)
   check("one-actual-futex-counter-32-threads",shared_counter)
   for limit in [1,128,258]:
    def init(limit=limit):
     with Watch(engine,limit)as w:
      assert w.initial["status"]==0
      fd=struct.unpack("<q",ctypes.string_at(w.context+48,8))[0]
      assert fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_NONBLOCK and fcntl.fcntl(fd,fcntl.F_GETFD)&fcntl.FD_CLOEXEC
      return dict(limit=limit,actual_fd=fd,rows=w.fields())
    check("actual-inotify-init-"+str(limit),init)
   with tempfile.TemporaryDirectory(prefix="watch-effects-",dir=q)as temp:
    d=Path(temp);folders=[d/str(i)for i in range(258)]
    for x in folders:x.mkdir()
    handles=[fdopen(x)for x in folders]
    try:
     def ordinary():
      with Watch(engine,4)as w:
       first=w.call(1,directory=handles[0]);assert first["status"]==0
       pin=w.fields()[0];assert pin["fd"]!=handles[0]and pin["ownership"]==1
       path=folders[0]/"one";path.write_bytes(b"first");added=w.call(1,directory=handles[0]);assert added["generation"]!=first["generation"]
       path.write_bytes(b"second");same=w.call(1,directory=handles[0]);assert same["generation"]==added["generation"]
       path.rename(folders[0]/"two");renamed=w.call(1,directory=handles[0]);assert renamed["generation"]!=same["generation"]
       (folders[0]/"two").unlink();removed=w.call(1,directory=handles[0]);assert removed["generation"]!=renamed["generation"]
       return dict(first=first,added=added,modified=same,renamed=renamed,removed=removed)
     check("ordinary-membership-in-place-contract-real-syscalls",ordinary)
     def content():
      with Watch(engine,4)as w:
       assert w.call(8,content=1)["status"]==0
       first=w.call(1,directory=handles[1]);path=folders[1]/"bytes";path.write_bytes(b"first");created=w.call(1,directory=handles[1])
       path.write_bytes(b"in-place");modified=w.call(1,directory=handles[1]);path.chmod(0o600);permissions=w.call(1,directory=handles[1])
       assert len({first["generation"],created["generation"],modified["generation"],permissions["generation"]})==4
       return dict(first=first,created=created,modified=modified,permissions=permissions)
     check("content-modify-close-write-permission-real-syscalls",content)
     def lru():
      with Watch(engine,2)as w:
       first=w.call(1,directory=handles[0]);w.call(1,directory=handles[1]);w.call(1,directory=handles[2]);assert len(w.fields())==2
       new=w.call(1,directory=handles[0]);assert new["id"]!=first["id"]and len(w.fields())==2
       return dict(old=first,new=new,rows=w.fields())
     check("real-eviction-new-identity",lru)
     def composite():
      status,identity,_=engine.allocate(counter,len(handles));assert status==0
      with Watch(engine,len(handles),1,identity)as w:
       for fd in handles:assert w.call(1,directory=fd)["status"]==0
       initial=w.call(4);assert initial["status"]==0 and initial["count"]==258
       assert [x["fd"]for x in w.fields()]==handles and all(x["ownership"]==2 for x in w.fields())
       for _ in range(260):
        row=w.call(5);assert(row["status"],row["id"],row["generation"])==(0,identity,initial["generation"])
       (d/"unrelated").write_bytes(b"outside");assert w.call(5)["generation"]==initial["generation"]
       (folders[-1]/"last").write_bytes(b"x");last=w.call(5);assert last["generation"]!=initial["generation"]
       (folders[0]/"first").write_bytes(b"x");first=w.call(5);assert first["generation"]!=last["generation"]
       return dict(initial=initial,last=last,first=first,borrowed_same_descriptors=True,stable_checks=260)
     check("complete-258-scope-stable-260-real-drains",composite)
     for mask in [0x4000,0x8000,0x2000]:
      def lost(mask=mask):
       _,identity,_=engine.allocate(counter,1)
       with Watch(engine,1,1,identity)as w:
        w.call(1,directory=handles[0]);assert w.call(4)["status"]==0;wd=w.fields()[0]["wd"]
        w.call(3,wd=wd,mask=mask);dead=w.call(5);assert dead["status"]==1 and dead["invalid"]==1
        (folders[0]/("late-"+str(mask))).write_bytes(b"late");assert w.call(5)["status"]==1 and w.call(5)["status"]==1
        return dead
      check("lost-composite-permanent-"+str(mask),lost)
     def ambiguous():
      _,identity,_=engine.allocate(counter,2)
      with Watch(engine,2,1,identity)as w:
       assert w.call(1,directory=handles[0])["status"]==0 and w.call(1,directory=handles[0])["status"]==0
       result=w.call(4);assert result["status"]==1 and result["count"]==1;return result
     check("duplicate-physical-composite-refused",ambiguous)
     def nondir():
      path=d/"regular";path.write_bytes(b"file");fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC)
      try:
       with Watch(engine,1)as w:
        result=w.call(1,directory=fd);assert result["status"]==2 and result["reason"]==8 and not w.fields();return result
      finally:os.close(fd)
     check("actual-nondirectory-error-order",nondir)
     event=struct.pack("<iIII",1,4,0,0)
     def interrupted():
      with Watch(engine,1)as w:
       r=w.call(2,reader=lambda n,fd:(b"",0,4));assert r["status"]==2 and r["reason"]==4 and r["reads"]==64 and r["reader_calls"]==64 and r["next"]==0;return r
     check("all-64-EINTR-consume-original-attempt-budget",interrupted)
     def continuous():
      with Watch(engine,1)as w:
       r=w.call(2,reader=lambda n,fd:(event,16,0));assert r["status"]==2 and r["reads"]==64 and r["events"]==64 and r["next"]==64 and r["reason"]==4;return r
     check("continuous-64-positive-reads-stop",continuous)
     def dense():
      with Watch(engine,1)as w:
       r=w.call(2,reader=lambda n,fd:(event*1024,16384,0));assert r["status"]==2 and r["reason"]==4 and r["events"]==16384 and r["next"]==16384 and r["reader_calls"]==17;return r
     check("16384-events-tail-not-processed",dense)
     def last():
      with Watch(engine,1)as w:
       r=w.call(2,reader=lambda n,fd:(b"",0,11)if n==64 else(event,16,0));assert r["status"]==0 and r["reads"]==64 and r["events"]==63 and r["next"]==63;return r
     check("last-64th-EAGAIN-confirms-empty",last)
     bad=[("zero",b"",0,0,2),("large",b"",16385,0,3),("short",b"abc",3,0,5),("tail",struct.pack("<iIII",1,4,0,1),16,0,6)]
     for label,data,count,error,reason in bad:
      def malformed(data=data,count=count,error=error,reason=reason):
       with Watch(engine,1)as w:
        r=w.call(2,reader=lambda n,fd:(data,count,error));assert r["status"]==2 and r["reason"]==reason and r["reader_calls"]==1;return r
      check("read-framing-"+label,malformed)
     for interrupted_mode in [False,True]:
      def exhausted(interrupted_mode=interrupted_mode):
       with Watch(engine,2,1)as w:
        old=[w.call(1,directory=fd)["id"]for fd in handles[:2]];event_=struct.pack("<iIII",w.fields()[0]["wd"],4,0,0)
        r=w.call(1,directory=handles[0],reader=lambda n,fd:(b"",0,4)if interrupted_mode else(event_,16,0));assert r["status"]==2 and r["reason"]==4 and all(x["dead"]for x in w.fields())
        new=[w.call(1,directory=fd)["id"]for fd in handles[:2]];assert all(a!=b for a,b in zip(old,new))and all(not x["dead"]for x in w.fields())
        return dict(failure=r,old=old,new=new)
      check("failed-version-invalidates-before-rearm-"+str(interrupted_mode),exhausted)
     def pending_ack():
      with Watch(engine,1)as w:
       wire=b"HRAAWQ01"+Q64(2,0,0,0,0,0,0);buf=ctypes.create_string_buffer(wire);out=ctypes.create_string_buffer(112)
       assert engine.read_start(w.context,ctypes.addressof(buf),64,ctypes.addressof(out),112,(1<<64)-1)==YIELD
       state=w.state();assert engine.invoke(w.context,ctypes.addressof(buf),64,ctypes.addressof(out),112,(1<<64)-1)==-16 and w.state()==state
       assert engine.read_ack(w.context,ctypes.addressof(out),112,0,11)==112
       state=w.state();assert engine.read_ack(w.context,ctypes.addressof(out),112,0,11)==-22 and w.state()==state
       return dict(pending_reentry_refused=True,duplicate_ack_refused=True)
     check("read-ack-one-shot-and-no-replayed-read",pending_ack)
     def mismatched_ack():
      with Watch(engine,1)as w:
       wire=b"HRAAWQ01"+Q64(2,0,0,0,0,0,0);buf=ctypes.create_string_buffer(wire);out=ctypes.create_string_buffer(112)
       assert engine.read_start(w.context,ctypes.addressof(buf),64,ctypes.addressof(out),112,(1<<64)-1)==YIELD
       cell=ctypes.c_ubyte.from_address(w.context+8192+288);cell.value^=1
       assert engine.read_ack(w.context,ctypes.addressof(out),112,0,11)==-71
       return dict(whole_action_mismatch_refused=True)
     check("held-read-action-mutation-refused-before-ack",mismatched_ack)
    finally:
     for fd in handles:os.close(fd)
   report.update(passed=True,controls=rows,native_calls=engine.calls,handoff="Original method bodies remain a separate next gate; these are component controls only",pure_hia_generated_engine=True,original_method_count=0,public_durable_qualified=False)
 finally:
  after=capture();same=before==after;report.update(source_unchanged=same,elapsed_seconds=time.monotonic()-start)
  if not same:report["passed"]=False
  (q/"source-after.json").write_text(json.dumps(after,sort_keys=True,indent=2)+"\n");(q/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
  print(json.dumps({k:v for k,v in report.items()if k!="controls"}),flush=True);assert same
if __name__=="__main__":main()
