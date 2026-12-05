#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare complete HIA child FD fallback traces with thirteen unchanged original C functions."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,random,struct,sys,time
PACK=lambda v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda s:int.from_bytes(s.encode(),"little")
BITS=lambda f:struct.unpack("<Q",struct.pack("<d",f))[0]
CALLBACK=ctypes.CFUNCTYPE(ctypes.c_int64,ctypes.c_int,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
def dents(names):
 chunks=[];raw=b""
 for i,name in enumerate(names):
  n=name.encode();size=(20+len(n)+7)//8*8;row=struct.pack("<QqHB",i+1,i+1,size,8)+n+b"\0";row+=b"\0"*(size-len(row))
  if len(raw)+len(row)>280:chunks.append(raw.hex());raw=b""
  raw+=row
 if raw:chunks.append(raw.hex())
 return chunks
class World:
 def __init__(self,c):
  self.c=c;self.trace=[];self.ranges=list(c.get("range_results",[]));self.opens=list(c.get("open_results",[]));self.reads=list(c.get("batches",[]));self.fcntls=list(c.get("fcntl_results",[]));self.limits=list(c.get("limit_observations",[]))
 def step(self,op,a,b,d,payload=b""):
  data=b"";result=0
  if op==1:
   assert d==0
   result=-22 if a>b else(self.ranges.pop(0)if self.ranges else 0)
  elif op==2:
   assert a==524288 and b==d==0 and payload==b"/proc/self/fd"
   result=self.opens.pop(0)if self.opens else self.c.get("directory_fd",3)
  elif op==3:
   assert a==self.c.get("directory_fd",3)and b==280 and d==0
   if self.reads:
    item=self.reads.pop(0)
    if isinstance(item,int):result=item
    else:data=bytes.fromhex(item);result=len(data)
  elif op==4:
   result=-self.c.get("close_errno",0)
  elif op==5:
   assert a==7 and b==d==0
   error,limit=self.limits.pop(0)if self.limits else(self.c.get("limit_errno",0),self.c.get("limit",64))
   result=-error
   if result==0:data=PACK([limit,self.c.get("limit_max",2**64-1)])
  elif op==6:
   assert a==self.c.get("directory_fd",3)and b in(1,2)
   if self.fcntls:result=self.fcntls.pop(0)
   else:result=self.c.get("fd_flags",1)if b==1 else 0
  else:raise AssertionError(("operation",op,a,b,d))
  self.trace.append([op,a,b,d,payload.hex(),result,data.hex()]);return result,data
 def callback(self,op,a,b,d,ptr,size):
  try:
   result,data=self.step(op,a,b,d,ctypes.string_at(ptr,size)if op==2 else b"")
   if data:assert len(data)<=size;ctypes.memmove(ptr,data,len(data))
   return result
  except BaseException as e:
   self.error=repr(e);return -22
def original(lib,c):
 w=World(c);w.error=None;cb=CALLBACK(w.callback)
 lib.original_fd_close(cb,c["keep"],c.get("cloexec_state",1))
 assert w.error is None,w.error
 return w.trace
class Native:
 def __init__(self,module,archive,digest):self.module=module;self.archive=archive;self.digest=digest;self.calls=0;self.growth=0;self.replays=0
 def save(self,parts):
  raw=PACK([len(parts)])+b"".join(PACK([len(p)])+p for p in parts);self.archive.write(raw);self.digest.update(raw)
 def execute(self,c):
  world=World(c);argv=[b"/hia-fd-reference"];env=[b"PATH=/usr/bin:/bin"]
  vec=lambda xs:b"".join(PACK([len(v)])+v for v in xs)
  av,ev=vec(argv),vec(env);selector={1:0,-1:1,0:2}[c.get("cloexec_state",1)]
  wire=PACK([WORD("HOPCRQ01"),1,1,1,len(av),len(ev),0,0,BITS(8.),selector,0,0,0,0,0,0])+av+ev
  sb=ctypes.create_string_buffer(wire+b"\xc7"*16,len(wire)+16);cap=8192;wb=ctypes.create_string_buffer(cap+16);ctypes.memset(ctypes.addressof(wb)+cap,0x5a,16);ob=ctypes.create_string_buffer(144);ctypes.memset(ob,0xa5,144);pipe=0
  def get(at):return struct.unpack_from("<Q",wb.raw,at)[0]
  def putbytes(at,raw):ctypes.memmove(ctypes.addressof(wb)+at,raw,len(raw))
  def put(at,v):putbytes(at,PACK([v]))
  maximum=2*(c.get("limit",64)+c["keep"]+1000)
  if maximum>5000000:maximum=5000000
  for step in range(maximum):
   before=wb.raw;out_before=ob.raw
   code=self.module._entry(sb,len(wire),ob,128,wb,cap);self.calls+=1
   after=wb.raw;out_after=ob.raw
   assert sb.raw==wire+b"\xc7"*16 and after[cap:]==b"\x5a"*16 and out_after[128:]==b"\xa5"*16
   replay_s=ctypes.create_string_buffer(sb.raw,len(sb.raw));replay_w=ctypes.create_string_buffer(before,len(before));replay_o=ctypes.create_string_buffer(out_before,len(out_before))
   repeat=self.module._entry(replay_s,len(wire),replay_o,128,replay_w,cap)
   assert repeat==code and replay_s.raw==sb.raw and replay_w.raw==after and replay_o.raw==out_after
   self.replays+=1;self.save([PACK([self.calls,cap,code]),sb.raw,out_before,before,out_after,after])
   if code==0xffffffef:
    needed=get(208);assert cap<needed<2**24;new=ctypes.create_string_buffer(needed+16);ctypes.memmove(new,wb,cap);ctypes.memset(ctypes.addressof(new)+needed,0x5a,16);cap,wb=needed,new;self.growth+=1;continue
   assert code==0xfffffff0,(c["name"],"return",code,"phase",get(8))
   phase=get(8);op=get(272);a,b,d,e,f=[get(q)for q in(280,288,296,304,312)];result=error=0;data=b"";destination=None
   if op==24:
    assert(a,b,d,e,f)==(568,16,524288,0,0);putbytes(a,PACK([100+2*pipe,101+2*pipe]));pipe+=1
   elif op==25:assert phase==10 and a==105
   elif op==27:assert phase in(206,208,209)
   elif op==35:error=c.get("signal_errno",0)
   elif op==11:
    if phase in(220,227):result,data=world.step(4,c.get("directory_fd",3),0,0)
    else:assert phase in(201,202,203,204)
   elif op==41:
    if a==1:
     assert d==e==f==0
     result=c["keep"]if b==105 else c.get("directory_fd",3)
    elif a==3:result,data=world.step(1,b,d,e);assert f==0
    elif a==4:result,data=world.step(4,b,d,e);assert f==0
    elif a==2:
     assert e==16 and f==0;result,data=world.step(5,b,0,0);destination=d
    elif a in(5,6):
     assert e==f==0;result,data=world.step(6,c.get("directory_fd",3),1 if a==5 else 2,d)
    else:raise AssertionError(("fd primitive",a,b,d,e,f))
   elif op==4:
    assert b==13 and e==f==0;result,data=world.step(2,d,0,0,wb.raw[a:a+b])
    if result>=0:result=500
   elif op==17:
    assert d==280 and e==f==0;result,data=world.step(3,c.get("directory_fd",3),d,0);destination=b
   elif op==29:
    assert phase==29
    return world.trace
   else:raise AssertionError((c["name"],"action",phase,op,a,b,d,e,f))
   if result<0:error=-result;result=0
   if data:assert destination is not None;putbytes(destination,data)
   putbytes(320,PACK([get(16),result,error,0,0,0,0,0]))
  raise AssertionError((c["name"],"complete step budget",maximum))
def cases():
 yield {"name":"original-noraise-EINTR-does-not-retry","keep":9,"range_results":[-38],"open_results":[-4,3],"limit":7}
 for keep in[3,4,5,9,31,255,256,4095,65535,2147483647]:
  if keep!=2147483647:
   yield {"name":"close-range-success-"+str(keep),"keep":keep}
  if keep<65536:
   for err in[1,4,5,9,22,38,95,4095]:
    yield {"name":"directory-fallback-"+str(keep)+"-"+str(err),"keep":keep,"range_results":[-err],"batches":dents([".","..","0","1","2",str(keep),"3","4","5","7","11","31","65535","2147483647","nondigit"])}
   if keep>3:yield {"name":"second-range-failure-"+str(keep),"keep":keep,"range_results":[0,-38],"batches":dents(["3","4",str(keep),"99"])}
 for directory_fd in[0,1,2,3,16,65535]:
  for state in[-1,0,1]:
   yield {"name":"original-low-and-high-directory-fd-"+str(directory_fd)+"-"+str(state),"keep":9,"directory_fd":directory_fd,"cloexec_state":state,"range_results":[-38],"batches":dents(["0","1","2","3","4","9","16","65535"])}
 for state in[-1,0,1]:
  for flags in[0,1,2,3,2147483647]:
   yield {"name":"complete-cloexec-state-"+str(state)+"-"+str(flags),"keep":9,"cloexec_state":state,"fd_flags":flags,"range_results":[-38],"batches":dents(["3","4","9","63"])}
  for results in[[-4],[-5],[-9],[0,-4],[0,-5],[0,0,-4],[0,0,-5],[1]]:
   yield {"name":"fcntl-failure-"+str(state)+"-"+str(results),"keep":9,"cloexec_state":state,"fcntl_results":results,"range_results":[-38],"limit":16}
 for err in[1,4,5,9,22,38,4095]:
  yield {"name":"getdents-failure-"+str(err),"keep":9,"range_results":[-38],"batches":[*dents(["3","4","9","20"]),-err],"close_errno":err}
  yield {"name":"open-failure-"+str(err),"keep":9,"range_results":[-38],"open_results":[-err],"limit":32,"close_errno":err}
  yield {"name":"getrlimit-failure-"+str(err),"keep":9,"range_results":[-38],"open_results":[-2],"limit_errno":err}
 for limit in list(range(0,301))+[511,512,513,4095,4096,4097,65535,65536,2**31,2**31+1,2**32-2,2**32-1,2**32,2**32+1,2**32+255,2**64-1]:
  yield {"name":"original-signed-sysconf-bound-"+str(limit),"keep":9,"range_results":[-38],"open_results":[-2],"limit":limit}
 for observations in [[[0,64],[0,7]],[[4,0],[0,32]],[[0,2**32-1],[1,0]],[[0,2**31],[0,16]],[[0,65536],[0,3]]]:
  yield {"name":"original-Py_MIN-two-observations-"+str(observations),"keep":9,"range_results":[-38],"open_results":[-2],"limit_observations":observations}
 for signal_errno in[1,4,5,22,4095]:
  yield {"name":"original-restore-signals-ignores-errors-"+str(signal_errno),"keep":9,"signal_errno":signal_errno}
 rng=random.Random(740124)
 for i in range(128):
  names=[".",".."]+[str(rng.randrange(3,2**31))for _ in range(200)]
  yield {"name":"whole-directory-stream-"+str(i),"keep":9,"range_results":[-38],"batches":dents(names),"close_errno":rng.choice([0,4,9])}
 yield {"name":"complete-original-usual-1048576-FD-bound","keep":9,"range_results":[-38],"open_results":[-2],"limit":1048576}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","reference","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 module=NativeModule(a.manifest,manifest_sha256=hashlib.sha256(a.manifest.read_bytes()).hexdigest());lib=ctypes.CDLL(str(a.reference));lib.original_fd_close.argtypes=[CALLBACK,ctypes.c_int,ctypes.c_int];lib.original_fd_close.restype=None
 archive=gzip.open(a.output/"complete-native-input-output-workspace.bin.gz","xb",compresslevel=1);records=gzip.open(a.output/"complete-original-and-native-traces.jsonl.gz","xb",compresslevel=1);digest=hashlib.sha256();native=Native(module,archive,digest);started=time.monotonic();count=0;events=0
 try:
  for c in cases():
   old=original(lib,c);new=native.execute(c);row={"case":c,"original":old,"native":new};records.write(json.dumps(row,sort_keys=True,separators=(",",":")).encode()+b"\n")
   if old!=new:
    (a.output/"failure.json").write_text(json.dumps(row,sort_keys=True,indent=2)+"\n");raise AssertionError({"case":c["name"],"old_events":len(old),"native_events":len(new),"first_difference":next((i for i,(x,y)in enumerate(zip(old,new))if x!=y),None)})
   count+=1;events+=len(old)
   if count%50==0:print(json.dumps({"cases":count,"native_calls":native.calls,"original_events":events}),flush=True)
  result={"schema":"hepta.runtime.host-python-capture.original-fd-policy.v1","passed":True,"cases":count,"complete_original_events":events,"native_calls":native.calls,"complete_three_buffer_replays":native.replays,"growth":native.growth,"complete_uncompressed_calls_sha256":digest.hexdigest(),"manifest_sha256":module.manifest_sha256,"image_sha256":module.metadata["image_sha256"],"original_C_reference_sha256":hashlib.sha256(a.reference.read_bytes()).hexdigest(),"complete_thirteen_original_C_functions_and_all_traces":True,"public_Host_qualified":False,"elapsed_seconds":time.monotonic()-started}
  (a.output/"report.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n");print(json.dumps(result),flush=True)
 finally:archive.close();records.close();module.close()
if __name__=="__main__":main()
