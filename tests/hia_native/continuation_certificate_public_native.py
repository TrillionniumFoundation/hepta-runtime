#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual public HIA handler, original SDK envelopes, owned pending and drop."""
import argparse,contextlib,copy,ctypes,fcntl,hashlib,importlib.util,json,mmap,os,pathlib,struct,subprocess,sys,time
sys.dont_write_bytecode=True
GROW=0xffffffd0;CALL=0xfffffff0;DELIVERY=0xffffffcd;PENDING=0xffffffdf
def sha(b):return hashlib.sha256(b).hexdigest()
def q(b,at):return struct.unpack_from("<Q",b,at)[0]
def words(b):return struct.unpack("<"+"Q"*(len(b)//8),b)
def load_module(p,n):
 s=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
class Buffer:
 def __init__(self,n,guard=0x5a):self.guard=guard;self.n=n;self.b=ctypes.create_string_buffer(n+16);ctypes.memset(self.ptr+n,guard,16)
 @property
 def ptr(self):return ctypes.addressof(self.b)
 def check(self):assert ctypes.string_at(self.ptr+self.n,16)==bytes([self.guard])*16
 def grow(self,n):
  assert n>self.n
  b=Buffer(n,self.guard);ctypes.memmove(b.ptr,self.ptr,self.n);return b
 def bytes(self,n=None,at=0):return ctypes.string_at(self.ptr+at,self.n-at if n is None else n)
 def put(self,at,b):assert at+len(b)<=self.n;ctypes.memmove(self.ptr+at,b,len(b))
class Pure:
 def __init__(self,module,value=False):
  self.m=module;self.value=value
  self.o=Buffer(128<<20 if value else 128,0xa5)
  self.w=Buffer(256<<20 if value else 65536)
 def run(self,wire):
  s=Buffer(len(wire),0xd6);s.put(0,wire)
  for _ in range(40):
   code=int(self.m._entry(s.ptr,s.n,self.o.ptr,self.o.n,self.w.ptr,self.w.n));s.check();self.o.check();self.w.check();assert s.bytes()==wire
   if code==GROW:
    h=words(self.o.bytes(32));assert h[0]==int.from_bytes(b"HGRWS002","little") and h[3]==0
    if h[1]==1:assert h[2]<=self.m.metadata["workspace_capacity"];self.w=self.w.grow(h[2])
    else:assert h[1]==2 and h[2]<=self.m.metadata["output_capacity"];self.o=self.o.grow(h[2])
    continue
   assert code<0xffff0000,(hex(code),self.o.bytes(128))
   size=code
   if self.value:
    assert code==32 and self.o.bytes(8)==b"HJSVR002";size=32+q(self.o.bytes(32),16)
   assert size<=self.o.n
   return code,self.o.bytes(size)
  raise AssertionError("unbounded pure growth")
def header(flat):
 extent=176+len(flat)
 b=b"\x7fELF\x02\x01\x01"+bytes(9)+struct.pack("<HHIQQQIHHHHHH",2,62,1,0x4000b0,64,0,0,64,56,2,0,0,0)
 b+=struct.pack("<IIQQQQQQ",1,5,0,0x400000,0x400000,extent,extent,4096)+struct.pack("<IIQQQQQQ",0x6474e551,6,0,0,0,0,0,16)
 assert len(b)==176;return b+flat
def build_fixture(runtime,port,output):
 meta=json.loads((port/"component.json").read_bytes());blob=(port/"certificate-port.elf").read_bytes();assert sha(blob)==meta["executable_sha256"]
 asm='.intel_syntax noprefix\n.section .text\n.global _start\n_start:\n mov edi,64\n mov eax,231\n syscall\n ud2\n.equ RG_WORK_HIGH,15080\n.equ RG_CERT_HUB,15128\n'
 for n,v in meta["exports"].items():asm+=".equ CPX_"+n+", "+str(v["offset"])+"\n"
 asm+='.include "'+str(runtime/"scripts/runtime_mcp_certificate_bridge.S")+'"\n'
 asm+="""
.global test_invoke
test_invoke:
 push r15
 mov r15,rdi
 mov rdi,rsi
 mov rsi,rdx
 mov rdx,rcx
 test rdx,rdx
 jnz test_resume
 call runtime_certificate_public_owned
 pop r15
 ret
test_resume:
 call runtime_certificate_public_resume
 pop r15
 ret
.global test_destroy
test_destroy:
 push r15
 mov r15,rdi
 call runtime_certificate_public_destroy
 pop r15
 ret
view_allocate:
 mov rsi,rdi
 xor edi,edi
 mov edx,3
 mov r10d,0x22
 mov r8,-1
 xor r9d,r9d
 mov eax,9
 syscall
 ret
.p2align 4,0
runtime_certificate_port_image:
"""
 asm+='.incbin "'+str(port/"certificate-port.elf")+'"\n.section .note.GNU-stack,"",@progbits\n'
 (output/"fixture.S").write_text(asm)
 def run(n,argv):
  p=subprocess.run(argv,capture_output=True);(output/(n+".stdout")).write_bytes(p.stdout);(output/(n+".stderr")).write_bytes(p.stderr);assert p.returncode==0,(n,p.stderr.decode());return p.stdout.decode()
 run("assemble",["as","--64",str(output/"fixture.S"),"-o",str(output/"fixture.o")])
 run("link",["ld","--build-id=none","-e","_start","-Ttext=0x4000b0","-o",str(output/"linked.elf"),str(output/"fixture.o")])
 run("flat",["objcopy","-O","binary","--only-section=.text",str(output/"linked.elf"),str(output/"flat.bin")])
 symbols={v[0]:int(v[2],16) for line in run("symbols",["nm","-n","-P",str(output/"linked.elf")]).splitlines() if len(v:=line.split())>=3 and v[1].lower() in ("a","t")}
 raw=header((output/"flat.bin").read_bytes());(output/"fixture.elf").write_bytes(raw)
 offset=symbols["runtime_certificate_port_image"]-0x400000;assert raw[offset:offset+len(blob)]==blob
 return raw,symbols
class Bridge:
 def __init__(self,runtime,port,output):
  self.folder=output;output.mkdir();raw,symbols=build_fixture(runtime,port,output)
  self.libc=ctypes.CDLL(None,use_errno=True);self.libc.mmap.restype=ctypes.c_void_p;self.libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long];self.libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t]
  fd=os.memfd_create("certificate-public-bridge",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
  at=0
  while at<len(raw):at+=os.write(fd,raw[at:])
  fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)
  self.address=self.libc.mmap(None,len(raw),5,mmap.MAP_PRIVATE,fd,0);os.close(fd);assert self.address!=ctypes.c_void_p(-1).value;self.size=len(raw)
  counts={"test_invoke":4,"test_destroy":1,"runtime_certificate_hub_create":1,"runtime_certificate_hub_bind":2,"runtime_certificate_hub_unbind":2,"runtime_certificate_hub_service":1,"runtime_certificate_hub_close":1,"runtime_certificate_hub_destroy":1}
  self.fn={n:ctypes.CFUNCTYPE(ctypes.c_uint64,*([ctypes.c_uint64]*c))(self.address+symbols[n]-0x400000) for n,c in counts.items()}
  self.journal=(output/"journal.bin").open("wb",buffering=0);self.cell=self.fn["runtime_certificate_hub_create"](self.journal.fileno());assert self.cell>0xffffffff
  self.engines=[];self.starts=0;self.polls=0;self.drops=0
 def engine(self):
  e=Buffer(16384);table=Buffer(108*64);e.put(8,struct.pack("<Q",table.ptr));e.put(40,b"HRGENG02");assert self.fn["runtime_certificate_hub_bind"](self.cell,e.ptr)==0
  row={"engine":e,"table":table,"source":None,"done":False};self.engines.append(row);return row
 def invoke(self,e,wire=None,mode=0):
  if mode==0:
   assert e["source"] is None;source=Buffer(len(wire),0xd6);source.put(0,wire);e["source"]=source;e["wire"]=wire;self.starts+=1
  else:
   if mode==2:self.polls+=1
   elif mode==3:self.drops+=1
  s=e["source"];code=self.fn["test_invoke"](e["engine"].ptr,s.ptr,s.n,mode);s.check();e["engine"].check();e["table"].check();assert s.bytes()==e["wire"]
  d=words(e["table"].bytes(64,101*64))
  if code==PENDING:assert d[6]==code and d[7]==0;return None
  if code==0xfffffff7:assert mode==3 and d[6]==code and d[7]==0;return code,b""
  assert code==64 and d[6]==64 and 64<=d[7]<=d[5],(hex(code),d)
  raw=ctypes.string_at(d[4],d[7]);assert raw[:8]==b"HBLCLR01" and q(raw,32)+64==len(raw)
  return code,raw
 def service(self):assert self.fn["runtime_certificate_hub_service"](self.cell) in (0,1)
 def finish(self,e):
  assert not e["done"]
  assert self.fn["test_destroy"](e["engine"].ptr)==0
  assert self.fn["runtime_certificate_hub_unbind"](self.cell,e["engine"].ptr)==0
  d=words(e["table"].bytes(64,101*64))
  if d[1]:assert d[2]==32768 and self.libc.munmap(d[1],d[2])==0
  e["done"]=True
 def close(self):
  assert all(e["done"] for e in self.engines)
  assert self.fn["runtime_certificate_hub_close"](self.cell)==0
  until=time.monotonic()+35
  while True:
   n=self.fn["runtime_certificate_hub_destroy"](self.cell)
   if n==0:break
   assert n==0xfffffff8 and time.monotonic()<until,n;time.sleep(.001)
  self.cell=0;self.journal.close();assert self.libc.munmap(self.address,self.size)==0
class Request:
 def __init__(self,m,pure,bridge,args,version=2,caps=None):
  name=b"weight_continuation_certificate";context=b"" if caps is None else caps
  wire=b"HRLYRQ01"+struct.pack("<5Q",version,len(args),int(caps is not None),len(context),len(name))+args+context+name
  self.s=Buffer(len(wire),0xd6);self.s.put(0,wire);self.wire=wire;self.o=Buffer(64,0xa5);self.w=Buffer(4096);self.m=m;self.pure=pure;self.bridge=bridge;self.engine=bridge.engine()
  self.reply=None;self.pending=None;self.last=0;self.calls=[];self.result=None
 def acknowledge(self,desc,code,raw):
  self.reply=(desc[1],desc[2],self.w.bytes(desc[5],desc[4]),code,raw)
  if len(raw)>desc[7]:
   code=DELIVERY
  else:self.w.put(desc[6],raw)
  self.w.put(320,struct.pack("<6Q",desc[1],code,0,0,len(raw),0))
 def advance(self):
  if self.pending is not None:
   value=self.bridge.invoke(self.engine,mode=2)
   if value is None:return False
   self.acknowledge(self.pending,*value);self.pending=None
  for _ in range(1000):
   code=int(self.m._entry(self.s.ptr,self.s.n,self.o.ptr,self.o.n,self.w.ptr,self.w.n));self.s.check();self.o.check();self.w.check();assert self.s.bytes()==self.wire
   if code==GROW:
    h=words(self.o.bytes(32));assert self.o.bytes(8)==b"HGRWS002" and h[3]==0
    if h[1]==1:assert h[2]<=self.m.metadata["workspace_capacity"];self.w=self.w.grow(h[2])
    else:assert h[1]==2 and h[2]<=self.m.metadata["output_capacity"];self.o=self.o.grow(h[2])
    continue
   if code==CALL:
    d=words(self.w.bytes(112,256));assert d[0]==int.from_bytes(b"HCCGAC01","little") and d[2]<3 and d[3]<=1 and d[8:]==(0,0,0,0,0,0)
    assert d[4]>=4096 and d[4]+d[5]<=self.w.n and d[6]>=4096 and d[6]+d[7]<=self.w.n
    raw=self.w.bytes(d[5],d[4])
    if d[3]:
     assert self.reply is not None and self.reply[:3]==(d[1],d[2],raw)
     self.acknowledge(d,self.reply[3],self.reply[4]);continue
    assert d[1]>self.last;self.last=d[1];self.calls.append({"sequence":d[1],"target":d[2],"input_bytes":len(raw),"input_sha256":sha(raw)})
    if d[2]<2:self.acknowledge(d,*self.pure[d[2]].run(raw));continue
    value=self.bridge.invoke(self.engine,raw)
    if value is None:self.pending=d;return False
    self.acknowledge(d,*value);continue
   assert code==64,("gateway",hex(code),self.o.bytes(64))
   h=words(self.o.bytes(64));assert self.o.bytes(8)==b"HRTCRS01" and h[1] in (0,1) and h[2]<=1 and h[3]==q(self.wire,8)-1 and h[4]==64 and h[6:]==(0,0)
   out=self.o.bytes(64+h[5]);self.result=(h[1],json.loads(out[64:]));self.bridge.finish(self.engine);return True
  raise AssertionError("unbounded gateway turns")
 def wait(self):
  until=time.monotonic()+35
  while not self.advance():
   assert time.monotonic()<until,"actual future wait";self.bridge.service();time.sleep(.001)
  return self.result
 def drop(self):
  assert self.pending is not None
  assert self.bridge.invoke(self.engine,mode=3)==(0xfffffff7,b"")
  self.pending=None;self.bridge.finish(self.engine)
def compare_result(got,want,worker):
 kind,payload=got;assert kind==want["kind"],(got,want)
 expected=copy.deepcopy(want["payload"])
 if kind==0 and expected.get("isError")==False:
  native=json.loads(payload["content"][0]["text"]);original=json.loads(expected["content"][0]["text"])
  elapsed=native.pop("native_operation_wall_seconds");original.pop("native_operation_wall_seconds")
  assert isinstance(elapsed,(float,int)) and 0<=elapsed<=30.5
  original["implementation_source_sha256"]=worker["members"]["core"]["source_sha256"];original["arithmetic_source_sha256"]=worker["members"]["arithmetic"]["source_sha256"]
  assert native==original,(native,original)
  payload=copy.deepcopy(payload);payload["content"][0]["text"]=expected["content"][0]["text"]
 assert payload==expected,({"got_keys":sorted(payload),"expected_keys":sorted(expected),"got_error":payload.get("isError"),"expected_error":expected.get("isError"),"got":str(payload)[:400],"expected":str(expected)[:400]})
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","build","port","worker","oracle","output"):p.add_argument("--"+n,type=pathlib.Path,required=True)
 p.add_argument("--smoke",action="store_true");a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(a.runtime/"scripts"))
 from hia_native_loader import NativeModule
 fixture=load_module(a.runtime/"tests/hia_native/continuation_certificate_params_native.py","cert_fixture")
 typedcases=load_module(a.runtime/"tests/hia_native/continuation_certificate_public_params_native.py","cert_typed_cases")
 base=fixture.fixture();rows=typedcases.cases(fixture)
 if a.smoke:
  bad=copy.deepcopy(base);bad["rows"][0]["target_action"]=None
  wrong=copy.deepcopy(base);wrong["expected_checkpoint_sha256"]="00"*32
  rows=[("base",fixture.compact(base)),("typed",fixture.compact(bad)),("business",fixture.compact(wrong)),("absent","{}")]
 rows=[(name+"/"+version,raw,modern) for name,raw in rows for version,modern in (("legacy",False),("modern",True))]
 wire=b"".join(json.dumps({"mode":"public_handler","text":raw,"modern":modern},ensure_ascii=False,separators=(",",":")).encode()+b"\n" for _,raw,modern in rows)
 observed=subprocess.run([str(a.oracle)],input=wire,capture_output=True,check=True,timeout=180);assert not observed.stderr;wants=[json.loads(x) for x in observed.stdout.splitlines()];assert len(rows)==len(wants)
 (a.output/"original-inputs.jsonl").write_bytes(wire);(a.output/"original-results.jsonl").write_bytes(observed.stdout)
 worker=json.loads((a.worker/"component.json").read_bytes())
 checks=[]
 with contextlib.ExitStack() as stack:
  mods=[]
  for name in ("certificate-public-gateway-v3","certificate-public-params-callable-v1","certificate-public-diagnostic-callable-v1","certificate-public-value-v1"):
   path=a.build/"modules"/name/"manifest.json";mods.append(stack.enter_context(NativeModule(path,manifest_sha256=sha(path.read_bytes()))))
  pure=[Pure(m) for m in mods[1:3]];value=Pure(mods[3],True);bridge=Bridge(a.runtime,a.port,a.output/"bridge")
  for index,((name,raw,modern),want) in enumerate(zip(rows,wants,strict=True)):
   if "value_error" in want or "upstream_object_domain" in want:
    checks.append({"name":name,"domain":"UPSTREAM_VALUE_OBJECT","status":"PRESERVED"});continue
   encoded=raw.encode();_,canonical=value.run(b"HJSMS002"+struct.pack("<2Q",1,len(encoded))+encoded)
   assert q(canonical,8)==0 and canonical[32:].decode()==want["canonical_value"],(name,canonical[:150],want["canonical_value"][:150])
   before=bridge.starts
   request=Request(mods[0],pure,bridge,canonical[32:],version=3 if modern else 2,caps=b'{"sampling":{}}' if index%2 else None)
   result=request.wait();compare_result(result,want,worker)
   if want["kind"]==1:assert bridge.starts==before and [x["target"] for x in request.calls]==[0,1]
   else:assert bridge.starts==before+1 and [x["target"] for x in request.calls]==[0,2]
   checks.append({"name":name,"status":"PASS","calls":request.calls,"result_kind":result[0]})
   print("PASS",index,name,flush=True)
  # Real pending future destruction: actual work and permit outlive caller interest.
  heavy=copy.deepcopy(base);heavy["rows"]=[copy.deepcopy(base["rows"][0]) for _ in range(8192)]
  for i,row in enumerate(heavy["rows"]):row["source_row"]=i
  raw=fixture.compact(heavy).encode();_,canonical=value.run(b"HJSMS002"+struct.pack("<2Q",1,len(raw))+raw)
  request=Request(mods[0],pure,bridge,canonical[32:])
  assert request.advance()==False
  descriptor=words(request.engine["table"].bytes(64,101*64));assert descriptor[6]==PENDING and descriptor[7]==0
  assert bridge.fn["test_destroy"](request.engine["engine"].ptr)==2**64-22
  request.drop();checks.append({"name":"actual-pending-drop-retains-physical-work","status":"PASS"})
  bridge.close()
 report={"schema":"hepta.runtime.continuation-certificate-public-native.v1","status":"PASS","cases":checks,"case_count":len(checks),"port_sha256":json.loads((a.port/"component.json").read_bytes())["executable_sha256"],"raw_arguments_native_value":True,"runtime_rust_required":False,"runtime_python_required":False,"public_stdio_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,indent=2)+"\n");print(json.dumps({"status":"PASS","cases":len(checks)}),flush=True)
if __name__=="__main__":main()
