#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete original cmd/run functions against native capture-to-JSON composition."""
from pathlib import Path
from unittest.mock import patch
import argparse,ast,ctypes,gzip,hashlib,json,os,random,struct,subprocess,sys,time
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),"little")
READ=lambda b,p:struct.unpack_from("<Q",b,p)[0]
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
MAX=(1<<64)-1
class Arena:
 def __init__(self,b):
  self.n=len(b);self.b=ctypes.create_string_buffer(self.n+32);self.p=ctypes.addressof(self.b)+16
  ctypes.memset(ctypes.addressof(self.b),0x5b,16);ctypes.memmove(self.p,b,self.n);ctypes.memset(self.p+self.n,0xda,16)
 def raw(self):
  assert ctypes.string_at(ctypes.addressof(self.b),16)==b"\x5b"*16 and ctypes.string_at(self.p+self.n,16)==b"\xda"*16
  return ctypes.string_at(self.p,self.n)
def original_functions(r,out):
 p=r/"src/mcp/runtime/inspect.rs";raw=p.read_bytes();assert PIN(raw)["sha256"]=="be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2";(out/"complete-original-inspect.rs").write_bytes(raw);text=raw.decode();scope={"subprocess":subprocess,"json":json};proof={}
 for name in ["cmd","run"]:
  at=text.index("def "+name+"(");tail=text[at:];tree=ast.parse(tail[:tail.index('\n"#;')]);node=tree.body[0];assert isinstance(node,ast.FunctionDef)and node.name==name;body=ast.get_source_segment(tail,node);assert text.count(body)==1
  exec(compile(body,str(p),"exec"),scope);(out/("complete-original-"+name+".py")).write_text(body+"\n");proof[name]=PIN(body.encode())
 return scope,proof
def original(c,functions):
 argv=c.get("argv",["ip","-j","link"]);encoding="utf-8"if c.get("codec",1)==1 else "ascii";timeout=8 if c["kind"]==1 else 10
 def run(args,**kwargs):
  assert args==argv and kwargs=={"stdout":subprocess.PIPE,"stderr":subprocess.PIPE,"text":True,"timeout":timeout}
  status=c.get("status",0);stdout=c.get("stdout",b"");stderr=c.get("stderr",b"")
  if status==2:raise subprocess.TimeoutExpired(args,timeout,output=stdout,stderr=stderr)
  if status in(1,3):
   errno=c["errno"]
   if c.get("filename"):raise OSError(errno,os.strerror(errno),args[0])
   raise OSError(errno,os.strerror(errno))
  # The original CPython method supplies decode order, strict errors and newline translation.
  stdout=subprocess.Popen._translate_newlines(None,stdout,encoding,"strict")
  stderr=subprocess.Popen._translate_newlines(None,stderr,encoding,"strict")
  return subprocess.CompletedProcess(args,os.waitstatus_to_exitcode(c.get("wait_status",0)),stdout,stderr)
 prior=sys.get_int_max_str_digits()
 try:
  sys.set_int_max_str_digits(c.get("intmaxdigits",4300))
  with patch("subprocess.run",run):value=functions["cmd"if c["kind"]==1 else"run"](argv)
  return json.dumps(value,sort_keys=True).encode()
 finally:sys.set_int_max_str_digits(prior)
def cases():
 payloads=[b"",b"\r\n  \t",b"null",b"true",b"false",b"123",b"-0",b"1.5",b"1e-324",b"1e309",b"NaN",b"Infinity",b"-Infinity",b"001",b'{"a":1,"a":2,"b":[true,null,-0.0]}',b'{"z":0,"a":{"y":2,"a":1}}',b'"\\ud800"',b'{"\\ud800":2,"a":1}',b"[1,]",b"\0raw\0",b"\xff",b"good\r\n\xff",b"\xe0\xa0",b"\xf0\x90\x80",b"\xed\xa0\x80"]
 for kind in(1,2):
  for codec in(1,2):
   for i,raw in enumerate(payloads):
    for stream in(0,1,2):
     yield {"name":"decode-parse-and-error-order","kind":kind,"codec":codec,"stdout":raw if stream!=1 else b"0","stderr":raw if stream!=0 else b"\r\n warning \t","wait_status":7<<8}
   for value in range(256):
    for stream in(0,1):
     yield {"name":"complete-byte-domain","kind":kind,"codec":codec,"stdout":bytes([value])if stream==0 else b"{}","stderr":bytes([value])if stream==1 else b"","wait_status":value<<8}
  for value in range(256):yield {"name":"complete-exit-status","kind":kind,"wait_status":value<<8,"stdout":b"[]"}
  for signum in range(1,127):
   for core in(0,128):yield {"name":"complete-signaled-status","kind":kind,"wait_status":signum|core,"stdout":b"null"}
  for errno in range(1,4096):
   for filename in(0,1):yield {"name":"complete-Linux-C-errno","kind":kind,"status":1 if filename else 3,"errno":errno,"filename":filename}
  for argv in [["ip"],["ip","-j","link"],["a'b",'a"b',"\\","\n\t","a b",""],["\x7f"+"a"*1024,"x"]]:
   yield {"name":"original-integer-timeout-argv-repr","kind":kind,"status":2,"argv":argv,"stdout":b"partial","stderr":b"partial-error"}
 for first in range(0,0x110000,4096):
  text="".join(map(chr,range(first,min(first+4096,0x110000))));raw=text.encode("utf8","surrogatepass")
  for kind in(1,2):yield {"name":"whole-Unicode-text-and-errors","kind":kind,"stdout":raw,"stderr":b"\r\n"}
 for kind in(1,2):
  for digits in(639,640,641,4299,4300,4301,10000):
   for limit in(0,640,4300):yield {"name":"complete-intmaxdigits","kind":kind,"stdout":b"1"*digits,"intmaxdigits":limit}
 rng=random.Random(0x4850434d)
 for i in range(512):
  raw="".join(chr(rng.randrange(0x110000))for _ in range(rng.randrange(129))).encode("utf8","surrogatepass")
  yield {"name":"whole-random-text","kind":1+i%2,"codec":1+i%3//2,"stdout":raw,"stderr":raw[::-1]if i%4==0 else b"tail\r\n"}
 for n in(8*1024*1024-1,8*1024*1024,8*1024*1024+1):
  for kind in(1,2):yield {"name":"whole-width-boundaries","kind":kind,"stdout":b"a"*n,"stderr":b"b"*(n+3)}
 for kind in(1,2):
  yield {"name":"complete-original-wide-capture","kind":kind,"stdout":b"x"*(33*1024*1024+1),"stderr":b"y"*(33*1024*1024+3)}
  yield {"name":"whole-expanded-escaped-width","kind":kind,"stdout":b"\0"*(16*1024*1024+1),"stderr":b"\n\0\r\n"}
 for kind in(1,2):
  yield {"name":"complete-raw-environment-vector","kind":kind,"stdout":b"null","env":[b"PATH=/first",b"PATH=/last",b"NOEQUAL",b"",b"=empty-name",b"RAW=\xff",b"TRAIL=a=b"],"cache":2}
class Runner:
 def __init__(self,modules,archive):
  self.modules=modules;self.archive=archive;self.digest=hashlib.sha256();self.calls={};self.growth=0;self.capture_calls=0;self.pending_retries=0
 def call(self,role,raw,ob,wb):
  s=Arena(raw);o=Arena(ob);w=Arena(wb);code=self.modules[role]._entry(s.p,s.n,o.p,o.n,w.p,w.n);oa=o.raw();wa=w.raw();assert s.raw()==raw
  for part in [PACK([role,len(raw),len(ob),len(wb),code]),raw,ob,wb,oa,wa]:self.archive.write(part);self.digest.update(part)
  self.calls[role]=self.calls.get(role,0)+1;return code,oa,wa
 def pure(self,role,raw):
  ob=b"\xc7"*16384;wb=b"\xa5"*8192
  for _ in range(64):
   code,oa,wa=self.call(role,raw,ob,wb)
   if code==0xfffffffe:
    assert role==12;ob=oa+b"\xc7"*len(ob);wb=wa+b"\xa5"*len(wb);self.growth+=1;continue
   if code==0xffffffd0:
    magic,kind,need,zero=struct.unpack_from("<4Q",oa);assert magic==WORD("HGRWS002")and zero==0
    if kind==1:assert len(wb)<need<=1207959552;wb=wa+b"\xa5"*(need-len(wb));ob=oa
    else:assert kind==2 and len(ob)<need<=1073741824;ob=oa+b"\xc7"*(need-len(ob));wb=wa
    self.growth+=1;continue
   assert 32<=code<0xffff0000 and code<=len(oa),(role,code,raw[:128].hex());return oa[:code]
  raise AssertionError("pure child progress")
 def request(self,c):
  vec=lambda xs:b"".join(PACK([len(x)])+x for x in xs)
  argv=[x.encode("ascii")for x in c.get("argv",["ip","-j","link"])];env=c.get("env",[b"PATH=/usr/bin:/bin",b"LC_ALL=C"]);av,ev=vec(argv),vec(env)
  raw=PACK([WORD("HPCMRQ01"),1,c["kind"],c.get("codec",1),len(argv),len(env),len(av),len(ev),c.get("intmaxdigits",4300),2147483647,2147483647,c.get("cache",0),0,0,0,0])+av+ev
  return raw
 def capture(self,c,raw):
  request=self.request(c);h=list(struct.unpack_from("<16Q",raw));seconds=8 if c["kind"]==1 else 10
  wanted=[WORD("HOPCRQ01"),1,READ(request,32),READ(request,40),READ(request,48),READ(request,56),0,0,struct.unpack("<Q",struct.pack("<d",seconds))[0],c.get("cache",0),0,0,0,0,0,0]
  assert h==wanted and raw[128:]==request[128:];self.capture_calls+=1
  status=c.get("status",0);errno=c.get("errno",0);filename=c.get("filename",0);stdout=c.get("stdout",b"");stderr=c.get("stderr",b"")
  origin=29 if filename else 46 if status in(1,3)else 0;operation=29 if filename else 14 if status in(1,3)else 0
  return PACK([WORD("HOPCRP01"),1,status,errno,c.get("wait_status",0),128,len(stdout),128+len(stdout),len(stderr),123,456,WORD("HPCERR01"),origin,operation,filename,0])+stdout+stderr
 def run(self,c,wire=None,ack_fault=None):
  wire=self.request(c)if wire is None else wire;ob=b"\xc7"*32;wb=b"\0"*8192;pending=None;capture_before=self.capture_calls
  for step in range(128):
   before_output=ob;code,oa,wa=self.call(0,wire,ob,wb);ob,wb=oa,wa
   if code in(0xffffffef,0xffffffee):
    need=READ(wb,208 if code==0xffffffef else 216)
    if code==0xffffffef:assert len(wb)<need<=1207959552;wb+=b"\0"*(need-len(wb))
    else:assert len(ob)<need<=1073741824;ob+=b"\xc7"*(need-len(ob))
    self.growth+=1;continue
   if code!=0xfffffff0:
    if code==0xffffffff:return code,oa,wa
    assert code>=32 and code<=len(oa)and READ(oa,0)==WORD("HPCMRS01")and READ(oa,8)==1 and READ(oa,16)==code-32 and READ(oa,24)==0 and oa[code:]==before_output[code:]
    assert self.capture_calls-capture_before==1 and pending is None;return code,oa[:code],wa
   seq=READ(wb,16);assert READ(wb,264)==seq and READ(wb,272)==37
   role,at,n,dest,cap=[READ(wb,x)for x in(280,288,296,304,312)];assert at+n<=len(wb)and dest+cap<=len(wb);raw=wb[at:at+n]
   if pending is None:
    response=self.capture(c,raw)if role==2 else self.pure(role,raw);pending=(role,raw,response)
   else:assert pending[:2]==(role,raw);response=pending[2];self.pending_retries+=1
   buf=bytearray(wb)
   if len(response)<=cap:buf[dest:dest+len(response)]=response;pending=None
   ack=[seq,len(response),0,0,0,0,0,0]
   if ack_fault is not None:
    if ack_fault=="sequence":ack[0]+=1
    elif ack_fault=="error":ack[1]=0;ack[2]=5
    elif ack_fault=="reserved":ack[3]=1
    elif ack_fault=="high-extent":ack[1]=0xffff0000
    elif ack_fault=="short-extent":ack[1]=31
    else:raise AssertionError(ack_fault)
   buf[320:384]=PACK(ack);wb=bytes(buf)
  raise AssertionError(("root progress",c["name"]))
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","children","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 modules={0:NativeModule(a.manifest,manifest_sha256=a.manifest_sha256)}
 for role,row in json.loads(a.children.read_bytes()).items():modules[int(role)]=NativeModule(Path(row["manifest"]),manifest_sha256=row["sha256"])
 sources={role:PIN(m.source_path.read_bytes())for role,m in modules.items()};functions,original_source=original_functions(a.runtime,a.output)
 archive=gzip.open(a.output/"complete-three-buffer-calls.bin.gz","xb",compresslevel=1);originals=gzip.open(a.output/"complete-original-and-native-results.bin.gz","xb",compresslevel=1);observations=(a.output/"observations.jsonl").open("x");runner=Runner(modules,archive);count=0;groups={};malformed=acks=0
 try:
  for c in cases():
   expected=original(c,functions);code,got,work=runner.run(c);payload=got[32:code]
   if code>=0xffff0000 or payload!=expected:
    for name,raw in[("input",runner.request(c)),("output",got),("work",work),("expected",expected)]:(a.output/("failed-"+name+".bin")).write_bytes(raw)
    (a.output/"failure.json").write_text(json.dumps({"name":c["name"],"index":count,"kind":c["kind"],"code":code,"expected":PIN(expected),"got":PIN(payload)},sort_keys=True)+"\n");raise AssertionError(("original helper mismatch",count,c["name"],c["kind"],code))
   wire=runner.request(c)
   for part in [PACK([len(wire),len(expected),len(payload)]),wire,expected,payload]:originals.write(part)
   observations.write(json.dumps({"name":c["name"],"kind":c["kind"],"codec":c.get("codec",1),"stdout":PIN(c.get("stdout",b"")),"stderr":PIN(c.get("stderr",b"")),"wire":PIN(wire),"expected":PIN(expected)},sort_keys=True)+"\n")
   count+=1;groups[c["name"]]=groups.get(c["name"],0)+1
   if count%1000==0:print(json.dumps({"cases":count,"native_calls":runner.calls,"growth":runner.growth}),flush=True)
  c={"name":"malformed","kind":2,"stdout":b"null"};seed=runner.request(c);controls=[seed[:i]for i in [0,1,7,8,15,31,63,127,len(seed)-1]]+[seed+b"x"]
  for at,values in [(0,[0]),(8,[0,2]),(16,[0,3]),(24,[0,3]),(32,[0,MAX]),(40,[MAX]),(48,[0,MAX]),(56,[0,MAX]),(64,[1,639,2147483648]),(72,[2147483648]),(80,[2147483648]),(88,[3]),(96,[1]),(104,[1]),(112,[1]),(120,[1]),(128,[MAX])]:
   for value in values:
    raw=bytearray(seed);struct.pack_into("<Q",raw,at,value);controls.append(bytes(raw))
  for replacement in [b"/p",b"\x80p",b"\0p"]:
   raw=bytearray(seed);raw[136:138]=replacement;controls.append(bytes(raw))
  for raw in controls:
   before=runner.capture_calls;code,got,work=runner.run(c,raw);assert code==0xffffffff and runner.capture_calls==before,(raw[:128].hex(),code);malformed+=1
  for fault in ["sequence","error","reserved","high-extent","short-extent"]:
   code,got,work=runner.run(c,ack_fault=fault);assert code==0xffffffff,(fault,code);acks+=1
 finally:archive.close();originals.close();observations.close()
 replay={}
 with gzip.open(a.output/"complete-three-buffer-calls.bin.gz","rb")as f:
  while header:=f.read(40):
   assert len(header)==40;role,ni,no,nw,wanted=struct.unpack("<5Q",header)
   raw=f.read(ni);ob=f.read(no);wb=f.read(nw);oa=f.read(no);wa=f.read(nw);assert len(raw)==ni and len(ob)==len(oa)==no and len(wb)==len(wa)==nw
   s=Arena(raw);o=Arena(ob);w=Arena(wb);code=modules[role]._entry(s.p,s.n,o.p,o.n,w.p,w.n)
   assert code==wanted and s.raw()==raw and o.raw()==oa and w.raw()==wa,("complete replay",role,replay)
   replay[role]=replay.get(role,0)+1
 assert replay==runner.calls
 for role,m in modules.items():assert PIN(m.source_path.read_bytes())==sources[role];m.close()
 report={"schema":"hepta.runtime.host-python-helper-command.original-policy.v1","passed":True,"cases":count,"groups":groups,"native_calls_by_role":runner.calls,"complete_independent_three_buffer_replays_by_role":replay,"growth":runner.growth,"capture_observations":runner.capture_calls,"pending_result_retries_without_effect_replay":runner.pending_retries,"malformed_requests":malformed,"ack_controls":acks,"sources":sources,"whole_original_functions":original_source,"complete_uncompressed_calls_sha256":runner.digest.hexdigest(),"elapsed_seconds":time.monotonic()-started,"capture_mechanical_observations_scripted_only_in_this_gate":True,"original_subprocess_text_decode_and_full_original_cmd_run_functions_used":True,"actual_capture_kernel_and_Popen_constructor_lifetime_qualified":False,"whole_public_Host_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
if __name__=="__main__":main()
