#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare native Python JSON observation and float rendering with actual CPython."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,importlib.util,json,os,random,struct,sys,time
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),"little")
READ=lambda b,i:struct.unpack_from("<Q",b,i)[0]
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
class Arena:
 def __init__(self,data):
  self.n=len(data);self.b=ctypes.create_string_buffer(self.n+64);self.p=ctypes.addressof(self.b)+32
  ctypes.memset(self.p-32,0x5a,32);ctypes.memset(self.p+self.n,0xa6,32)
  if data:ctypes.memmove(self.p,data,self.n)
 def raw(self):
  assert ctypes.string_at(self.p-32,32)==b"\x5a"*32 and ctypes.string_at(self.p+self.n,32)==b"\xa6"*32
  return ctypes.string_at(self.p,self.n)
def load(path,name):
 spec=importlib.util.spec_from_file_location(name,path);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod
def float_cases():
 values=set()
 for sign in (0,1<<63):
  for exponent in range(2048):
   for mantissa in (0,1,2,3,(1<<51)-1,1<<51,(1<<51)+1,(1<<52)-3,(1<<52)-2,(1<<52)-1):
    values.add(sign|(exponent<<52)|mantissa)
 rng=random.Random(0x48504a464c4f4154)
 values.update(rng.getrandbits(64)for _ in range(32768))
 for value in (.0001,.00001,1e15,1e16,1e20,0.1,1.2345678901234567,2.2250738585072014e-308):
  bits=struct.unpack("<Q",struct.pack("<d",value))[0]
  for delta in range(-64,65):
   values.add(bits+delta);values.add((1<<63)|(bits+delta))
 for bits in sorted(values):
  value=struct.unpack("<d",struct.pack("<Q",bits))[0]
  expected=json.dumps(value,sort_keys=True).encode()
  yield "all-exponents-mantissas-and-random",PACK([WORD("HPJFRQ01"),bits,0,0]),0,expected,None
def json_cases(runtime):
 corpus=load(runtime/"tests/hia_native/json_native_cases.py","complete_retained_json_corpus")
 spans=load(runtime/"tests/hia_native/span_raw_value_cases.py","complete_retained_span_corpus")
 for group,frame,*unused in corpus.value_cases():yield "retained-"+group,frame[24:],4300
 for group,frame in corpus.numeric_cases():
  if READ(frame,8)!=3:yield "retained-"+group,frame[24:],4300
 for group,frame,*unused in spans.leaf_cases():yield "retained-span-"+group,frame[24:],4300
 extra=[b"NaN",b"Infinity",b"-Infinity",b"+Infinity",b"-NaN",b"[NaN,Infinity,-Infinity]",
  b'{"x":NaN,"x":-0}',b'{"x":0,"x":NaN}',b'{"a":"\\ud800","b":"\\udc00","c":"\\ud800\\udc00"}',
  b'{"\\ud800\\udc00":1,"\xf0\x90\x80\x80":2,"\\ud800":3,"\\ue000":4}',
  b'{"b":1,"a":2,"b":3,"\\u0061":4}',b'{"x":1e999999,"x":2}',b'{"x":0,"x":1e99999}',
  b'{"$serde_json::private::RawValue":"invalid"}',b'{"$serde_json::private::RawValue":1}',
  b'"\xed\xa0\x80"',b'"\xed\xb0\x80"',b'"\xed\xa0\x80\xed\xb0\x80"',b'\xef\xbb\xbf0',
  b'[null,\x00]',b"\xc0\x80",b"\xf4\x90\x80\x80"]
 for raw in extra:yield "Python-specific-domain",raw,4300
 for limit in (640,4300,10000,0):
  lengths={1,19,20,639,640,641,4299,4300,4301,9999,10000,10001}
  if limit==0:lengths.add(100000)
  for length in sorted(lengths):
   digits=(b"1234567890"*((length+9)//10))[:length]
   for sign in (b"",b"-"):
    value=sign+digits
    for raw in (value,b'{"x":'+value+b',"x":0}',b'{"x":0,"x":'+value+b"}",b"["+value+b",null]"):
     yield "complete-intmaxdigits",raw,limit
  for raw in (b"1."+b"1"*10001,b"1"+b"0"*10001+b"e-10001",b"-"+b"9"*10001+b".0"):
   yield "float-not-intmaxdigits",raw,limit
 for depth in (0,1,2,127,128,129,256,512,999,1000,1500,2000,5000,10000):
  for opening,closing in ((b"[",b"]"),(b'{"a":',b"}")):
   yield "deep-original-default",opening*depth+b"0"+closing*depth,4300
   if depth<=1000:yield "discarded-deep-duplicate",b'{"x":'+opening*depth+b"0"+closing*depth+b',"x":0}',4300
 # Whole Unicode coverage is one complete string, not independent samples.
 text="".join(chr(i)for i in range(0x110000))
 yield "all-Unicode-escaped-string",json.dumps(text,ensure_ascii=True).encode(),4300
 yield "all-Unicode-raw-surrogatepass-string",json.dumps(text,ensure_ascii=False).encode("utf-8","surrogatepass"),4300
 yield "all-Unicode-invalid-JSON-fallback",text.encode("utf-8","surrogatepass"),4300
 keys=[chr(i)for i in range(0,0x110000,113)]+["\ud800","\udc00","\U00010000","\ue000"]
 parts=[json.dumps(key,ensure_ascii=(i%2==0)).encode("utf-8","surrogatepass")+b":"+str(i).encode()for i,key in enumerate(reversed(keys))]
 yield "wide-Unicode-sorted-last-wins",b"{"+b",".join(parts+parts[::-1])+b"}",4300
 for size in (8388607,8388608,8388609,16777217):
  yield "whole-wide-string",b'"'+b"x"*size+b'"',4300
  yield "whole-wide-raw-fallback",b"x"*size,4300
 # Preserve the prior wide RawValue corpus as ordinary Python object contents.
 for group,frame,*unused in spans.large_cases():yield "retained-wide-"+group,frame[24:],4300
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","manifest","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);p.add_argument("--mode",choices=("float","json"),required=True);a=p.parse_args()
 out=a.output;out.mkdir(parents=True,exist_ok=False);began=time.monotonic()
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 native=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);source=native.source_path.read_bytes()
 calls=gzip.open(out/"complete-native-calls.bin.gz","xb",compresslevel=1);originals=gzip.open(out/"complete-original-observations.bin.gz","xb",compresslevel=1)
 call_digest=hashlib.sha256();corpus=hashlib.sha256();call_count=0;growth=0;records=[];groups={};statuses={};private_invalid=0
 def call(wire,ob,wb):
  nonlocal call_count
  s=Arena(wire);o=Arena(ob);w=Arena(wb);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n);assert s.raw()==wire
  oa=o.raw();wa=w.raw();frame=PACK([len(wire),len(ob),len(wb),code])+wire+ob+wb+oa+wa;calls.write(frame);call_digest.update(frame);call_count+=1
  return code,oa,wa
 def run(group,wire,status,expected,limit):
  nonlocal growth,private_invalid
  index=len(records);header=32 if a.mode=="float"else 64
  expected_code=0xffffffff if status==-1 else header+len(expected)
  ob=b"\xc7"*(max(32,header)if index%37==0 else header+len(expected)+17);wb=b"\xa5"*(8192 if a.mode=="float"else 65536)
  original=PACK([index,(status&((1<<64)-1)),0 if limit is None else limit,len(wire),len(expected)])+wire+expected;originals.write(original);corpus.update(original)
  attempts=0
  while True:
   code,oa,wa=call(wire,ob,wb);attempts+=1;assert attempts<=8
   if code==0xffffffd0:
    assert READ(oa,0)==WORD("HGRWS002")and READ(oa,24)==0
    kind=READ(oa,8);need=READ(oa,16)
    if kind==1:
     assert len(wb)<need<=1207959552,(group,"workspace",need);wb=wa+b"\xa5"*(need-len(wb));ob=oa
    else:
     assert kind==2 and len(ob)<need<=1073741824,(group,"output",need);ob=oa+b"\xc7"*(need-len(ob));wb=wa
    growth+=1;continue
   if code!=expected_code:
    (out/"failed-input.bin").write_bytes(wire);(out/"failed-output.bin").write_bytes(oa);(out/"failed-work.bin").write_bytes(wa)
    (out/"failed-expected.bin").write_bytes(expected)
    raise AssertionError((group,index,code,expected_code,status,len(wb),oa[:96].hex()))
   if status==-1:
    private_invalid+=1;assert oa==ob
   else:
    if a.mode=="float":
     assert struct.unpack_from("<4Q",oa)==(WORD("HPJFRS01"),1,len(expected),0)
    else:
     assert READ(oa,0)==WORD("HPJSRS01")and READ(oa,8)==1 and READ(oa,16)==status and READ(oa,24)==len(expected)and oa[40:64]==b"\0"*24,(group,index,oa[:64].hex(),status)
    if oa[header:code]!=expected:
     (out/"failed-input.bin").write_bytes(wire);(out/"failed-output.bin").write_bytes(oa);(out/"failed-expected.bin").write_bytes(expected)
     raise AssertionError((group,index,"payload",oa[header:code][:200],expected[:200]))
    assert oa[code:]==ob[code:]
   groups[group]=groups.get(group,0)+1;statuses[str(status)]=statuses.get(str(status),0)+1
   records.append({"group":group,"status":status,"input":PIN(wire),"payload":PIN(expected),"calls":attempts})
   if len(records)%5000==0:print(json.dumps({"mode":a.mode,"complete_cases":len(records),"native_calls":call_count}),flush=True)
   return
 try:
  if a.mode=="float":
   for group,wire,status,expected,limit in float_cases():run(group,wire,status,expected,limit)
  else:
   old_limit=sys.get_int_max_str_digits()
   try:
    for group,raw,limit in json_cases(a.runtime):
     sys.set_int_max_str_digits(limit)
     try:text=raw.decode("utf-8","surrogatepass")
     except UnicodeDecodeError:status=-1;expected=b""
     else:
      try:value=json.loads(text);status=0
      except Exception:value=text;status=1
      try:expected=json.dumps(value,sort_keys=True).encode("ascii")
      except Exception:status=2;expected=b""
     wire=PACK([WORD("HPJSRQ01"),1,limit,2147483647,2147483647,len(raw),0,0])+raw
     run(group,wire,status,expected,limit)
   finally:sys.set_int_max_str_digits(old_limit)
 finally:calls.close();originals.close()
 # Deterministic independent replay compares every byte, not only serialized JSON.
 replay=0
 with gzip.open(out/"complete-native-calls.bin.gz","rb")as f:
  while head:=f.read(32):
   assert len(head)==32;ni,no,nw,wanted=struct.unpack("<4Q",head);raw=f.read(ni+2*no+2*nw);assert len(raw)==ni+2*no+2*nw
   cursor=0;wire=raw[:ni];cursor+=ni;ob=raw[cursor:cursor+no];cursor+=no;wb=raw[cursor:cursor+nw];cursor+=nw;oa=raw[cursor:cursor+no];cursor+=no;wa=raw[cursor:]
   s=Arena(wire);o=Arena(ob);w=Arena(wb);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n)
   assert code==wanted and s.raw()==wire and o.raw()==oa and w.raw()==wa,("replay",replay,code,wanted);replay+=1
 assert replay==call_count and native.source_path.read_bytes()==source
 controls=[]
 if a.mode=="float":
  valid=PACK([WORD("HPJFRQ01"),0,0,0]);bad=[valid[:i]for i in range(32)]+[valid+b"\0",b"X"+valid[1:]]
  for at in (16,24):
   q=bytearray(valid);struct.pack_into("<Q",q,at,1);bad.append(bytes(q))
 else:
  valid=PACK([WORD("HPJSRQ01"),1,4300,10000,10000,4,0,0])+b"null";bad=[valid[:i]for i in range(64)]+[valid+b"x",b"X"+valid[1:]]
  for at,value in ((8,0),(8,2),(16,1),(16,639),(16,2147483648),(24,2147483648),(32,2147483648),(40,3),(48,1),(56,1)):
   q=bytearray(valid);struct.pack_into("<Q",q,at,value);bad.append(bytes(q))
 for wire in bad:
  ob=b"\xc7"*128;wb=b"\xa5"*65536;s=Arena(wire);o=Arena(ob);w=Arena(wb);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n)
  assert code==0xffffffff and s.raw()==wire and o.raw()==ob and w.raw()==wb,("malformed",len(wire),code);controls.append({"kind":"request","bytes":len(wire)})
 for no in (0,1,15,31):
  wb=b"\xa5"*65536;s=Arena(valid);o=Arena(b"\xc7"*no);w=Arena(wb);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n)
  assert code==0xfffffffe and s.raw()==valid and o.raw()==b"\xc7"*no and w.raw()==wb;controls.append({"kind":"short-output","bytes":no})
 for nw in (0,1,8191,8192,65535):
  need=8192 if a.mode=="float"else 65536
  if nw>=need:continue
  s=Arena(valid);o=Arena(b"\xc7"*128);w=Arena(b"\xa5"*nw);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n)
  assert code==0xffffffd0 and struct.unpack_from("<4Q",o.raw())==(WORD("HGRWS002"),1,need,0)and o.raw()[32:]==b"\xc7"*96 and w.raw()==b"\xa5"*nw
  controls.append({"kind":"short-work","bytes":nw})
 report={"schema":"hepta.runtime.host-python-json.actual-"+a.mode+".v1","passed":True,"cases":len(records),"groups":groups,"statuses":statuses,"private_invalid_UTF8_controls":private_invalid,"native_calls":call_count,"growth_controls":growth,"complete_independent_three_buffer_replays":replay,"additional_malformed_and_capacity_controls":controls,"python":sys.version,"whole_original_json_loads_dumps_invoked":True,"all_input_and_guard_bytes_unchanged":True,"all_complete_output_tails_equal":True,"source":PIN(source),"manifest":PIN(a.manifest.read_bytes()),"original_observations":PIN((out/"complete-original-observations.bin.gz").read_bytes()),"complete_calls":PIN((out/"complete-native-calls.bin.gz").read_bytes()),"corpus_sha256":corpus.hexdigest(),"complete_calls_uncompressed_sha256":call_digest.hexdigest(),"records":records,"elapsed_seconds":time.monotonic()-began,"whole_original_C_stack_boundary_qualified":False,"complete_hardware_network_and_public_host_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in ("passed","cases","statuses","native_calls","growth_controls","complete_independent_three_buffer_replays","elapsed_seconds")}),flush=True);native.close()
if __name__=="__main__":main()
