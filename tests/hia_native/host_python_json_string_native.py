#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Whole original json.dumps string observations and independent complete-buffer replay."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,random,struct,sys,time
PACK=lambda xs:struct.pack("<"+"Q"*len(xs),*xs)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
class Arena:
 def __init__(self,raw):
  self.n=len(raw);self.b=ctypes.create_string_buffer(self.n+32);self.p=ctypes.addressof(self.b)+16
  ctypes.memset(ctypes.addressof(self.b),0x6b,16);ctypes.memmove(self.p,raw,self.n);ctypes.memset(self.p+self.n,0xd7,16)
 def raw(self):
  assert ctypes.string_at(ctypes.addressof(self.b),16)==b"\x6b"*16 and ctypes.string_at(self.p+self.n,16)==b"\xd7"*16
  return ctypes.string_at(self.p,self.n)
def cases():
 fixed=["","null","true","false","123","NaN","Infinity","-Infinity","[]","{}","a\0b","'\"\\\r\n\t\b\f","\ud800","\udfff","\ud800\udc00","𐀀","\udc00\ud800","\ufffe\uffff\U0010ffff"," \r\n kept \u2003 "]
 for s in fixed:yield "fixed-interpretation",s
 for start in range(0,0x110000,4096):yield "whole-Unicode", "".join(map(chr,range(start,min(start+4096,0x110000))))
 for c in range(256):yield "all-single-byte-codepoints",chr(c)
 for n in [0,1,2,3,7,8,15,16,31,32,63,64,127,128,255,256,4095,4096,4097,8191,8192,8193,65535,65536,65537]:
  for s in ["a","\0","\ud800","\U0010ffff","\\","\"","\n"]:yield "whole-size-boundaries",s*n
 rng=random.Random(0x48504a51)
 for i in range(4096):
  size=rng.randrange(258);yield "complete-random-Unicode","".join(chr(rng.randrange(0x110000))for _ in range(size))
 for n in [8*1024*1024-1,8*1024*1024,8*1024*1024+1,16*1024*1024+1]:
  for ch in ["x","\0"]:yield "complete-wide-buffer",ch*n
def invalid_texts():
 values={bytes([x])for x in range(128,256)}
 for x in [0x80,0x7ff,0x800,0xd800,0xdfff,0x10000,0x10ffff]:
  b=chr(x).encode("utf8","surrogatepass")
  for n in range(1,len(b)):values.add(b[:n])
  for n in range(1,len(b)):
   for x in [0,32,127,192,255]:values.add(b[:n]+bytes([x])+b[n+1:])
 for b in [b"\xc0\x80",b"\xc1\xbf",b"\xe0\x80\x80",b"\xf0\x80\x80\x80",b"\xf4\x90\x80\x80",b"\xf5\x80\x80\x80",b"\xff"*4]:
  values.add(b)
 for b in sorted(values):
  try:b.decode("utf8","surrogatepass")
  except UnicodeDecodeError:yield b
  else:raise AssertionError(("invalid fixture is valid",b))
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in("runtime","manifest","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 native=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);source=native.source_path.read_bytes();started=time.monotonic()
 count=growth=malformed=capacity=calls=0;groups={};digest=hashlib.sha256();original_digest=hashlib.sha256()
 archive=gzip.open(a.output/"complete-native-calls.bin.gz","xb",compresslevel=1);originals=gzip.open(a.output/"complete-original-observations.bin.gz","xb",compresslevel=1);records=(a.output/"observations.jsonl").open("x")
 def call(wire,ob,wb):
  nonlocal calls
  s=Arena(wire);o=Arena(ob);w=Arena(wb);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n);oa=o.raw();wa=w.raw();assert s.raw()==wire
  frame=PACK([len(wire),len(ob),len(wb),code])+wire+ob+wb+oa+wa;archive.write(frame);digest.update(frame);calls+=1;return code,oa,wa
 def wire(raw):return PACK([WORD("HPJQRQ01"),1,len(raw),0])+raw
 try:
  for group,text in cases():
   raw=text.encode("utf8","surrogatepass");expected=json.dumps(text,ensure_ascii=True,sort_keys=True).encode("ascii");data=wire(raw)
   original=PACK([len(data),len(expected)])+data+expected;originals.write(original);original_digest.update(original)
   ob=b"\xc7"*(32 if count%37==0 else 32+len(expected)+17);wb=b"\xa5"*(0 if count%17==0 else 32768)
   while True:
    code,oa,wa=call(data,ob,wb)
    if code==0xffffffd0:
     magic,kind,need,zero=struct.unpack_from("<4Q",oa);assert magic==WORD("HGRWS002")and zero==0
     if kind==1:assert len(wb)<need==32768;wb=wa+b"\xa5"*(need-len(wb));ob=oa
     else:assert kind==2 and len(ob)<need==32+len(expected);ob=oa+b"\xc7"*(need-len(ob));wb=wa
     growth+=1;continue
    if code!=32+len(expected)or oa[32:code]!=expected:
     for name,b in[("input",data),("output",oa),("workspace",wa),("expected",expected)]:(a.output/("failed-"+name+".bin")).write_bytes(b)
     raise AssertionError((group,count,code,len(expected)))
    assert struct.unpack_from("<4Q",oa)==(WORD("HPJQRS01"),1,len(expected),0)and oa[code:]==ob[code:]
    break
   records.write(json.dumps({"group":group,"input":PIN(data),"expected":PIN(expected)},sort_keys=True)+"\n");count+=1;groups[group]=groups.get(group,0)+1
  seed=wire(b"quote")
  controls=[seed[:i]for i in range(32)]
  for at,values in[(0,[0,WORD("badmagic")]),(8,[0,2,(1<<64)-1]),(16,[0,4,6,(1<<64)-1]),(24,[1,1<<63,(1<<64)-1])]:
   for v in values:
    raw=bytearray(seed);struct.pack_into("<Q",raw,at,v);controls.append(bytes(raw))
  controls.extend(wire(raw)for raw in invalid_texts())
  for raw in controls:
   ob=b"\xc7"*128;wb=b"\xa5"*32768;code,oa,wa=call(raw,ob,wb);assert code==0xffffffff and oa==ob,(raw.hex(),code);malformed+=1
  for n in range(32):
   code,oa,wa=call(seed,b"\xc7"*n,b"\xa5"*32768);assert code==0xfffffffe and oa==b"\xc7"*n;capacity+=1
  expected=json.dumps("quote").encode()
  for n in [0,1,7,8,31,32,8191,8192,16383,16384,16455,16456,32767]:
   code,oa,wa=call(seed,b"\xc7"*64,b"\xa5"*n);assert code==0xffffffd0 and struct.unpack_from("<4Q",oa)==(WORD("HGRWS002"),1,32768,0)and oa[32:]==b"\xc7"*32;capacity+=1
  for n in [32,32+len(expected)-1,32+len(expected),32+len(expected)+1]:
   code,oa,wa=call(seed,b"\xc7"*n,b"\xa5"*32768)
   if n<32+len(expected):assert code==0xffffffd0 and struct.unpack_from("<4Q",oa)==(WORD("HGRWS002"),2,32+len(expected),0)
   else:assert code==32+len(expected)and oa[32:code]==expected and oa[code:]==b"\xc7"*(n-code)
   capacity+=1
 finally:archive.close();originals.close();records.close()
 replay=0
 with gzip.open(a.output/"complete-native-calls.bin.gz","rb")as f:
  while header:=f.read(32):
   assert len(header)==32;ni,no,nw,wanted=struct.unpack("<4Q",header);frame=f.read(ni+2*no+2*nw);assert len(frame)==ni+2*no+2*nw
   raw=frame[:ni];ob=frame[ni:ni+no];wb=frame[ni+no:ni+no+nw];oa=frame[ni+no+nw:ni+2*no+nw];wa=frame[ni+2*no+nw:]
   s=Arena(raw);o=Arena(ob);w=Arena(wb);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n)
   assert code==wanted and s.raw()==raw and o.raw()==oa and w.raw()==wa,("complete replay",replay);replay+=1
 assert replay==calls and native.source_path.read_bytes()==source;native.close()
 report={"schema":"hepta.runtime.host-python-json-string.actual.v1","passed":True,"cases":count,"groups":groups,"malformed_controls":malformed,"capacity_controls":capacity,"native_calls":calls,"complete_three_buffer_replays":replay,"growth_controls":growth,"source":PIN(source),"manifest_sha256":a.manifest_sha256,"original_full_domain":"all 1114112 Unicode codepoints including lone surrogates; original json.dumps ensure_ascii","complete_uncompressed_calls_sha256":digest.hexdigest(),"complete_original_observations_sha256":original_digest.hexdigest(),"whole_call_archive":PIN((a.output/"complete-native-calls.bin.gz").read_bytes()),"elapsed_seconds":time.monotonic()-started,"whole_public_Host_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
if __name__=="__main__":main()
