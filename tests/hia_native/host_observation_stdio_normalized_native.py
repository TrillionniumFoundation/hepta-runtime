#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete raw stream-option corpus composed with the original codec registry."""
from pathlib import Path
import argparse,codecs,ctypes,gzip,hashlib,importlib.util,json,struct,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","manifest","reference","raw-inputs","output"):p.add_argument("--"+name,type=Path,required=True)
 for name in("manifest-sha256","reference-sha256","raw-inputs-sha256"):p.add_argument("--"+name,required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);tick=time.monotonic()
 assert PIN(a.reference.read_bytes())["sha256"]==a.reference_sha256
 assert PIN(a.raw_inputs.read_bytes())["sha256"]==a.raw_inputs_sha256
 spec=importlib.util.spec_from_file_location("retained_stdio_cases",a.runtime/"tests/hia_native/host_observation_stdio_policy_native.py");previous=importlib.util.module_from_spec(spec);spec.loader.exec_module(previous)
 with gzip.open(a.raw_inputs,"rb")as f:
  cases=[]
  while True:
   head=f.read(8)
   if not head:break
   assert len(head)==8;n=struct.unpack("<Q",head)[0];wire=f.read(n);assert len(wire)==n;cases.append(wire)
 assert len(cases)==4792
 profile=json.loads((a.runtime/"authoring/host_observation/codec_registry_profile.json").read_bytes())
 for name in profile["keys"]:
  cases.append(previous.request([b"PYTHONIOENCODING="+name.encode()+b":unknown-handler"]))
 for name in ["",":","utf8!","base64_codec","rot13","unknown","u\udcfftf8","\ud800\ud801x\udfff"]:
  raw=name.encode("utf-8","surrogatepass")
  for codec in(1,2):cases.append(previous.request([],encoding=raw,errors=b"strict",codec=codec))
 lib=ctypes.PyDLL(str(a.reference));original=lib.stdio_policy_original;original.argtypes=[ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64];original.restype=ctypes.c_uint64
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);native=FN(module._address);calls=0;digest=hashlib.sha256();corpus=gzip.open(out/"whole-native-buffers.bin.gz","xb",compresslevel=1)
 def buf(raw):return ctypes.create_string_buffer(b"\xb7"*32+raw+b"\xd3"*32,len(raw)+64)
 def check(b):assert b.raw[:32]==b"\xb7"*32 and b.raw[-32:]==b"\xd3"*32
 def invoke(wire,capacity=4096,workspace=8960,state=None):
  nonlocal calls
  ib=buf(wire);ob=buf(b"\xa9"*capacity);wb=buf(b"\xc5"*workspace if state is None else state);before=[ib.raw[32:-32],ob.raw[32:-32],wb.raw[32:-32]]
  code=int(native(ctypes.addressof(ib)+32,len(wire),ctypes.addressof(ob)+32,capacity,ctypes.addressof(wb)+32,workspace));calls+=1
  check(ib);check(ob);check(wb);assert ib.raw[32:-32]==wire
  after=[ib.raw[32:-32],ob.raw[32:-32],wb.raw[32:-32]];parts=[PACK(code),*before,*after];row=PACK(len(parts),*[len(v)for v in parts])+b"".join(parts);corpus.write(row);digest.update(row)
  return code,after[1],after[2]
 def expected(wire):
  cap=max(4096,3*len(wire)+256);ib=buf(wire);ob=buf(b"\xa9"*cap);n=int(original(ctypes.addressof(ib)+32,len(wire),ctypes.addressof(ob)+32,cap));check(ib);check(ob);assert n<0xffff0000
  selected=ob.raw[32:32+n];h=struct.unpack_from("<8Q",selected);assert h[0]==WORD("HOBIOS01") and h[1]==0 and n==64+sum(h[2:5])
  text=selected[64:64+h[2]].decode("utf-8","surrogatepass")
  try:canonical=codecs.lookup(text).name.encode()
  except UnicodeEncodeError as e:return PACK(WORD("HOBIOF01"),2,e.start,e.end,0,0,0,0)
  except LookupError:return PACK(WORD("HOBIOF01"),1,0,0,0,0,0,0)
  return PACK(h[0],0,len(canonical),*h[3:])+canonical+selected[64+h[2]:]
 counts={"success":0,"unknown":0,"unicode":0};good=None
 for index,raw in enumerate(cases):
  want=expected(raw);wire=PACK(WORD("HOBINQ01"))+raw[8:];capacity=max(4096,len(want)+32)
  got,body,state=invoke(wire,capacity)
  assert got==len(want) and body==want+b"\xa9"*(capacity-len(want)),(index,PIN(raw),got,want[:256].hex(),body[:256].hex())
  assert invoke(wire,capacity)==(got,body,state)
  key="success"if want[:8]==b"HOBIOS01"else "unknown"if struct.unpack_from("<Q",want,8)[0]==1 else "unicode";counts[key]+=1
  if good is None and key=="success":good=(wire,want)
 controls=0;wire,want=good
 bad=[wire[:n]for n in range(128)]
 for off,value in[(8,0),(8,2),(16,2),(24,0),(24,3),(32,2),(40,2**64-1),(48,2**64-1),(56,2**64-1),(64,2**64-1),(72,2),(80,2**64-1),(88,2),(96,2**64-1),(104,2),(112,1),(120,1)]:
  b=bytearray(wire);struct.pack_into("<Q",b,off,value);bad.append(bytes(b))
 bad.append(wire+b"x")
 for current in bad:
  code,body,state=invoke(current);assert code==0xffffffff and body==b"\xa9"*4096 and state==b"\xc5"*8960;controls+=1
 for size in(0,1,7,8,63,64,255,256,8959):
  code,body,state=invoke(wire,workspace=size);assert code==0xfffffffe and body==b"\xa9"*4096 and state==b"\xc5"*size;controls+=1
 for raw in [previous.request(),previous.request(encoding=b"unknown"),previous.request(encoding=b"\xff",codec=2)]:
  want=expected(raw);current=PACK(WORD("HOBINQ01"))+raw[8:]
  for cap in sorted(set([0,1,7,8,31,63,len(want)-1])):
   code,body,state=invoke(current,capacity=cap);assert code==0xfffffffe and body==b"\xa9"*cap;controls+=1
  code,body,state=invoke(current,capacity=len(want));assert code==len(want) and body==want;controls+=1
 corpus.close();module.close()
 report={"status":"PASS","retained_raw_selection_cases":4792,"additional_cases":len(cases)-4792,"whole_original_C_functions":9,"complete_original_registry_used":True,"counts":counts,"controls":controls,"native_calls":calls,"whole_three_buffer_corpus_sha256":digest.hexdigest(),"raw_input_corpus":PIN(a.raw_inputs.read_bytes()),"configuration_selection_and_normalization_only":True,"fatal_stderr_and_stream_conversion_and_complete_startup_qualified":False,"elapsed_seconds":time.monotonic()-tick}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report,sort_keys=True),flush=True)
if __name__=="__main__":main()
