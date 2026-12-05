#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare fixed native standard-codec lookup with the actual complete CPython registry."""
from pathlib import Path
import argparse,base64,codecs,ctypes,gzip,hashlib,json,random,struct,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda raw:{"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
def request(text):
 raw=text.encode("utf-8","surrogatepass")
 return PACK(WORD("HPCNRQ01"),1,len(raw),0,0,0,0,0)+raw
def original(text):
 try:
  entry=codecs.lookup(text);name=entry.name.encode()
  return PACK(WORD("HPCNRS01"),0,len(name),int(entry._is_text_encoding),int(entry.incrementalencoder is not None),int(entry.incrementaldecoder is not None),0,0)+name
 except UnicodeEncodeError as e:return PACK(WORD("HPCNRS01"),2,0,0,0,0,e.start,e.end)
 except LookupError:return PACK(WORD("HPCNRS01"),1,0,0,0,0,0,0)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","manifest","output"):p.add_argument("--"+name,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);tick=time.monotonic()
 profile=json.loads((a.runtime/"authoring/host_observation/codec_registry_profile.json").read_bytes());composition=json.loads((a.runtime/"native/host_observation_codec_registry_composition.json").read_bytes());required=composition["required_workspace"]
 # The complete currently observed original module files must still match the capture.
 for row in profile["whole_source_files"]:
  data=Path(row["installed"]).read_bytes();assert PIN(data)=={"bytes":row["bytes"],"sha256":row["sha256"]},row["installed"]
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);native=FN(module._address);calls=0;digest=hashlib.sha256();corpus=gzip.open(out/"whole-native-buffers.bin.gz","xb",compresslevel=1)
 def buf(raw):return ctypes.create_string_buffer(b"\xb7"*32+raw+b"\xd3"*32,len(raw)+64)
 def guard(b):assert b.raw[:32]==b"\xb7"*32 and b.raw[-32:]==b"\xd3"*32
 def invoke(wire,capacity=256,workspace=required,state=None):
  nonlocal calls
  ib=buf(wire);ob=buf(b"\xa9"*capacity);wb=buf(b"\xc5"*workspace if state is None else state);before=[ib.raw[32:-32],ob.raw[32:-32],wb.raw[32:-32]]
  code=int(native(ctypes.addressof(ib)+32,len(wire),ctypes.addressof(ob)+32,capacity,ctypes.addressof(wb)+32,workspace));calls+=1
  guard(ib);guard(ob);guard(wb);assert ib.raw[32:-32]==wire;after=[ib.raw[32:-32],ob.raw[32:-32],wb.raw[32:-32]]
  parts=[PACK(code),*before,*after];row=PACK(len(parts),*[len(x)for x in parts])+b"".join(parts);corpus.write(row);digest.update(row)
  return code,after[1],after[2]
 def compare(text):
  wire=request(text);want=original(text);got,body,state=invoke(wire)
  assert got==len(want) and body==want+b"\xa9"*(256-len(want)),("original lookup differs",repr(text[:128]),len(text),got,want.hex(),body[:128].hex())
  assert invoke(wire)==(got,body,state)
  return want
 cases=[]
 for key in profile["keys"]:
  cases.extend([key,key.upper(),"  --"+key+"-- ",key.replace("_","-"),key.replace("_"," "),key.replace("_","."),key.replace("_",".."),key.replace("_"," \t "),key+"!!!","!!!"+key])
 for value in profile["complete_modules"].values():cases.append(value["name"])
 for c in range(1,128):
  for left,right in[("utf","8"),("a","scii"),("","utf8"),("utf8","")]:cases.append(left+chr(c)+right)
 for c in range(0xd800,0xe000):cases.append("utf"+chr(c)+"8")
 for text in["\ud800\ud801x\udfff","utf\ud800\udfff8","x\ud800y\udfff","utf8\ud800","utf8.\udfff","utf\U0001f6008","UTF\u20038","utf_é8","","unknown","mbcs","oem","codec.nonexistent","..utf8..","utf...8","utf_8.","a.b.c"]:
  cases.append(text)
 rng=random.Random(0x484941434f444543);alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-. :/\t\né中\u2003\udcff"
 for _ in range(4096):cases.append("".join(rng.choice(alphabet)for __ in range(rng.randrange(65))))
 for size in(65535,65536,65537,1048575,1048576,1048577,4194303,4194304,4194305):
  cases.extend([" "*size+"UTF8","utf"+"!"*size+"8","a"*size,"!"*size])
 with gzip.open(out/"complete-original-cases.jsonl.gz","xb",compresslevel=1)as f:
  for text in cases:f.write((json.dumps(text,ensure_ascii=True)+"\n").encode())
 counts={0:0,1:0,2:0}
 for index,text in enumerate(cases):
  try:result=compare(text)
  except BaseException:(out/"failed-case.json").write_text(json.dumps({"index":index,"text":text},ensure_ascii=True)+"\n");raise
  counts[struct.unpack_from("<Q",result,8)[0]]+=1
 controls=0;good=request("UTF8");bad=[good[:i]for i in range(64)]
 for off,val in[(0,0),(8,0),(8,2),(16,2**64-1),(24,1),(32,1),(40,1),(48,1),(56,1)]:
  b=bytearray(good);struct.pack_into("<Q",b,off,val);bad.append(bytes(b))
 bad +=[good+b"x"]
 for wire in bad:
  code,body,state=invoke(wire);assert code==0xffffffff and body==b"\xa9"*256 and state==b"\xc5"*required;controls+=1
 for raw in[b"\xff",b"\xc0\x80",b"\xf4\x90\x80\x80",b"\xe2\x82",b"utf8\0",b"\x80x",b"\xed\xa0"]:
  wire=PACK(WORD("HPCNRQ01"),1,len(raw),0,0,0,0,0)+raw;code,body,state=invoke(wire);assert code==0xffffffff and body==b"\xa9"*256;controls+=1
 for size in[0,1,7,8,63,64,255,256,required-1]:
  code,body,state=invoke(good,workspace=size);assert code==0xfffffffe and body==b"\xa9"*256 and state==b"\xc5"*size;controls+=1
 for text in["utf8","shift_jis","unknown","\ud800"]:
  wire=request(text);want=original(text)
  for cap in sorted(set([0,1,7,8,31,63,len(want)-1])):
   code,body,state=invoke(wire,capacity=cap);assert code==0xfffffffe and body==b"\xa9"*cap;controls+=1
  code,body,state=invoke(wire,capacity=len(want));assert code==len(want) and body==want;controls+=1
 state=b"\x7a"*required
 for text in["utf8","unknown","ascii","\udc80","utf16","ansi.x3.4.1968","utf8"]:
  want=original(text);code,body,state=invoke(request(text),state=state);assert body[:code]==want;controls+=1
 corpus.close();module.close()
 report={"status":"PASS","whole_original_source_files":len(profile["whole_source_files"]),"complete_key_domain":profile["key_count"],"complete_available_modules":profile["module_count"],"original_cases":len(cases),"found":counts[0],"unknown":counts[1],"unicode_refusals":counts[2],"controls":controls,"native_calls":calls,"whole_three_buffer_corpus_sha256":digest.hexdigest(),"all_complete_original_CodecInfo_fields_equal":True,"compiler_and_buffer_limits_unchanged":True,"codec_conversion_and_complete_startup_and_public_host_qualified":False,"elapsed_seconds":time.monotonic()-tick}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report,sort_keys=True),flush=True)
if __name__=="__main__":main()
