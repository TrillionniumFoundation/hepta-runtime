#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check loader private admission and acknowledgements using complete native buffers."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,struct,sys,time
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda s:int.from_bytes(s.encode(),"little")
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
FN=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64,ctypes.c_void_p,ctypes.c_uint64)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in("runtime","manifest","whole-corpus","whole-report","output"):p.add_argument("--"+name,type=Path,required=True)
 for name in("manifest-sha256","whole-corpus-sha256","whole-report-sha256"):p.add_argument("--"+name,required=True)
 a=p.parse_args();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 assert PIN(a.whole_report.read_bytes())["sha256"]==a.whole_report_sha256
 old=gzip.decompress(a.whole_corpus.read_bytes());assert PIN(old)["sha256"]==a.whole_corpus_sha256
 m=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);fn=FN(m._address);archive=gzip.open(out/"whole-buffers.bin.gz","xb",compresslevel=1);digest=hashlib.sha256();records=[];started=time.monotonic()
 def invoke(label,inp,output,work,expected,unchanged=False):
  before=list(map(bytes,(inp,output,work)));copies=[]
  for _ in range(2):
   b=[ctypes.create_string_buffer(b"\xb7"*32+raw+b"\xd3"*32,len(raw)+64)for raw in before]
   code=int(fn(*sum(([ctypes.addressof(x)+32,len(raw)]for x,raw in zip(b,before)),[])));after=[x.raw[32:-32]for x in b]
   assert all(x.raw[:32]==b"\xb7"*32 and x.raw[-32:]==b"\xd3"*32 for x in b)
   assert code==expected,(label,code,expected)
   assert after[0]==before[0]and after[1]==before[1],label
   if unchanged:assert after[2]==before[2],label
   copies.append((code,after))
  assert copies[0]==copies[1],label
  code,after=copies[0];record=PACK(code,*map(len,before),*map(len,after))+b"".join(before+after);archive.write(record);digest.update(record)
  records.append(dict(label=label,code=code,input_bytes=len(inp),output_bytes=len(output),workspace_bytes=len(work)))
 def wire(path=b"/original/LC_CTYPE"):return PACK(WORD("HLODRQ01"),1,len(path),17,0,0,0,0)+path
 valid=wire()
 for length in range(64):invoke("short-input-"+str(length),valid[:length],b"\xa5"*256,bytes(4096),0xffffffff,True)
 for offset,value in((0,0),(0,0xffffffffffffffff),(8,0),(8,2),(16,0),(16,len(valid)),(16,0xffffffffffffffff),(24,4096),(24,0xffffffffffffffff),(32,2),(40,1),(48,1),(56,1)):
  data=bytearray(valid);struct.pack_into("<Q",data,offset,value);invoke("header-%d-%d"%(offset,value),data,b"\xa5"*256,bytes(4096),0xffffffff,True)
 for path in(b"\0",b"prefix\0tail",b"\xff\0"):
  invoke("nul-path-"+path.hex(),wire(path),b"\xa5"*256,bytes(4096),0xffffffff,True)
 for length in(0,1,7,8,207,208,215,216,223):
  invoke("short-work-"+str(length),valid,b"\xa5"*256,bytes(length),0xffffffff,True)
 for length in(224,225,256,1024,4095):
  invoke("initial-work-grow-"+str(length),valid,b"\xa5"*256,bytes(length),0xffffffef)
 phases={};at=0
 while at<len(old):
  assert at+64<=len(old);role,code,*sizes=struct.unpack_from("<8Q",old,at);at+=64;parts=[]
  for size in sizes:assert at+size<=len(old);parts.append(old[at:at+size]);at+=size
  if role==0 and len(parts[2])>=4096:
   phase=struct.unpack_from("<Q",parts[2],8)[0]
   if phase in(1,2,3,4,5,8,10,12,13,15,16)and phase not in phases:phases[phase]=parts[:3]
 assert at==len(old)and set(phases)=={1,2,3,4,5,8,10,12,13,15,16},sorted(phases)
 for phase,(inp,output,work)in sorted(phases.items()):
  for offset in(256,264,272,320,344,352,360,368,376):
   bad=bytearray(work);value=struct.unpack_from("<Q",bad,offset)[0];struct.pack_into("<Q",bad,offset,value^1)
   invoke("phase-%d-field-%d"%(phase,offset),inp,output,bad,0xffffffff,True)
  bad=bytearray(work);struct.pack_into("<Q",bad,336,4096);struct.pack_into("<Q",bad,328,0)
  invoke("phase-%d-large-errno"%phase,inp,output,bad,0xffffffff,True)
  bad=bytearray(work);struct.pack_into("<Q",bad,336,4);struct.pack_into("<Q",bad,328,1)
  invoke("phase-%d-error-and-value"%phase,inp,output,bad,0xffffffff,True)
  bad=bytearray(work);struct.pack_into("<Q",bad,0,0x1234)
  invoke("phase-%d-wrong-owner"%phase,inp,output,bad,0xffffffff,True)
  invoke("phase-%d-input-length"%phase,inp+b"x",output,work,0xffffffff,True)
 archive.close();report=dict(status="PASS",cases=len(records),complete_native_three_buffer_replays=len(records),complete_original_fixture_input=PIN(old),complete_original_report=PIN(a.whole_report.read_bytes()),ack_phases=sorted(phases),records=records,whole_buffers_sha256=digest.hexdigest(),manifest_sha256=a.manifest_sha256,elapsed_seconds=time.monotonic()-started,actual_syscalls=False,scope="private protocol and guard contract; original whole-C effect corpus preserved")
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in("status","cases","complete_native_three_buffer_replays","ack_phases","elapsed_seconds")}),flush=True);m.close()
if __name__=="__main__":main()
