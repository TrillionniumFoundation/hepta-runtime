#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify the explicit private parse/encode container budgets and complete replay."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,importlib.util,json,struct,sys,time
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","manifest","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=False);began=time.monotonic()
 spec=importlib.util.spec_from_file_location("python_json_complete_qualification",a.runtime/"tests/hia_native/host_python_json_native.py");m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 PACK,WORD,READ,Arena=m.PACK,m.WORD,m.READ,m.Arena
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 native=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);source=native.source_path.read_bytes();records=[];calls=0;growth=0
 with gzip.open(out/"complete-calls.bin.gz","xb",compresslevel=1)as f:
  for depth in (0,1,2,3,10,127,128,129,1000,10000):
   limits=sorted({0,1,max(0,depth-1),depth,depth+1,2147483647})
   for shape in ("array","object","mixed","discarded-duplicate"):
    if shape=="array":raw=b"["*depth+b"0"+b"]"*depth
    elif shape=="object":raw=b'{"a":'*depth+b"0"+b"}"*depth
    elif shape=="mixed":
     opening=[b"["if i%2 else b'{"a":'for i in range(depth)];closing=[b"]"if i%2 else b"}"for i in range(depth)];raw=b"".join(opening)+b"0"+b"".join(reversed(closing))
    else:raw=b'{"x":'+b"["*depth+b"0"+b"]"*depth+b',"x":0}'
    original=json.dumps(json.loads(raw.decode()),sort_keys=True).encode()
    parse_depth=depth+(shape=="discarded-duplicate");encode_depth=1 if shape=="discarded-duplicate"else depth
    for parse_limit in limits:
     for encode_limit in limits:
      status=1 if parse_depth>parse_limit else 2 if encode_depth>encode_limit else 0
      expected=json.dumps(raw.decode(),sort_keys=True).encode()if status==1 else b""if status==2 else original
      wire=PACK([WORD("HPJSRQ01"),1,4300,parse_limit,encode_limit,len(raw),0,0])+raw;ob=b"\xc7"*64;wb=b"\xa5"*65536
      while True:
       s=Arena(wire);o=Arena(ob);w=Arena(wb);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n);oa=o.raw();wa=w.raw();assert s.raw()==wire
       f.write(PACK([len(wire),len(ob),len(wb),code])+wire+ob+wb+oa+wa);calls+=1
       if code==0xffffffd0:
        assert READ(oa,0)==WORD("HGRWS002")and READ(oa,24)==0;kind=READ(oa,8);need=READ(oa,16)
        if kind==1:assert len(wb)<need<=1207959552;wb=wa+b"\xa5"*(need-len(wb));ob=oa
        else:assert kind==2 and len(ob)<need<=1073741824;ob=oa+b"\xc7"*(need-len(ob));wb=wa
        growth+=1;continue
       assert code==64+len(expected),(shape,depth,parse_limit,encode_limit,code,status)
       assert READ(oa,0)==WORD("HPJSRS01")and READ(oa,8)==1 and READ(oa,16)==status and READ(oa,24)==len(expected)and oa[40:64]==b"\0"*24
       assert oa[64:code]==expected and oa[code:]==ob[code:]
       records.append({"shape":shape,"depth":depth,"parse_budget":parse_limit,"encode_budget":encode_limit,"status":status,"input":m.PIN(wire),"expected":m.PIN(expected)})
       break
 replay=0
 with gzip.open(out/"complete-calls.bin.gz","rb")as f:
  while head:=f.read(32):
   ni,no,nw,wanted=struct.unpack("<4Q",head);data=f.read(ni+2*no+2*nw);assert len(data)==ni+2*no+2*nw
   wire=data[:ni];ob=data[ni:ni+no];wb=data[ni+no:ni+no+nw];oa=data[ni+no+nw:ni+2*no+nw];wa=data[ni+2*no+nw:]
   s=Arena(wire);o=Arena(ob);w=Arena(wb);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n)
   assert code==wanted and s.raw()==wire and o.raw()==oa and w.raw()==wa,("replay",replay);replay+=1
 assert replay==calls and native.source_path.read_bytes()==source;native.close()
 report={"schema":"hepta.runtime.host-python-json.private-budgets.v1","passed":True,"cases":len(records),"native_calls":calls,"growth_controls":growth,"complete_three_buffer_replays":replay,"source":m.PIN(source),"records":records,"whole_call_archive":m.PIN((out/"complete-calls.bin.gz").read_bytes()),"elapsed_seconds":time.monotonic()-began,"scope":"Explicit independent container budgets. This does not infer the original CPython hardware C-stack admission from sys.getrecursionlimit.","actual_CPython_C_stack_boundary_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in ("passed","cases","native_calls","growth_controls","complete_three_buffer_replays","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
