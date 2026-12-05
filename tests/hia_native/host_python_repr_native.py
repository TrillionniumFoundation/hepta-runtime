#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare complete native repr with actual CPython across the whole Unicode domain."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,importlib.util,json,random,struct,sys,time
def cases(r):
 fixed=["","'","\"","'\"","\\","\r\n\t\b\f\v\a", "".join(chr(c)for c in range(256))]
 for text in fixed:yield "fixed",text
 data=json.loads((r/"authoring/host_inspection/python_repr_unicode.json").read_bytes());points=set(range(256))
 for a,b in data["nonprintable_ranges"]:
  for cp in (a-1,a,a+1,b-1,b,b+1):
   if 0<=cp<=0x10ffff:points.add(cp)
 points.update(range(0xd800,0xe000))
 for cp in sorted(points):
  for suffix in ("","'","\"","'\""):
   yield "all-printability-range-boundaries-and-surrogates",chr(cp)+suffix
 complete="".join(chr(c)for c in range(0x110000))
 yield "whole-Unicode-single-quote",complete
 yield "whole-Unicode-double-quote",complete.replace('"',"")
 yield "whole-Unicode-no-quotes",complete.replace('"',"").replace("'","")
 rng=random.Random(0x5059544852455052)
 for _ in range(8192):
  n=rng.randrange(65);text="".join(chr(rng.randrange(0x110000))for _ in range(n));text+=rng.choice(["","'","\"","'\""])
  yield "deterministic-random-strings",text
 for n in (8388607,8388608,8388609,16777217):
  yield "whole-wide-ASCII", "x"*n
  yield "whole-wide-escaped", "\0"*n
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","manifest","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 spec=importlib.util.spec_from_file_location("python_repr_qualification_arena",a.runtime/"tests/hia_native/host_python_json_native.py");m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 PACK,WORD,READ,Arena=m.PACK,m.WORD,m.READ,m.Arena
 sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 native=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);source=native.source_path.read_bytes()
 records=[];groups={};calls=0;growth=0;digest=hashlib.sha256()
 with gzip.open(out/"complete-calls.bin.gz","xb",compresslevel=1)as f,gzip.open(out/"complete-original-observations.bin.gz","xb",compresslevel=1)as original:
  for group,text in cases(a.runtime):
   expected=repr(text).encode("utf-8");raw=text.encode("utf-8","surrogatepass");wire=PACK([WORD("HPRPRQ01"),1,len(raw),0])+raw
   original.write(PACK([len(wire),len(expected)])+wire+expected)
   ob=b"\xc7"*(32 if len(records)%31==0 else 32+len(expected)+17);wb=b"\xa5"*(32767 if len(records)%37==0 else 32768);attempts=0
   while True:
    s=Arena(wire);o=Arena(ob);w=Arena(wb);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n);oa=o.raw();wa=w.raw();assert s.raw()==wire
    frame=PACK([len(wire),len(ob),len(wb),code])+wire+ob+wb+oa+wa;f.write(frame);digest.update(frame);calls+=1;attempts+=1;assert attempts<=3
    if code==0xffffffd0:
     assert READ(oa,0)==WORD("HGRWS002")and READ(oa,24)==0;kind=READ(oa,8);need=READ(oa,16)
     if kind==1:assert len(wb)<need==32768;wb=wa+b"\xa5"*(need-len(wb));ob=oa
     else:assert kind==2 and len(ob)<need==32+len(expected);ob=oa+b"\xc7"*(need-len(ob));wb=wa
     growth+=1;continue
    if code!=32+len(expected)or oa[32:code]!=expected:
     (out/"failed-input.bin").write_bytes(wire);(out/"failed-output.bin").write_bytes(oa);(out/"failed-work.bin").write_bytes(wa);(out/"failed-expected.bin").write_bytes(expected)
     raise AssertionError((group,len(records),code,32+len(expected)))
    assert struct.unpack_from("<4Q",oa)==(WORD("HPRPRS01"),1,len(expected),0)and oa[code:]==ob[code:]
    groups[group]=groups.get(group,0)+1;records.append({"group":group,"input":m.PIN(wire),"output":m.PIN(expected),"native_calls":attempts})
    break
   if len(records)%5000==0:print(json.dumps({"cases":len(records),"native_calls":calls}),flush=True)
 replay=0
 with gzip.open(out/"complete-calls.bin.gz","rb")as f:
  while head:=f.read(32):
   ni,no,nw,wanted=struct.unpack("<4Q",head);data=f.read(ni+2*no+2*nw);assert len(data)==ni+2*no+2*nw
   wire=data[:ni];ob=data[ni:ni+no];wb=data[ni+no:ni+no+nw];oa=data[ni+no+nw:ni+2*no+nw];wa=data[ni+2*no+nw:]
   s=Arena(wire);o=Arena(ob);w=Arena(wb);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n)
   assert code==wanted and s.raw()==wire and o.raw()==oa and w.raw()==wa,("replay",replay);replay+=1
 assert replay==calls
 valid=PACK([WORD("HPRPRQ01"),1,1,0])+b"x";invalid=[valid[:n]for n in range(32)]+[b"X"+valid[1:],valid+b"X"]
 for at,value in ((8,0),(8,2),(16,0),(16,2),(24,1)):
  v=bytearray(valid);struct.pack_into("<Q",v,at,value);invalid.append(bytes(v))
 bad_utf8=[bytes([c])for c in range(128,256)]+[b"\xc0\x80",b"\xc1\xbf",b"\xe0\x80\x80",b"\xf0\x80\x80\x80",b"\xf4\x90\x80\x80",b"\xf5\x80\x80\x80",b"\xe2\x28\xa1",b"\xe2\x82",b"\xf0\x90\x80"]
 for raw in bad_utf8:invalid.append(PACK([WORD("HPRPRQ01"),1,len(raw),0])+raw)
 for index,wire in enumerate(invalid):
  s=Arena(wire);o=Arena(b"\xc7"*128);w=Arena(b"\xa5"*32768);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n)
  assert code==0xffffffff and s.raw()==wire and o.raw()==b"\xc7"*128,("invalid",index,code);w.raw()
 capacities=0
 for no in (0,1,15,31):
  s=Arena(valid);o=Arena(b"\xc7"*no);w=Arena(b"\xa5"*32768);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n)
  assert code==0xfffffffe and s.raw()==valid and o.raw()==b"\xc7"*no and w.raw()==b"\xa5"*32768;capacities+=1
 for nw in (0,1,8192,16384,32767):
  s=Arena(valid);o=Arena(b"\xc7"*128);w=Arena(b"\xa5"*nw);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n)
  assert code==0xffffffd0 and s.raw()==valid and struct.unpack_from("<4Q",o.raw())==(WORD("HGRWS002"),1,32768,0)and o.raw()[32:]==b"\xc7"*96 and w.raw()==b"\xa5"*nw;capacities+=1
 assert native.source_path.read_bytes()==source;native.close()
 report={"schema":"hepta.runtime.host-python-repr.actual.v1","passed":True,"cases":len(records),"groups":groups,"native_calls":calls,"growth_controls":growth,"complete_three_buffer_replays":replay,"malformed_controls":len(invalid),"capacity_controls":capacities,"original_python":sys.version,"all_Unicode_codepoints_and_original_quote_choices_compared":True,"all_input_and_output_tail_and_guard_bytes_compared":True,"source":m.PIN(source),"complete_calls":m.PIN((out/"complete-calls.bin.gz").read_bytes()),"complete_original_observations":m.PIN((out/"complete-original-observations.bin.gz").read_bytes()),"complete_uncompressed_calls_sha256":digest.hexdigest(),"elapsed_seconds":time.monotonic()-started,"records":records,"whole_command_exception_and_public_Host_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in ("passed","cases","native_calls","growth_controls","complete_three_buffer_replays","malformed_controls","capacity_controls","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
