#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare native exception strings with complete actual Python exception classes."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,importlib.util,json,locale,os,random,struct,subprocess,sys,time
PACK=lambda v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda s:int.from_bytes(s.encode(),"little")
ENC=lambda s:s.encode("utf-8","surrogatepass")
def frame(kind,a,b,n1,n2,n3,start,end,payload):
 return PACK([WORD("HPYERQ01"),1,kind,a,b,n1,n2,n3,start,end,0,0,0,0,0,0])+payload
def os_case(number,message,flags,name="",other=""):
 if flags==0:exc=OSError(number,message)
 elif flags==1:exc=OSError(number,message,name)
 else:exc=OSError(number,message,name,None,other)
 fields=[ENC(message),ENC(name)if flags else b"",ENC(other)if flags==3 else b""]
 return frame(1,number,flags,*map(len,fields),0,0,b"".join(fields)),ENC(str(exc))
def timeout_case(argv,value,floating=False):
 fields=[ENC(s)for s in argv];raw=b"".join(PACK([len(v)])+v for v in fields)
 numeric=struct.unpack("<Q",struct.pack("<d",value))[0]if floating else value
 return frame(2,numeric,int(floating),len(raw),len(fields),0,0,0,raw),ENC(str(subprocess.TimeoutExpired(argv,value)))
def unicode_case(exc,encoding=False):
 raw=ENC(exc.object)if encoding else exc.object
 enc=ENC(exc.encoding);reason=ENC(exc.reason)
 return frame(4 if encoding else 3,0,0,len(raw),len(enc),len(reason),exc.start,exc.end,raw+enc+reason),ENC(str(exc))
def cases(runtime):
 for number in range(4096):
  yield "actual-Linux-C-locale-strerror",frame(5,number,1,0,0,0,0,0,b""),ENC(os.strerror(number))
 names=["","ip","a'b",'a"b',"a'b\"c","\\\t\n","路径😀","\ud800\udcff","a\0b"]
 for number in range(4096):
  message=os.strerror(number)
  for flags in (0,1,3):
   yield "all-native-errno-values-and-filenames",*os_case(number,message,flags,names[number%len(names)],names[(number+3)%len(names)])
 for message in ("","x\0y","'\"\n","消息\ud800"):
  for name in names:
   for flags in (0,1,3):yield "arbitrary-original-OS-message",*os_case(2,message,flags,name,names[-2])
 argvsets=[[],[""],["ip","-j","link"],["ip","-j","route","show","table","all"],["ss","-H","-lntup"],["ifconfig","-a"],["netstat","-rn"],["lsof","-nP","-iTCP","-sTCP:LISTEN"],["sysctl","-n","machdep.cpu.brand_string"],["pmset","-g","batt"],names]
 for timeout in range(301):
  for argv in argvsets:yield "integer-original-timeout",*timeout_case(argv,timeout)
 maximum=struct.unpack("<Q",struct.pack("<d",300.0))[0];values={0,1,2,maximum-1,maximum}
 for exponent in range(2048):
  for mantissa in (0,1,2,(1<<51)-1,1<<51,(1<<51)+1,(1<<52)-2,(1<<52)-1):
   value=(exponent<<52)|mantissa
   if value<=maximum:values.add(value)
 rng=random.Random(0x505945585054494d);values.update(rng.randrange(maximum+1)for _ in range(8192))
 for index,bits in enumerate(sorted(values)):
  timeout=struct.unpack("<d",struct.pack("<Q",bits))[0]
  yield "whole-positive-helper-float-timeout",*timeout_case(argvsets[index%len(argvsets)],timeout,True)
 for codec in ("utf-8","ascii"):
  for value in range(65536):
   raw=bytes([value>>8,value&255])
   try:raw.decode(codec)
   except UnicodeDecodeError as exc:yield "all-two-byte-original-"+codec+"-errors",*unicode_case(exc)
  extras=[b"\xe0\x80\x80",b"\xed\xa0\x80",b"\xed\xbf\xbf",b"\xf0\x80\x80\x80",b"\xf4\x90\x80\x80",b"\xf0\x90\x80",b"\xf1\x80\x28\x80",b"\xe1\x80\x28",b"\xf0\x90\x80\x80\xff",b"\xff"*9]
  for prefix in (0,1,7,8,31,32,127,128,255,256,32768):
   for raw in extras:
    try:(b"x"*prefix+raw).decode(codec)
    except UnicodeDecodeError as exc:yield "actual-multibyte-errors-and-positions",*unicode_case(exc)
 data=json.loads((runtime/"authoring/host_inspection/python_repr_unicode.json").read_bytes());points=set(range(256));points.update(range(0xd800,0xe000))
 for a,b in data["nonprintable_ranges"]:
  points.update(cp for cp in (a-1,a,a+1,b-1,b,b+1)if 0<=cp<=0x10ffff)
 for cp in sorted(points):
  for codec in ("utf-8","ascii"):
   for text in ("x"+chr(cp)+"y","xy"+chr(cp)*3+"z"):
    try:text.encode(codec)
    except UnicodeEncodeError as exc:yield "actual-Unicode-encode-range-boundaries",*unicode_case(exc,True)
 # Encoding and reason attributes are rendered as original strings, not repr.
 for encoding in ("","utf-8","ascii","enc'\n\ud800"):
  for reason in ("","invalid start byte","unexpected end of data","why\0\udcff"):
   for start,end in ((0,1),(1,2),(0,2),(1,3)):
    yield "whole-original-decode-attributes",*unicode_case(UnicodeDecodeError(encoding,b"\x80\xff\xc0",start,end,reason))
    yield "whole-original-encode-attributes",*unicode_case(UnicodeEncodeError(encoding,"x\ud800😀",start,end,reason),True)
 complete="".join(chr(cp)for cp in range(0x110000))
 yield "whole-Unicode-OS-filenames",*os_case(2,"message",3,complete,complete.replace('"',""))
 yield "whole-Unicode-timeout-arguments",*timeout_case([complete,complete.replace('"',"")],10)
 for codec in ("utf-8","ascii"):
  try:complete.encode(codec)
  except UnicodeEncodeError as exc:yield "whole-Unicode-encode-errors",*unicode_case(exc,True)
 for n in (8388607,8388608,8388609,16777217):
  yield "whole-wide-OS-message-and-names",*os_case(4095,"m"*n,3,"\0"*n,"x"*n)
  yield "whole-wide-timeout-arguments",*timeout_case(["x"*n,"\0"*n],8)
  for codec in ("utf-8","ascii"):
   try:(b"x"*n+b"\xff").decode(codec)
   except UnicodeDecodeError as exc:yield "whole-wide-decode-error-position",*unicode_case(exc)
   try:("x"*n+"\ud800").encode(codec)
   except UnicodeEncodeError as exc:yield "whole-wide-encode-error-position",*unicode_case(exc,True)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","manifest","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True);a=p.parse_args();out=a.output;out.mkdir(parents=True,exist_ok=False);started=time.monotonic()
 spec=importlib.util.spec_from_file_location("python_exception_qual_arena",a.runtime/"tests/hia_native/host_python_json_native.py");m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 Arena,READ=m.Arena,m.READ;sys.path.insert(0,str(a.runtime/"scripts"));from hia_native_loader import NativeModule
 native=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);source=native.source_path.read_bytes();records=[];calls=0;growth=0;groups={};digest=hashlib.sha256()
 with gzip.open(out/"complete-calls.bin.gz","xb",compresslevel=1)as f,gzip.open(out/"complete-original-observations.bin.gz","xb",compresslevel=1)as originals:
  for group,wire,expected in cases(a.runtime):
   originals.write(PACK([len(wire),len(expected)])+wire+expected)
   ob=b"\xc7"*(32 if len(records)%31==0 else 32+len(expected)+17);wb=b"\xa5"*(32767 if len(records)%37==0 else 32768);attempts=0
   while True:
    s=Arena(wire);o=Arena(ob);w=Arena(wb);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n);oa=o.raw();wa=w.raw();assert s.raw()==wire
    raw=PACK([len(wire),len(ob),len(wb),code])+wire+ob+wb+oa+wa;f.write(raw);digest.update(raw);calls+=1;attempts+=1;assert attempts<=3
    if code==0xffffffd0:
     assert READ(oa,0)==WORD("HGRWS002")and READ(oa,24)==0;kind=READ(oa,8);need=READ(oa,16)
     if kind==1:assert len(wb)<need==32768;wb=wa+b"\xa5"*(need-len(wb));ob=oa
     else:assert kind==2 and len(ob)<need==32+len(expected);ob=oa+b"\xc7"*(need-len(ob));wb=wa
     growth+=1;continue
    if code!=32+len(expected)or oa[32:code]!=expected:
     (out/"failed-input.bin").write_bytes(wire);(out/"failed-output.bin").write_bytes(oa);(out/"failed-work.bin").write_bytes(wa);(out/"failed-expected.bin").write_bytes(expected)
     raise AssertionError((group,len(records),code,32+len(expected),oa[32:code][:150],expected[:150]))
    assert struct.unpack_from("<4Q",oa)==(WORD("HPYERS01"),1,len(expected),0)and oa[code:]==ob[code:]
    groups[group]=groups.get(group,0)+1;records.append({"group":group,"input":m.PIN(wire),"expected":m.PIN(expected),"calls":attempts});break
   if len(records)%10000==0:print(json.dumps({"cases":len(records),"native_calls":calls}),flush=True)
 replay=0
 with gzip.open(out/"complete-calls.bin.gz","rb")as f:
  while head:=f.read(32):
   ni,no,nw,wanted=struct.unpack("<4Q",head);data=f.read(ni+2*no+2*nw);assert len(data)==ni+2*no+2*nw
   wire=data[:ni];ob=data[ni:ni+no];wb=data[ni+no:ni+no+nw];oa=data[ni+no+nw:ni+2*no+nw];wa=data[ni+2*no+nw:]
   s=Arena(wire);o=Arena(ob);w=Arena(wb);code=native._entry(s.p,s.n,o.p,o.n,w.p,w.n)
   assert code==wanted and s.raw()==wire and o.raw()==oa and w.raw()==wa,("replay",replay);replay+=1
 assert replay==calls
 valid=os_case(2,"missing",1,"ip")[0];invalid=[valid[:n]for n in range(128)]+[b"X"+valid[1:],valid+b"x"]
 for at,value in ((8,0),(8,2),(16,0),(16,5),(16,6),(24,4096),(32,2),(32,4),(40,1<<63),(48,1<<63),(56,1),(64,1),(72,1),*((i,1)for i in range(80,128,8))):
  x=bytearray(valid);struct.pack_into("<Q",x,at,value);invalid.append(bytes(x))
 bad=bytearray(valid);bad[-1]=0xff;invalid.append(bytes(bad))
 for value in (301,(1<<64)-1):invalid.append(frame(2,value,0,0,0,0,0,0,b""))
 for value in (struct.unpack("<Q",struct.pack("<d",300.0))[0]+1,1<<63):invalid.append(frame(2,value,1,0,0,0,0,0,b""))
 invalid.append(frame(2,10,0,0,1,0,0,0,b""));invalid.append(frame(2,10,0,8,1,0,0,0,PACK([1])))
 for start,end in ((0,0),(1,1),(1,2),(0,2),(0,1<<63)):
  invalid.append(frame(3,0,0,1,0,0,start,end,b"\xff"))
 for raw,start,end in ((b"\xff",0,1),(b"\xf0\x9f\x98\x80",0,2),(b"\xf0\x9f\x98\x80",1,2),(b"",0,1)):
  invalid.append(frame(4,0,0,len(raw),0,0,start,end,raw))
 for a,b in ((4096,1),(0,0),(1,2)):
  invalid.append(frame(5,a,b,0,0,0,0,0,b""))
 invalid.append(frame(5,2,1,0,0,0,0,0,b"x"))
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
 report={"schema":"hepta.runtime.host-python-exception.actual.v1","passed":True,"cases":len(records),"groups":groups,"native_calls":calls,"growth_controls":growth,"complete_three_buffer_replays":replay,"malformed_controls":len(invalid),"capacity_controls":capacities,"python":sys.version,"original_message_locale":locale.setlocale(locale.LC_MESSAGES),"all_original_exception_classes_invoked":True,"all_original_payloads_input_tails_work_and_guards_compared":True,"source":m.PIN(source),"complete_calls":m.PIN((out/"complete-calls.bin.gz").read_bytes()),"complete_original_observations":m.PIN((out/"complete-original-observations.bin.gz").read_bytes()),"complete_uncompressed_calls_sha256":digest.hexdigest(),"records":records,"elapsed_seconds":time.monotonic()-started,"complete_Linux_C_locale_errno_0_through_4095_lookup_qualified":True,"complete_live_command_failure_origin_and_public_Host_qualified":False}
 (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:report[k]for k in ("passed","cases","native_calls","growth_controls","complete_three_buffer_replays","malformed_controls","capacity_controls","elapsed_seconds")}),flush=True)
if __name__=="__main__":main()
