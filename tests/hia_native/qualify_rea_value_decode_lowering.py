# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare complete private decoder writes and traps against the frozen HIA."""
from pathlib import Path
import argparse,ctypes,gzip,hashlib,json,mmap,os,random,resource,signal,struct,sys,time,traceback
SHA=lambda b:hashlib.sha256(b).hexdigest()
BASE="418e4b2afd87e247ba081aaa2cead1856a62ad78a89c635d96d6e00297b8b2b1"
FINAL="e53c8e0bc12f4d4e788f4b71f3cb3896abc8db7438e8d1facab06643d3fcbc0d"
STAGE="86cb53ab6ebdca931c21155617671e37ee0d0d1977413ee65be60f6a1fd99bbf"
STATE=int.from_bytes(b"HRAVDW01","little")
def closed(path):
 return NativeModule(path,manifest_sha256=SHA(path.read_bytes()))
def word_cases():
 cases=[]
 for kind in ("load","put"):
  for length in (0,1,7,8,9,15,16,31,32):
   for index in sorted({0,1,7,8,max(0,length-1),length,(1<<64)-1}):
    cases.append((f"{kind}-length-{length}-index-{index}",kind,length,index,0x123456789abcdef0,64,2048,4096))
  for index in (0,1,7,8,15,16):
   for value in (0,(1<<64)-1,0x8877665544332211):
    cases.append((f"{kind}-ordinary-{index}-{value}",kind,32,index,value,64,2048,4096))
  for source,args,result in ((2048,2048,4096),(2056,2048,4096),(4096,2048,4096),(4089,2048,4096),(64,2048,2048),(64,2048,2064),(64,2048,2080),(2032,2048,2064)):
   cases.append((f"{kind}-alias-{source}-{args}-{result}",kind,64,0,0x0123456789abcdef,source,args,result))
 return cases
def drive_cases(rng):
 cases=[]
 def add(label,raw,mode=1,key=0,changes=None,capacity=262144,olen=256,alias=None):
  assert len(raw)<=65536
  cases.append(dict(label=label,raw=raw,mode=mode,key=key,changes=changes or {},capacity=capacity,olen=olen,alias=alias))
 payloads=[b"",b"a",b"abcXYZ09 /~",bytes(range(32,128)).replace(b'"',b"").replace(b"\\",b""),b"abc\"",b"abc\" \t\r\n",
 b"abc\n",b"abc\x00",b"abc\x7f",b"abc\x80",b"abc\xc2\xa2",b"\xf0\x9f\x98\x80",b"\xe0\xa0\x80",
 b"\xc2\"",b"\xed\xa0\x80",b"\xf4\x90\x80\x80",b"\\\"",b"\\\\",b"\\/",b"\\b\\f\\n\\r\\t",
 b"\\q",b"\\",b"\\u",b"\\u0",b"\\u00",b"\\u000",b"\\u0000",b"\\u0061abc",b"\\u00ff",
 b"\\u07ff",b"\\u0800",b"\\ud7ff",b"\\ue000",b"\\uffff",b"\\uABcd",b"\\uabcd",b"\\uFFFF",
 b"\\ud800",b"\\udfff",b"\\ud800\\udc00",b"\\udbff\\udfff",b"\\ud800x",b"\\ud800\\u0000",
 b"\\u000G",b"\\uG000",b"\\u00/0",b"\\u00:0",b"\\u00\x600",b"\\u00g0",
 b"\\u0000\\nA\\u07ff\\u0800Z",b"\\u0000\xc2\xa2\\t",b"$serde_json::private::RawValue\"",b"null",
 b"\\u0000"+b"x"*1024,b"a"*1024+b"\\u0000",b"\\u0000"*10922+b"\\u00"]
 for n,payload in enumerate(payloads):
  add(f"ordinary-{n}",payload)
  if n<53:add(f"key-{n}",payload,key=1)
 for mode,payload in ((2,b'u0000abc"'),(2,b'nabc"'),(2,b'q'),(3,b'0000abc"'),(3,b'07ffabc"'),(3,b'd800\\udc00"'),(4,b'\\udc00"'),(5,b'udc00"'),(6,b'dc00"'),(7,b'ull'),(8,b'12345,'),(0,b'{"x":"\\u0000\\nabc","a":[true,false,null]}'),(0,b'["\\u0000",1]'),(0,b'{"$serde_json::private::RawValue":"[true,\\\"x\\\"]"}')):
  add(f"resume-mode-{mode}-{len(payload)}",payload,mode=mode,changes={120:0,128:0,136:0,144:55296,168:110,176:1,184:4,192:3,368:77920,376:0})
 for scalar in (0,1,7,8,9,10,11,12,13,14,31,32,34,47,48,57,65,90,92,97,122,127,128,255,256,1023,1024,2047,2048,4095,4096,55295,55296,56319,56320,57343,57344,65535):
  esc=("\\u%04x"%scalar).encode()
  for split in range(1,7):add(f"escape-scalar-{scalar}-prefix-{split}",esc[:split])
 for i in range(24):
  raw=bytearray()
  for j in range(80):
   if rng.randrange(4)==0:raw.extend(("\\u%04x"%rng.randrange(65536)).encode())
   else:raw.append(rng.randrange(256))
  add(f"random-lexical-{i}",bytes(raw))
 for n in (1,7,8,31,32,127,128,1023,1024,4095,4096,8191,8192,65531,65532,65533,65534,65535,65536):
  for token in (b"A",b"\\u0000",b"\\uABCD",b"\\n"):
   add(f"dense-{token.hex()}-{n}",(token*((n+len(token)-1)//len(token)))[:n])
 for remaining in (0,1,2,3,4,5,6,7,8):
  for raw in (b"A",b"\\u0000",b"\\u07ff",b"\\u0800",b"\\u0800a"):
   add(f"short-arena-{remaining}-{raw.hex()}",raw,capacity=77920+remaining)
 for cap in (0,1,39,40,71,72,87,88,111,112,119,127,135,271,311,319,415,511,512,8191,8192,73727,77823,77824):
  add(f"short-workspace-{cap}",b"A",capacity=cap)
 for olen in (0,1,7,8,15,16,31,63,64,119,120,127,128):
  add(f"short-output-{olen}",b"ABC\\u0000",olen=olen)
 for offset,value in ((24,1),(24,9),(32,0),(32,65537),(40,1),(40,3),(40,4),(72,0),(72,2),(80,1),(80,2),(88,1),(88,3),(112,1),(112,2),(120,123),(128,8),(136,1),(152,29),(160,0),(264,1),(312,0),(312,77823),(312,262144),(312,262145)):
  add(f"noncanonical-{offset}-{value}",b"\""if offset==32 and value==65537 else b"abc\\u0000",changes={offset:value})
 for alias in ("ow","ow-unaligned","args-work","result-work","args-output","result-output","cells"):
  add("drive-alias-"+alias,b"AB\\u0000",alias=alias)
 return cases
def pair(base,candidate,offset,initial,shared,address,arg_at,res_at,folder):
 (folder/"shared.before.bin.gz").write_bytes(gzip.compress(initial,mtime=0,compresslevel=1))
 statuses=[];snapshots=[];times=[];libc=ctypes.CDLL(None,use_errno=True)
 for name,module in (("original",base),("lowered",candidate)):
  shared[:]=initial;fn=ctypes.CFUNCTYPE(ctypes.c_uint64,ctypes.c_void_p,ctypes.c_void_p)(module._address+offset)
  parent=os.getpid();tick=time.monotonic();pid=os.fork()
  if pid==0:
   resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_CPU,(5,5))
   if libc.prctl(1,signal.SIGKILL,0,0,0)!=0 or os.getppid()!=parent:os._exit(119)
   if libc.prctl(4,0,0,0,0)!=0:os._exit(120)
   code=fn(address+arg_at,address+res_at)
   struct.pack_into("<Q",shared,len(shared)-8,code);os._exit(0)
  _,status=os.waitpid(pid,0);times.append(time.monotonic()-tick);statuses.append(os.waitstatus_to_exitcode(status))
  state=shared[:];snapshots.append(state);(folder/(name+".shared.after.bin.gz")).write_bytes(gzip.compress(state,mtime=0,compresslevel=1))
 row={"original_exit":statuses[0],"lowered_exit":statuses[1],"full_shared_bytes":len(initial),"original_full_sha256":SHA(snapshots[0]),"lowered_full_sha256":SHA(snapshots[1]),"original_seconds":times[0],"lowered_seconds":times[1],"original_raw_return":struct.unpack_from("<Q",snapshots[0],len(initial)-8)[0]if statuses[0]==0 else None,"lowered_raw_return":struct.unpack_from("<Q",snapshots[1],len(initial)-8)[0]if statuses[1]==0 else None,"equal":statuses[0]==statuses[1]and snapshots[0]==snapshots[1]}
 (folder/"receipt.json").write_text(json.dumps(row,sort_keys=True,indent=2)+"\n")
 assert row["equal"],row
 assert statuses[0]in(0,-signal.SIGILL),row
 return row
def private_calls(base,candidate,binding,out):
 rng=random.Random(0x48494156414c);rows=[];N=524288
 shared=mmap.mmap(-1,N,flags=mmap.MAP_SHARED|mmap.MAP_ANONYMOUS,prot=mmap.PROT_READ|mmap.PROT_WRITE)
 cell=(ctypes.c_ubyte*N).from_buffer(shared);address=ctypes.addressof(cell)
 for label,kind,length,index,value,src,arg_at,res_at in word_cases():
  initial=bytearray(b"\x5a"*N);initial[64:128]=rng.randbytes(64)
  struct.pack_into("<6Q",initial,arg_at,address+src,length,index,0x1717171717171717,value,0x2323232323232323)
  if res_at!=arg_at:initial[res_at:res_at+8]=b"\xa5"*8
  actual_len=struct.unpack_from("<Q",initial,arg_at+8)[0];actual_index=struct.unpack_from("<Q",initial,arg_at+16)[0];actual_ptr=struct.unpack_from("<Q",initial,arg_at)[0]
  assert address<=actual_ptr<address+N-256
  folder=out/f"private-{len(rows):04}";folder.mkdir(mode=0o700)
  row=pair(base,candidate,binding["functions"][kind]["function_offset"],bytes(initial),shared,address,arg_at,res_at,folder)
  row.update(label=label,kind=kind,declared_view_bytes=actual_len,index=actual_index);rows.append(row)
 for case in drive_cases(rng):
  initial=bytearray(b"\x5a"*N);woff=65536;oc=32768;arg_at=1024;res_at=2048;cap=case["capacity"]
  initial[woff:woff+77824]=bytes(77824)
  fields={0:STATE,8:1,16:len(case["raw"]),24:0,32:len(case["raw"]),40:0,64:1,72:case["mode"],80:case["key"],160:1,272:3288334336,312:77920,320:77824,328:77824,336:77824,344:77824,352:77920,448:len(case["raw"]),456:3288334336}
  fields.update(case["changes"])
  for off,value in fields.items():struct.pack_into("<Q",initial,woff+off,value)
  initial[woff+77824:woff+77920]=bytes(96);struct.pack_into("<Q",initial,woff+77824,4)
  initial[woff+8192:woff+8192+len(case["raw"])]=case["raw"]
  a=case["alias"]
  if a=="ow":oc=woff
  if a=="ow-unaligned":oc=woff+7
  if a=="args-work":arg_at=woff+73600
  if a=="result-work":res_at=woff+73680
  if a=="args-output":arg_at=oc+192
  if a=="result-output":res_at=oc+192
  if a=="cells":res_at=arg_at+24
  if a not in ("ow","ow-unaligned"):initial[oc:oc+256]=b"\xa5"*256
  struct.pack_into("<4Q",initial,arg_at,address+oc,case["olen"],address+woff,cap)
  if a!="cells":initial[res_at:res_at+8]=b"\xa5"*8
  folder=out/f"private-{len(rows):04}";folder.mkdir(mode=0o700)
  (folder/"case.json").write_text(json.dumps({**case,"raw":case["raw"].hex()},sort_keys=True,indent=2)+"\n")
  row=pair(base,candidate,binding["functions"]["drive"]["function_offset"],bytes(initial),shared,address,arg_at,res_at,folder)
  row.update(label=case["label"],kind="drive",input_bytes=len(case["raw"]),declared_workspace=cap,declared_output=case["olen"],alias=a);rows.append(row)
 del cell;shared.close()
 return rows
def constructor(stage,base_bytes,final_bytes,out,binding):
 frame=b"HVDX6401"+struct.pack("<Q",len(base_bytes))+base_bytes
 cases=[("valid",frame,len(final_bytes),1184,len(final_bytes)),("short-input",frame[:-1],len(final_bytes),1184,0xffffffff),("extra-input",frame+b"\0",len(final_bytes),1184,0xffffffff),("short-output",frame,len(final_bytes)-1,1184,0xfffffffe),("short-workspace",frame,len(final_bytes),1183,0xfffffffe)]
 positions=[0,7,8,15,16,len(frame)-1]+[16+r["function_offset"]for r in binding["functions"].values()]
 for at in positions:
  raw=bytearray(frame);raw[at]^=1;cases.append((f"mutation-{at}",bytes(raw),len(final_bytes),1184,0xffffffff))
 rows=[]
 for i,(label,raw,oc,wc,wanted)in enumerate(cases):
  folder=out/f"constructor-{i:02}";folder.mkdir(mode=0o700);(folder/"input.bin").write_bytes(raw)
  result,output,workspace=stage.invoke_raw(raw,output_capacity=oc,workspace_capacity=wc,output_fill=0xa5,workspace_fill=0x5a)
  (folder/"output.full.bin.gz").write_bytes(gzip.compress(output,mtime=0));(folder/"workspace.full.bin.gz").write_bytes(gzip.compress(workspace,mtime=0))
  row={"label":label,"return":result,"wanted":wanted,"output_sha256":SHA(output),"workspace_sha256":SHA(workspace)};rows.append(row)
  assert result==wanted,row
  if label=="valid":assert output==final_bytes
  else:assert output==b"\xa5"*oc
 return rows
def main():
 global NativeModule
 ap=argparse.ArgumentParser()
 for name in ("loader","base","candidate","stage","composition","output"):ap.add_argument("--"+name,type=Path,required=True)
 args=ap.parse_args();sys.path.insert(0,str(args.loader));from hia_native_loader import NativeModule
 out=args.output;out.mkdir(mode=0o700,exist_ok=False);(out/"qualify.py").write_bytes(Path(__file__).read_bytes());start=time.monotonic();report={}
 raw=args.composition.read_bytes();comp=json.loads(raw);identities={}
 for name in ("base","candidate","stage"):
  path=getattr(args,name);mraw=path.read_bytes();m=json.loads(mraw);identities[name]={"manifest_sha256":SHA(mraw),"source_sha256":m["source_sha256"],"image_sha256":m["image_sha256"]}
 assert identities["base"]["image_sha256"]==BASE and identities["candidate"]["image_sha256"]==FINAL and identities["stage"]["source_sha256"]==STAGE
 (out/"identities.json").write_text(json.dumps(identities,sort_keys=True,indent=2)+"\n")
 try:
  with closed(args.base)as base,closed(args.candidate)as candidate,closed(args.stage)as stage:
   bm=json.loads(args.base.read_bytes());cm=json.loads(args.candidate.read_bytes())
   private=private_calls(base,candidate,comp["input_binding"],out)
   controls=constructor(stage,(args.base.parent/bm["image"]).read_bytes(),(args.candidate.parent/cm["image"]).read_bytes(),out,comp["input_binding"])
  assert args.composition.read_bytes()==raw
  for name,expected in identities.items():
   p=getattr(args,name);assert SHA(p.read_bytes())==expected["manifest_sha256"];m=json.loads(p.read_bytes());assert SHA((p.parent/m["image"]).read_bytes())==expected["image_sha256"]
  report={"status":"EXACT_PRIVATE_DECODE_CALLS_TRAPS_FULL_WRITES_AND_CONSTRUCTION","private_pairs":len(private),"native_private_invocations":2*len(private),"normal_pairs":sum(r["original_exit"]==0 for r in private),"original_traps":sum(r["original_exit"]<0 for r in private),"constructor_controls":len(controls),"seconds":time.monotonic()-start,"private_rows":private,"constructor_rows":controls,"complete_value_qualified":False,"public_parent_qualified":False}
 except BaseException as e:
  report={"status":"FAILED","error":repr(e),"traceback":traceback.format_exc(),"seconds":time.monotonic()-start};raise
 finally:
  (out/"terminal.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if not k.endswith("_rows")}),flush=True)
if __name__=="__main__":main()
