#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete original text decoding plus actual CPython filesystem codecs; no startup or public-handler claim."""
from pathlib import Path
import argparse,ast,ctypes,gzip,hashlib,io,json,os,random,struct,subprocess,sys,time,types
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
Q=int.from_bytes(b"HOBERQ01","little")
R=int.from_bytes(b"HOBERS01","little")
ORACLE=r'''
import os,struct,sys
inp=sys.stdin.buffer;out=sys.stdout.buffer
metadata={"encoding":sys.getfilesystemencoding(),"errors":sys.getfilesystemencodeerrors(),"utf8_mode":sys.flags.utf8_mode}
import json
sys.stderr.write(json.dumps(metadata,sort_keys=True)+"\n")
while True:
 h=inp.read(8)
 if not h:break
 if len(h)!=8:raise RuntimeError("partial original input header")
 n=struct.unpack("<Q",h)[0];parts=[];left=n
 while left:
  b=inp.read(left)
  if not b:raise RuntimeError("partial original input payload")
  parts.append(b);left-=len(b)
 raw=b"".join(parts)
 got=os.fsdecode(raw).encode("utf-8","surrogatepass")
 out.write(struct.pack("<Q",len(got)));out.write(got)
'''
def wire(raw,codec,operation,present=True):
 return PACK(Q,1,codec,operation,int(present),len(raw),0,0)+raw
def response(kind,raw,start,end,reason,codec,op):
 return PACK(R,kind,len(raw),start,end,reason,codec,op)+raw
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","manifest","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.resolve();out.mkdir(exist_ok=False,parents=True)
 sys.path.insert(0,str(r/"scripts"))
 from hia_native_loader import NativeModule
 originals={str(Path(__file__).resolve()):PIN(Path(__file__).read_bytes())}
 for relative in ("native/host_observation_codec.hepta","native/host_observation_text.hepta","src/mcp/runtime/inspect.rs"):
  originals[str(r/relative)]=PIN((r/relative).read_bytes())
 inspect=(r/"src/mcp/runtime/inspect.rs").read_bytes()
 assert PIN(inspect)["sha256"]=="be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"
 mark=b'const HARDWARE_CODE: &str = r#"';start=inspect.index(mark)+len(mark);script=inspect[start:inspect.index(b'"#;',start)]
 node=next(n for n in ast.parse(script).body if isinstance(n,ast.FunctionDef) and n.name=="read")
 state={}
 class RawPath:
  def read_text(self,*,errors):
   if not state["present"]:raise OSError("original complete read failure")
   return io.TextIOWrapper(io.BytesIO(state["raw"]),encoding=state["encoding"],errors=errors,newline=None).read()
 ns={"pathlib":types.SimpleNamespace(Path=lambda path:RawPath())}
 exec(compile(ast.Module(body=[node],type_ignores=[]),"whole_original_hardware_read","exec"),ns)
 reasons={"invalid start byte":1,"invalid continuation byte":2,"unexpected end of data":3,"ordinal not in range(128)":4}
 def text_expected(raw,codec,op,present=True):
  encoding="utf-8" if codec==1 else "ascii"
  state.update(raw=raw,encoding=encoding,present=present)
  if not present:
   assert ns["read"]("/original/path") is None
   return response(1,b"",0,0,0,codec,op)
  if op==1:value=ns["read"]("/original/path")
  else:
   try:value=io.TextIOWrapper(io.BytesIO(raw),encoding=encoding,errors="strict",newline=None).read().strip()
   except UnicodeDecodeError as e:return response(2,b"",e.start,e.end,reasons[e.reason],codec,op)
  return response(0,value.encode(),0,0,0,codec,op)
 rng=random.Random(0x484f4245)
 cases=[b""]+[bytes([c]) for c in range(256)]+[i.to_bytes(2,"little") for i in range(65536)]
 cases += [bytes(rng.randrange(256) for _ in range(rng.randrange(0,66))) for _ in range(4096)]
 cases += [bytes(x) for x in ((0xed,0xa0,0x80),(0xf0,0x80,0x80,0x80),(0xf4,0x90,0x80,0x80),(0xe1,0x80),(0xf1,0x80,0x80),(0xef,0xbf,0xbd),(0xc2,0x80),(0xc2,0x9f),(0xe2,0x80,0xa8))]
 cases += [(c+"A\r\n汉😀\x00"+c).encode() for c in map(chr,range(0x110000)) if c.isspace()]
 cases += [b"\r\r\n\nA\rB\n\r",b"\xff\r\n\x80",b"\x00",b"\xed\xb3\xbf",b"\xf0\x90\x80\x80",b"\xf4\x8f\xbf\xbf"]
 all_scalar="".join(chr(i) for i in range(0x110000) if not 0xd800<=i<=0xdfff).encode()
 wide=[("all-unicode-scalars",all_scalar),("old8M-minus",b" "*((8<<20)-1)),("old8M",b" "*(8<<20)),("old8M-plus",b" "*((8<<20)+1)),
       ("sixteenM-trim",b" "*(8<<20)+"\u3000汉字😀\r\nA\x00B\u3000".encode()+b" "*(8<<20)),
       ("twoM-invalid",b"\xff"*(2<<20))]
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256)
 counts={};wide_records=[];fsmeta=[];count=0;controls=0;ih=hashlib.sha256();oh=hashlib.sha256();started=time.monotonic()
 inf=gzip.open(out/"inputs.bin.gz","xb",compresslevel=1);resf=gzip.open(out/"results.bin.gz","xb",compresslevel=1)
 def record(s,code,output,work):
  nonlocal count
  ib=PACK(len(s))+s;ob=PACK(code,len(output),len(work))+output+work
  inf.write(ib);resf.write(ob);ih.update(ib);oh.update(ob);count+=1
 def check(session,raw,codec,op,want,present=True):
  s=wire(raw,codec,op,present)
  ctypes.memset(session._output,165,session.output_capacity);ctypes.memset(session._workspace,90,session.workspace_capacity)
  code,output,work=session.invoke_raw(s)
  assert code==len(want),(count,codec,op,raw[:90].hex(),code,len(want))
  assert output==want+b"\xa5"*(session.output_capacity-len(want)),(count,codec,op,raw[:90].hex(),output[:100].hex(),want[:100].hex())
  assert work[16:]==b"\x5a"*(session.workspace_capacity-16)
  record(s,code,output,work)
 def fs_original(codec,items,label):
  folder=out/("original-filesystem-"+label+"-"+str(codec));folder.mkdir()
  input_path=folder/"input.bin";output_path=folder/"output.bin";err_path=folder/"stderr"
  with input_path.open("xb") as f:
   for raw in items:f.write(PACK(len(raw)));f.write(raw)
  env={"LC_ALL":"C","PYTHONUTF8":str(int(codec==1)),"PYTHONCOERCECLOCALE":"0","PATH":"/usr/bin"}
  with input_path.open("rb") as inp,output_path.open("xb") as f,err_path.open("xb") as e:
   done=subprocess.run([sys.executable,"-B","-c",ORACLE],stdin=inp,stdout=f,stderr=e,env=env,timeout=90)
  assert done.returncode==0,(codec,label,err_path.read_bytes())
  meta=json.loads(err_path.read_bytes());assert meta["encoding"]==("utf-8" if codec==1 else "ascii") and meta["errors"]=="surrogateescape"
  assert meta["utf8_mode"]==int(codec==1);fsmeta.append({"codec":codec,"label":label,"actual_startup":meta,"input":PIN(input_path.read_bytes()),"output":PIN(output_path.read_bytes())})
  return output_path
 def fs_stream(path,items,codec,small):
  with path.open("rb") as f:
   session=module.session(output_capacity=512,workspace_capacity=64) if small else None
   try:
    for index,raw in enumerate(items):
     h=f.read(8);assert len(h)==8
     n=struct.unpack("<Q",h)[0];payload=f.read(n);assert len(payload)==n
     want=response(0,payload,0,0,0,codec,3)
     if small:check(session,raw,codec,3,want)
     else:
      with module.session(output_capacity=len(want)+33,workspace_capacity=64) as each:check(each,raw,codec,3,want)
      wide_records.append({"name":wide[index][0],"codec":codec,"operation":3,"input_bytes":len(raw),"complete_result_bytes":len(want)})
    assert f.read(1)==b""
   finally:
    if session is not None:session.close()
 try:
  with module.session(output_capacity=512,workspace_capacity=64) as session:
   for codec in (1,2):
    for op in (1,2):
     before=count;check(session,b"",codec,op,text_expected(b"",codec,op,False),False)
     for raw in cases:check(session,raw,codec,op,text_expected(raw,codec,op))
     counts["text-"+str(codec)+"-"+str(op)]=count-before
     print("TEXT",codec,op,count,flush=True)
  for codec in (1,2):
   before=count;fp=fs_original(codec,cases,"small");fs_stream(fp,cases,codec,True)
   counts["actual-fsdecode-"+str(codec)]=count-before
   print("FILESYSTEM",codec,count,flush=True)
  for codec in (1,2):
   for op in (1,2):
    for label,raw in wide:
     want=text_expected(raw,codec,op)
     with module.session(output_capacity=len(want)+33,workspace_capacity=64) as session:check(session,raw,codec,op,want)
     wide_records.append({"name":label,"codec":codec,"operation":op,"input_bytes":len(raw),"complete_result_bytes":len(want)})
   items=[raw for _,raw in wide];fp=fs_original(codec,items,"wide");fs_stream(fp,items,codec,False)
  valid=wire(b"field",1,1)
  malformed=[valid[:n] for n in range(64)]
  for offset,values in ((0,(0,1)),(8,(0,2)),(16,(0,3,2**64-1)),(24,(0,4,2**64-1)),(32,(2,2**64-1)),(40,(0,4,6,2**64-1)),(48,(1,)),(56,(1,))):
   for value in values:
    s=bytearray(valid);struct.pack_into("<Q",s,offset,value);malformed.append(bytes(s))
  malformed += [wire(b"x",1,1,False),wire(b"",1,3,False),wire(b"",2,3,False)]
  for s in malformed:
   code,output,work=module.invoke_raw(s,output_capacity=128,workspace_capacity=64,output_fill=165,workspace_fill=90)
   assert code==0xffffffff and output==b"\xa5"*128 and work==b"\x5a"*64
   record(s,code,output,work);controls+=1
  for codec in (1,2):
   for op in (1,2,3):
    raw=b"A\xffB";s=wire(raw,codec,op)
    if op==3:payload=raw.decode("utf-8" if codec==1 else "ascii","surrogateescape").encode("utf-8","surrogatepass");want=response(0,payload,0,0,0,codec,op)
    else:want=text_expected(raw,codec,op)
    for cap in sorted({0,1,63,len(want)-1,len(want),len(want)+1}):
     code,output,work=module.invoke_raw(s,output_capacity=cap,workspace_capacity=64,output_fill=165,workspace_fill=90)
     if cap<len(want):assert code==0xfffffffe and output==b"\xa5"*cap
     else:assert code==len(want) and output==want+b"\xa5"*(cap-len(want))
     assert work[16:]==b"\x5a"*48;record(s,code,output,work);controls+=1
    for size in (0,1,15,16,17):
     code,output,work=module.invoke_raw(s,output_capacity=128,workspace_capacity=size,output_fill=165,workspace_fill=90)
     if size<16:assert code==0xfffffffe and output==b"\xa5"*128 and work==b"\x5a"*size
     else:assert code==len(want) and output==want+b"\xa5"*(128-len(want))
     record(s,code,output,work);controls+=1
  for path,pin in originals.items():assert PIN(Path(path).read_bytes())==pin
  report={"schema":"hepta.runtime.host-observation-codec-native.v1","status":"PASS","native_calls":count,"domains":counts,
          "malformed_and_capacity_controls":controls,"wide":wide_records,"actual_filesystem_processes":fsmeta,
          "complete_input_output_workspace_recorded":True,"inputs_sha256":ih.hexdigest(),"results_sha256":oh.hexdigest(),
          "bound_original_sources":originals,"original_read_ast_sha256":hashlib.sha256(ast.dump(node,include_attributes=False).encode()).hexdigest(),
          "python":sys.version,"manifest_sha256":a.manifest_sha256,"elapsed_seconds":time.monotonic()-started,
          "startup_policy_qualified":False,"complete_hardware_network_public_qualified":False}
  (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
  print(json.dumps({"status":"PASS","calls":count,"controls":controls,"seconds":report["elapsed_seconds"]}),flush=True)
 except BaseException as error:
  (out/"failure.json").write_text(json.dumps({"status":"FAILED","error":repr(error),"native_calls":count,"domains":counts,"controls":controls},indent=2)+"\n")
  raise
 finally:inf.close();resf.close();module.close()
if __name__=="__main__":main()
