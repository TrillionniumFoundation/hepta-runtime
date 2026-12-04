#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare HIA float lexemes with the complete original hardware number function."""
from pathlib import Path
import argparse,ast,ctypes,hashlib,itertools,json,math,random,re,struct,sys,time,unicodedata
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","manifest","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(r/"scripts"))
 from hia_native_loader import NativeModule
 raw=(r/"src/mcp/runtime/inspect.rs").read_bytes()
 assert hashlib.sha256(raw).hexdigest()=="be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"
 marker=b'const HARDWARE_CODE: &str = r#"';start=raw.index(marker)+len(marker);end=raw.index(b'"#;',start);script=raw[start:end]
 node=next(n for n in ast.parse(script).body if isinstance(n,ast.FunctionDef) and n.name=="number")
 ns={"read":lambda path:path};exec(compile(ast.Module(body=[node],type_ignores=[]),"complete_original_number","exec"),ns);original=ns["number"]
 pack=lambda words:struct.pack("<"+"Q"*len(words),*words)
 request=int.from_bytes(b"HOBNRQ01","little");response=int.from_bytes(b"HOBNRS01","little")
 def wire(raw,present=True):return pack([request,1,int(present),len(raw),0,0,0,0])+raw
 def value(raw,present):
  if not present:return None
  try:text=raw.decode("utf-8").strip()
  except UnicodeDecodeError:return None
  return original(text)
 def wanted(raw,present):
  v=value(raw,present)
  if v is None:return 1,0
  if math.isnan(v):return 2,int(math.copysign(1,v)<0)
  if math.isinf(v):return 3,int(v<0)
  return 0,int(math.copysign(1,v)<0)
 number=re.compile(rb"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:e[+-]?[0-9]+)?\Z")
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256)
 source=(r/"native/host_observation_number_lexeme.hepta").read_bytes()
 ih=hashlib.sha256();oh=hashlib.sha256();count=0;controls=0;wide=[];started=time.monotonic()
 inf=(a.output/"inputs.bin").open("xb");outf=(a.output/"results.bin").open("xb")
 def record(s,code,out,work):
  nonlocal count
  x=struct.pack("<I",len(s))+s;y=struct.pack("<QII",code,len(out),len(work))+out+work
  inf.write(x);outf.write(y);ih.update(x);oh.update(y);count+=1
 def check(session,raw,present=True):
  s=wire(raw,present);kind,negative=wanted(raw,present);ctypes.memset(session._output,165,session.output_capacity);ctypes.memset(session._workspace,90,session.workspace_capacity)
  code,out,work=session.invoke_raw(s);assert 64<=code<=session.output_capacity,(count,raw[:90],code)
  words=struct.unpack("<8Q",out[:64]);assert words[0]==response and words[4:]==(0,0,0,0),(count,words)
  assert words[2]==code-64 and out[code:]==b"\xa5"*(session.output_capacity-code)
  if kind==1:assert words==(response,1,0,0,0,0,0,0),(count,raw[:90],words)
  elif words[1] in (2,3):
   assert words==(response,kind,0,negative,0,0,0,0),(count,raw[:90],words,kind,negative)
  else:
   assert words[1]==0 and words[3]==negative,(count,raw[:90],words)
   lex=out[64:code];assert number.fullmatch(lex),(count,raw[:90],lex[:90])
   actual=float(lex);expected=value(raw,present)
   assert struct.pack("<d",actual)==struct.pack("<d",expected),(count,raw[:90],actual,expected)
  assert work[16:72]==b"\x5a"*56 and work[88:]==b"\x5a"*(session.workspace_capacity-88)
  record(s,code,out,work)
 try:
  with module.session(output_capacity=2048,workspace_capacity=128) as session:
   check(session,b"",False)
   for n in range(5):
    for letters in itertools.product("01eE+-. _",repeat=n):check(session,"".join(letters).encode())
   for cp in range(1114112):
    digit=unicodedata.decimal(chr(cp),None)
    if digit is not None:
     for text in (chr(cp),chr(cp)+"."+chr(cp),"-"+chr(cp)+"e+2",chr(cp)+"_"+chr(cp),"."+chr(cp)):
      check(session,text.encode())
   for text in ("nan","NaN","NAN","-nan","+nAN","inf","-Inf","+INFINITY","infinity","NaN0","nan(1)","1\x00","\x001","١.٢e٣","１２_３.４","1\u00a02","1e"+"9"*1000,"-0e-"+"9"*1000):
    check(session,text.encode())
   whitespace="".join(chr(cp) for cp in range(1114112) if chr(cp).isspace())
   for c in whitespace:
    for text in ("-0","1e1000","NaN","inf","1_2.3_4e-0_2","bad"):
     check(session,(c+text+c).encode())
   gen=random.Random(0x484f424e)
   alphabet="0123456789.eE+-_ nanifity\x00\u00a0١２"
   for i in range(10000):check(session,"".join(gen.choice(alphabet) for _ in range(gen.randrange(64))).encode())
   for i in range(4096):
    bits=gen.getrandbits(64);v=struct.unpack("<d",struct.pack("<Q",bits))[0]
    for text in (repr(v),format(v,".17g")):check(session,text.encode())
   valid=wire(b"+001.5_0e-2")
   for n in range(64):
    s=valid[:n];code,out,work=module.invoke_raw(s,output_capacity=128,workspace_capacity=128,output_fill=165,workspace_fill=90)
    assert code==0xffffffff and out==b"\xa5"*128 and work==b"\x5a"*128;record(s,code,out,work);controls+=1
   for offset,v in ((0,0),(8,0),(8,2),(16,2),(24,0),(32,1),(40,1),(48,1),(56,1)):
    s=bytearray(valid);struct.pack_into("<Q",s,offset,v);s=bytes(s)
    code,out,work=module.invoke_raw(s,output_capacity=128,workspace_capacity=128,output_fill=165,workspace_fill=90)
    assert code==0xffffffff and out==b"\xa5"*128 and work==b"\x5a"*128;record(s,code,out,work);controls+=1
   s=wire(b"-000123.45")
   for cap in (0,1,63,69,70,71,72,128):
    code,out,work=module.invoke_raw(s,output_capacity=cap,workspace_capacity=128,output_fill=165,workspace_fill=90)
    if cap<71:assert code==0xfffffffe and out==b"\xa5"*cap
    else:assert code==71 and out[:71]==pack([response,0,7,1,0,0,0,0])+b"-123.45" and out[71:]==b"\xa5"*(cap-71)
    record(s,code,out,work);controls+=1
   for cap in (0,1,95,96,97):
    code,out,work=module.invoke_raw(s,output_capacity=128,workspace_capacity=cap,output_fill=165,workspace_fill=90)
    if cap<96:assert code==0xfffffffe and out==b"\xa5"*128 and work==b"\x5a"*cap
    else:assert code==71
    record(s,code,out,work);controls+=1
  for name,raw,capacity in [
   ("old8M-minus-leading-zero",b"0"*((8<<20)-2)+b"1",128),
   ("old8M-leading-zero",b"0"*((8<<20)-1)+b"1",128),
   ("old8M-plus-leading-zero",b"0"*(8<<20)+b"1",128),
   ("sixteenM-leading-zero",b"0"*(16<<20)+b"1.25",128),
   ("twoM-underscored",b"0_"*(1<<20)+b"1",128),
   ("oneM-fraction",b"1."+b"0"*(1<<20)+b"1",(1<<20)+128)]:
    with module.session(output_capacity=capacity,workspace_capacity=128) as session:check(session,raw)
    wide.append({"name":name,"input_bytes":len(raw),"output_capacity":capacity});print("WIDE",name,len(raw),flush=True)
  assert (r/"native/host_observation_number_lexeme.hepta").read_bytes()==source
  report={"status":"PASS","comparisons":count,"malformed_and_capacity_controls":controls,"wide":wide,
   "complete_original_number_ast_sha256":hashlib.sha256(ast.dump(node,include_attributes=False).encode()).hexdigest(),
   "complete_original_inspection_sha256":hashlib.sha256((r/"src/mcp/runtime/inspect.rs").read_bytes()).hexdigest(),
   "unicode":unicodedata.unidata_version,"python":sys.version,"inputs_sha256":ih.hexdigest(),"results_sha256":oh.hexdigest(),
   "elapsed_seconds":time.monotonic()-started,"complete_input_output_workspace_recorded":True,
   "manifest_sha256":a.manifest_sha256,"hardware_network_public_qualified":False,"native_decimal_rounding_qualified":False}
  (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
 finally:inf.close();outf.close();module.close()
if __name__=="__main__":main()
