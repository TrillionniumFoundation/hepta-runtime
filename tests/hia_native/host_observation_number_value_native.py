#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Execute native lexical, correctly rounded binary64 and sensor-scale owners against the whole original function."""
from pathlib import Path
import argparse,ast,ctypes,decimal,hashlib,json,math,random,struct,sys,time
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","lexeme-manifest","value-manifest","output"):p.add_argument("--"+n,type=Path,required=True)
 for n in ("lexeme","value"):p.add_argument("--"+n+"-sha256",required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(r/"scripts"))
 from hia_native_loader import NativeModule
 original_raw=(r/"src/mcp/runtime/inspect.rs").read_bytes()
 assert hashlib.sha256(original_raw).hexdigest()=="be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"
 mark=b'const HARDWARE_CODE: &str = r#"';start=original_raw.index(mark)+len(mark);end=original_raw.index(b'"#;',start)
 script=original_raw[start:end];node=next(x for x in ast.parse(script).body if isinstance(x,ast.FunctionDef) and x.name=="number")
 ns={"read":lambda path:path};exec(compile(ast.Module(body=[node],type_ignores=[]),"complete_original_hardware_number","exec"),ns);original=ns["number"]
 pack=lambda words:struct.pack("<"+"Q"*len(words),*words)
 bits=lambda v:struct.unpack("<Q",struct.pack("<d",v))[0]
 word=lambda s:int.from_bytes(s.encode(),"little")
 lreq=word("HOBNRQ01");lres=word("HOBNRS01");vreq=word("HOBVRQ01");vres=word("HOBVRS01")
 lm=NativeModule(a.lexeme_manifest,manifest_sha256=a.lexeme_sha256);vm=NativeModule(a.value_manifest,manifest_sha256=a.value_sha256)
 ih=hashlib.sha256();oh=hashlib.sha256();count=0;controls=0;wide=[];started=time.monotonic()
 inf=(a.output/"inputs.bin").open("xb");outf=(a.output/"results.bin").open("xb")
 sources={n:(r/"native"/n).read_bytes() for n in ("host_observation_number_lexeme.hepta","host_observation_number_value.hepta")}
 def record(role,s,code,out,work):
  nonlocal count
  x=struct.pack("<II",role,len(s))+s;y=struct.pack("<QII",code,len(out),len(work))+out+work
  inf.write(x);outf.write(y);ih.update(x);oh.update(y);count+=1
 def lexical(session,raw,present=True):
  s=pack([lreq,1,int(present),len(raw),0,0,0,0])+raw
  ctypes.memset(session._output,165,session.output_capacity);ctypes.memset(session._workspace,90,session.workspace_capacity)
  code,out,work=session.invoke_raw(s);assert 64<=code<=session.output_capacity,(raw[:100],code)
  assert out[code:]==b"\xa5"*(session.output_capacity-code) and work[16:72]==b"\x5a"*56 and work[88:]==b"\x5a"*(session.workspace_capacity-88)
  record(1,s,code,out,work);return out[:code]
 def convert(session,lex,raw,scale):
  s=pack([vreq,scale,len(lex),0])+lex
  text=raw.decode("utf-8").strip() if raw is not None else None
  want=original(text,(1.,1000.,1000000.)[scale-1])
  ctypes.memset(session._output,165,session.output_capacity);ctypes.memset(session._workspace,90,session.workspace_capacity)
  code,out,work=session.invoke_raw(s)
  assert 64<=code<=session.output_capacity,(count,raw[:200] if raw else raw,scale,code)
  words=struct.unpack("<8Q",out[:64]);kind=1 if want is None else 2 if math.isnan(want) else 3 if math.isinf(want) else 0
  wantbits=0 if want is None else bits(want)
  assert words==(vres,kind,wantbits,code-64,0,0,0,0),(count,raw[:200] if raw else raw,scale,words,kind,wantbits)
  payload=out[64:code]
  if kind==0:
   got=json.loads(payload);assert isinstance(got,float),(raw[:100],payload)
   assert bits(got)==wantbits,(raw[:100],scale,payload,want)
  else:
   assert payload==b"null" if kind==1 else payload==b"NaN" if kind==2 else payload==(b"-Infinity" if want<0 else b"Infinity")
  assert out[code:]==b"\xa5"*(session.output_capacity-code) and work[8192:]==b"\x5a"*(session.workspace_capacity-8192)
  record(2,s,code,out,work)
 def check(ls,vs,raw,present=True):
  lex=lexical(ls,raw,present)
  for scale in (1,2,3):convert(vs,lex,raw if present else None,scale)
 try:
  with lm.session(output_capacity=8192,workspace_capacity=128) as ls,vm.session(output_capacity=256,workspace_capacity=8256) as vs:
   check(ls,vs,b"",False)
   for text in ("","abc","-0","+0.000","0e100000000","-0e-100000000","NaN","-nan","+INF","-Infinity","1e10000","-1e10000","1e-10000","-1e-10000","1.7976931348623157e308","1.7976931348623159e308","2.2250738585072014e-308","4.9406564584124654e-324","2.4703282292062327e-324","2.4703282292062328e-324","١_٢.٣٤e-٣","\u3000-１２.３\u3000"):
    check(ls,vs,text.encode())
   rng=random.Random(0x484f4256)
   for i in range(8192):
    value=struct.unpack("<d",struct.pack("<Q",rng.getrandbits(64)))[0]
    for text in (repr(value),format(value,".17g")):check(ls,vs,text.encode())
   for i in range(2048):
    digits="".join(str(rng.randrange(10)) for j in range(rng.randrange(1,1000)))
    at=rng.randrange(len(digits)+1);text=("-" if i&1 else "")+digits[:at]+"."+digits[at:]+"e"+str(rng.randrange(-1400,1401))
    check(ls,vs,text.encode())
   with decimal.localcontext() as dc:
    dc.prec=1800
    for i in range(512):
     leftbits=rng.randrange(0x7fefffffffffffff);left=struct.unpack("<d",struct.pack("<Q",leftbits))[0];right=math.nextafter(left,math.inf)
     middle=(decimal.Decimal(left)+decimal.Decimal(right))/2
     step=decimal.Decimal(1).scaleb(middle.adjusted()-1500)
     for value in (middle-step,middle,middle+step):
      for prefix in ("","-"):check(ls,vs,(prefix+str(value)).encode())
   lex=lexical(ls,b"1.25");valid=pack([vreq,1,len(lex),0])+lex
   for n in range(96):
    s=valid[:n];code,out,work=vm.invoke_raw(s,output_capacity=128,workspace_capacity=8256,output_fill=165,workspace_fill=90)
    assert code==0xffffffff and out==b"\xa5"*128 and work==b"\x5a"*8256;record(2,s,code,out,work);controls+=1
   for offset,value in ((0,0),(8,0),(8,4),(16,0),(24,1),(32,0),(40,4),(48,0),(56,2),(64,1),(72,1),(80,1),(88,1)):
    s=bytearray(valid);struct.pack_into("<Q",s,offset,value);s=bytes(s)
    code,out,work=vm.invoke_raw(s,output_capacity=128,workspace_capacity=8256,output_fill=165,workspace_fill=90)
    assert code==0xffffffff and out==b"\xa5"*128 and work==b"\x5a"*8256;record(2,s,code,out,work);controls+=1
   for cap in (0,1,63,67,68,69,128):
    code,out,work=vm.invoke_raw(valid,output_capacity=cap,workspace_capacity=8256,output_fill=165,workspace_fill=90)
    if cap<68:assert code==0xfffffffe and out==b"\xa5"*cap
    else:assert code==68 and out[:68]==pack([vres,0,bits(1.25),4,0,0,0,0])+b"1.25" and out[68:]==b"\xa5"*(cap-68)
    record(2,valid,code,out,work);controls+=1
   for cap in (0,1,8191,8192,8193):
    code,out,work=vm.invoke_raw(valid,output_capacity=128,workspace_capacity=cap,output_fill=165,workspace_fill=90)
    if cap<8192:assert code==0xfffffffe and out==b"\xa5"*128 and work==b"\x5a"*cap
    else:assert code==68
    record(2,valid,code,out,work);controls+=1
  for label,n,style in [
   ("old8M-minus-cancellation",(8<<20)-32,0),("old8M-plus-cancellation",(8<<20)+32,0),
   ("fortyM-cancellation",40<<20,0),("fortyM-underflow-cancellation",40<<20,1),
   ("oneM-sticky-rounding",1<<20,2)]:
    if style==0:raw=b"1"+b"0"*n+b"e-"+str(n).encode()
    elif style==1:raw=b"0."+b"0"*n+b"1e"+str(n).encode()
    else:raw=b"1.00000000000000011102230246251565404236316680908203125"+b"0"*n+b"1"
    with lm.session(output_capacity=len(raw)+128,workspace_capacity=128) as ls,vm.session(output_capacity=256,workspace_capacity=8256) as vs:check(ls,vs,raw)
    wide.append({"name":label,"raw_bytes":len(raw),"three_original_scales":True});print("WIDE",label,len(raw),flush=True)
  for n,raw in sources.items():assert (r/"native"/n).read_bytes()==raw
  report={"status":"PASS","native_boundary_calls":count,"malformed_and_capacity_controls":controls,"wide":wide,
   "complete_original_number_ast_sha256":hashlib.sha256(ast.dump(node,include_attributes=False).encode()).hexdigest(),
   "complete_original_inspection_sha256":hashlib.sha256(original_raw).hexdigest(),
   "complete_input_output_workspace_recorded":True,"inputs_sha256":ih.hexdigest(),"results_sha256":oh.hexdigest(),
   "elapsed_seconds":time.monotonic()-started,"python":sys.version,
   "lexeme_manifest_sha256":a.lexeme_sha256,"value_manifest_sha256":a.value_sha256,
   "hardware_network_public_qualified":False,"native_binary64_rounding_and_three_scales_qualified":True}
  (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
 finally:inf.close();outf.close();lm.close();vm.close()
if __name__=="__main__":main()
