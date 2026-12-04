#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare field owners with execution of the complete original hardware script."""
from pathlib import Path
import argparse,ctypes,hashlib,io,json,random,struct,sys,time,types
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","manifest","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--manifest-sha256",required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(r/"scripts"))
 from hia_native_loader import NativeModule
 source=(r/"src/mcp/runtime/inspect.rs").read_bytes();assert hashlib.sha256(source).hexdigest()=="be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"
 marker=b'const HARDWARE_CODE: &str = r#"';start=source.index(marker)+len(marker);end=source.index(b'"#;',start);script=source[start:end];original=compile(script,"complete_original_hardware_script","exec")
 state={"raw":b"","mode":1}
 class FakePath:
  def __init__(self,path):self.path=str(path)
  def read_text(self,*,errors):
   wanted={1:"/proc/cpuinfo",2:"/proc/meminfo",3:"/sys/class/power_supply/a/uevent"}[state["mode"]]
   if self.path!=wanted:raise FileNotFoundError(self.path)
   return io.TextIOWrapper(io.BytesIO(state["raw"]),encoding="utf-8",errors=errors,newline=None).read()
  def is_dir(self):return False
 modules={"glob":types.SimpleNamespace(glob=lambda pattern:["/sys/class/power_supply/a"] if pattern=="/sys/class/power_supply/*" else []),
  "json":json,"os":__import__("os"),"pathlib":types.SimpleNamespace(Path=FakePath),
  "platform":types.SimpleNamespace(node=lambda:"fixture-host",release=lambda:"fixture-kernel",machine=lambda:"fixture-machine"),
  "subprocess":types.SimpleNamespace(),"sys":types.SimpleNamespace(platform="linux"),"time":types.SimpleNamespace(time=lambda:123.25)}
 real_import=__import__
 def importer(name,*args,**kwargs):return modules[name] if name in modules else real_import(name,*args,**kwargs)
 def expected(raw,mode):
  state.update(raw=raw,mode=mode);lines=[];builtins=dict(vars(__import__("builtins")));builtins.update(__import__=importer,print=lambda line:lines.append(line))
  env={"__builtins__":builtins};exec(original,env);assert len(lines)==1;value=json.loads(lines[0])
  selected=value["cpu_model"] if mode==1 else value["memory"] if mode==2 else value["power_supplies"][0]["values"]
  return json.dumps(selected,sort_keys=True).encode()
 word=lambda s:int.from_bytes(s.encode(),"little")
 req,res=word("HOBFRQ01"),word("HOBFRS01");pack=lambda words:struct.pack("<"+"Q"*len(words),*words)
 def wire(raw,mode):
  text=io.TextIOWrapper(io.BytesIO(raw),encoding="utf-8",errors="replace",newline=None).read().strip().encode()
  return pack([req,1,mode,len(text),0,0,0,0])+text
 module=NativeModule(a.manifest,manifest_sha256=a.manifest_sha256);before=(r/"native/host_observation_fields.hepta").read_bytes()
 count=0;controls=0;wide=[];started=time.monotonic();ih=hashlib.sha256();oh=hashlib.sha256()
 inf=(a.output/"inputs.bin").open("xb");outf=(a.output/"results.bin").open("xb")
 def record(s,code,out,work):
  nonlocal count
  x=struct.pack("<I",len(s))+s;y=struct.pack("<QII",code,len(out),len(work))+out+work
  inf.write(x);outf.write(y);ih.update(x);oh.update(y);count+=1
 def check(session,raw,mode):
  s=wire(raw,mode);payload=expected(raw,mode);want=pack([res,mode,len(payload),0,0,0,0,0])+payload
  ctypes.memset(session._output,165,session.output_capacity);ctypes.memset(session._workspace,90,session.workspace_capacity)
  code,out,work=session.invoke_raw(s)
  assert code==len(want),(count,mode,raw[:100],code,len(want))
  assert out==want+b"\xa5"*(session.output_capacity-len(want)),(count,mode,raw[:100],out[:200],want[:200])
  assert work[24:32]==b"\x5a"*8 and work[48:64]==b"\x5a"*16 and work[160:]==b"\x5a"*(session.workspace_capacity-160)
  record(s,code,out,work)
 try:
  with module.session(output_capacity=65536,workspace_capacity=256) as session:
   fixed=[b"",b"model name: CPU",b"MODEL NAME: \tCPU\t",b"model name extra : first\nmodel name: second",b" model name: left",b"model name:\x00\t\x7f\nmodel name: second",
    b"MemTotal: 1 kB\nMemAvailable: 2 kB\nSwapFree: 3\nSwapTotal: 4",b"MemTotal: first\nMemTotal: second\nMemTotalExtra: bad",
    b"POWER_SUPPLY_NAME=battery\nPOWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS=Charging\nPOWER_SUPPLY_CAPACITY=50\nPOWER_SUPPLY_ONLINE=1\nPOWER_SUPPLY_POWER_NOW=12",
    b"POWER_SUPPLY_NAME= first \nPOWER_SUPPLY_NAME=second=third  \nPOWER_SUPPLY_TYPE= Battery \nignored=bad",
    b"model name:\xff\xfe\r\nMemTotal: \xf0\x80\x80\x80\nPOWER_SUPPLY_NAME=\xed\xa0\x80"]
   breaks="\n\r\r\n\v\f\x1c\x1d\x1e\x85\u2028\u2029"
   for separator in breaks:
    fixed += [("model name: first"+separator+"model name: last").encode(),("MemTotal: first"+separator+"MemTotal: last").encode(),("POWER_SUPPLY_NAME=first"+separator+"POWER_SUPPLY_NAME=last").encode()]
   for raw in fixed:
    for mode in (1,2,3):check(session,raw,mode)
   rng=random.Random(0x484f4246);keys=["model name","MODEL NAME extra","not-model","MemTotal","MemAvailable","SwapTotal","SwapFree","MemTotal ","POWER_SUPPLY_NAME","POWER_SUPPLY_TYPE","POWER_SUPPLY_CAPACITY","POWER_SUPPLY_STATUS","POWER_SUPPLY_ONLINE","POWER_SUPPLY_POWER_NOW","POWER_SUPPLY_FAKE"]
   alphabet=" abcXYZ\t\x00\x01\x7f\u0080\u00a0\u3000汉😀=:\\\""
   for i in range(2048):
    lines=[]
    for j in range(rng.randrange(1,8)):
     name=rng.choice(keys);sep=rng.choice(":=");val="".join(rng.choice(alphabet) for _ in range(rng.randrange(24)));lines.append(name+sep+val)
    raw=rng.choice(breaks).join(lines).encode()
    for mode in (1,2,3):check(session,raw,mode)
   points=[]
   for cp in range(1114112):
    if 55296<=cp<=57343 or cp in (10,11,12,13,28,29,30,133,8232,8233):continue
    points.append(chr(cp))
    if len(points)==2048:
     raw=("MemTotal: X"+"".join(points)+"Y").encode();check(session,raw,2);points=[]
   if points:check(session,("MemTotal: X"+"".join(points)+"Y").encode(),2)
   valid=wire(b"model name: X",1)
   for n in range(64):
    s=valid[:n];code,out,work=module.invoke_raw(s,output_capacity=128,workspace_capacity=256,output_fill=165,workspace_fill=90)
    assert code==0xffffffff and out==b"\xa5"*128 and work==b"\x5a"*256;record(s,code,out,work);controls+=1
   for offset,value in ((0,0),(8,0),(8,2),(16,0),(16,4),(24,0),(32,1),(40,1),(48,1),(56,1)):
    s=bytearray(valid);struct.pack_into("<Q",s,offset,value);s=bytes(s)
    code,out,work=module.invoke_raw(s,output_capacity=128,workspace_capacity=256,output_fill=165,workspace_fill=90)
    assert code==0xffffffff and out==b"\xa5"*128 and work==b"\x5a"*256;record(s,code,out,work);controls+=1
   for cap in (0,1,63,66,67,68,128):
    code,out,work=module.invoke_raw(valid,output_capacity=cap,workspace_capacity=256,output_fill=165,workspace_fill=90)
    if cap<67:assert code==0xfffffffe and out==b"\xa5"*cap
    else:assert code==67 and out[:67]==pack([res,1,3,0,0,0,0,0])+b'"X"' and out[67:]==b"\xa5"*(cap-67)
    record(valid,code,out,work);controls+=1
   for cap in (0,1,191,192,193):
    code,out,work=module.invoke_raw(valid,output_capacity=128,workspace_capacity=cap,output_fill=165,workspace_fill=90)
    if cap<192:assert code==0xfffffffe and out==b"\xa5"*128 and work==b"\x5a"*cap
    else:assert code==67
    record(valid,code,out,work);controls+=1
  for name,raw,mode in [
   ("old8M-minus-cpu",b"model name: "+b"x"*((8<<20)-13),1),
   ("old8M-plus-memory",b"MemTotal: "+b"x"*(8<<20),2),
   ("sixteenM-last-duplicate",b"MemTotal: "+b"x"*(16<<20)+b"\nMemTotal: retained",2),
   ("fourM-escaped-supply",b"POWER_SUPPLY_NAME="+b"\x01"*(4<<20)+b"\nPOWER_SUPPLY_TYPE=Battery",3)]:
    payload=expected(raw,mode)
    with module.session(output_capacity=64+len(payload)+17,workspace_capacity=256) as session:check(session,raw,mode)
    wide.append({"name":name,"raw_input_bytes":len(raw),"complete_json_bytes":len(payload)});print("WIDE",name,len(raw),len(payload),flush=True)
  assert (r/"native/host_observation_fields.hepta").read_bytes()==before
  report={"status":"PASS","comparisons":count,"malformed_and_capacity_controls":controls,"wide":wide,
   "whole_original_hardware_script_sha256":hashlib.sha256(script).hexdigest(),
   "complete_input_output_workspace_recorded":True,"inputs_sha256":ih.hexdigest(),"results_sha256":oh.hexdigest(),
   "all_unicode_scalar_json_values_covered":True,"elapsed_seconds":time.monotonic()-started,
   "manifest_sha256":a.manifest_sha256,"hardware_network_public_qualified":False,"physical_filesystem_qualified":False}
  (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps(report),flush=True)
 finally:inf.close();outf.close();module.close()
if __name__=="__main__":main()
