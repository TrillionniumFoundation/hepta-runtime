#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare complete original serde Value declarations with the real native owners."""
import argparse,contextlib,copy,hashlib,json,pathlib,random,struct,subprocess,sys,time
ROOT=pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
MAGIC=int.from_bytes(b"HPRPRQ01","little")
SCHEMAS=json.loads((ROOT/"authoring/process_owner/schemas.json").read_bytes())
def compact(value):return json.dumps(value,ensure_ascii=False,separators=(",",":"),allow_nan=False)
def frame(method,raw):return struct.pack("<8Q",MAGIC,1,len(raw),method,0,0,0,0)+raw
def bases():
 value={1:"configured",2:["one","two"],3:{"A":"x","ZZ":"y"},4:17,5:123,6:64,7:5,8:True,9:"inspect",10:{"pid":123,"uid":1000,"boot_id":"identity","start_ticks":123456}}
 return {m["id"]:{name:copy.deepcopy(value[kind&255]) for name,kind,_ in m["fields"]} for m in SCHEMAS["methods"]}
def cases():
 rows=[];base=bases();fields={m["id"]:m["fields"] for m in SCHEMAS["methods"]}
 def add(method,name,value):rows.append((method,name,compact(value)))
 variants=[("null",None),("false",False),("true",True),("zero",0),("negative",-1),("float",1.5),("string","x\x00\u200b\u2028🙂"),("array",[]),("object",{}),("strings",["ok"]),("map",{"A":"x"})]
 for method,b in base.items():
  add(method,"base",b)
  for label,value in variants:add(method,"root-"+label,value)
  for name,kind,required in fields[method]:
   v=copy.deepcopy(b);del v[name];add(method,"missing-"+name,v)
   for label,value in variants:
    v=copy.deepcopy(b);v[name]=value;add(method,name+"-"+label,v)
   if kind&255 in (4,5,6,7):
    for value in [-(1<<63),-1,-0.0,0,1,255,256,65535,65536,(1<<32)-1,1<<32,(1<<64)-1,1e20,1e300,1e-320]:
     v=copy.deepcopy(b);v[name]=value;add(method,name+"-integer-domain-"+repr(value),v)
    for token in ["1e400","18446744073709551616","-9223372036854775809","1.00000000000000000001"]:
     raw="{"+",".join(compact(key)+":"+(token if key==name else compact(value)) for key,value in b.items())+"}"
     rows.append((method,name+"-numeric-wire-"+token,raw))
   if kind&255==2:
    for count in [0,1,128,256,257,8193]:
     v=copy.deepcopy(b);v[name]=["x"]*count;add(method,name+"-complete-array-"+str(count),v)
     if count:v[name][-1]=False;add(method,name+"-late-element-"+str(count),v)
   if kind&255==3:
    for count in [0,1,128,129,2048]:
     v=copy.deepcopy(b);v[name]={str(i).zfill(4):"x" for i in range(count)};add(method,name+"-complete-map-"+str(count),v)
     if count:v[name][str(count-1).zfill(4)]=None;add(method,name+"-late-value-"+str(count),v)
    for nested in [{"A":3,"ZZ":None},{"A":"a","ZZ":3},{"\u0000":"valid"},{"1":"valid"},{"é":"x"},{"A":{"nested":"x"}}]:
     v=copy.deepcopy(b);v[name]=nested;add(method,name+"-map-order-"+str(len(rows)),v)
  for unknown in ["aaa","zzz","\0\n🙂","a\"\\b"]:
   v=copy.deepcopy(b);v[unknown]=False;add(method,"unknown-"+unknown,v)
  seq=[b[name] for name,_,_ in fields[method]]
  for count in range(len(seq)+3):add(method,"sequence-"+str(count),seq[:count] if count<=len(seq) else seq+[None]*(count-len(seq)))
  for index in range(len(seq)):
   v=copy.deepcopy(seq);v[index]={};add(method,"sequence-field-"+str(index),v)
  first=fields[method][0][0]
  rows.extend([(method,"duplicate-first-last-valid","{"+compact(first)+":0,"+compact(first)+":"+compact(b[first])+"}"),(method,"duplicate-first-last-invalid","{"+compact(first)+":"+compact(b[first])+","+compact(first)+":0}")])
  rows.append((method,"value-invalid-surrogate",'{"\\ud800":0}'))
  add(method,"full-debug-root","".join(chr(i) for i in range(32))+"\u0085\u200b\u2028\ufeff🙂")
  v=copy.deepcopy(b);v[first]=0;v["zzz"]=False;add(method,"earlier-type-before-unknown",v)
  v=copy.deepcopy(b);v.pop(first);v["aaa"]=False;add(method,"unknown-before-missing",v)
 for action in ["inspect","dump","restore","status","resume","INSPECT","weird","\0\n🙂",None,False,123,{},[],{"inspect":None,"dump":None}]:
  v=copy.deepcopy(base[8]);v["action"]=action;add(8,"checkpoint-action-"+str(len(rows)),v)
 for action in ["inspect","dump","restore","status","resume","weird"]:
  for _,value in variants:
   v=copy.deepcopy(base[8]);v["action"]={action:value};add(8,"checkpoint-tagged-"+str(len(rows)),v)
 for _,value in variants:
  v=copy.deepcopy(base[8]);v["expected_identity"]=value;add(8,"nested-identity-"+str(len(rows)),v)
 for name in ["pid","uid","boot_id","start_ticks"]:
  for _,value in variants:
   v=copy.deepcopy(base[8]);v["expected_identity"][name]=value;add(8,"nested-identity-field-"+str(len(rows)),v)
  v=copy.deepcopy(base[8]);v["expected_identity"].pop(name);add(8,"nested-identity-missing-"+name,v)
 for size in range(7):
  v=copy.deepcopy(base[8]);seq=[123,1000,"boot",13];v["expected_identity"]=seq[:size] if size<=4 else seq+[None]*(size-4);add(8,"nested-identity-sequence-"+str(size),v)
 for method in (1,9,10):
  for name in ("args","env"):
   if name in base[method]:
    v=copy.deepcopy(base[method]);v[name]=["\0","../value","中文"] if name=="args" else {"bad=name":"\0","9A":"x","LD_PRELOAD":"x"};add(method,"typed-before-"+name+"-policy",v)
 for size in [1048575,1048576,1048577]:
  v=copy.deepcopy(base[1]);v["stdin"]="x"*size;add(1,"stdin-whole-domain-"+str(size),v)
 rng=random.Random(0x48494150524F4345)
 for index in range(512):
  method=rng.randrange(1,13);v=copy.deepcopy(base[method])
  names=[name for name,_,_ in fields[method]]+["aaa","zzz"]
  for _ in range(rng.randrange(1,6)):
   name=rng.choice(names)
   if rng.randrange(5)==0:v.pop(name,None)
   else:v[name]=copy.deepcopy(rng.choice(variants)[1])
  add(method,"deterministic-"+str(index),v)
 return rows
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("build","oracle","output"):p.add_argument("--"+name,type=pathlib.Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);rows=cases();start=time.monotonic()
 wire="".join(compact({"method":method,"text":raw})+"\n" for method,_,raw in rows).encode()
 original=subprocess.run([str(a.oracle)],input=wire,capture_output=True,check=True,timeout=120);assert not original.stderr
 observed=[json.loads(line) for line in original.stdout.splitlines()];assert len(rows)==len(observed)
 (a.output/"original-inputs.jsonl").write_bytes(wire);(a.output/"original-results.jsonl").write_bytes(original.stdout)
 result=[];failures=[];controls=[]
 with contextlib.ExitStack() as stack:
  manifests=[a.build/"modules"/("process-public-"+name+("-v2" if name=="params" else "-v1"))/"manifest.json" for name in ("params","diagnostic")]
  modules=[stack.enter_context(NativeModule(path,manifest_sha256=hashlib.sha256(path.read_bytes()).hexdigest())) for path in manifests]
  typed=stack.enter_context(modules[0].session(output_capacity=128,workspace_capacity=67108864))
  diagnostic=stack.enter_context(modules[1].session(output_capacity=2097152,workspace_capacity=4194304))
  for index,((method,name,raw),want) in enumerate(zip(rows,observed,strict=True)):
   if "value_error" in want:result.append({"index":index,"method":method,"name":name,"status":"UPSTREAM_VALUE_DOMAIN","error":want["value_error"]});continue
   request=frame(method,want["canonical_value"].encode());out=typed(request)
   try:
    words=struct.unpack("<16Q",out);assert out[:8]==b"HPRPRS01" and words[1] in (0,1),words
    error=None
    if "typed_error" not in want:assert words[1]==0,(words,want)
    else:
     assert words[1]==1,(words,want)
     reply=diagnostic(out+request);head=struct.unpack("<8Q",reply[:64])
     assert reply[:8]==b"HPRPDR01" and head[1]==0 and head[2]==len(reply)-64 and head[3:]==(0,0,0,0,0),head
     error=reply[64:].decode();assert error==want["typed_error"],(error,want["typed_error"],words)
    result.append({"index":index,"method":method,"name":name,"status":"PASS","typed_error":error,"request_sha256":hashlib.sha256(request).hexdigest()})
   except Exception as failure:
    path=a.output/("failed-"+str(index));path.mkdir();(path/"request.bin").write_bytes(request);(path/"typed.bin").write_bytes(out)
    failures.append({"index":index,"method":method,"name":name,"error":repr(failure)});print("FAIL",method,name,repr(failure)[:600],flush=True)
  valid=frame(2,b'{"host":"x","job_id":"y"}')
  for capacity in [0,1,64,127,128,256]:
   code,out,work=modules[0].invoke_raw(valid,output_capacity=capacity,workspace_capacity=1048576,output_fill=0xC7,workspace_fill=0xD1)
   if capacity<128:assert code==0xfffffffe and out==bytes([0xC7])*capacity and work==bytes([0xD1])*1048576
   else:assert code==128 and out[:8]==b"HPRPRS01" and out[8:128]==bytes(120) and out[128:]==bytes([0xC7])*(capacity-128)
   controls.append({"case":"output-capacity","capacity":capacity,"code":code})
  for capacity in [0,1,65535,65536]:
   code,out,work=modules[0].invoke_raw(valid,output_capacity=128,workspace_capacity=capacity,output_fill=0xC7,workspace_fill=0xD1)
   h=struct.unpack("<16Q",out);assert code==128 and h[1]==2 and h[3]>capacity and work==bytes([0xD1])*capacity
   controls.append({"case":"workspace-capacity","capacity":capacity,"required":h[3]})
  invalid=[valid[:n] for n in range(64)]
  for offset,value in [(0,0),(8,0),(8,2),(16,0),(16,(1<<64)-1),(24,0),(24,13),(24,(1<<64)-1),(32,1),(40,1),(48,1),(56,1)]:
   row=bytearray(valid);struct.pack_into("<Q",row,offset,value);invalid.append(bytes(row))
  invalid.extend([valid+bytes(1),valid[:-1]])
  for index,raw in enumerate(invalid):
   code,out,work=modules[0].invoke_raw(raw,output_capacity=128,workspace_capacity=1048576,output_fill=0xC7,workspace_fill=0xD1)
   assert code==0xffffffff and out==bytes([0xC7])*128 and work==bytes([0xD1])*1048576
   controls.append({"case":"ABI-refusal","index":index,"complete_buffers_unchanged":True})
 report={"schema":"hepta.runtime.process-public-params.native.v1","status":"PASS" if not failures else "FAIL","cases":result,"failures":failures,"controls":controls,"original_oracle_sha256":hashlib.sha256(a.oracle.read_bytes()).hexdigest(),"elapsed_seconds":time.monotonic()-start,"public_handler_qualified":False,"business_checks_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
 print(json.dumps({"status":report["status"],"cases":len(rows),"native_cases":sum("value_error" not in x for x in observed),"failures":len(failures),"controls":len(controls),"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
 assert not failures
if __name__=="__main__":main()
