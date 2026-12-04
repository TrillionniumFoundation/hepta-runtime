#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compare every complete typed diagnostic with unchanged Rust from_value."""
import argparse,contextlib,copy,hashlib,importlib.util,json,pathlib,struct,subprocess,sys,time
sys.dont_write_bytecode=True
def sha(b):return hashlib.sha256(b).hexdigest()
def mod(p,n):
 s=importlib.util.spec_from_file_location(n,p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def compact(x):return json.dumps(x,ensure_ascii=False,separators=(",",":"))
def cases(p):
 b=p.fixture();out=[("base",p.compact(b))]
 def add(name,v):out.append((name,compact(v)))
 for name,v in (("null",None),("false",False),("true",True),("int",1),("negative",-1),("float",1.5),("string","x\u0000\u2028🙂"),("empty-map",{}),("empty-array",[])):
  add("root-"+name,v)
 for scope,fields in (("root",p.OUTER),("source",p.SOURCE),("row",p.ROW)):
  original=b if scope=="root" else b["source"] if scope=="source" else b["rows"][0]
  def location(v):return v if scope=="root" else v["source"] if scope=="source" else v["rows"][0]
  for key in fields:
   v=copy.deepcopy(b);del location(v)[key];add(scope+"-missing-"+key,v)
   for label,value in (("null",None),("false",False),("integer",1),("negative",-1),("float",1.5),("string","bad\u0000\u2028\u200b🙂"),("array",[]),("object",{})):
    v=copy.deepcopy(b);location(v)[key]=value;add(scope+"-"+key+"-"+label,v)
  for key in ("aaa","zzz","\u0000\n\u2028🙂"):
   v=copy.deepcopy(b);location(v)[key]=False;add(scope+"-unknown-"+key,v)
  seq=[original[k] for k in fields]
  for length in range(len(seq)+2):
   v=copy.deepcopy(b);s=seq[:length] if length<=len(seq) else seq+[None]
   if scope=="root":v=s
   elif scope=="source":v["source"]=s
   else:v["rows"][0]=s
   add(scope+"-sequence-"+str(length),v)
 for length in range(8):
  v=copy.deepcopy(b);v["rows"][0]["legal"]=[True]*length;add("legal-length-"+str(length),v)
 for i in range(6):
  for label,value in (("null",None),("int",1),("string","\u0000\u2028🙂"),("array",[])):
   v=copy.deepcopy(b);v["rows"][0]["legal"][i]=value;add("legal-"+str(i)+"-"+label,v)
 for path in (("source","fit_id"),("row","source_row"),("row","target_action"),("row","competitor_action")):
  for value in (-9223372036854775808,-1,-0.0,0,255,256,4294967295,4294967296,18446744073709551615,1e20,1e-320):
   v=copy.deepcopy(b);(v["source"] if path[0]=="source" else v["rows"][0])[path[1]]=value;add("-".join(path)+"-range-"+repr(value),v)
 for name,v in p.cases():
  out.append(("retained-"+name,v))
 v=copy.deepcopy(b);v["semantics"]="wrong";v["source"]["fit_id"]=-1;add("typed-before-semantic-business",v)
 v=copy.deepcopy(b);v["rows"]=[copy.deepcopy(b["rows"][0]) for _ in range(8193)];v["rows"][-1]["competitor_action"]=None;add("late-type-before-row-budget",v)
 v=copy.deepcopy(b);v["rows"]=[copy.deepcopy(b["rows"][0]) for _ in range(8193)];add("whole-typed-over-row-budget",v)
 v=copy.deepcopy(b);v["rows"]=[];add("typed-empty-rows",v)
 v=copy.deepcopy(b);v["checkpoint_json"]="x"*1048577;add("typed-large-checkpoint",v)
 v=copy.deepcopy(b);v["zzz"]="unused";v["checkpoint_json"]=1;add("earlier-value-before-later-unknown",v)
 v=copy.deepcopy(b);del v["semantics"];v["checkpoint_json"]=1;add("value-error-before-missing",v)
 return out
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","build","oracle","output"):p.add_argument("--"+n,type=pathlib.Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True);sys.path.insert(0,str(a.runtime/"scripts"))
 from hia_native_loader import NativeModule
 fixture=mod(a.runtime/"tests/hia_native/continuation_certificate_params_native.py","fixture")
 rows=cases(fixture);wire=b"\n".join(compact({"mode":"public_params","text":s}).encode() for _,s in rows)+b"\n"
 original=subprocess.run([str(a.oracle)],input=wire,capture_output=True,check=True,timeout=120);assert not original.stderr
 observations=[json.loads(v) for v in original.stdout.splitlines()];assert len(rows)==len(observations)
 (a.output/"original-inputs.jsonl").write_bytes(wire);(a.output/"original-results.jsonl").write_bytes(original.stdout)
 with contextlib.ExitStack() as stack:
  manifests=[a.build/"modules"/("continuation-certificate-public-"+n+"-v1")/"manifest.json" for n in ("params","diagnostic")]
  modules=[stack.enter_context(NativeModule(p,manifest_sha256=sha(p.read_bytes()))) for p in manifests]
  typed=stack.enter_context(modules[0].session(output_capacity=128,workspace_capacity=67108864))
  diagnostic=stack.enter_context(modules[1].session(output_capacity=1048576,workspace_capacity=2097152))
  results=[];failures=[]
  for (name,_),want in zip(rows,observations,strict=True):
   try:
    if "value_error" in want:
     results.append({"name":name,"status":"UPSTREAM_VALUE_DOMAIN","original_error":want["value_error"]});continue
    raw=want["canonical_value"].encode();frame=struct.pack("<8Q",int.from_bytes(b"HCTPRQ01","little"),1,len(raw),0,0,0,0,0)+raw
    response=typed(frame);h=struct.unpack("<16Q",response);assert response[:8]==b"HCTPRS01" and h[1] in (0,1),h
    if "typed_error" not in want:
     assert h[1]==0,(h,want);got=None
    else:
     assert h[1]==1,(h,want)
     rendered=diagnostic(response+frame);head=struct.unpack("<8Q",rendered[:64])
     assert rendered[:8]==b"HCTPDR01" and head[1]==0 and head[2]==len(rendered)-64 and head[3:]==(0,0,0,0,0),head
     got=rendered[64:].decode();assert got==want["typed_error"],(got,want["typed_error"],h)
    results.append({"name":name,"status":"PASS","typed_error":got,"canonical_sha256":sha(raw)})
   except Exception as e:
    failures.append({"name":name,"exception":repr(e)});results.append({"name":name,"status":"FAIL"});print("FAIL",name,repr(e)[:600],flush=True)
 report={"schema":"hepta.runtime.continuation-certificate-public-params.native.v1","status":"FAIL" if failures else "PASS","cases":results,"failures":failures,"public_handler_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
 print(json.dumps({"status":report["status"],"cases":len(rows),"native_cases":sum(x["status"]!="UPSTREAM_VALUE_DOMAIN" for x in results),"failures":len(failures)}),flush=True)
 assert not failures
if __name__=="__main__":main()
