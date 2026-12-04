#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Original public input-domain boundaries through real native worker futures."""
import argparse,contextlib,copy,gc,json,pathlib,struct,subprocess,sys,time
sys.dont_write_bytecode=True
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ("runtime","build","port","worker","oracle","output"):p.add_argument("--"+name,type=pathlib.Path,required=True)
 p.add_argument("--case",action="append")
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);sys.path.insert(0,str(a.runtime/"scripts"));sys.path.insert(0,str(a.runtime/"tests/hia_native"))
 from hia_native_loader import NativeModule
 import continuation_certificate_public_native as h
 import continuation_certificate_params_native as fixture
 base=fixture.fixture();max_payload=134217696;old_payload=16777216-64
 def canonical(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(",",":"))
 def checkpoint(size):
  obj=copy.deepcopy(base);obj["checkpoint_json"]=""
  n=size-len(canonical(obj).encode());assert n>=0
  obj["checkpoint_json"]="x"*n
  raw=canonical(obj);assert len(raw.encode())==size;return raw
 def row(wrong=False):
  obj=copy.deepcopy(base);obj["rows"][0]["hidden_f64_le_hex"]="0"*(40<<20)
  if wrong:obj["expected_checkpoint_sha256"]="00"*32
  return canonical(obj)
 cases=[("old-input-minus-one",lambda:checkpoint(old_payload-1)),
        ("old-input-equal",lambda:checkpoint(old_payload)),
        ("old-input-plus-one",lambda:checkpoint(old_payload+1)),
        ("row-projection-over-64MiB",lambda:row(False)),
        ("checkpoint-hash-before-large-canonical-budget",lambda:row(True)),
        ("original-value-output-maximum",lambda:checkpoint(max_payload)),
        ("original-value-maximum-unknown-key",lambda:canonical({"x"*(max_payload-6):0}))]
 if a.case:cases=[x for x in cases if x[0] in a.case];assert len(cases)==len(a.case)
 worker=json.loads((a.worker/"component.json").read_bytes());checks=[]
 with contextlib.ExitStack() as stack:
  mods=[]
  for name in ("certificate-public-gateway-v3","certificate-public-params-callable-v1","certificate-public-diagnostic-callable-v1","certificate-public-value-v1"):
   path=a.build/"modules"/name/"manifest.json";mods.append(stack.enter_context(NativeModule(path,manifest_sha256=h.sha(path.read_bytes()))))
  pure=[h.Pure(m) for m in mods[1:3]];value=h.Pure(mods[3],True);bridge=h.Bridge(a.runtime,a.port,a.output/"bridge")
  for name,build in cases:
   started=time.monotonic();raw=build();print("START",name,len(raw),flush=True)
   encoded=raw.encode()
   oracle_input=json.dumps({"mode":"public_handler","text":raw,"modern":True},ensure_ascii=False,separators=(",",":")).encode()+b"\n"
   got=subprocess.run([str(a.oracle)],input=oracle_input,capture_output=True,check=True,timeout=180)
   assert not got.stderr;want=json.loads(got.stdout);del oracle_input,got
   assert "canonical_value" in want,(name,sorted(want));assert want["canonical_value"]==raw
   encoded_sha=h.sha(encoded)
   _,wire=value.run(b"HJSMS002"+struct.pack("<2Q",1,len(encoded))+encoded)
   assert h.q(wire,8)==0 and wire[32:]==encoded,(name,"original Value domain",wire[:32])
   del wire,want["canonical_value"],raw
   before=bridge.starts;request=h.Request(mods[0],pure,bridge,encoded,version=3,caps=b'{"sampling":{}}');result=request.wait()
   h.compare_result(result,want,worker)
   if want["kind"]==1:assert bridge.starts==before and [x["target"] for x in request.calls]==[0,1]
   else:assert bridge.starts==before+1 and [x["target"] for x in request.calls]==[0,2]
   check={"name":name,"status":"PASS","canonical_bytes":len(encoded),"canonical_sha256":encoded_sha,
      "original_result":want,"calls":request.calls,"seconds":time.monotonic()-started,
      "public_stdio_qualified":False}
   checks.append(check);(a.output/"partial.json").write_text(json.dumps(checks,indent=2)+"\n")
   print(json.dumps({k:check[k] for k in ("name","status","canonical_bytes","seconds")}),flush=True)
   del request,encoded,result,want;gc.collect()
  bridge.close()
 report={"schema":"hepta.runtime.continuation-certificate-public-wide.v1","status":"PASS","cases":checks,"compiler_limits_unchanged":True,
    "worker_deadline_seconds":30,"canonical_business_budget":8388608,"public_value_max_bytes":max_payload,
    "port_sha256":json.loads((a.port/"component.json").read_bytes())["executable_sha256"],
    "worker_sha256":worker["executable_sha256"],"public_stdio_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,indent=2)+"\n");print(json.dumps({"status":"PASS","cases":len(checks)}),flush=True)
if __name__=="__main__":main()
