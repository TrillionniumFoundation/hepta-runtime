#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Actual HIA writes and private clock controls, plus exact request boundaries."""
import argparse,copy,hashlib,json,pathlib,subprocess,sys
sys.dont_write_bytecode=True
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","build","oracle","output"):p.add_argument("--"+n,type=pathlib.Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
 sys.path.insert(0,str(a.runtime/"tests/hia_native"))
 import continuation_certificate_core_native as core
 import continuation_certificate_params_native as params
 base=params.fixture();rows=[("base",base)]
 v=copy.deepcopy(base);cp=json.loads(v["checkpoint_json"]);cp["ignored"]="中文😀\n\t\r\0\\\"";v["checkpoint_json"]=json.dumps(cp,ensure_ascii=False,indent=2);params.bind(v);rows.append(("escaped-unicode-checkpoint",v))
 v=copy.deepcopy(base);v["rows"][0]["state_sha256"]="";rows.append(("empty-string-fragment",v))
 v=copy.deepcopy(base);v["rows"][0]["state_sha256"]="a\n\\\0";rows.append(("escape-final-fragment",v))
 base_size=len(params.compact(base).encode())
 for delta in (-1,0,1):
  v=copy.deepcopy(base);v["rows"][0]["hidden_f64_le_hex"]="0"*(8388608+delta-base_size+len(base["rows"][0]["hidden_f64_le_hex"]));rows.append(("canonical-boundary-"+str(delta),v))
 v=copy.deepcopy(rows[-1][1]);v["expected_checkpoint_sha256"]="00"*32;rows.append(("checkpoint-before-canonical-budget",v))
 v=copy.deepcopy(base);v["rows"]=[copy.deepcopy(v["rows"][0]) for _ in range(8193)];rows.append(("over-row-limit",v))
 data="".join(params.compact({"mode":mode,"text":params.compact(v)})+"\n" for _,v in rows for mode in ("solve","trace")).encode()
 ref=subprocess.run([str(a.oracle)],input=data,capture_output=True,check=True,timeout=180);assert not ref.stderr
 wants=[json.loads(x) for x in ref.stdout.splitlines()];assert len(wants)==2*len(rows)
 worker=core.NativeWorker(a.runtime,a.build);results=[]
 try:
  for i,(name,v) in enumerate(rows):
   want=wants[2*i];trace=wants[2*i+1]["writes"];got,info=worker.solve(params.compact(v).encode(),trace=True)
   expected={k:want[k] for k in ("ok","error") if k in want}
   if "ok" in got:
    got["ok"].pop("native_operation_wall_seconds");expected["ok"].pop("native_operation_wall_seconds")
   assert got==expected,(name,got,expected)
   accepted=[];size=0
   if name not in ("checkpoint-before-canonical-budget","over-row-limit"):
    for write in trace:
     n=len(write)//2
     if size+n>8388608:break
     size+=n;accepted.append(write)
   assert info["writes"]==accepted,(name,"actual Serde write boundary differs",len(info["writes"]),len(accepted),next(((j,x,y) for j,(x,y) in enumerate(zip(info["writes"],accepted)) if x!=y),None))
   results.append({"name":name,"status":"PASS","writes":len(accepted),"accepted_bytes":size,"seconds":info["seconds"],"result_sha256":core.sha(params.compact(got).encode())})
   print(name,"PASS",len(accepted),size,round(info["seconds"],3),flush=True)
  for phase in range(100,106):
   def boundary(desc,now,phase=phase):return desc[5] if desc[3]==phase else now
   got,info=worker.solve(params.compact(base).encode(),clock_override=boundary)
   want="certificate request byte/deadline budget exceeded" if phase==101 else "certificate exceeded its 30-second cooperative compute deadline"
   assert got=={"error":want},(phase,got)
   results.append({"name":"private-clock-equality-"+str(phase),"status":"PASS","physical_clock_qualification":False})
   print("private-clock-equality",phase,"PASS",flush=True)
  def post(desc,now):return desc[5]+1 if desc[3]==106 else now
  got,info=worker.solve(params.compact(base).encode(),clock_override=post)
  assert "ok" in got and got["ok"]["native_operation_wall_seconds"]>30
  results.append({"name":"no-extra-deadline-after-final-check","status":"PASS","physical_clock_qualification":False})
  report={"schema":"hepta.runtime.continuation-certificate-write-boundaries.native.v1","status":"PASS","cases":results,"original_writer_executed":True,"public_handler_qualified":False}
  (a.output/"report.json").write_text(json.dumps(report,indent=2)+"\n")
  print(json.dumps({"status":"PASS","cases":len(results)}),flush=True)
 finally:worker.close()
if __name__=="__main__":main()
