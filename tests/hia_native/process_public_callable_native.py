#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare complete original Process cases and all wrapper buffers with the qualified owners."""
from pathlib import Path
import argparse,contextlib,hashlib,json,struct,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
from tests.hia_native.process_public_params_native import frame
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ["build","qualified","output"]:p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 build=json.loads((a.build/"report.json").read_bytes());assert build["status"]=="PASS"
 prior=json.loads((a.qualified/"report.json").read_bytes());assert prior["status"]=="PASS" and not prior["failures"]
 inputs=[json.loads(line) for line in (a.qualified/"original-inputs.jsonl").read_bytes().splitlines()]
 answers=[json.loads(line) for line in (a.qualified/"original-results.jsonl").read_bytes().splitlines()]
 assert len(inputs)==len(answers)==len(prior["cases"])==2154
 started=time.monotonic();cases=[];controls=[];upstream=[]
 with contextlib.ExitStack() as stack:
  names=["params","diagnostic","params_callable","diagnostic_callable"]
  paths=[Path(build["members"][name]["manifest"]) for name in names]
  for name,path in zip(names,paths,strict=True):assert SHA(path.read_bytes())==build["members"][name]["manifest_sha256"]
  modules=[stack.enter_context(NativeModule(path,manifest_sha256=SHA(path.read_bytes()))) for path in paths]
  sessions=[stack.enter_context(module.session(output_capacity=128 if i%2==0 else 2097152,
    workspace_capacity=67108864 if i%2==0 else 4194304)) for i,module in enumerate(modules)]
  for index,(query,want,old) in enumerate(zip(inputs,answers,prior["cases"],strict=True)):
   assert old["index"]==index and old["method"]==query["method"]
   if "value_error" in want:
    assert old["status"]=="UPSTREAM_VALUE_DOMAIN";upstream.append(index);continue
   assert old["status"]=="PASS"
   request=frame(query["method"],want["canonical_value"].encode())
   assert SHA(request)==old["request_sha256"]
   original=sessions[0](request);actual=sessions[2](request);assert actual==original,(index,"whole typed frame")
   assert len(actual)==128 and actual[:8]==b"HPRPRS01"
   row={"index":index,"method":query["method"],"typed_sha256":SHA(actual)}
   if "typed_error" in want:
    assert struct.unpack_from("<Q",actual,8)[0]==1
    old_diag=sessions[1](original+request);new_diag=sessions[3](actual+request)
    assert old_diag==new_diag and new_diag[64:].decode()==want["typed_error"],(index,"complete original diagnostic")
    row["diagnostic_sha256"]=SHA(new_diag)
   else:assert actual[8:128]==bytes(120)
   cases.append(row)
  valid=frame(inputs[0]["method"],answers[0]["canonical_value"].encode())
  error_request=frame(inputs[1]["method"],answers[1]["canonical_value"].encode())
  diagnostic=sessions[0](error_request)+error_request
  for role,request,minimum,magic in [(0,valid,128,b"HPRPRS01"),(1,diagnostic,64,b"HPRPDR01")]:
   invalid=[request[:0],request[:31],request[:63],request+b"\x00"]
   altered=bytearray(request);altered[0]^=1;invalid.append(bytes(altered))
   for req_index,req in enumerate([request]+invalid):
    dimensions=[(oc,wc) for oc in [0,1,31,32,63,64,127,128,256] for wc in [0,1,65535,65536,1048576]] if req_index==0 else [(32,1048576),(256,1048576)]
    for oc,wc in dimensions:
     raw,out,work=modules[role].invoke_raw(req,output_capacity=oc,workspace_capacity=wc,output_fill=0xC7,workspace_fill=0xD1)
     got,gout,gwork=modules[role+2].invoke_raw(req,output_capacity=oc,workspace_capacity=wc,output_fill=0xC7,workspace_fill=0xD1)
     expected=bytearray(out);code=raw;kind=required=0
     if raw==0xFFFFFFFE and 32<=oc<minimum:kind=2;required=minimum
     elif raw==minimum:
      assert out[:8]==magic
      status=struct.unpack_from("<Q",out,8)[0]
      if status in [2,3]:
       required=struct.unpack_from("<Q",out,24)[0];assert required>(wc if status==2 else oc);kind=status-1
     if kind:
      expected[:32]=struct.pack("<8sQQQ",b"HGRWS002",kind,required,0);code=0xFFFFFFD0
     assert got==code and gout==expected and gwork==work,(role,req_index,oc,wc,raw,got,kind,required)
     controls.append({"role":role,"request_index":req_index,"output_capacity":oc,"workspace_capacity":wc,
      "raw_return":raw,"callable_return":got,"grow_kind":kind,"required":required,
      "whole_output_sha256":SHA(gout),"whole_workspace_sha256":SHA(gwork)})
 report={"schema":"hepta.runtime.process-public-callable.native.v1","status":"PASS","cases":cases,
  "upstream_value_domain":upstream,"controls":controls,"elapsed_seconds":time.monotonic()-started,
  "qualified_report_sha256":SHA((a.qualified/"report.json").read_bytes()),
  "original_inputs_sha256":SHA((a.qualified/"original-inputs.jsonl").read_bytes()),
  "original_results_sha256":SHA((a.qualified/"original-results.jsonl").read_bytes()),
  "build_report_sha256":SHA((a.build/"report.json").read_bytes()),"public_process_business_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
 print(json.dumps({"status":"PASS","native_case_comparisons":len(cases),"retained_upstream_cases":len(upstream),
  "whole_buffer_controls":len(controls),"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
if __name__=="__main__":main()
