#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify the complete HIA RequestBinding against unchanged original Rust."""
from pathlib import Path
import argparse,contextlib,ctypes,hashlib,json,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
from tests.hia_native.process_public_params_native import cases as original_cases,frame,compact
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
def cases():
 rows=[(name,raw) for method,name,raw in original_cases() if method==1]
 base={"host":"configured","executable":"/usr/bin/python3","idempotency_key":"same-original-key"}
 texts=["", "".join(chr(i) for i in range(32)),"/\"\\","中🙂é\u2028\u2029\ufeff",
        "e\u0301","\u0085\u200b",chr(0x10ffff)]
 for i,text in enumerate(texts):
  value={**base,"args":[text,text+"tail"],"env":{text:"value",text+"z":text},"cwd":text,"stdin":text}
  rows.append(("complete-string-"+str(i),compact(value)))
 for field in ["host","executable","cwd","stdin"]:
  value={**base,field:"x"*(4*1024*1024)}
  rows.append(("wide-string-"+field,compact(value)))
 for value in [0,1,(1<<64)-1]:
  rows.append(("u64-full-"+str(value),compact({**base,"timeout_seconds":value,"memory_max_bytes":value})))
 rows.extend([
 ("raw-escaped-string",'{"host":"\\u0061","executable":"\\/x","stdin":"\\u0000\\b\\f\\n\\r\\t\\uD83D\\uDE42","env":{"z":"1","a":"2"}}'),
 ("duplicate-final-fields",'{"host":false,"host":"a","executable":"/x","stdin":0,"stdin":"final","env":{"z":"1","a":"old","a":"new"}}'),
 ("numeric-raw-negative-zero",'{"host":"a","executable":"/x","timeout_seconds":-0}'),
 ])
 return rows
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("manifest","diagnostic-manifest","oracle","output"):p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic();rows=cases()
 wire="".join(compact({"text":raw})+"\n" for _,raw in rows).encode()
 original=subprocess.run([str(a.oracle)],input=wire,capture_output=True,check=True,timeout=120)
 assert not original.stderr
 observed=[json.loads(line) for line in original.stdout.splitlines()];assert len(rows)==len(observed)
 (a.output/"original-inputs.jsonl").write_bytes(wire);(a.output/"original-results.jsonl").write_bytes(original.stdout)
 results=[];failures=[];controls=[]
 with contextlib.ExitStack() as stack:
  module=stack.enter_context(NativeModule(a.manifest,manifest_sha256=SHA(a.manifest.read_bytes())))
  diagnostic=stack.enter_context(NativeModule(a.diagnostic_manifest,manifest_sha256=SHA(a.diagnostic_manifest.read_bytes())))
  run=stack.enter_context(module.session(output_capacity=8<<20,workspace_capacity=16<<20))
  diag=stack.enter_context(diagnostic.session(output_capacity=2<<20,workspace_capacity=4<<20))
  for index,((name,raw),want) in enumerate(zip(rows,observed,strict=True)):
   if "value_error" in want:
    results.append({"index":index,"name":name,"status":"UPSTREAM_VALUE_DOMAIN"});continue
   request=frame(1,want["canonical_value"].encode())
   try:
    header=run(request);assert len(header)==128
    words=struct.unpack("<16Q",header);assert header[:8]==b"HPRVRS01"
    if "typed_error" in want:
     assert words[1]==1,words
     d=diag(b"HPRPRS01"+header[8:]+request)
     assert d[:8]==b"HPRPDR01" and struct.unpack_from("<Q",d,8)[0]==0
     assert d[64:].decode()==want["typed_error"],(d[64:].decode(),want["typed_error"])
     results.append({"index":index,"name":name,"status":"PASS","typed_error":want["typed_error"]});continue
    assert words[1]==0 and words[2]<=run.output_capacity-128,words
    actual=ctypes.string_at(ctypes.addressof(run._output)+128,words[2])
    expected=want["binding"].encode()
    assert actual==expected,(actual[:500],expected[:500])
    assert SHA(actual)==want["digest"],(SHA(actual),want["digest"])
    results.append({"index":index,"name":name,"status":"PASS","bytes":len(actual),"sha256":SHA(actual)})
   except Exception as error:
    failures.append({"index":index,"name":name,"error":repr(error)})
    failed=a.output/("failed-"+str(index));failed.mkdir();(failed/"request.bin").write_bytes(request)
    (failed/"original.json").write_text(json.dumps(want,ensure_ascii=False))
    print("FAIL",name,repr(error)[:800],flush=True)
  valid=frame(1,b'{"executable":"/bin/true","host":"configured"}')
  with module.session(output_capacity=4096,workspace_capacity=1<<20) as complete:
   header=complete(valid);words=struct.unpack("<16Q",header);needed=128+words[2];payload=ctypes.string_at(ctypes.addressof(complete._output)+128,words[2])
  for cap in [0,1,64,127,128,needed-1,needed,needed+1,needed+512]:
   code,out,work=module.invoke_raw(valid,output_capacity=cap,workspace_capacity=1<<20,output_fill=0xC7,workspace_fill=0xD1)
   if cap<128:
    assert code==0xfffffffe and out==bytes([0xC7])*cap and work==bytes([0xD1])*(1<<20)
   elif cap<needed:
    h=struct.unpack("<16Q",out[:128]);assert code==128 and out[:8]==b"HPRVRS01" and h[1]==3 and h[3]==needed and out[128:]==bytes([0xC7])*(cap-128)
   else:
    h=struct.unpack("<16Q",out[:128]);assert code==128 and h[1]==0 and h[2]==len(payload) and out[128:needed]==payload and out[needed:]==bytes([0xC7])*(cap-needed)
   controls.append({"kind":"exact-output","capacity":cap,"required":needed,"code":code})
  for cap in [0,1,65535,65536]:
   code,out,work=module.invoke_raw(valid,output_capacity=128,workspace_capacity=cap,output_fill=0xC7,workspace_fill=0xD1)
   h=struct.unpack("<16Q",out);assert code==128 and out[:8]==b"HPRVRS01" and h[1]==2 and h[3]>cap and work==bytes([0xD1])*cap
   controls.append({"kind":"workspace-growth","capacity":cap,"required":h[3]})
  invalid=[valid[:n] for n in range(64)]
  for off,value in [(0,0),(8,0),(8,2),(16,0),(16,(1<<64)-1),(24,0),(24,2),(24,12),(32,1),(40,1),(48,1),(56,1)]:
   row=bytearray(valid);struct.pack_into("<Q",row,off,value);invalid.append(bytes(row))
  invalid.extend([valid+b"\0",valid[:-1]])
  for index,request in enumerate(invalid):
   code,out,work=module.invoke_raw(request,output_capacity=128,workspace_capacity=1<<20,output_fill=0xC7,workspace_fill=0xD1)
   assert code==0xffffffff and out==bytes([0xC7])*128 and work==bytes([0xD1])*(1<<20)
   controls.append({"kind":"full-ABI-refusal","index":index,"complete_buffers_unchanged":True})
 report={"schema":"hepta.runtime.process-request-binding.native.v1","status":"PASS" if not failures else "FAIL",
  "cases":results,"failures":failures,"controls":controls,"oracle_sha256":SHA(a.oracle.read_bytes()),
  "manifest_sha256":SHA(a.manifest.read_bytes()),"elapsed_seconds":time.monotonic()-started,
  "whole_original_request_binding_and_sha256":True,"public_process_business_qualified":False}
 (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
 print(json.dumps({"status":report["status"],"cases":len(rows),"native":len(results)-sum(r["status"]=="UPSTREAM_VALUE_DOMAIN" for r in results),"successful_bindings":sum("sha256" in r for r in results),"controls":len(controls),"failures":len(failures),"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
 assert not failures
if __name__=="__main__":main()
