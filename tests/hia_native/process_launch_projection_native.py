#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify every launch span against complete original typed/Host/binding values."""
from pathlib import Path
import argparse,ctypes,hashlib,json,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
from tests.hia_native.process_start_policy_native import cases as policy_cases,compact,fixture,base,frame
SHA=lambda b:hashlib.sha256(b).hexdigest()
def rows():
 result=[row for row in policy_cases() if row[1]["mode"]==1]
 for native in [None,{role:{"executable":"/native/"+role,"sha256":str(index)*64} for index,role in enumerate(["entry","submit","observation","cancel","launcher"],1)}]:
  for platform in ["linux","macos"]:
   for mode in ["operator","isolated"]:
    config=fixture();config["hosts"]["configured"].update({"native_jobs":native,"platform":platform,"execution_mode":mode,"allow_job_network":True,"allow_detached_fallback":True})
    for resource in [False,True]:
     params={**base(),"cwd":"/","stdin":"A\0中🙂\n","env":{"Z":"last","A":"first"},"args":["a","中",""]}
     if resource:params.update(timeout_seconds=600,nice=19,cpu_quota_percent=1000,memory_max_bytes=(1<<64)-1)
     result.append(("complete-host-and-resources-"+compact([native is not None,platform,mode,resource]),{"params":compact(params),"config":config,"mode":1}))
 return result
def expect_spans(policy,binding):
 p=binding["params"];h=json.loads(policy["policy_input"])["host"]
 return [binding["binding"].encode(),p["host"].encode(),p["executable"].encode(),(p["cwd"] or "").encode(),(p["stdin"] or "").encode(),
  compact(p["args"]).encode(),compact(p["env"]).encode(),compact(list(p["env"])).encode(),p["idempotency_key"].encode(),
  h["ssh_target"].encode(),h["remote_state_dir"].encode(),compact(h["allowed_cwd_prefixes"]).encode(),compact(h.get("native_jobs")).encode(),
  compact(h["platform"]).encode(),compact(h["execution_mode"]).encode(),compact(p["timeout_seconds"]).encode(),compact(p["memory_max_bytes"]).encode(),
  compact(p["nice"] if p["nice"] is not None else 0).encode(),compact(p["cpu_quota_percent"]).encode(),compact(p["cwd"]).encode()]
def main():
 ap=argparse.ArgumentParser(description=__doc__)
 for n in ["manifest","policy-oracle","binding-oracle","output"]:ap.add_argument("--"+n,type=Path,required=True)
 a=ap.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic();cases=rows()
 first=subprocess.run([str(a.policy_oracle)],input="".join(compact(r)+"\n" for _,r in cases).encode(),capture_output=True,check=True,timeout=180)
 assert not first.stderr;(a.output/"original-policy.jsonl").write_bytes(first.stdout)
 oracle=[json.loads(l) for l in first.stdout.splitlines()];assert len(oracle)==len(cases)
 success=[i for i,r in enumerate(oracle) if r.get("result")=={"Ok":None}]
 second=subprocess.run([str(a.binding_oracle)],input="".join(compact({"text":oracle[i]["canonical_params"]})+"\n" for i in success).encode(),capture_output=True,check=True,timeout=180)
 assert not second.stderr;(a.output/"original-bindings.jsonl").write_bytes(second.stdout)
 bindings=dict(zip(success,[json.loads(l) for l in second.stdout.splitlines()],strict=True))
 results=[];failures=[];controls=[];valid=None;valid_parts=None
 with NativeModule(a.manifest,manifest_sha256=SHA(a.manifest.read_bytes())) as native:
  with native.session(output_capacity=32<<20,workspace_capacity=32<<20) as run:
   for i,((name,request),want) in enumerate(zip(cases,oracle,strict=True)):
    if "policy_input" not in want:
     results.append({"name":name,"status":"RETAINED_UPSTREAM_DOMAIN"});continue
    raw=frame(1,want["policy_input"].encode())
    try:
     header=run(raw)
     if want["result"]!={"Ok":None}:
      assert len(header)==128 and header[:8]==b"HPRXR001"
      status,size=struct.unpack_from("<2Q",header,8)
      error=ctypes.string_at(ctypes.addressof(run._output)+128,size).decode()
      assert status==1 and error==want["result"]["Err"],(status,error,want)
      results.append({"name":name,"status":"PASS","business_error":True});continue
     assert len(header)==512 and header[:8]==b"HPRLP001",header[:128]
     words=struct.unpack("<64Q",header);assert words[1]==0
     p=bindings[i]["params"];h=json.loads(want["policy_input"])["host"]
     expected=expect_spans(want,bindings[i]);cursor=512;pieces=[]
     for k,expected_part in enumerate(expected):
      at,size=struct.unpack_from("<2Q",header,160+k*16)
      assert at==cursor and size==len(expected_part),(k,at,size,cursor,len(expected_part))
      value=ctypes.string_at(ctypes.addressof(run._output)+at,size)
      assert value==expected_part,(k,value[:300],expected_part[:300])
      pieces.append({"index":k,"bytes":size,"sha256":SHA(value)})
      cursor+=size
     assert words[2]==cursor-512 and words[3]==0 and words[19]==0 and header[480:]==bytes(32)
     cpu=p["cpu_quota_percent"];memory=p["memory_max_bytes"];timeout=p["timeout_seconds"]
     flags=[26 if h["platform"]=="macos" and (cpu is not None or memory is not None) else 0,
       int(h.get("native_jobs") is not None),1 if h["platform"]=="linux" else 2,1 if h["execution_mode"]=="isolated" else 2,
       p["nice"] or 0,int(cpu is not None),cpu or 0,int(memory is not None),memory or 0,int(timeout is not None),timeout or 0,
       int(p["cwd"] is not None),int(p["stdin"] is not None),int(h["allow_job_network"]),int(h["allow_detached_fallback"])]
     assert list(words[4:19])==flags,(list(words[4:19]),flags)
     assert SHA(expected[0])==bindings[i]["digest"]
     results.append({"name":name,"status":"PASS","spans":pieces,"header_flags":flags,"binding_digest":bindings[i]["digest"]})
     if cursor<10000:valid=raw;valid_parts=(header,b"".join(expected))
    except Exception as e:
     failures.append({"name":name,"error":repr(e)})
     d=a.output/("failure-"+str(i));d.mkdir();(d/"request.bin").write_bytes(raw);(d/"original.json").write_text(compact(want))
     if i in bindings:(d/"binding.json").write_text(compact(bindings[i]))
     print("FAIL",i,name,repr(e)[:900],flush=True)
  assert valid is not None
  header,payload=valid_parts;needed=512+len(payload)
  for capacity in [0,1,127,128,511,512,needed-1,needed,needed+1,needed+512]:
   code,out,work=native.invoke_raw(valid,output_capacity=capacity,workspace_capacity=1<<20,output_fill=0xC7,workspace_fill=0xD1)
   if capacity<512:
    assert code==0xfffffffe and out==bytes([0xC7])*capacity and work==bytes([0xD1])*(1<<20)
   elif capacity<needed:
    h=struct.unpack("<64Q",out[:512]);assert code==512 and out[:8]==b"HPRLP001" and h[1]==3 and h[3]==needed and out[512:]==bytes([0xC7])*(capacity-512)
   else:
    assert code==512 and out[:512]==header and out[512:needed]==payload and out[needed:]==bytes([0xC7])*(capacity-needed)
   controls.append({"kind":"exact-output","capacity":capacity,"needed":needed})
  for capacity in [0,1,65535,65536]:
   code,out,work=native.invoke_raw(valid,output_capacity=512,workspace_capacity=capacity,output_fill=0xC7,workspace_fill=0xD1)
   h=struct.unpack("<16Q",out[:128]);assert code==128 and out[:8]==b"HPRXR001" and h[1]==2 and h[3]>capacity and out[128:]==bytes([0xC7])*384 and work==bytes([0xD1])*capacity
   controls.append({"kind":"workspace-growth","capacity":capacity,"required":h[3]})
  invalid=[valid[:i] for i in range(64)]
  for at,value in [(0,0),(8,0),(8,2),(16,0),(16,(1<<64)-1),(24,0),(24,2),(32,1),(40,1),(48,1),(56,1)]:
   raw=bytearray(valid);struct.pack_into("<Q",raw,at,value);invalid.append(bytes(raw))
  invalid.extend([valid+b"\0",valid[:-1]])
  for i,raw in enumerate(invalid):
   code,out,work=native.invoke_raw(raw,output_capacity=512,workspace_capacity=1<<20,output_fill=0xC7,workspace_fill=0xD1)
   assert code==0xffffffff and out==bytes([0xC7])*512 and work==bytes([0xD1])*(1<<20)
   controls.append({"kind":"full-frame-refusal","index":i})
 report={"schema":"hepta.runtime.process-launch-projection.native.v1","status":"PASS" if not failures else "FAIL","cases":results,"failures":failures,"controls":controls,
 "policy_oracle_sha256":SHA(a.policy_oracle.read_bytes()),"binding_oracle_sha256":SHA(a.binding_oracle.read_bytes()),"manifest_sha256":SHA(a.manifest.read_bytes()),
 "whole_success_spans_and_flags":True,"whole_original_binding_digest":True,"public_process_business_qualified":False,"elapsed_seconds":time.monotonic()-started}
 (a.output/"report.json").write_text(json.dumps(report,indent=2,ensure_ascii=False)+"\n")
 print(compact({"status":report["status"],"cases":len(cases),"success":len(bindings),"failures":len(failures),"controls":len(controls),"elapsed_seconds":report["elapsed_seconds"]}),flush=True)
 assert not failures
if __name__=="__main__":main()
