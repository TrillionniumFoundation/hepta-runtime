#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare original typed parameters, full public load_record id admission, and retained APIs."""
from pathlib import Path
import argparse,contextlib,copy,hashlib,json,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
from tests.hia_native.process_public_params_native import cases,bases,compact,frame
SHA=lambda b:hashlib.sha256(b).hexdigest()
WORD=lambda b,n:struct.unpack_from("<Q",b,n)[0]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["manifest","prior-manifest","typed-oracle","record-oracle","record-proof","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic()
 rows=cases();assert len(rows)==2154
 ids=["",".","..","...","@","_","-","a.b_c-d@7","a/b","a\\b","a\nb","\0"," ","中","🙂",None,False,0]
 for unit in ["x","中","🙂"]:
  for n in [1,31,32,63,64,127,128,129,8193]:ids.append(unit*n)
 ids += ["x"*(9<<20)]
 for method in [2,3,4,5]:
  for i,value in enumerate(ids):
   v=copy.deepcopy(bases()[method]);v["job_id"]=value;rows.append((method,"original-id-"+str(method)+"-"+str(i),compact(v)))
 for value in [None,0,1,9,10,29,30,31,4294967295,(1<<64)-1,-1,1.0,30.0,True,"10",[],{}]:
  v=copy.deepcopy(bases()[4]);v["timeout_seconds"]=value;rows.append((4,"original-wait-"+str(len(rows)),compact(v)))
 v=copy.deepcopy(bases()[4]);v["host"]=False;v["job_id"]="";rows.append((4,"typed-before-empty-id",compact(v)))
 wire="".join(compact(dict(method=m,text=t))+"\n"for m,_,t in rows).encode()
 original=subprocess.run([str(a.typed_oracle)],input=wire,capture_output=True,check=True,timeout=120);assert not original.stderr
 wants=[json.loads(x)for x in original.stdout.splitlines()];assert len(wants)==len(rows)
 (a.output/"typed-inputs.jsonl").write_bytes(wire);(a.output/"typed-results.jsonl").write_bytes(original.stdout)
 proof=json.loads(a.record_proof.read_bytes());assert proof["whole_original_reader"]and proof["whole_public_load_record"]and SHA(a.record_oracle.read_bytes())==proof["executable"]["sha256"]
 identifiers=sorted({v["typed_value"]["job_id"]for (m,_,_),v in zip(rows,wants,strict=True)if 2<=m<=5 and "typed_value"in v})
 state=a.output/"record-state";state.mkdir(mode=0o700)
 record_wire=b"".join(json.dumps(dict(state_hex=str(state).encode().hex(),id=identifier)).encode()+b"\n"for identifier in identifiers)
 original=subprocess.run([str(a.record_oracle)],input=record_wire,capture_output=True,check=True,timeout=120);assert not original.stderr
 validations=[json.loads(x)for x in original.stdout.splitlines()];assert len(validations)==len(identifiers)
 (a.output/"record-id-inputs.jsonl").write_bytes(record_wire);(a.output/"record-id-results.jsonl").write_bytes(original.stdout)
 admitted={}
 for identifier,validation in zip(identifiers,validations,strict=True):
  invalid="invalid job id "+chr(96)+identifier+chr(96);unknown="unknown or invalid durable job "+chr(96)+identifier+chr(96)
  assert validation["ok"]is False and validation["error"]in[invalid,unknown],(identifier,validation)
  admitted[identifier]=int(validation["error"]==unknown)
 pins={str(q):dict(bytes=q.stat().st_size,sha256=SHA(q.read_bytes()))for q in [Path(__file__),a.manifest,a.prior_manifest,a.typed_oracle,a.record_oracle,a.record_proof,ROOT/"src/mcp/runtime/jobs.rs",ROOT/"native/process_reference_params.hepta",ROOT/"native/process_key_projection.hepta"]}
 counts={};results=[];controls=[];report=dict(status="RUNNING")
 def count(k):counts[k]=counts.get(k,0)+1
 try:
  with contextlib.ExitStack()as stack:
   old=stack.enter_context(NativeModule(a.prior_manifest,manifest_sha256=SHA(a.prior_manifest.read_bytes())))
   new=stack.enter_context(NativeModule(a.manifest,manifest_sha256=SHA(a.manifest.read_bytes())))
   previous=stack.enter_context(old.session(output_capacity=12<<20,workspace_capacity=64<<20))
   current=stack.enter_context(new.session(output_capacity=12<<20,workspace_capacity=64<<20))
   for i,((method,label,raw),want)in enumerate(zip(rows,wants,strict=True)):
    if "value_error"in want:count("original_Value_domain");continue
    request=frame(method,want["canonical_value"].encode())
    for magic in [b"HPRPRQ01",b"HPRPPQ01",b"HPRPPQ02"]:
     source=magic+request[8:];assert current(source)==previous(source),(i,label,magic,"retained complete output");count("retained_complete_responses")
    before=previous(b"HPRPPQ01"+request[8:]);got=current(b"HPRPPQ03"+request[8:])
    valid=delay=0
    if "typed_error"in want:
     assert got==before and got[:8]==b"HPRPRS01",(label,"typed error precedence");count("complete_typed_errors")
    else:
     typed=want["typed_value"]
     if 2<=method<=5:valid=admitted[typed["job_id"]]
     if method==4:delay=min(10 if typed["timeout_seconds"]is None else typed["timeout_seconds"],30)
     expected=bytearray(before);expected[:8]=b"HPRPXR03";struct.pack_into("<Q",expected,64,valid);struct.pack_into("<Q",expected,72,delay)
     assert got==expected,(i,label,got[:128],expected[:128]);count("complete_reference_projections")
     if method==4:count("original_wait_values")
    results.append(dict(index=i,name=label,method=method,status="PASS",request_sha256=SHA(request),response_sha256=SHA(got),id_valid=valid,wait_seconds=delay))
   sample=frame(2,b'{"host":"x","job_id":"y"}')
   for magic in [b"HPRPRQ01",b"HPRPPQ01",b"HPRPPQ02"]:
    for oc in [0,1,31,32,64,127,128,129,130,256]:
     for wc in [0,1,65535,65536,1<<20]:
      source=magic+sample[8:]
      a0=old.invoke_raw(source,output_capacity=oc,workspace_capacity=wc,output_fill=0xc7,workspace_fill=0xd1)
      a1=new.invoke_raw(source,output_capacity=oc,workspace_capacity=wc,output_fill=0xc7,workspace_fill=0xd1)
      assert a0==a1,(magic,oc,wc,"whole buffers");count("retained_whole_buffers")
   for oc in [0,1,31,32,64,127,128,129,130,256]:
    a0=old.invoke_raw(b"HPRPPQ01"+sample[8:],output_capacity=oc,workspace_capacity=1<<20,output_fill=0xc7,workspace_fill=0xd1)
    a1=new.invoke_raw(b"HPRPPQ03"+sample[8:],output_capacity=oc,workspace_capacity=1<<20,output_fill=0xc7,workspace_fill=0xd1)
    if oc<130:assert a0==a1,(oc,"growth output unchanged")
    else:
     expected=bytearray(a0[1]);expected[:8]=b"HPRPXR03";struct.pack_into("<Q",expected,64,1)
     assert a1[0]==a0[0]and a1[1]==expected and a1[2]==a0[2]
    count("reference_whole_output_controls")
   malformed=[sample[:n]for n in range(64)]
   for at,value in [(8,0),(8,2),(16,0),(16,(1<<64)-1),(24,0),(24,13),(32,1),(40,1),(48,1),(56,1)]:
    x=bytearray(sample);struct.pack_into("<Q",x,at,value);malformed.append(bytes(x))
   malformed += [sample+b"x",sample[:-1]]
   for source in malformed:
    oldsource=b"HPRPPQ01"+source[8:]if len(source)>=8 else source
    newsource=b"HPRPPQ03"+source[8:]if len(source)>=8 else source
    a0=old.invoke_raw(oldsource,output_capacity=128,workspace_capacity=1<<20,output_fill=0xc7,workspace_fill=0xd1)
    a1=new.invoke_raw(newsource,output_capacity=128,workspace_capacity=1<<20,output_fill=0xc7,workspace_fill=0xd1)
    assert a0==a1 and a1[0]==0xffffffff;count("reference_whole_malformed_controls")
  assert pins=={q:dict(bytes=Path(q).stat().st_size,sha256=SHA(Path(q).read_bytes()))for q in pins}
  report.update(status="PASS",schema="hepta.runtime.process-reference-params.native.v1",original_cases=2154,total_cases=len(rows),original_complete_id_decisions=len(admitted),counts=counts,source_inputs=pins,seconds=time.monotonic()-start,public_status_wait=False)
 except BaseException as ex:report.update(status="FAILED",error=repr(ex),traceback=traceback.format_exc(),counts=counts,source_inputs=pins,seconds=time.monotonic()-start);raise
 finally:
  (a.output/"observations.json").write_text(json.dumps(results,indent=2)+"\n");(a.output/"report.json").write_text(json.dumps(report,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in["source_inputs","traceback"]}),flush=True)
if __name__=="__main__":main()
