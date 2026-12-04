#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Retain every original typed case and compare the explicit decoded projection with Rust."""
from pathlib import Path
import argparse,contextlib,copy,ctypes,hashlib,json,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
from tests.hia_native.process_public_params_native import cases,bases,compact,frame
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["params-manifest","diagnostic-manifest","projection-manifest","oracle","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic();rows=cases();assert len(rows)==2154
 base=bases()
 for method in range(1,11):
  for value in ["","x\0\n\t\b\f\r\\\"中🙂","\u0085\u200b\u2028\ufeff",None]:
   v=copy.deepcopy(base[method]);v["host"]=value;rows.append((method,"project-host-"+str(len(rows)),compact(v)))
 for method in range(2,6):
  for value in ["","\0\n\\\"中🙂","y"*8193]:
   v=copy.deepcopy(base[method]);v["job_id"]=value;rows.append((method,"project-job-"+str(len(rows)),compact(v)))
 v=copy.deepcopy(base[1]);v["host"]="x"*(9<<20)+"中🙂";rows.append((1,"wide-complete-host",compact(v)))
 wire="".join(compact(dict(method=method,text=raw))+"\n"for method,_,raw in rows).encode()
 original=subprocess.run([str(a.oracle)],input=wire,capture_output=True,check=True,timeout=120);assert not original.stderr
 wants=[json.loads(line)for line in original.stdout.splitlines()];assert len(wants)==len(rows)
 (a.output/"original-inputs.jsonl").write_bytes(wire);(a.output/"original-results.jsonl").write_bytes(original.stdout)
 result=[];controls=[];native=errors=projected=upstream=0
 with contextlib.ExitStack()as stack:
  old_manifest=a.params_manifest;diag_manifest=a.diagnostic_manifest
  old=stack.enter_context(NativeModule(old_manifest,manifest_sha256=SHA(old_manifest.read_bytes())))
  new=stack.enter_context(NativeModule(a.projection_manifest,manifest_sha256=SHA(a.projection_manifest.read_bytes())))
  diag=stack.enter_context(NativeModule(diag_manifest,manifest_sha256=SHA(diag_manifest.read_bytes())))
  previous=stack.enter_context(old.session(output_capacity=128,workspace_capacity=64<<20))
  retained=stack.enter_context(new.session(output_capacity=128,workspace_capacity=64<<20))
  current=stack.enter_context(new.session(output_capacity=12<<20,workspace_capacity=64<<20))
  diagnostic=stack.enter_context(diag.session(output_capacity=2<<20,workspace_capacity=4<<20))
  for index,((method,label,raw),want)in enumerate(zip(rows,wants,strict=True)):
   if "value_error"in want:
    upstream+=1;result.append(dict(index=index,method=method,name=label,domain="unchanged original Value parser",status="UPSTREAM_VALUE_DOMAIN"));continue
   request=frame(method,want["canonical_value"].encode());before=previous(request);same=retained(request);assert same==before,(index,label,"retained whole output")
   value=current(b"HPRPPQ01"+request[8:]);native+=1
   if "typed_error"in want:
    assert value==before and value[:8]==b"HPRPRS01" and struct.unpack_from("<Q",value,8)[0]==1,(index,label,"typed error")
    error=diagnostic(value+request)[64:].decode();assert error==want["typed_error"],(index,label,error,want["typed_error"]);errors+=1
   else:
    typed=want["typed_value"];host=typed.get("host")if method<=10 else None;job=typed.get("job_id")if 2<=method<=5 else None
    hb=host.encode()if host is not None else b"";jb=job.encode()if job is not None else b""
    header=b"HPRPXR01"+PACK(0,len(hb)+len(jb),method,int(host is not None),len(hb),int(job is not None),len(jb),0,0,0,0,0,0,0,0)
    assert len(header)==128 and value==header+hb+jb,(index,label,"complete original typed projection",value[:180],header[:180])
    if label=="wide-complete-host":assert len(value)>9<<20
    projected+=1
   result.append(dict(index=index,method=method,name=label,status="PASS",request_sha256=SHA(request),whole_old_response_sha256=SHA(before),projection_response_sha256=SHA(value)))
  old_request=frame(2,b'{"host":"x","job_id":"y"}');new_request=b"HPRPPQ01"+old_request[8:]
  for capacity in [0,1,31,32,64,127,128,130,256]:
   for workspace in [0,1,65535,65536,1<<20]:
    first=old.invoke_raw(old_request,output_capacity=capacity,workspace_capacity=workspace,output_fill=0xc7,workspace_fill=0xd1)
    second=new.invoke_raw(old_request,output_capacity=capacity,workspace_capacity=workspace,output_fill=0xc7,workspace_fill=0xd1)
    assert first==second,("whole retained buffers",capacity,workspace)
    controls.append(dict(domain="whole retained buffers",output_capacity=capacity,workspace_capacity=workspace,status="PASS"))
  invalid=[old_request[:n]for n in range(64)]
  for at,value in [(0,0),(8,0),(8,2),(16,0),(16,(1<<64)-1),(24,0),(24,13),(24,(1<<64)-1),(32,1),(40,1),(48,1),(56,1)]:
   b=bytearray(old_request);struct.pack_into("<Q",b,at,value);invalid.append(bytes(b))
  invalid.extend([old_request+b"x",old_request[:-1]])
  for i,request in enumerate(invalid):
   before=old.invoke_raw(request,output_capacity=128,workspace_capacity=1<<20,output_fill=0xc7,workspace_fill=0xd1)
   same=new.invoke_raw(request,output_capacity=128,workspace_capacity=1<<20,output_fill=0xc7,workspace_fill=0xd1)
   assert before==same and same[0]==0xffffffff
   controls.append(dict(domain="whole retained malformed",index=i,status="PASS"))
  for cap in [0,1,31,32,64,127,128,129,130,256]:
   code,out,work=new.invoke_raw(new_request,output_capacity=cap,workspace_capacity=1<<20,output_fill=0xc7,workspace_fill=0xd1)
   if cap<32:assert code==0xfffffffe and out==b"\xc7"*cap and work==b"\xd1"*(1<<20)
   elif cap<128:assert code==0xffffffd0 and out==b"HGRWS002"+PACK(2,128,0)+b"\xc7"*(cap-32) and work==b"\xd1"*(1<<20)
   elif cap<130:assert code==0xffffffd0 and out[:32]==b"HGRWS002"+PACK(2,130,0)
   else:assert code==130 and out[:8]==b"HPRPXR01" and out[128:130]==b"xy" and out[130:]==b"\xc7"*(cap-130)
   controls.append(dict(domain="projection exact output",capacity=cap,status="PASS",code=code))
  for capacity in [0,1,65535,65536]:
   code,out,work=new.invoke_raw(new_request,output_capacity=128,workspace_capacity=capacity,output_fill=0xc7,workspace_fill=0xd1)
   assert code==0xffffffd0 and out[:8]==b"HGRWS002" and struct.unpack_from("<Q",out,8)[0]==1 and struct.unpack_from("<Q",out,16)[0]>capacity and out[24:128]==bytes(104)
   assert work==b"\xd1"*capacity
   controls.append(dict(domain="projection exact workspace",capacity=capacity,status="PASS",code=code))
 report=dict(schema="hepta.runtime.process-typed-projection.native.v1",status="PASS",original_cases=2154,total_cases=len(rows),native_cases=native,
  original_value_domain_cases=upstream,complete_typed_errors=errors,complete_typed_projections=projected,whole_buffer_controls=len(controls),controls=controls,cases=result,
  original_oracle_sha256=SHA(a.oracle.read_bytes()),projection_manifest_sha256=SHA(a.projection_manifest.read_bytes()),
  original_api_and_complete_source_retained=True,public_process_gateway=False,elapsed_seconds=time.monotonic()-start)
 (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in ["controls","cases"]}),flush=True)
if __name__=="__main__":main()
