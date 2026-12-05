#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise raw whole JobRecord semantics and every retained configuration input."""
from pathlib import Path
import argparse,contextlib,hashlib,importlib.util,json,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule,NativeRejected
from tests.hia_native.process_record_cases import cases
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda b,n:struct.unpack_from("<Q",b,n)[0]
def load(name,p):
 spec=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def request(raw,op=1):return b"HPRCRQ01"+PACK(op,120,0,len(raw))+raw
def outcome(call,wire):
 try:return 0,call(wire)
 except NativeRejected as ex:return ex.code,b""
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["build","config-build","retained-source","oracle","oracle-proof","output"]:p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--new-only",action="store_true")
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);started=time.monotonic();counts={};observations=[];failures=[];report=dict(status="RUNNING")
 def count(k):counts[k]=counts.get(k,0)+1
 build=json.loads(a.build.read_bytes());cfg=json.loads(a.config_build.read_bytes());proof=json.loads(a.oracle_proof.read_bytes())
 assert build["status"]==cfg["status"]==proof["status"]=="PASS" and proof["whole_owned_record_macro_exact"] and proof["original_from_slice"]
 assert SHA(a.oracle.read_bytes())==proof["executable"]["sha256"]
 current=Path(build["manifest"]);prior=Path(cfg["members"]["json"]["manifest"]);assert SHA(current.read_bytes())==build["manifest_sha256"]
 bound=[Path(__file__),ROOT/"tests/hia_native/process_record_cases.py",ROOT/"authoring/process_owner/author_record_schema.py",ROOT/"authoring/process_owner/record_schema.pseudo",ROOT/"native/process_record.hepta",ROOT/"native/process_record_composition.json",ROOT/"native/process_config_json.hepta",a.oracle,a.oracle_proof,a.build,a.config_build]
 pins={str(p):dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))for p in bound}
 rows=cases();data=b"".join(json.dumps(dict(hex=raw.hex())).encode()+b"\n"for _,raw in rows)
 q=subprocess.run([str(a.oracle)],input=data,capture_output=True,timeout=120);assert q.returncode==0,q.stderr
 (a.output/"original.stdout").write_bytes(q.stdout);(a.output/"original.stderr").write_bytes(q.stderr)
 originals=[json.loads(v)for v in q.stdout.splitlines()];assert len(originals)==len(rows)
 try:
  with contextlib.ExitStack()as stack:
   native=stack.enter_context(NativeModule(current,manifest_sha256=SHA(current.read_bytes())))
   call=stack.enter_context(native.session(output_capacity=128<<20,workspace_capacity=256<<20))
   for (name,raw),expected in zip(rows,originals):
    row=dict(name=name,input_bytes=len(raw),input_sha256=SHA(raw),original_ok=expected["ok"])
    for operation in [1,2]:
     try:
      code,actual=outcome(call,request(raw,operation))
      assert (code==0)==expected["ok"],(name,operation,code,expected.get("error"))
      if expected["ok"]:
       if operation==1:
        wanted=expected["serialized"].encode();assert actual==wanted,(name,actual[:300],wanted[:300])
        row.update(serialized_bytes=len(actual),serialized_sha256=SHA(actual));count("complete_original_record_serializations")
       else:
        assert actual[:8]==b"HRCFGA01" and WORD(actual,8)==len(actual) and WORD(actual,24)==120
        root=WORD(actual,16);assert WORD(actual,root)==120 and WORD(actual,root+24)==17
        fields=WORD(actual,root+16);created=fields+11*64
        assert WORD(actual,created)==8
        wanted=json.loads(expected["serialized"])["created_unix_ms"]
        assert WORD(actual,created+24)|(WORD(actual,created+32)<<64)==wanted
        row.update(arena_bytes=len(actual),arena_sha256=SHA(actual));count("complete_typed_record_arenas")
      else:assert code==0xffffffff,(name,operation,code);count("original_raw_refusals")
     except BaseException as ex:
      failure=dict(name=name,operation=operation,error=repr(ex),original=expected,input_hex=raw.hex());failures.append(failure);row.setdefault("failures",[]).append(failure)
    observations.append(row)
   if not a.new_only:
    original_module=stack.enter_context(NativeModule(prior,manifest_sha256=SHA(prior.read_bytes())))
    oldcall=stack.enter_context(original_module.session(output_capacity=128<<20,workspace_capacity=256<<20))
    old=load("_record_retained_all_inputs",a.retained_source/"tests/hia_native/config_typed_cases.py").cases()
    assert len(old)==6491 and SHA(b"".join(w.hex().encode()+b"\n"for _,w in old))=="87a619c1f79f22d4e8f5074856d0e49ed4fd475bf2809deb91e79d492f65b7c1"
    more=load("_record_current_configuration_inputs",ROOT/"tests/hia_native/process_config_cases.py").cases()
    retained=[("retained/"+str(i)+"/"+n,w)for i,(n,w)in enumerate(old)]
    for n,kind,raw in more:
     b=raw.encode()
     for op in [1,2]:retained.append(("current/"+n+"/"+str(op),b"HRCFGJ01"+PACK(op,kind,14,len(b))+b"/default-state"+b))
    for name,wire in retained:
     a0=outcome(oldcall,wire);a1=outcome(call,wire)
     assert a0==a1,(name,a0[0],a1[0],a0[1][:120],a1[1][:120])
     count("retained_complete_inputs_equal")
    sample=b'HRCFGJ01'+PACK(1,100,14,2)+b"/default-state{}"
    for oc in [0,1,31,32,128,1024]:
     for wc in [0,1,65535,65536,65537,131072]:
      before=original_module.invoke_raw(sample,output_capacity=oc,workspace_capacity=wc,output_fill=0xc7,workspace_fill=0xd1)
      after=native.invoke_raw(sample,output_capacity=oc,workspace_capacity=wc,output_fill=0xc7,workspace_fill=0xd1)
      assert before==after,(oc,wc,before[0],after[0]);count("retained_whole_buffers_exact")
   report.update(status="FAILED"if failures else"PASS",schema="hepta.runtime.complete-record-native.v1",cases=len(rows),counts=counts,whole_original_from_slice=True,whole_serialized_Record=True,raw_Value_reparse=False,u128_all_bits=True,retained_full_configuration_domain=not a.new_only,source_inputs=pins,elapsed_seconds=time.monotonic()-started,public_status_wait_qualified=False,error_text_diagnostics_qualified=False)
  assert pins=={str(p):dict(bytes=p.stat().st_size,sha256=SHA(p.read_bytes()))for p in bound}
  assert not failures,[(x["name"],x["operation"],x["error"])for x in failures[:12]]
 except BaseException as ex:report.update(status="FAILED",error=repr(ex),traceback=traceback.format_exc(),counts=counts,source_inputs=pins,elapsed_seconds=time.monotonic()-started);raise
 finally:
  (a.output/"observations.json").write_text(json.dumps(observations,ensure_ascii=True,indent=2)+"\n")
  (a.output/"failures.json").write_text(json.dumps(failures,ensure_ascii=True,indent=2)+"\n")
  (a.output/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
  print(json.dumps({k:v for k,v in report.items()if k not in ["source_inputs","traceback"]}),flush=True)
if __name__=="__main__":main()
