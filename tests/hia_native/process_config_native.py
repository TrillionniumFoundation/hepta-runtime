#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute NativeJobs config HIA with the complete retained regex call graph."""
from pathlib import Path
import argparse,collections,copy,hashlib,importlib.util,json,struct,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2]
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda b,at:struct.unpack_from("<Q",b,at)[0]
def imported(name,path):
 spec=importlib.util.spec_from_file_location(name,path);value=importlib.util.module_from_spec(spec);spec.loader.exec_module(value);return value
def pin(p):
 raw=p.read_bytes();return dict(bytes=len(raw),sha256=SHA(raw))
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ["retained-build","retained-source","manifests","oracle","oracle-proof","output"]:p.add_argument("--"+name,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic();failures=[];counts=collections.Counter()
 graph_source=a.retained_source/"tests/hia_native/config_span/semantic.py"
 bridge=imported("_process_config_complete_graph",graph_source)
 sys.path[:0]=[str(ROOT/"scripts"),str(a.retained_source/"scripts"),str(a.retained_source/"tests/hia_native")]
 import hia_native_loader as loader
 examples=imported("_process_native_jobs_cases",ROOT/"tests/hia_native/process_config_cases.py")
 retained=json.loads(a.retained_build.read_bytes());candidate=copy.deepcopy(retained)
 assert retained["compiler_commit"]=="d3e2c90173cf733e42b299d0c4274df4b593a12f"
 manifests=json.loads(a.manifests.read_bytes());assert set(manifests)=={"json","validation","identity"}
 bindings={}
 for kind,value in manifests.items():
  manifest=Path(value);meta=json.loads(manifest.read_bytes());source=ROOT/"native"/("process_config_"+kind+".hepta")
  assert meta["source_sha256"]==SHA(source.read_bytes())
  assert meta["compiler_commit"]==retained["compiler_commit"]
  assert meta["compiler_sha256"]==retained["compiler_sha256"]
  row=next(row for row in candidate["members"] if row["name"]=="config-"+kind)
  old=copy.deepcopy(row);row.update(manifest=str(manifest),manifest_sha256=SHA(manifest.read_bytes()),source=str(source),source_sha256=meta["source_sha256"],image_sha256=meta["image_sha256"])
  bindings[kind]=dict(predecessor=old,current=copy.deepcopy(row))
 proof=json.loads(a.oracle_proof.read_bytes());assert proof["status"]=="PASS"
 assert proof["current_config_source"]==dict(bytes=29552,sha256="229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc")
 assert len(proof["whole_unchanged_current_projection_blocks"])==11
 before={str(path):pin(path) for path in [Path(__file__),ROOT/"tests/hia_native/process_config_cases.py",graph_source,a.retained_build,a.manifests,a.oracle,a.oracle_proof,*[ROOT/"native"/("process_config_"+k+".hepta") for k in manifests]]}
 (a.output/"SOURCE.json").write_text(json.dumps(dict(inputs=before,replacements=bindings),indent=2,sort_keys=True)+"\n")
 (a.output/"candidate-graph.json").write_text(json.dumps(candidate,indent=2,sort_keys=True)+"\n")
 native_dir=a.output/"native";native_dir.mkdir();g=bridge.Graph(candidate,loader,native_dir)
 old_dir=a.output/"retained";old_dir.mkdir();old=bridge.Graph(retained,loader,old_dir)
 rust=subprocess.Popen([str(a.oracle)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=(a.output/"oracle-stderr.txt").open("xb"),text=True,bufsize=1)
 observations=(a.output/"observations.jsonl").open("x")
 rows=examples.cases()
 def observe(kind,raw):
  rust.stdin.write(json.dumps(dict(type=kind,json=raw),ensure_ascii=False)+"\n");rust.stdin.flush();line=rust.stdout.readline();assert line,"original observer exited";return json.loads(line)
 def wire(kind,raw,mode=1):
  body=raw.encode();default=b"/default-state";return b"HRCFGJ01"+PACK(mode,kind,len(default),len(body))+default+body
 def must(condition,detail):
  if not condition:raise AssertionError(detail)
 try:
  for index,(name,kind,raw) in enumerate(rows):
   g.case=index+1;ref=observe(kind,raw);record=dict(case_id=g.case,name=name,type=kind,json=raw,original=ref)
   try:
    code,body=g.invoke(2,wire(kind,raw));record["json_code"]=code
    if not ref["typed_ok"]:
     must(code==0xffffffff,("current original typed rejection",code,body[:200]));counts["typed_refusals"]+=1
    else:
     expected=ref["serialized"].encode();must(code==len(expected) and body==expected,("complete typed serialization",code,body[:200],expected[:200]));counts["typed_successes"]+=1
     code,arena=g.invoke(2,wire(kind,raw,2));must(code<0xffff0000 and arena[:8]==b"HRCFGA01" and WORD(arena,24)==kind,"complete typed arena");record["arena_sha256"]=SHA(arena)
     if kind==100:
      code,result=g.invoke(3,b"HRCFGV01"+PACK(1,len(arena))+arena)
      must(code<0xffff0000 and result[:8]==b"HRCFGR01" and WORD(result,24)==len(result)-32,("complete validation frame",code))
      expected_error=b"" if ref["validation"]["ok"] else ref["validation"]["error"].encode()
      must(WORD(result,8)==(0 if ref["validation"]["ok"] else 1) and result[32:]==expected_error,("current original complete validate",result,ref["validation"]))
      counts["complete_current_validate"]+=1
      for operation,label in [(2,"host_list"),(3,"effective_config")]:
       observed=ref[label];success="Ok" in observed;expected_projection=observed["Ok" if success else "Err"].encode()
       projection_code,projection=g.invoke(3,b"HRCFGV01"+PACK(operation,len(arena))+arena)
       must(projection_code<0xffff0000 and projection[:8]==b"HRCFGR01" and WORD(projection,24)==len(projection)-32,("complete projection frame",label,projection_code))
       must(WORD(projection,8)==(0 if success else 1) and projection[32:]==expected_projection,("current original projection",label,projection_code,projection[:300],expected_projection[:300]))
       counts["complete_current_"+label]+=1
      code,digest=g.invoke(4,b"HRCFGI01"+PACK(1,len(arena))+arena)
      must(code==32 and digest.hex()==ref["digest"],("original policy_digest",code,digest.hex(),ref["digest"]));counts["original_digest"]+=1
      out=bridge.Borrow(len(expected)+1)
      try:code,serialized=g.invoke(4,b"HRCFGI01"+PACK(2,len(arena))+arena,out)
      finally:out.close()
      must(code==len(expected) and serialized==expected,("identity complete serializer",code,serialized[:200],expected[:200]));counts["identity_serialization"]+=1
      must(hashlib.sha256(serialized).digest()==digest,"digest binds exact serialization")
    record["status"]="PASS"
   except AssertionError as error:
    record["status"]="FAIL";record["failure"]=repr(error);failures.append(record)
   observations.write(json.dumps(record,ensure_ascii=False,sort_keys=True)+"\n")
  # Exact old Host object domain: none of the original nineteen positions moves.
  typed=imported("_process_config_retained_typed",a.retained_source/"tests/hia_native/config_typed_cases.py")
  retained_rows=typed.cases();requests=b"".join(w.hex().encode()+b"\n" for _,w in retained_rows)
  must(len(retained_rows)==6491 and SHA(requests)=="87a619c1f79f22d4e8f5074856d0e49ed4fd475bf2809deb91e79d492f65b7c1","whole retained input authority")
  selected=0
  for ordinal,(category,request) in enumerate(retained_rows):
   if WORD(request,16)!=101 or WORD(request,8)!=1:continue
   text=request[40+WORD(request,24):].lstrip()
   if not text.startswith(b"{") or b"native_jobs" in text:continue
   old.case=g.case=100000+ordinal;prior=old.invoke(2,request);now=g.invoke(2,request)
   record=dict(case_id=g.case,name="complete-retained-host-object",category=category,input_sha256=SHA(request),prior_code=prior[0],current_code=now[0])
   if prior!=now:record.update(status="FAIL",failure=repr((prior,now)));failures.append(record)
   else:record["status"]="PASS"
   observations.write(json.dumps(record,sort_keys=True)+"\n");selected+=1
  counts["retained_host_object_cases"]=selected;must(selected>100,"complete retained Host object corpus selected")
  # None serialization/digest is byte-for-byte equal to the original native profile.
  for variant in [False,True]:
   value=examples.config()
   if variant:value["hosts"]["one"]["native_jobs"]=None
   raw=json.dumps(value,separators=(",",":"));request=wire(100,raw)
   old.case=g.case=200000+int(variant)
   must(old.invoke(2,request)==g.invoke(2,request),"legacy None exact serialized bytes")
   old_arena=old.invoke(2,wire(100,raw,2))[1];new_arena=g.invoke(2,wire(100,raw,2))[1]
   must(old.invoke(4,b"HRCFGI01"+PACK(1,len(old_arena))+old_arena)==g.invoke(4,b"HRCFGI01"+PACK(1,len(new_arena))+new_arena),"legacy None exact policy identity")
   for operation in [2,3]:
    must(old.invoke(3,b"HRCFGV01"+PACK(operation,len(old_arena))+old_arena)==g.invoke(3,b"HRCFGV01"+PACK(operation,len(new_arena))+new_arena),"legacy None exact query projection")
    counts["whole_legacy_none_projections"]+=1
   counts["whole_legacy_none_identity"]+=1
  must(g.counts["actual_child_executions"]>0,"retained real regex child continuation executed")
  rust.stdin.close();must(rust.wait(timeout=20)==0,"original observer terminal success")
  observations.close();g.close();old.close()
  after={path:pin(Path(path)) for path in before};must(after==before,"all source inputs physically unchanged")
  report=dict(schema="hepta.runtime.process-config-native-qualification.v1",status="PASS" if not failures else "FAIL",cases=len(rows),counts=dict(counts),
   actual_hia_counts=dict(g.counts),retained_hia_counts=dict(old.counts),failures=len(failures),compiler_commit=retained["compiler_commit"],compiler_sha256=retained["compiler_sha256"],
   host_original_physical_fields=list(range(1,20)),native_jobs_physical_field=20,
   current_native_jobs_and_host_validate_original=True,retained_provider_profiles_qualified_by_existing_gates=True,
   complete_runtime_or_public_process_handler=False,elapsed_seconds=time.monotonic()-start)
  (a.output/"failures.json").write_text(json.dumps(failures,ensure_ascii=False,indent=2)+"\n")
  (a.output/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
  print(json.dumps(report,sort_keys=True),flush=True)
  if failures:
   print(json.dumps(failures[:3],ensure_ascii=False)[:8000],flush=True)
   raise SystemExit(1)
 except BaseException:
  (a.output/"traceback.txt").write_text(traceback.format_exc())
  try:observations.close()
  except Exception:pass
  if rust.poll() is None:rust.kill();rust.wait()
  raise
if __name__=="__main__":main()
