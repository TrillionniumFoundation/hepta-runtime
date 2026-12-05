#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Qualify real record-first public composition, stopping before unqualified observation."""
from pathlib import Path
import argparse,contextlib,copy,hashlib,importlib.util,json,os,struct,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from scripts.hia_native_loader import NativeModule
SHA=lambda b:hashlib.sha256(b).hexdigest()
PACK=lambda *v:struct.pack("<"+"Q"*len(v),*v)
WORD=lambda b,n:struct.unpack_from("<Q",b,n)[0]
def compact(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(",",":")).encode()
def load(name,path):
 s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
class FrontierReached(Exception):pass

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for name in ["runtime","build","component","native-build","retained-source","controller","prior","sdk-oracle","record-oracle","policy-oracle","host-oracle","parameters","host-prior","output"]:p.add_argument("--"+name,type=Path,required=True)
 p.add_argument("--gateway-module",default="process-observation-v1-gateway")
 a=p.parse_args();r=a.runtime.resolve();out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);began=time.monotonic()
 previous=r/"tests/hia_native/process_public_gateway_installed.py";original=previous.read_bytes()
 old=load("record_first_complete_previous_installed_gate",previous)
 lease=load("record_first_complete_installed_lease",a.retained_source/"tests/hia_native/config_span/lease.py")
 base_session=old.session_class(lease)
 class Session(base_session):
  def action(self,op,payload=b""):
   if op==1 and payload[:8]==b"HPRWQ004":
    self.frontier=payload
    raise FrontierReached("actual first record complete; second observation deliberately not dispatched by this gate")
   return super().action(op,payload)
 class Request(old.Request):
  def __init__(self,module,pure,session,args,method,version=2,caps=None):
   super().__init__(module,pure,session,args,version,caps)
   name=b"process_status"if method==2 else b"process_wait"if method==4 else b"process_start"
   context=b""if caps is None else caps
   self.wire=b"HRLYRQ01"+PACK(version,len(args),int(caps is not None),len(context),len(name))+args+context+name
   self.s=old.Buffer(len(self.wire),0xd6);self.s.put(0,self.wire)
 built=json.loads((a.build/"result.json").read_bytes());assert built["status"]=="PASS"and len(built["members"])==20
 binary=Path(built["binary"]);assert SHA(binary.read_bytes())==built["binary_sha256"]
 component=json.loads((a.component/"component.json").read_bytes());image=(a.component/component["file"]).read_bytes();assert SHA(image)==component["executable"]["sha256"]
 for name in ["sdk","record","policy","host"]:(out/name).mkdir()
 sdk=old.Oracle(a.sdk_oracle,out/"sdk");record_oracle=old.Oracle(a.record_oracle,out/"record");policy=old.Oracle(a.policy_oracle,out/"policy");host_oracle=old.Oracle(a.host_oracle,out/"host");oracles=[sdk,record_oracle,policy,host_oracle]
 cfg0=json.loads((a.prior/"runtime-config.json").read_bytes());job=json.loads((a.prior/"report.json").read_bytes())["native"]["response"]["job"]
 record=(a.prior/"native/controller-state/jobs"/(job["id"]+".json")).read_bytes();assert json.loads(record)==job
 params=json.loads(a.parameters.read_bytes());sessions=[];rows=[];frontiers=[];upstream=[];typed_valid=0;controls=[];pins=[];record_effects=0
 report=dict(schema="hepta.runtime.process-record-first-installed-frontier.v1",status="RUNNING",public_frontend_route_qualified=False,whole_status_wait_qualified=False,remote_observation_calls=0,new_remote_launches=0)
 try:
  with contextlib.ExitStack()as stack:
   names=[a.gateway_module,"process-reference-params-v1","process-callable-complete-v1-diagnostic-callable","known-value-json-v1"]
   modules=[]
   for name in names:
    path=a.native_build/"modules"/name/"manifest.json";modules.append(stack.enter_context(NativeModule(path,manifest_sha256=SHA(path.read_bytes()))));pins.append(dict(path=str(path),sha256=SHA(path.read_bytes())))
   pure={0:old.Pure(modules[1]),1:old.Pure(modules[2]),5:old.Pure(modules[3],True)}
   def scene(name,cfg):
    folder=out/name;folder.mkdir();state=folder/"state";state.mkdir(mode=0o700);(state/"jobs").mkdir(mode=0o700);(folder/"workspace").mkdir()
    cfg=copy.deepcopy(cfg);cfg["state_dir"]=str(state);cfg["controller_workspace_roots"]=[str(folder/"workspace")]
    path=folder/"config.json";path.write_bytes(compact(cfg))
    session=Session(binary,folder/"native",path);sessions.append(session);session.frontier=None
    assert session.query(6)[32:]==os.fsencode(state)
    held=session.query(17);assert held[32:40]==b"HRCFLT01"and WORD(held,48)==len(held)-80 and held[80:]==path.read_bytes()
    assert WORD(held,56)and WORD(held,64)and WORD(held,56)!=WORD(held,64)
    old.initialize(session,a.controller,image)
    return folder,state,cfg,session
   folder,state,cfg,s=scene("ordinary",cfg0)
   def complete(name,raw,method,modern,want,targets,session=s):
    request=Request(modules[0],pure,session,raw,method,3 if modern else 2,b'{"sampling":{}}'if modern else None)
    case=folder/("case-"+str(len(rows)).zfill(5))
    try:
     got=request.wait();assert got==(want["kind"],want["payload"]),(name,got,want)
     assert [row["target"]for row in request.calls]==targets,(name,request.calls)
     request.save(case)
    except BaseException:request.failure(case);raise
    rows.append(dict(name=name,method=method,modern=modern,status="PASS",targets=targets,calls=request.calls,result_sha256=SHA(request.raw_result),growths=request.growths,delivery_retries=request.deliveries))
    return request
   corpus=load("complete_original_process_from_value_corpus",r/"tests/hia_native/process_public_params_native.py")
   for method,name,raw in corpus.cases():
    if method not in [1,2,4]:continue
    observed=sdk.call(dict(mode="typed",method=method,text=raw,modern=False))
    if "value_error"in observed or "upstream_object_domain"in observed:
     upstream.append(dict(method=method,name=name));continue
    if observed.get("typed_ok"):typed_valid+=1;continue
    for modern in [False,True]:
     wanted=sdk.call(dict(mode="typed",method=method,text=raw,modern=modern))
     complete("complete-typed-"+name,observed["canonical_value"].encode(),method,modern,wanted,[0,1])
   for id in ["","/",".. /","é","中","a"*129,"A\x00B","x/y"," ","@/","a\\b"]:
    original_error=record_oracle.call(dict(state_hex=os.fsencode(state).hex(),id=id));assert not original_error["ok"]
    for method in [2,4]:
     for modern in [False,True]:
      wanted=sdk.call(dict(mode="result",ok=False,text=original_error["error"],modern=modern))
      complete("invalid-id-"+repr(id),compact(dict(host="definitely-unconfigured",job_id=id)),method,modern,wanted,[0])
   for id,raw_record in [("missing",None),("broken",b"{"),("null-record",b"null"),("array-record",b"[]"),("wrong-id",record)]:
    if raw_record is not None:
     target=state/"jobs"/(id+".json");target.write_bytes(raw_record);target.chmod(0o600)
    original_error=record_oracle.call(dict(state_hex=os.fsencode(state).hex(),id=id));assert not original_error["ok"],original_error
    for method in [2,4]:
     for modern in [False,True]:
      wanted=sdk.call(dict(mode="result",ok=False,text=original_error["error"],modern=modern))
      request=complete("record-before-host-"+id,compact(dict(host="definitely-unconfigured",job_id=id)),method,modern,wanted,[0,3,3,2])
      assert [row["query"]for row in request.calls if row["target"]==3]==[17,6]
      record_effects+=1
   # The complete raw record controls the host lookup, not the requested host.
   altered=copy.deepcopy(job);altered["host"]="record-host-not-configured";target=state/"jobs"/(job["id"]+".json");target.write_bytes(compact(altered));target.chmod(0o600)
   ref=record_oracle.call(dict(state_hex=os.fsencode(state).hex(),id=job["id"]));assert ref["ok"]and ref["host"]==altered["host"]
   start=copy.deepcopy(params);start["host"]=altered["host"]
   original_error=policy.call(dict(params=compact(start).decode(),config=cfg,mode=1))["result"]["Err"]
   for method in [2,4]:
    for modern in [False,True]:
     wanted=sdk.call(dict(mode="result",ok=False,text=original_error,modern=modern))
     request=complete("record-host-selected",compact(dict(host=job["host"],job_id=job["id"])),method,modern,wanted,[0,3,3,2,3])
     assert [row["query"]for row in request.calls if row["target"]==3]==[17,6,4];record_effects+=1
   target.write_bytes(record)
   original_host=host_oracle.call(dict(type=101,json=compact(cfg["hosts"][job["host"]]).decode()));assert original_host["typed_ok"]
   expected_host=json.loads(original_host["serialized"])
   # Valid first phases stop at the exact second wire. This is intentionally an
   # integration frontier, not a fixture-produced successful status result.
   for method,wait,requested_host,modern in [(2,0,job["host"],False),(2,0,"different-request-host",True),(4,None,job["host"],False),(4,0,job["host"],True),(4,2**64-1,job["host"],True)]:
    value=dict(host=requested_host,job_id=job["id"])
    if method==4:value["timeout_seconds"]=wait
    request=Request(modules[0],pure,s,compact(value),method,3 if modern else 2,b'{"sampling":{}}'if modern else None)
    try:request.wait();raise AssertionError("second observation was not reached")
    except FrontierReached:pass
    wire=s.frontier;assert wire[:8]==b"HPRWQ004"and WORD(wire,8)==1 and WORD(wire,64)==1 and WORD(wire,72)==0
    lengths=[WORD(wire,i)for i in [16,24,32,40]];assert 80+sum(lengths)==len(wire)
    profile=wire[80:80+lengths[0]];assert profile[:8]==b"HPRORQ01"and WORD(profile,48)==0
    sizes=[WORD(profile,i)for i in [8,16,24]];assert 56+sum(sizes)==len(profile)
    assert profile[56:56+sizes[0]]==record and profile[56+sizes[0]:56+sizes[0]+sizes[1]]==requested_host.encode()and profile[-sizes[2]:]==job["id"].encode()
    assert WORD(profile,32)==(0 if method==2 else 10 if wait is None else min(wait,30))and WORD(profile,40)==method
    assert json.loads(wire[80+lengths[0]:80+lengths[0]+lengths[1]])==expected_host
    assert [row["target"]for row in request.calls]==[0,3,3,2,3,4,5,2]
    assert [row["query"]for row in request.calls if row["target"]==3]==[17,6,4]
    assert s.action(6)==((1<<64)-22,b"")
    assert target.read_bytes()==record
    record_effects+=1
    case=folder/("frontier-"+str(len(frontiers)));request.save(case);(case/"second-wire.bin").write_bytes(wire)
    frontiers.append(dict(method=method,wait=wait,modern=modern,requested_host=requested_host,whole_captured_raw_record_sha256=SHA(record),wire_sha256=SHA(wire),calls=request.calls,status="CAPTURE_BINDING_FRONTIER",observation_result_qualified=False))
   controls=old.interface_controls(modules[0],pure[0])
   assert all(x["locked_by_other"]for x in lease.lock_pair(state).values());s.close()
   assert not any(x["locked_by_other"]for x in lease.lock_pair(state).values())
   assert previous.read_bytes()==original
   report.update(status="PASS",whole_sdk_results=len(rows),retained_and_current_cases=rows,upstream_value_object_cases=upstream,typed_valid_retained_in_complete111_gate=typed_valid,actual_record_operations=record_effects,second_stage_frontiers=frontiers,retained_complete_interface_controls=controls,manifests=pins,actual_queries=sum(len(s.rows)for s in sessions),parent_flocks_held_until_eof=True,actual_first_stage_native_controller=True,second_stage_dispatched=False,elapsed_seconds=time.monotonic()-began)
  for oracle in oracles:oracle.close()
 except BaseException as ex:
  report.update(status="FAILED",error=repr(ex),traceback=traceback.format_exc(),retained_and_current_cases=rows,second_stage_frontiers=frontiers,elapsed_seconds=time.monotonic()-began);raise
 finally:
  for s in sessions:
   if not s.closed:s.abort()
  for oracle in oracles:
   if oracle.p.poll()is None:oracle.abort()
  (out/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
  print(json.dumps({k:v for k,v in report.items()if k not in ["retained_and_current_cases","second_stage_frontiers","retained_complete_interface_controls","manifests","traceback","upstream_value_object_cases"]}),flush=True)
if __name__=="__main__":main()
