#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# Licensed under the Apache License, Version 2.0.
"""Fixed old-GEN single-bias result through unchanged authenticated native full244 MCP.
No candidate selection, graph generation, training, or production activation.
Python is transport and an independent two-DP Fraction reader; Rust owns forward/edit/gate/undo.
"""
import pathlib,json,hashlib,os,sys,time,resource,secrets,signal,importlib.util,traceback
ROOT=pathlib.Path(__file__).resolve().parent
COUNTS={"native_dispatches_attempted":0,"completed_inspections":0,"completed_transactions":0,
        "verified_native_hidden_rows":0,"verified_native_head_rows":0,"verified_native_exact_dp":0,
        "independent_fraction_dp":0}
def sha(b):return hashlib.sha256(b).hexdigest()
def strict_pairs(pairs):
 d={}
 for k,v in pairs:
  if k in d:raise ValueError("duplicate frozen protocol member")
  d[k]=v
 return d
def strict(raw):return json.loads(raw,object_pairs_hook=strict_pairs,
 parse_constant=lambda _:(_ for _ in ()).throw(ValueError("nonfinite JSON constant")))
PROTOCOL=strict((ROOT/"PROTOCOL_FROZEN.json").read_bytes())
def pinned_read(p,maximum=32*1024*1024):
 path=pathlib.Path(p["path"])
 assert path.is_absolute() and not path.is_symlink()
 with path.open("rb")as f:
  a=os.fstat(f.fileno());raw=f.read(maximum+1);b=os.fstat(f.fileno())
 assert a.st_nlink==1 and a.st_size==p["bytes"]==len(raw)<=maximum
 assert all(getattr(a,k)==getattr(b,k)for k in ["st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns"])
 assert sha(raw)==p["sha256"],p["path"]
 return raw
assert sha(pathlib.Path(__file__).read_bytes())==PROTOCOL["driver_sha256"]
for p in PROTOCOL["source_pins"]:pinned_read(p)
assert sha((ROOT/"TRANSPORT.py").read_bytes())=="89385efab23dbaf698348dc745ccc09ad71c9795b4126b7a5a718a085f3df06b"
spec=importlib.util.spec_from_file_location("qualified_native_http_transport",ROOT/"TRANSPORT.py")
T=importlib.util.module_from_spec(spec);spec.loader.exec_module(T)
import input_common as c
import joint_contract as contract
import bridge as B
dump=T.dump;put=T.put;read_pin=T.read_pin
def pin(path):
 raw=path.read_bytes();return {"path":str(path),"bytes":len(raw),"sha256":sha(raw)}
def args_for(p,request_id):return {"path":p["path"],"expected_sha256":p["sha256"],"request_id":request_id}
def rational(v):return {"numerator":str(v.numerator),"denominator":str(v.denominator)}
def strict_object(pairs):
 d={}
 for k,v in pairs:
  assert k not in d,"duplicate returned JSON member"
  d[k]=v
 return d
def committed_reply(raw):
 # Preserve exact Rust decimal spellings. Python repr must not re-encode a
 # returned F64 trace when checking a serde_json byte commitment.
 s=raw.decode("utf-8");assert s.startswith("{")and s.endswith("}")
 decoder=json.JSONDecoder(object_pairs_hook=strict_object)
 obj=decoder.decode(s);pieces=[];index=1;seen=set();commit=None
 while index<len(s)-1:
  begin=index;key,end=decoder.raw_decode(s,index);assert isinstance(key,str)and key not in seen
  seen.add(key);assert s[end]==":";value,finish=decoder.raw_decode(s,end+1)
  piece=s[begin:finish];pieces.append((key,piece))
  if key=="complete_reply_payload_sha256":commit=value
  index=finish
  if s[index]=="}":assert index==len(s)-1;break
  assert s[index]==",";index+=1
 assert "{"+",".join(p for _,p in pieces)+"}"==s
 assert isinstance(commit,str)and len(commit)==64
 unsigned=("{"+",".join(p for k,p in pieces if k!="complete_reply_payload_sha256")+"}").encode()
 assert sha(unsigned)==commit,"complete Rust reply commitment"
 return obj
def worker_report(raw,summary,request_pin,protocol):
 r=committed_reply(raw)
 assert r["schema"]=="hepta.weight.native-program-reply.v1"
 assert r["ok"]is True and r["post_read_guard_applied"]is True
 assert r["correlation_id"]==summary["receipt_id"]
 assert r["request_sha256"]==request_pin["sha256"]
 assert r["core_source_binding_sha256"]==protocol["named_core_binding_sha256"]
 assert r["named_source_bindings"]==protocol["worker_named_sources"]
 for field in ["authorization_verified_here","durable_receipt","publication_performed","production_eligible"]:assert r[field]is False
 limits=r["reported_limits"]
 for key,cap in [("address_space_bytes",768*1024*1024),("cpu_seconds",25),("file_size_bytes",16*1024*1024),("open_files",64)]:
  assert isinstance(limits[key],int)and not isinstance(limits[key],bool)and 0<limits[key]<=cap
 assert limits["core_file_bytes"]==0
 return r["operation_report"]
def check_summary(s,status):
 assert s["status"]==status and s["durable_receipt"]is True and s["reused"]is False
 for k in ["production_eligible","live_checkpoint_modified","scientific_source_verified","holdout_verified","automatic_reexecution"]:assert s[k]is False

def capture_request(label,request):
 raw=c.canonical(request)
 assert len(raw)<=B.MAX_REQUEST
 path=ROOT/"inputs"/(label+".json")
 p=c.put(path,raw)
 return p,{"path":p["path"],"expected_sha256":p["sha256"],
           "request_id":PROTOCOL["request_ids"][label]}

def perform(client,label,request,expected_status,out,summaries,calls):
 request_pin,args=capture_request(label,request)
 # The durable owner must reconcile this original ID if the reply is unknown.
 # This driver never automatically repeats an unknown dispatch.
 COUNTS["native_dispatches_attempted"]+=1
 summary=client.tool("weight_program_execute",args)
 summaries.append((label,summary,args,request_pin))
 check_summary(summary,expected_status)
 detail=out/"artifacts"/label
 report=worker_report(T.artifact(client,summary,"report",detail),summary,request_pin,PROTOCOL)
 final=None
 if label=="inspect":
  assert summary["artifacts"]["final_checkpoint"]is None
 else:
  final=T.artifact(client,summary,"final_checkpoint",detail)
  assert sha(final)==report["final_sha256"] and final==bytes.fromhex(report["final_checkpoint_hex"])
 calls.append({"operation":label,"receipt_id":summary["receipt_id"],"status":summary["status"],
  "terminal_sha256":summary["terminal_sha256"],"request":request_pin,
  "report":summary["artifacts"]["report"],"final_checkpoint":summary["artifacts"]["final_checkpoint"]})
 return report,final

def main():
 begin=time.monotonic();ru=resource.getrusage(resource.RUSAGE_SELF);rc=resource.getrusage(resource.RUSAGE_CHILDREN)
 assert PROTOCOL["schema"]=="hepta.single-bias.full244.actual-http.protocol.v1"
 assert PROTOCOL["no_new_selection"]is True and PROTOCOL["no_new_graphs"]is True
 for p in PROTOCOL["evidence_pins"]:pinned_read(p)
 prior=strict(pinned_read(PROTOCOL["prior_protocol"]))
 cases=[x for x in prior["cases"]if x["fit"]==23 and x["old_GEN_world"]==0]
 assert len(cases)==1 and c.canonical(cases[0])==c.canonical(PROTOCOL["case"])
 out=ROOT/"execution_v1";out.mkdir(mode=0o700)
 prepared=B.prepare(PROTOCOL["case"],PROTOCOL["actual_pins"],PROTOCOL["expected"],contract)
 COUNTS["independent_fraction_dp"]=prepared["independent_fraction_dp"]
 assert prepared["neural_forwards"]==0 and COUNTS["independent_fraction_dp"]==2
 n=len(prepared["state_ids"]);assert n==599
 put(out/"PREPARATION.json",dump({
  "schema":"hepta.single-bias.full244.prepared.v1","states":n,
  "parent_sha256":sha(prepared["parent_raw"]),
  "sealed_candidate_sha256":PROTOCOL["expected"]["sealed_candidate_sha256"],
  "state_order_sha256":prepared["state_order"],
  "source_state_order_sha256":PROTOCOL["expected"]["source_state_order_sha256"],
  "feature_sha256":sha(prepared["features"]),"hidden_reference_sha256":prepared["hidden_sha"],
  "before_exact_values_trace_sha256":prepared["before_trace"],
  "after_exact_values_trace_sha256":prepared["after_trace"],
  "parent_head_trace_sha256":prepared["parent_head_trace"],
  "selected_head_trace_sha256":prepared["selected_head_trace"],
  "root_gain":rational(prepared["gain"]),"head_distance_squared":rational(prepared["head_distance"]),
  "head_radius_squared":rational(prepared["head_budget"]),"structure_distance_squared":rational(B.F(0)),
  "independent_fraction_dp":2,"new_neural_rows":0,"selection_performed":False}))
 elf=pathlib.Path(PROTOCOL["elf"]["path"]);pinned_read(PROTOCOL["elf"])
 config=pathlib.Path(PROTOCOL["config"]["path"]);pinned_read(PROTOCOL["config"])
 credential_root=ROOT/"credentials";credential_root.mkdir(mode=0o700)
 # Only transport authority uses randomness; no scientific entropy is drawn.
 tokens=[secrets.token_hex(32),secrets.token_hex(32)];token_paths=[]
 for i,token in enumerate(tokens):
  path=credential_root/f"operator_{i}.token"
  fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  with os.fdopen(fd,"wb")as f:f.write(token.encode());f.flush();os.fsync(f.fileno())
  token_paths.append(path)
 summaries=[];calls=[];accepted=None;reverse=None
 server=T.launch(elf,config,token_paths[0],out,"server_first")
 try:
  client=T.Http(server[3],tokens[0],out/"http","first")
  status,_=client.rpc("initialize",{},auth=False);assert status==401
  status,_=client.rpc("initialize",{},origin=True);assert status==403
  client.initialize()
  names=[];cursor=None
  for _ in range(16):
   status,r=client.rpc("tools/list",{}if cursor is None else{"cursor":cursor})
   assert status==200 and "result"in r
   names.extend(x["name"]for x in r["result"]["tools"]);cursor=r["result"].get("nextCursor")
   if cursor is None:break
  assert cursor is None and all(x in names for x in ["weight_program_execute","weight_program_query","weight_program_read"])
  store=ROOT/"runtime_state/weight-program-receipts-v1"
  assert not store.exists()or list(store.iterdir())==[]
  inspected,_=perform(client,"inspect",B.inspect_request(prepared),"COMPLETED_INSPECTION",out,summaries,calls)
  identity=B.verified_inspection(prepared,inspected)
  COUNTS["completed_inspections"]+=1
  forward_request=B.transaction_request(prepared,identity)
  report,forward_final=perform(client,"forward",forward_request,"ACCEPTED_ON_SUPPLIED_EVIDENCE",out,summaries,calls)
  accepted=B.verify_transaction(prepared,report)
  assert accepted==forward_final
  assert len(report["instructions"])==len(forward_request["program"])
  COUNTS["completed_transactions"]+=1
  COUNTS["verified_native_hidden_rows"]+=report["gate"]["hidden_forwards"]
  COUNTS["verified_native_head_rows"]+=report["gate"]["head_forwards"]
  COUNTS["verified_native_exact_dp"]+=report["gate"]["exact_policy_evaluations"]
  calls[-1].update(complete_final_read_sha256=sha(accepted),
   instruction_count=len(report["instructions"]),negative_states=len(report["gate"]["negative_states"]),
   positive_states=report["gate"]["positive_states"],root_gain=report["gate"]["root_gain"],
   full_state_value_trace_sha256=report["gate"]["candidate_exact_values_trace_sha256"])
  reverse_request=B.transaction_request(prepared,identity,accepted)
  reverse_report,reverse_final=perform(client,"reverse",reverse_request,"REJECTED_AND_RESTORED",out,summaries,calls)
  reverse=B.verify_transaction(prepared,reverse_report,accepted)
  assert reverse==reverse_final==accepted
  assert len(reverse_report["instructions"])==len(reverse_request["program"])
  COUNTS["completed_transactions"]+=1
  COUNTS["verified_native_hidden_rows"]+=reverse_report["gate"]["hidden_forwards"]
  COUNTS["verified_native_head_rows"]+=reverse_report["gate"]["head_forwards"]
  COUNTS["verified_native_exact_dp"]+=reverse_report["gate"]["exact_policy_evaluations"]
  calls[-1].update(complete_final_read_sha256=sha(reverse),
   instruction_count=len(reverse_report["instructions"]),negative_states=len(reverse_report["gate"]["negative_states"]),
   positive_states=reverse_report["gate"]["positive_states"],root_gain=reverse_report["gate"]["root_gain"],
   full_state_value_trace_sha256=reverse_report["gate"]["candidate_exact_values_trace_sha256"])
  assert len(summaries)==3 and len(list(store.iterdir()))==3
  for label,s,args,request in summaries:
   assert client.tool("weight_program_query",{"receipt_id":s["receipt_id"]})==dict(s,reused=True)
   path=pathlib.Path(request["path"]);path.rename(path.with_suffix(".captured-original"))
   # Completed intent reconciliation after input removal is not a fresh dispatch.
   assert client.tool("weight_program_execute",args)==dict(s,reused=True)
   client.tool("weight_program_execute",dict(args,expected_sha256="0"*64),True)
  assert len(list(store.iterdir()))==3
 finally:T.stop(*server[:3])
 server=T.launch(elf,config,token_paths[0],out,"server_restart")
 try:
  client=T.Http(server[3],tokens[0],out/"http","restart");client.initialize()
  for label,s,args,request in summaries:
   assert client.tool("weight_program_query",{"receipt_id":s["receipt_id"]})==dict(s,reused=True)
   assert client.tool("weight_program_execute",args)==dict(s,reused=True)
 finally:T.stop(*server[:3])
 server=T.launch(elf,config,token_paths[1],out,"server_other_owner")
 try:
  client=T.Http(server[3],tokens[1],out/"http","other_owner");client.initialize()
  client.tool("weight_program_query",{"receipt_id":summaries[-1][1]["receipt_id"]},True)
 finally:T.stop(*server[:3])
 stdio=T.stdio_refusal(elf,config,out)
 assert c.read_pin(PROTOCOL["case"]["full_original_model"],B.MAX_MODEL)==prepared["parent_raw"]
 for p in PROTOCOL["source_pins"]+PROTOCOL["evidence_pins"]:pinned_read(p)
 for label,s,args,p in summaries:
  raw=pathlib.Path(p["path"]).with_suffix(".captured-original").read_bytes()
  assert len(raw)==p["bytes"]and sha(raw)==p["sha256"]
 for path in ROOT.rglob("*"):
  if path.is_file()and "credentials"not in path.relative_to(ROOT).parts:
   raw=path.read_bytes();assert not any(t.encode()in raw for t in tokens),"private token bytes escaped credentials"
 assert COUNTS=={"native_dispatches_attempted":3,"completed_inspections":1,"completed_transactions":2,
  "verified_native_hidden_rows":2396,"verified_native_head_rows":2396,"verified_native_exact_dp":4,
  "independent_fraction_dp":2}
 u=resource.getrusage(resource.RUSAGE_SELF);ch=resource.getrusage(resource.RUSAGE_CHILDREN)
 result={"schema":"hepta.single-bias.full244.actual-authenticated-http.v1","status":"PASS",
  "protocol_sha256":sha((ROOT/"PROTOCOL_FROZEN.json").read_bytes()),"counts":COUNTS,"calls":calls,
  "states":599,"fit":23,"old_GEN_world":0,"fixed_mode":"ALL_STATE_SAFE_UNION_KEEP",
  "selected_root_gain":rational(prepared["gain"]),"selected_all_states_nondecreasing":True,
  "parent_sha256":sha(prepared["parent_raw"]),"actual_native_candidate_sha256":sha(accepted),
  "sealed_python_candidate_sha256":PROTOCOL["expected"]["sealed_candidate_sha256"],
  "native_candidate_equals_sealed_candidate_complete_storage_and_semantics":True,
  "one_bias_changes_other_20750_numeric_leaves_and_all_structure_protected":True,
  "reverse_negative_gain_rejected_and_complete_parent_bytes_restored":True,
  "original_source_bytes_unchanged":True,"whole_artifact_sha_verified_after_all_pages":True,
  "same_owner_restart_original_receipts_identical":True,"reconcile_after_input_removal_without_execution":True,
  "other_owner_refused":True,"unverified_stdio_refused":stdio,
  "credentials_excluded_from_evidence":True,"no_private_token_bytes_in_other_retained_files":True,
  "selection_repeated":False,"new_graphs":0,"fresh_entropy_bytes":0,"gradient_steps":0,"optimizer_steps":0,
  "fixed_original_charge_column_preserved":True,"physical_feature_truth_verified_here":False,
  "held_out_quality_claim":False,"market_safety_claim":False,"production_adoption":False,
  "driver_cpu_seconds":u.ru_utime+u.ru_stime-ru.ru_utime-ru.ru_stime,
  "child_cpu_seconds":ch.ru_utime+ch.ru_stime-rc.ru_utime-rc.ru_stime,
  "wall_seconds":time.monotonic()-begin,"per_worker_observed_cpu_wall_claim":False}
 put(out/"RESULT.json",dump(result))
 print(json.dumps({"status":"PASS","result":pin(out/"RESULT.json"),"counts":COUNTS,
                  "fixed_forward_accepted":True,"reverse_complete_rollback":True}),flush=True)
def interrupt_requested(signum,frame):
 raise TimeoutError("Original qualification interrupted; cleanup existing servers without redispatch")
if __name__=="__main__":
 signal.signal(signal.SIGTERM,interrupt_requested)
 signal.signal(signal.SIGXCPU,interrupt_requested)
 try:main()
 except BaseException as error:
  p=ROOT/"execution_v1";p.mkdir(exist_ok=True,mode=0o700)
  if not(p/"RESULT.json").exists():
   put(p/"RESULT.json",dump({"schema":"hepta.single-bias.full244.actual-authenticated-http.v1",
    "status":"FAILED_OR_INCOMPLETE","error":repr(error),"verified_prefix_counts":COUNTS,
    "total_native_work":"Unknown until the original immutable worker receipts are completely reconciled; missing verified counters are not zero work.",
    "automatic_redispatch":False}))
  put(p/"ERROR.txt",traceback.format_exc().encode());raise
