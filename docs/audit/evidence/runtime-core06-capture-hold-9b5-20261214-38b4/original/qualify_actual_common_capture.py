#!/usr/bin/env python3
"""Exact 9b5 selected Worker capture/readonly quiescence qualification.
Same owned namespace, old five BOUND leases retained; no release or GC.
"""
import base64,copy,hashlib,json,os,pathlib,select,signal,stat,struct,subprocess,sys,time,traceback
B=pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211")
BASE=B/"core06-actual-release-38b4";SRC=B/"runtime-worker-release-common-capture-core06-38b4"
OUT=BASE/"lifecycle-common-capture-9b5-v1";BUILD=B/"evidence/runtime/core06-common-capture-38b4/four-mode-build-9b5aff51-v1"
HEAD="9b5aff51053ab040b474880d49955dbb606d2216";TREE="fc6024484f05049f7f199183f2275d7f0d603fec"
CAT="5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68"
SUBJECT="9151451a5e88309a9c0cd9b47637b2f44fc62b48d2de5b30dcae850e4b6b1f3a"
CONFIG_SHA="9018f2d51bdfcaa2330e4c840c954b2f8600dfab9cd7fdaf90d15aea3764fdbf"
HELPER_CONFIG_SHA="9f2cf9d1684498b171b1102d4a66d56d5d4f3b4168937046dfe61433e01d904b"
POLICY="7c686dc9677a38bad9b6be18799d3e7349fa6614351e5b88d8cee474813117d1"
R={"status":"HOLD","scope":{"local_development":True,"official_protocol_gate":False,"runtime_source":HEAD,"runtime_tree":TREE,"same_persistent_controller_namespace":True,"cross_namespace_exactly_once":False,"native_lease_policy":True,"native_worker_supplier":"original c703 installation with separately prepared ROG immutable subject","native_controller_jobctl":False,"release_or_deletion_authorized":False,"full_language_safety":False,"full_search_cost_complete":False,"net_benefit_claim":False},"checks":{},"calls":[],"sessions":[],"snapshots":[]}
CLIENTS=[]
def sha(b):return hashlib.sha256(b).hexdigest()
def canon(v):return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def encode(v):return (json.dumps(v,sort_keys=True,indent=2,ensure_ascii=False)+"\n").encode()
def require(condition,label):
 if not condition:raise AssertionError(label)
 R["checks"][label]=True
def store(name,raw):
 p=OUT/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 with p.open("xb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
 return {"path":str(p),"bytes":len(raw),"sha256":sha(raw)}
def saved(name,v):return store(name,encode(v))
def read_json(path):return json.loads(path.read_bytes())
def digest_file(path):
 with path.open("rb") as f:
  h=hashlib.sha256()
  for b in iter(lambda:f.read(1<<20),b""):h.update(b)
 return h.hexdigest()
def git(*a):return subprocess.check_output(["git",*a],cwd=SRC).decode().strip()
def source_map():
 return {n.decode():{"mode":oct((SRC/n.decode()).stat().st_mode&0o7777),"bytes":(SRC/n.decode()).stat().st_size,"sha256":digest_file(SRC/n.decode())} for n in sorted(x for x in subprocess.check_output(["git","ls-files","-z"],cwd=SRC).split(b"\0") if x)}
def exact_installation(subject):
 root=pathlib.Path(subject["worker"]["installation_root"]);expected=subject["worker"]["inventory"]
 got={"files":[],"directories":[]}
 for current,dirs,files in os.walk(root,followlinks=False):
  p=pathlib.Path(current);rel=p.relative_to(root).as_posix();rel="" if rel=="." else rel
  si=p.lstat();require(stat.S_ISDIR(si.st_mode) and si.st_uid==os.geteuid(),"installation_directories_owned")
  got["directories"].append({"path":rel,"mode":stat.S_IMODE(si.st_mode)})
  for name in dirs:require(not (p/name).is_symlink(),"installation_no_symlink_directories")
  for name in files:
   q=p/name;st=q.lstat();require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.geteuid(),"installation_regular_unique_files")
   got["files"].append({"path":q.relative_to(root).as_posix(),"bytes":st.st_size,"mode":stat.S_IMODE(st.st_mode),"sha256":digest_file(q)})
 got["files"].sort(key=lambda x:x["path"]);got["directories"].sort(key=lambda x:x["path"])
 require(got==expected,"complete_actual_installation_equals_subject")
 require(sha(canon(got)+b"\n")==subject["worker"]["inventory_sha256"],"complete_inventory_digest")
 return got
def paths_snapshot(label):
 groups={"owners":BASE/"lifecycle-v1/controller-state/hia-worker-release-owners","controller_jobs":BASE/"lifecycle-v1/controller-state/jobs","remote_jobs":BASE/"lifecycle-v1/jobs","lease_journal":BASE/"lifecycle-v1/lease-journal"}
 result={}
 for group,root in groups.items():
  rows={}
  if root.exists():
   for p in sorted(root.rglob("*")):
    st=p.lstat()
    if stat.S_ISREG(st.st_mode):
     rows[p.relative_to(root).as_posix()]={"bytes":st.st_size,"mode":stat.S_IMODE(st.st_mode),"sha256":digest_file(p)}
    elif not stat.S_ISDIR(st.st_mode):raise AssertionError("unexpected special object in owned state")
  result[group]=rows
 ref=saved("snapshots/"+label+".json",result);R["snapshots"].append(ref);return result
def ledger():
 raw=(BASE/"lifecycle-v1/lease-journal/ledger.bin").read_bytes()
 magic,ver,seq,phase,count,current,rollback,reserved=struct.unpack_from("<8Q",raw)
 require(magic==int.from_bytes(b"HIRJNL01","little") and ver==1 and len(raw)==320+144*count,"native_ledger_wire_extent")
 rows=[]
 for i in range(count):
  q=raw[320+144*i:320+144*(i+1)]
  rows.append({"lease":q[0:32].hex(),"body":q[32:64].hex(),"job":q[64:96].hex(),"receipt":q[96:128].hex(),"state":struct.unpack_from("<Q",q,128)[0]})
 return {"sha256":sha(raw),"bytes":len(raw),"sequence":seq,"phase":phase,"subject":raw[64:96].hex(),"collection":raw[96:128].hex(),"inventory":raw[128:160].hex(),"authority":raw[160:192].hex(),"leases":rows}
def owner_key(tool,args,request_sha=None):
 identity={"tool":tool,"key":args["request_key"]} if "request_key" in args else {"tool":tool,"readonly_request_sha256":request_sha}
 return "hia-agent-"+sha(canon(identity))
def extract(envelope):
 if "error" in envelope:return None
 result=envelope.get("result",{})
 if result.get("isError"):
  # Typed terminal refusal is data for exact refusal assertions, never pending.
  # Only documented UNKNOWN may be observed under its original identity.
  value=result.get("structuredContent")
  if not (type(value) is dict and value.get("contract_version")=="hepta.hia.agent-native.v1"):return None
  if value.get("status")=="rejected":
   require(set(value)=={"contract_version","error","request_id","status"},"closed_typed_REJECTED_domain")
   error=value["error"]
   require(type(error) is dict and set(error)=={"code","details_artifact","message","phase","retry_action"}
       and error["code"]=="HIA_ADMISSION_REFUSED" and error["phase"]=="runtime_admission"
       and error["retry_action"]=="correct_input" and error["details_artifact"] is None
       and type(error["message"]) is str and bool(error["message"]),"typed_REJECTED_is_exact_admission_refusal")
   require(type(value["request_id"]) is str and value["request_id"].startswith("hia_")
       and len(value["request_id"])==68 and all(c in "0123456789abcdef" for c in value["request_id"][4:]),
       "typed_REJECTED_request_digest")
  elif value.get("status")=="unknown":
   require(set(value)=={"contract_version","error","operation","request_id","status"},"closed_typed_UNKNOWN_domain")
   error=value["error"];op=value["operation"]
   require(type(error) is dict and set(error)=={"code","details_artifact","message","phase","retry_action"}
       and error["phase"]=="runtime_observation" and error["retry_action"]=="observe_original",
       "typed_UNKNOWN_allows_original_observation_only")
   require(type(op) is dict and set(op)=={"host","job_id","request_sha256","report_artifact"}
       and op["host"]=="loopback" and type(op["job_id"]) is str and bool(op["job_id"])
       and type(op["request_sha256"]) is str and len(op["request_sha256"])==64
       and all(c in "0123456789abcdef" for c in op["request_sha256"])
       and value["request_id"]=="hia_"+op["request_sha256"],"typed_UNKNOWN_complete_original_identity")
  else:return None
 structured=result.get("structuredContent")
 texts=[x["text"] for x in result.get("content",[]) if x.get("type")=="text"]
 parsed=[json.loads(x) for x in texts]
 if structured is not None:
  require(len(parsed)==1,"one_text_copy_of_structured_MCP_domain_result")
  for x in parsed:require(x==structured,"MCP_structured_and_text_results_equal")
  return structured
 require(len(parsed)==1 and type(parsed[0]) is dict,"one_complete_MCP_domain_result")
 return parsed[0]
class Client:
 def __init__(self,tag,config):
  self.tag=tag;self.index=0;self.buf=b"";self.closed=False
  self.trace=(OUT/(tag+".jsonl")).open("xb");self.stderr=(OUT/(tag+".stderr")).open("xb")
  env=os.environ.copy();env["TMPDIR"]="/home/qian-qi/hia06-38b4-tmp";env["PYTHONDONTWRITEBYTECODE"]="1"
  self.argv=[str(BINARY),"mcp","--path",str(BASE),"--runtime-config",str(config)]
  self.p=subprocess.Popen(self.argv,cwd=BASE,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=self.stderr,start_new_session=True,bufsize=0)
  self.info={"tag":tag,"pid":self.p.pid,"argv":self.argv,"configuration":str(config),"configuration_sha256":digest_file(config),"started_unix_ns":time.time_ns(),"controller_exit":None}
  R["sessions"].append(self.info);CLIENTS.append(self)
  init=self.rpc("initialize",{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"core06-owner-qualification","version":"1"}},time.monotonic()+30)
  require("error" not in init and "result" in init,"MCP_initialize_"+tag)
  self.send({"jsonrpc":"2.0","method":"notifications/initialized"})
 def record(self,direction,obj):
  self.trace.write(canon({"at_monotonic_ns":time.monotonic_ns(),"at_unix_ns":time.time_ns(),"direction":direction,"message":obj})+b"\n");self.trace.flush();os.fsync(self.trace.fileno())
 def send(self,obj):
  self.record("sent",obj);self.p.stdin.write(canon(obj)+b"\n");self.p.stdin.flush()
 def request(self,method,params):
  self.index+=1;self.send({"jsonrpc":"2.0","id":self.index,"method":method,"params":params});return self.index
 def receive(self,wanted,deadline):
  while True:
   if b"\n" in self.buf:
    line,self.buf=self.buf.split(b"\n",1)
    if not line:continue
    obj=json.loads(line);self.record("received",obj)
    if obj.get("id")==wanted:return obj
    require("id" not in obj,"no_unhandled_server_request_or_other_response")
    continue
   remaining=deadline-time.monotonic()
   if remaining<=0:raise TimeoutError("original MCP call deadline expired; owner must remain")
   readable,_,_=select.select([self.p.stdout],[],[],remaining)
   if not readable:continue
   chunk=os.read(self.p.stdout.fileno(),65536)
   if not chunk:raise RuntimeError("original MCP controller output closed")
   self.buf+=chunk;require(len(self.buf)<=4<<20,"bounded_MCP_line_buffer")
 def rpc(self,method,params,deadline):
  return self.receive(self.request(method,params),deadline)
 def tool(self,name,args,tag,deadline=None,terminal=True):
  start=time.monotonic_ns();end=deadline if deadline is not None else time.monotonic()+120
  frozen=canon(args);row={"tag":tag,"session":self.tag,"tool":name,"arguments":args,"arguments_sha256":sha(frozen),"started_monotonic_ns":start,"deadline_monotonic":end,"attempts":[]}
  R["calls"].append(row);original_operation=None
  try:
   while True:
    require(canon(args)==frozen,"unchanged_original_tool_arguments")
    if time.monotonic()>=end:raise TimeoutError("original MCP call deadline exhausted before observation")
    begin=time.monotonic_ns();raw=self.rpc("tools/call",{"name":name,"arguments":args},end)
    row["attempts"].append({"elapsed_ns":time.monotonic_ns()-begin,"response":raw})
    domain=extract(raw)
    if domain is None or not terminal:return domain,raw
    if domain.get("status") in ("completed","rejected"):return domain,raw
    require(domain.get("status") in ("accepted","unknown"),"only_explicit_pending_status_observed")
    if domain["status"]=="unknown":
     require(domain.get("error",{}).get("phase")=="runtime_observation" and domain["error"].get("retry_action")=="observe_original","only_explicit_original_observation_unknown")
    op=domain.get("operation")
    require(type(op) is dict and set(op)=={"host","job_id","request_sha256","report_artifact"},"closed_original_operation")
    require(op["host"]=="loopback" and type(op["job_id"]) is str and op["job_id"] and len(op["request_sha256"])==64,"operation_identity_complete")
    if original_operation is None:original_operation=copy.deepcopy(op)
    require(op==original_operation,"same_original_operation_across_observations")
    require(domain["request_id"]=="hia_"+op["request_sha256"],"original_request_id_binds_operation")
    if end-time.monotonic()<=0:raise TimeoutError("original MCP call deadline exhausted")
    time.sleep(min(.25,max(0,end-time.monotonic())))
  finally:row["elapsed_ns"]=time.monotonic_ns()-start;row["finished_monotonic_ns"]=time.monotonic_ns();saved("calls/"+tag+".json",row)
 def close(self,kill=False):
  if self.closed:return
  self.closed=True
  if kill:
   self.info["deliberately_dropped_ack"]=True;self.p.kill()
  else:
   try:self.p.stdin.close()
   except Exception:pass
  try:self.p.wait(timeout=10)
  except subprocess.TimeoutExpired:
   self.info["controller_close_required_termination"]=True;self.p.terminate()
   try:self.p.wait(timeout=3)
   except subprocess.TimeoutExpired:self.p.kill();self.p.wait(timeout=3)
  self.info["controller_exit"]=self.p.returncode;self.info["closed_unix_ns"]=time.time_ns()
  self.trace.flush();os.fsync(self.trace.fileno());self.trace.close();self.stderr.close()
def completed(value,label):
 require(type(value) is dict and value.get("status")=="completed",label);return value["result"]

def private_job_materials(remote,tag):
 names=("request.json","started.json","owner-intent.json","launch.json","runner.py",
        "worker-release-cgroup.json","worker-release-entry.json","child.json",
        "exit.json","exit.witness.json","stdout.log","stderr.log","stdin.bin")
 directory=os.open(remote,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
 try:
  directory_info=os.fstat(directory)
  require(stat.S_ISDIR(directory_info.st_mode) and directory_info.st_uid==os.geteuid()
      and directory_info.st_mode&0o077==0,"private_original_job_directory_"+tag)
  result={}
  for name in names:
   fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=directory)
   try:
    before=os.fstat(fd)
    require(stat.S_ISREG(before.st_mode) and before.st_uid==os.geteuid()
        and before.st_nlink==1 and before.st_mode&0o077==0,"private_original_file_"+tag+"_"+name)
    chunks=[];total=0
    while True:
     raw=os.read(fd,min(65536,(4<<20)+1-total))
     if not raw:break
     chunks.append(raw);total+=len(raw)
     require(total<=4<<20,"original_file_bounded_"+tag+"_"+name)
    after=os.fstat(fd)
    fields=lambda x:(x.st_dev,x.st_ino,x.st_mode,x.st_uid,x.st_nlink,x.st_size,x.st_mtime_ns,x.st_ctime_ns)
    require(fields(before)==fields(after) and total==before.st_size,"original_file_stable_"+tag+"_"+name)
    result[name]=b"".join(chunks)
   finally:os.close(fd)
  require(os.stat(remote,follow_symlinks=False).st_ino==directory_info.st_ino
      and os.stat(remote,follow_symlinks=False).st_dev==directory_info.st_dev,
      "original_job_directory_remains_pinned_"+tag)
  return result
 finally:os.close(directory)
def original_quiescence(raws,owner,record,body,tag):
 started=time.monotonic_ns();deadline=time.monotonic()+15
 module_path=SRC/"src/mcp/runtime/hia_worker_terminal.py";module_raw=module_path.read_bytes()
 require(sha(module_raw)=="a86957f5c0e77ffd80cd461bd5f134d7e817a4a8262b20dbb58e7042728f4444",
     "exact_frozen_readonly_cgroup_observer_"+tag)
 require(raws["runner.py"].count(module_raw)==1,"actual_runner_contains_exact_observer_source_"+tag)
 request=json.loads(raws["request.json"]);started_owner=json.loads(raws["started.json"])
 origin=json.loads(raws["worker-release-cgroup.json"]);witness=json.loads(raws["exit.witness.json"])
 require(request["job_id"]==owner["job_id"]==record["id"]
     and request["request_digest"]==body and request["request_fingerprint"]==record["request_fingerprint"],
     "actual_request_binds_frozen_owner_and_native_record_"+tag)
 require(request["hia_worker_cgroup_protocol"]==1 and request["timeout_seconds"]==120
     and request["hia_worker_release"]["subject_sha256"]==SUBJECT,
     "actual_private_cgroup_protocol_and_original_budget_"+tag)
 require(started_owner==json.loads(raws["owner-intent.json"])
     and started_owner["job_id"]==record["id"]
     and started_owner["launch_nonce"]==request["launch_nonce"],
     "original_supervisor_intent_and_started_exact_"+tag)
 require(witness["exit_sha256"]==sha(raws["exit.json"])
     and witness["job_id"]==record["id"] and witness["launch_nonce"]==request["launch_nonce"],
     "complete_original_exit_witness_binding_"+tag)
 require(json.loads(raws["launch.json"])["backend"]=="systemd"
     and origin["job_id"]==record["id"] and origin["subject_sha256"]==SUBJECT
     and origin["request_digest"]==body and origin["invocation_id"]==started_owner["invocation_id"],
     "actual_selected_systemd_original_capture_"+tag)
 # This independent observer consumes the complete descriptor-relative bytes
 # under the already derived FrozenOwner/JobRecord identity. It never releases.
 module={"__name__":"core06_exact_cgroup_observer","__file__":str(module_path)}
 exec(compile(module_raw,str(module_path),"exec"),module)
 ledger_before=ledger();waits=[]
 while True:
  props=module["_show"](origin["unit"],deadline)
  require(props["InvocationID"]==origin["invocation_id"]
      and props["ControlGroup"]==origin["cgroup_path"]
      and props["ExecMainPID"]==str(origin["supervisor_pid"])
      and props["Description"]=="Hepta Runtime job "+record["id"]+" "+origin["launch_nonce"]
      and props["RemainAfterExit"]=="yes" and props["Restart"]=="no"
      and props["ProtectControlGroups"]=="yes" and props["NoNewPrivileges"]=="yes"
      and props["Delegate"]=="no" and props["KillMode"]=="control-group",
      "same_original_retained_unit_before_readonly_observation_"+tag)
  waits.append({"at_monotonic_ns":time.monotonic_ns(),"properties":props})
  if props["ActiveState"]=="active" and props["SubState"]=="exited" and props["MainPID"]=="0":
   break
  # Only the same explicitly running supervisor may finish during this
  # separate original 15-second read-only observation budget.
  require(props["LoadState"]=="loaded" and props["ActiveState"]=="active"
      and props["SubState"]=="running" and props["MainPID"]==str(origin["supervisor_pid"])
      and props["Result"]=="success","only_original_running_supervisor_is_observed_"+tag)
  remaining=deadline-time.monotonic()
  if remaining<=0:raise TimeoutError("original read-only cgroup observation budget expired")
  time.sleep(min(.05,remaining))
 observation=module["observe_hia_worker_quiescence"](
     request,started_owner,raws["worker-release-cgroup.json"],raws["exit.json"],raws["exit.witness.json"],
     body,SUBJECT,deadline)
 require(observation["kernel_cgroup_empty"] is True
     and observation["lease_release_authorized"] is False
     and observation["installed_release_deletion_authorized"] is False
     and observation["business_effect_success_claimed"] is False,
     "actual_readonly_quiescence_never_grants_release_"+tag)
 require(ledger()==ledger_before,"actual_readonly_cgroup_observer_leaves_native_ledger_exact_"+tag)
 row={"tag":tag,"job_id":record["id"],"module_sha256":sha(module_raw),
      "deadline_monotonic":deadline,"elapsed_ns":time.monotonic_ns()-started,
      "observations_before":waits,"observation":observation,
      "ledger_sha256_before_and_after":ledger_before["sha256"],
      "whole_process_group_cleared_observed":True,"lease_release_or_gc_executed":False}
 saved("originals/"+tag+"/quiescence.json",row)
 R.setdefault("quiescence",[]).append(row)
 return row

def original(tool,args,domain,tag):
 root=BASE/"lifecycle-v1/controller-state"
 matches=[]
 for candidate in sorted((root/"hia-worker-release-owners").glob("*.json")):
  if candidate.name.endswith(".lease.json"):continue
  value=read_json(candidate)
  if value["tool"]==tool and value["transport_arguments"]==args:matches.append((candidate,value))
 require(len(matches)==1,"exactly_one_complete_original_binding_"+tag)
 opath,owner=matches[0];prepared=owner["prepared"];worker=prepared["worker"];profile=prepared["profile"];params=prepared["params"]
 request=worker["request_sha256"];key=owner_key(tool,args,request)
 require(opath.name==key+".json","independent_original_key_"+tag)
 lpath=root/"hia-worker-release-owners"/(key+".lease.json")
 bound=read_json(lpath);job=owner["job_id"];record=read_json(root/"jobs"/(job+".json"))
 require(owner["owner_key"]==key and owner["tool"]==tool and owner["transport_arguments"]==args,"retained_complete_original_transport_"+tag)
 require(worker["request_sha256"]==request and worker["tool"]==tool and worker["arguments"]==args,"retained_complete_original_worker_"+tag)
 require(sha(canon(profile))==worker["profile_sha256"],"frozen_profile_digest_"+tag)
 wb={k:worker[k] for k in ("schema","tool","arguments","profile_sha256","catalog_sha256")}
 require(sha(canon(wb))==request and worker["catalog_sha256"]==CAT,"frozen_worker_request_digest_"+tag)
 rb={k:params.get(k) for k in ("args","cpu_quota_percent","cwd","env","executable","host","memory_max_bytes","nice","stdin","timeout_seconds")}
 body=sha(canon(rb))
 require(record["id"]==job and record["idempotency_key"]==key and record["request_digest"]==body,"native_job_record_binds_original_"+tag)
 require(bound["job_id"]==job and bound["owner_key"]==key and bound["subject_sha256"]==SUBJECT,"bound_receipt_original_identity_"+tag)
 result=bound["helper_result"]
 expected_lease=sha(canon({"schema":"hepta.hia.worker-release-lease.v1","owner_key":key,"job_id":job,"subject_sha256":SUBJECT,"authority_sha256":owner["lease_subject"]["authority_sha256"]}))
 expected_job=sha(b"hepta.hia.worker-release-job.v1\0"+job.encode())
 require(result["lease_sha256"]==expected_lease and result["body_sha256"]==body and result["job_sha256"]==expected_job,"independent_native_lease_digest_derivation_"+tag)
 require(result["status"]=="BOUND" and result["native_policy"] and result["captured_sources_rechecked"] and result["policy_image_sha256"]==POLICY,"actual_native_bound_policy_receipt_"+tag)
 require(not any(result[x] for x in ("pending_intent","recovered_original_update","process_launch_authorized","installed_release_deletion_authorized")),"receipt_grants_no_execution_or_deletion_"+tag)
 require(result["retained_lease"]["state"]==2,"lease_stays_bound_"+tag)
 state=ledger();require(any(x==result["retained_lease"] for x in state["leases"]),"original_lease_is_physically_retained_"+tag)
 remote=pathlib.Path(record["remote_job_dir"])
 require(remote==BASE/"lifecycle-v1/jobs/jobs"/job,"original_admitted_remote_job_directory_"+tag)
 raws=private_job_materials(remote,tag)
 capture=json.loads(raws["worker-release-entry.json"]);child=json.loads(raws["child.json"]);terminal=json.loads(raws["exit.json"])
 require(capture["subject_sha256"]==SUBJECT and capture["job_id"]==job and capture["request_digest"]==body,"actual_capture_bound_to_original_"+tag)
 require(capture["entry_sha256"]==SUB["worker"]["entry"]["sha256"] and capture["image_bytes"]==SUB["worker"]["entry"]["bytes"] and capture["image_seals"]&15==15,"actual_full_entry_sealed_"+tag)
 exact_stdin=params["stdin"].encode("utf-8")
 require(capture["stdin_sha256"]==sha(exact_stdin) and capture["stdin_bytes"]==len(exact_stdin)
     and capture["stdin_mode"]==0o400 and capture["stdin_seals"]==15,"exact_original_stdin_sealed_"+tag)
 require(raws["stdin.bin"]==exact_stdin,"staged_input_is_original_admitted_bytes_"+tag)
 require(capture["capture_complete_monotonic"]<capture["original_deadline_monotonic"],"capture_inside_original_deadline_"+tag)
 require(child["pid"]>0,"actual_child_identity_"+tag)
 require(terminal["exit_code"]==0 and terminal["output_complete"] and terminal["output_durable"] and not terminal.get("timed_out") and not terminal.get("cancelled"),"authoritative_original_worker_terminal_"+tag)
 stdout=raws["stdout.log"];wr=json.loads(stdout)
 require(wr["complete"] and wr["tool"]==tool and wr["request_sha256"]==request and wr["profile_sha256"]==worker["profile_sha256"] and wr["response"]==domain,"actual_terminal_domain_report_"+tag)
 for field in ("worker_sha256","backend_sha256","catalog_sha256","native_helpers_sha256"):
  require(wr[field]==profile[field],"installed_report_"+field+"_"+tag)
 materials={}
 for name,p in (("owner.json",opath),("bound-lease.json",lpath),("record.json",root/"jobs"/(job+".json"))):
  materials[name]=store("originals/"+tag+"/"+name,p.read_bytes())
 for name,raw in raws.items():
  materials[name]=store("originals/"+tag+"/"+name,raw)
 saved("originals/"+tag+"/ledger-observation.json",state)
 observation=original_quiescence(raws,owner,record,body,tag)
 return {"owner_key":key,"job_id":job,"request_sha256":request,"lease_sha256":expected_lease,"body_sha256":body,"native_child_pid":child["pid"],"materials":materials,"original_quiescence":observation}
def unchanged_effects(old,new,label):
 require(set(old["controller_jobs"])==set(new["controller_jobs"]),"no_new_controller_job_"+label)
 require(set(old["remote_jobs"])==set(new["remote_jobs"]),"no_new_remote_job_file_"+label)
 require(old["lease_journal"]==new["lease_journal"],"native_lease_journal_unchanged_"+label)
 require({k:v for k,v in old["owners"].items() if k.endswith(".json")}=={k:v for k,v in new["owners"].items() if k.endswith(".json")},"complete_original_owner_and_bound_receipts_unchanged_"+label)
def main():
 global BINARY,SUB
 OUT.mkdir(mode=0o700);os.umask(0o077)
 R["driver"]={"path":str(pathlib.Path(__file__).absolute()),"sha256":digest_file(pathlib.Path(__file__))};R["started_unix_ns"]=time.time_ns()
 readyraw=(BUILD/"BINARY-READY.json").read_bytes();require(sha(readyraw)=="2406845cd938bcab04404fe1172427759cb46e0a7a5a6a1f5eb390e786dcbf81","fixed_new_source_release_record");ready=json.loads(readyraw);R["build_ready"]=store("BINARY-READY.original.json",readyraw)
 require(ready["binary"]["bytes"]==24899256 and ready["binary"]["sha256"]=="ea002f51bcd950685ef9fe26ed61f27459383a669b0a751e6339d94dfdc162d8","fixed_actual_new_source_binary_identity")
 BINARY=pathlib.Path(ready["binary"]["path"])
 require(ready["binary"]["source"]==HEAD and ready["binary"]["tree"]==TREE and ready["binary"]["build_contract"]=="c703-native-v1","exact_explicit_c703_binary_source")
 require(BINARY.stat().st_size==ready["binary"]["bytes"] and digest_file(BINARY)==ready["binary"]["sha256"],"actual_binary_complete_hash")
 require(git("rev-parse","HEAD")==HEAD and git("rev-parse","HEAD^{tree}")==TREE and not git("status","--porcelain"),"exact_clean_source_before")
 actual_source=source_map();R["source_before"]=saved("SOURCE-BEFORE.json",actual_source)
 build_source_raw=(BUILD/"SOURCE-BEFORE.json").read_bytes();require(sha(build_source_raw)=="c9f44cb80ea6cdeb1229f17d442f603ae7e6557dfbe2cb11523a3a1ef13b9d15","fixed_full_release_source_map")
 build_source=json.loads(build_source_raw)
 require(len(build_source)==5406 and actual_source=={name:{k:row[k] for k in ("mode","bytes","sha256")} for name,row in build_source.items()},"actual_full_source_equals_release_Git_and_mode_custody")
 cp=BASE/"configuration-v1/runtime-config.json";raw=cp.read_bytes();require(sha(raw)==CONFIG_SHA,"fixed_runtime_configuration");CFG=json.loads(raw);R["configuration"]=store("runtime-config.original.json",raw)
 subraw=(BASE/"preparation-v2/worker-release-subject.json").read_bytes();require(sha(subraw)==SUBJECT,"exact_ROG_subject");SUB=json.loads(subraw);R["subject"]=store("worker-release-subject.original.json",subraw)
 helperraw=(BASE/"configuration-v1/release-ledger-config.json").read_bytes();require(sha(helperraw)==HELPER_CONFIG_SHA,"exact_private_helper_configuration");R["helper_configuration"]=store("release-ledger-config.original.json",helperraw)
 catraw=(SRC/"src/mcp/hia_tool_catalog_c703_native_v1.json").read_bytes();require(sha(catraw)==CAT,"exact_c703_compiled_catalog");catalog=json.loads(catraw)
 R["installation_before"]=saved("INSTALLATION-BEFORE.json",exact_installation(SUB))
 require(CFG["hia_worker"]["timeout_seconds"]==120,"original_worker_120_second_budget")
 before=paths_snapshot("before");state=ledger()
 require(state["sequence"]==11 and len(state["leases"])==5 and all(x["state"]==2 for x in state["leases"])
     and state["sha256"]=="f3d95b795c1f7cd046f70d183021e503cedd2a003dbe476a01f62c83b8e2d1df",
     "all_five_prior_BOUND_leases_exactly_retained_before_common_candidate")
 R["ledger_before"]=state
 R["scope"].update({"previous_052_capsule":"5da872c91bfe414a3eae54f17f6619f081a1f005",
     "newly_issued_finite_capture_qualification":True,"old_unknown_requests_replayed":False,
     "old_originals_reclassified":False,"capture_only_runtime":True,
     "terminal_consumer_included":False,"readonly_quiescence_observation_seconds":15,
     "actual_tool_subset":["hia_describe","hia_artifact","hia_read"],"whole_eleven_tool_business_campaign":False,
     "four_mode_targeted_suite_independent":True,
     "original_ledger_released":False})
 client=Client("initial",cp)
 tools=client.rpc("tools/list",{},time.monotonic()+30)["result"]["tools"]
 registered={x["name"]:x for x in tools}
 for item in catalog["tools"]:
  require(item["name"] in registered,"registered_"+item["name"])
  require(registered[item["name"]]["inputSchema"]==item["inputSchema"],"real_router_input_"+item["name"])
 # Observe a previously completed original under its original key and body.
 # This proves the new source neither captures nor restarts an old owner.
 old_args={"catalog_sha256":CAT,"request_key":"core06-release-owner-positive-38b4-v1",
     "artifact_profile":{"id":"hia-artifact-v1","sha256":"d89b76e50b02a4cf97cfaef9b7632597fe2602489bb7272d4e04c50cadf796b5"},
     "source":{"kind":"utf8","text":"{\"core06\":\"original-owner\",\"value\":17}"}}
 old,_=client.tool("hia_artifact",old_args,"prior-completed-original")
 require(completed(old,"prior_completed_original_only_observed")["artifact"]["sha256"]==sha(old_args["source"]["text"].encode()),
     "prior_completed_original_retains_result")
 unchanged_effects(before,paths_snapshot("prior_completed_owner_observed"),"prior_completed_original")
 desc_args={"section":"manifest","max_bytes":16384}
 desc,_=client.tool("hia_describe",desc_args,"manifest")
 discovered=completed(desc,"actual_native_discovery_completed");require(discovered["catalog_sha256"]==CAT,"discovered_catalog")
 profiles=[x for x in discovered["artifact_profiles"] if x["id"]=="hia-artifact-v1"];require(len(profiles)==1,"one_actual_artifact_profile")
 args={"catalog_sha256":CAT,"request_key":"core06-common-cgroup-positive-38b4-v1","artifact_profile":profiles[0],"source":{"kind":"utf8","text":"{\"core06\":\"common-cgroup-9b5\",\"value\":23}"}}
 artifact,_=client.tool("hia_artifact",args,"artifact")
 ar=completed(artifact,"actual_native_artifact_completed");require(ar["artifact"]["sha256"]==sha(args["source"]["text"].encode()),"retained_exact_actual_bytes")
 require(ar["byte_length"]==str(len(args["source"]["text"].encode())) and not ar["content_admitted_as_program"] and not ar["execution_authority_granted"],"artifact_remains_data_without_execution_authority")
 readargs={"catalog_sha256":CAT,"artifact":ar["artifact"],"max_bytes":65536}
 read,_=client.tool("hia_read",readargs,"read")
 rd=completed(read,"actual_native_artifact_read_completed")
 actual=rd["content"].encode() if rd["encoding"]=="utf8" else base64.b64decode(rd["content"],validate=True)
 require(actual==args["source"]["text"].encode() and rd["next_cursor"] is None,"actual_roundtrip_complete")
 R["originals"]=[original("hia_describe",desc_args,desc,"manifest"),original("hia_artifact",args,artifact,"artifact"),original("hia_read",readargs,read,"read")]
 stable=paths_snapshot("three_completed");client.close()
 client=Client("restart",cp)
 replay,_=client.tool("hia_artifact",args,"restart-original")
 require(replay==artifact,"restart_observes_same_terminal_original")
 client.close();now=paths_snapshot("restart_completed");unchanged_effects(stable,now,"restart")
 changed=copy.deepcopy(args);changed["source"]["text"]="changed body"
 client=Client("changed-body",cp);domain,raw=client.tool("hia_artifact",changed,"changed-body",terminal=False)
 text=json.dumps(raw,sort_keys=True)
 require(domain is None and "original HIA mutation key is bound to a different tool body" in text,"same_key_changed_body_refused_by_original_binding")
 client.close();unchanged_effects(stable,paths_snapshot("changed_body_refused"),"changed_body")
 revoked=copy.deepcopy(CFG);revoked["hosts"]["loopback"]["allow_execute"]=False;revoked["hosts"]["loopback"]["allow_write"]=False
 rp=OUT/"runtime-revoked.json";rp.write_bytes(canon(revoked)+b"\n")
 client=Client("revoked",rp);replay,_=client.tool("hia_artifact",args,"revoked-original");require(replay==artifact,"revoked_execution_still_observes_original")
 fresh=copy.deepcopy(args);fresh["request_key"]="core06-common-cgroup-revoked-new-38b4-v1"
 rejected,_=client.tool("hia_artifact",fresh,"revoked-new")
 require(rejected["status"]=="rejected" and rejected["error"]["code"]=="HIA_ADMISSION_REFUSED" and "new Worker release admission" in rejected["error"]["message"],"revoked_new_admission_refused")
 client.close();unchanged_effects(stable,paths_snapshot("revoked_completed"),"revocation")
 future=copy.deepcopy(CFG);future["hia_worker"]["worker_release_manifest"]=str(BASE/"does-not-exist-future-subject.json");future["hia_worker"]["worker_release_sha256"]="1"*64
 future["hia_worker"]["worker_release_ledger_config"]=str(BASE/"does-not-exist-future-ledger.json");future["hia_worker"]["worker_release_ledger_sha256"]="2"*64
 fp=OUT/"runtime-future-selection.json";fp.write_bytes(canon(future)+b"\n")
 client=Client("future-selection",fp);replay,_=client.tool("hia_artifact",args,"future-selection-original");require(replay==artifact,"future_release_not_consulted_for_original")
 client.close();unchanged_effects(stable,paths_snapshot("future_selection_completed"),"future_selection")
 ns=copy.deepcopy(CFG);ns["state_dir"]=str(BASE/"namespace-refusal-common-capture-v1/controller-state")
 np=OUT/"runtime-changed-namespace.json";np.write_bytes(canon(ns)+b"\n")
 client=Client("namespace-refusal",np);denied,_=client.tool("hia_artifact",args,"namespace-refusal")
 require(denied["status"]=="rejected" and denied["error"]["code"]=="HIA_ADMISSION_REFUSED" and "subject or authority" in denied["error"]["message"],"changed_namespace_with_original_ledger_pin_refused")
 client.close()
 require(not list((pathlib.Path(ns["state_dir"])/"jobs").glob("*.json")),"new_namespace_published_no_job")
 require(not list((pathlib.Path(ns["state_dir"])/"hia-worker-release-owners").glob("*.json")),"new_namespace_published_no_frozen_owner")
 unchanged_effects(stable,paths_snapshot("namespace_refused"),"namespace")
 # A new original request is sent once. Deliberately do not consume its RPC ACK.
 client=Client("ack-withheld",cp);lost=copy.deepcopy(args);lost["request_key"]="core06-common-cgroup-unread-ack-38b4-v1";lost["source"]["text"]="{\"core06\":\"common-cgroup-9b5-ack-withheld\"}"
 start=time.monotonic();deadline=start+120;rpcid=client.request("tools/call",{"name":"hia_artifact","arguments":lost})
 loss={"tool":"hia_artifact","arguments":lost,"rpc_id":rpcid,"started_monotonic":start,"original_deadline_monotonic":deadline,"ack_consumed_before_disconnect":False};R["ack_loss"]=loss
 key=owner_key("hia_artifact",lost);opath=BASE/"lifecycle-v1/controller-state/hia-worker-release-owners"/(key+".json")
 while True:
  if time.monotonic()>=deadline:raise TimeoutError("original ACK-withheld call deadline before admitted child")
  if opath.exists():
   try:owner=read_json(opath)
   except (json.JSONDecodeError,OSError):owner=None
   if owner:
    record_path=BASE/"lifecycle-v1/controller-state/jobs"/(owner["job_id"]+".json")
    if not record_path.is_file():continue
    record=read_json(record_path);remote=pathlib.Path(record["remote_job_dir"])
    require(remote==BASE/"lifecycle-v1/jobs/jobs"/owner["job_id"],"ACK_loss_original_remote_binding")
    if (remote/"child.json").is_file():
     loss["original_job_id"]=owner["job_id"];loss["child_observed"]=read_json(remote/"child.json");loss["terminal_existed_before_disconnect"]=(remote/"exit.json").exists()
     loss["disconnect_monotonic"]=time.monotonic();break
  time.sleep(.01)
 client.close(kill=True);saved("ACK-WITHHELD.json",loss)
 client=Client("ack-restart",cp);recovered,_=client.tool("hia_artifact",lost,"unread-ack-original",deadline=deadline)
 lr=completed(recovered,"unread_ack_original_completed");require(lr["artifact"]["sha256"]==sha(lost["source"]["text"].encode()),"unread_ack_original_result")
 info=original("hia_artifact",lost,recovered,"ack-original");require(info["job_id"]==loss["original_job_id"],"unread_ack_keeps_exact_original_job")
 R["originals"].append(info);client.close()
 final=paths_snapshot("ack_original_completed");R["ledger_final"]=ledger()
 require(len(final["controller_jobs"])==len(stable["controller_jobs"])+1,"one_new_job_for_unread_ack_request")
 require(len(R["ledger_final"]["leases"])==len(state["leases"])+4 and all(x["state"]==2 for x in R["ledger_final"]["leases"]),
     "four_new_native_leases_plus_all_five_original_leases_remain_charged")
 require(all(row in R["ledger_final"]["leases"] for row in state["leases"]),"all_five_prior_BOUND_rows_remain_exact")
 require(len({x["job_id"] for x in R["originals"]})==4,"four_distinct_original_jobs_only")
 require(len({x["native_child_pid"] for x in R["originals"]})==4,"four_actual_worker_children")
 R["installation_after"]=saved("INSTALLATION-AFTER.json",exact_installation(SUB))
 require(R["installation_before"]["sha256"]==R["installation_after"]["sha256"],"complete_installation_unchanged")
 require(len(R.get("quiescence",[]))==4 and all(x["observation"]["kernel_cgroup_empty"] for x in R["quiescence"]), "four_actual_original_cgroups_observed_empty_without_release")
 R["status"]="PASS"
if __name__=="__main__":
 started=time.monotonic_ns()
 try:main()
 except BaseException:
  R["error"]=traceback.format_exc();R["status"]="HOLD";raise
 finally:
  for c in CLIENTS:
   try:c.close()
   except BaseException:R.setdefault("cleanup_errors",[]).append(traceback.format_exc());R["status"]="HOLD"
  if OUT.exists():
   try:
    R["source_after"]=saved("SOURCE-AFTER.json",source_map())
    require(R.get("source_before",{}).get("sha256")==R["source_after"]["sha256"] and git("rev-parse","HEAD")==HEAD and not git("status","--porcelain"),"exact_source_unchanged")
    R["state_after_attempt"]=paths_snapshot("attempt-final")
   except BaseException:R["final_observation_error"]=traceback.format_exc();R["status"]="HOLD"
   R["elapsed_ns"]=time.monotonic_ns()-started;R["finished_unix_ns"]=time.time_ns()
   meta=saved("RESULT.json",R);print(json.dumps({"status":R["status"],"result":meta,"checks":len(R["checks"]),"calls":len(R["calls"])}),flush=True)
   if R["status"]!="PASS":raise SystemExit(1)
