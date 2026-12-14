import datetime,hashlib,json,os,pathlib,signal,stat,struct,subprocess,sys,time,traceback,uuid
STARTED=time.monotonic()
DEADLINE=STARTED+60.0
BUSINESS_DEADLINE=DEADLINE-5.0
payload=json.load(sys.stdin)
BASE=pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/verification-terminal-consumer-native-38b4-v1")
BASE.mkdir(mode=0o700)
SHARED=pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-terminal-consumer-38b4-v1")
OLD_CONFIG=pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211/core06-actual-release-38b4/lifecycle-continuation-v2/release-ledger-config.original.json")
EXPECTED_CONFIG="9f2cf9d1684498b171b1102d4a66d56d5d4f3b4168937046dfe61433e01d904b"
EXPECTED_SOURCE="8c4ac37d7b18b53d1b84fb5dc9ec9b444e2bb4919c3ef858267f269b144acd78"
PINS={"directory":"0444e9700e0bb9e44b8cd1e1b904e27a78c6b1f7008924e4080b99ebc7e81964",
 "cgroup":"a86957f5c0e77ffd80cd461bd5f134d7e817a4a8262b20dbb58e7042728f4444",
 "capture":"2079d4a47aadbbd06981d6d716c729946808853896721318abcb114dc9fa9220"}
report={"schema":"hepta.audit.private-terminal-component-kernel-native.v1","status":"HOLD",
 "started_utc":datetime.datetime.now(datetime.timezone.utc).isoformat(),
 "scope":{"actual_kernel_cgroup":True,"actual_native_ledger":True,
  "synthetic_controller_owner":True,"synthetic_domain_terminal":True,
  "actual_native_worker":False,"compiled_runtime_caller":False,
  "production_qualified":False,"no_old_bound_lease_mutation":True},
 "budgets":{"total_seconds":60,"consumer_seconds":15,"cleanup_reserved_inside_total_seconds":5,"outer_h_job_seconds":90},
 "checks":{},"commands":[],"consumer_calls":[],"unit_cleanup":{"confirmed":False}}
events=BASE/"events.jsonl"
def wire(value):
 return (json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def write(path,raw):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as stream:
  stream.write(raw);stream.flush();os.fsync(stream.fileno())
 parent=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
 try:os.fsync(parent)
 finally:os.close(parent)
def event(value):
 with events.open("ab") as stream:
  stream.write(wire(value));stream.flush();os.fsync(stream.fileno())
def require(value,label):
 if not value:raise AssertionError(label)
def check(label,value):
 require(value,label);report["checks"][label]=True;event({"check":label,"passed":True})
def left(cleanup=False):
 value=(DEADLINE if cleanup else BUSINESS_DEADLINE)-time.monotonic()
 if value<=0:raise TimeoutError("original component 60-second deadline exhausted")
 return value
def command(argv,data=None,limit=15,cleanup=False):
 allowed=min(float(limit),left(cleanup))
 index=len(report["commands"]);begin=time.monotonic_ns()
 row={"index":index,"argv":list(map(str,argv)),"timeout_seconds":allowed}
 report["commands"].append(row)
 try:
  value=subprocess.run(row["argv"],input=data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=allowed)
  out,err=value.stdout,value.stderr
  row.update(returncode=value.returncode,timed_out=False)
 except subprocess.TimeoutExpired as exc:
  out,err=exc.stdout or b"",exc.stderr or b""
  row.update(returncode=None,timed_out=True)
  raise
 finally:
  row["elapsed_ns"]=time.monotonic_ns()-begin
  if "out" in locals():
   write(BASE/("command-%02d.stdout"%index),out);write(BASE/("command-%02d.stderr"%index),err)
   row.update(stdout={"bytes":len(out),"sha256":sha(out)},stderr={"bytes":len(err),"sha256":sha(err)})
  event({"command":row})
 return value
def stamp(path):
 info=path.stat(follow_symlinks=False)
 require(stat.S_ISREG(info.st_mode) and info.st_nlink==1,"ordinary unique input required")
 raw=path.read_bytes()
 return {"bytes":len(raw),"sha256":sha(raw),
  "physical":[info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode,info.st_nlink,info.st_size,info.st_mtime_ns,info.st_ctime_ns]}
def inventory(root):
 return {p.name:stamp(p) for p in sorted(root.iterdir())}
def row(raw):
 require(len(raw)==464 and raw[:8]==b"HIRJNL01","one native-admitted lease extent")
 require(struct.unpack_from("<Q",raw,32)[0]==1,"one native lease")
 return {"lease":raw[320:352].hex(),"body":raw[352:384].hex(),"job":raw[384:416].hex(),
  "receipt":raw[416:448].hex(),"state":struct.unpack_from("<Q",raw,448)[0],
  "sequence":struct.unpack_from("<Q",raw,16)[0]}
job_id="verification-terminal-native-38b4-v1"
unit="hepta-runtime-job-"+job_id
nonce=uuid.uuid4().hex
description="Hepta Runtime job "+job_id+" "+nonce
invocation=None;launch_attempted=False;cg=None;job=None;source_before=None;old_before=None;old_journal=None
os.environ.setdefault("XDG_RUNTIME_DIR","/run/user/"+str(os.getuid()))
os.environ.setdefault("DBUS_SESSION_BUS_ADDRESS","unix:path="+os.environ["XDG_RUNTIME_DIR"]+"/bus")
try:
 sources={}
 for name,pin in PINS.items():
  raw=(SHARED/(name+".py")).read_bytes();require(sha(raw)==pin,"fixed "+name+" dependency")
  sources[name]=raw.decode()
 source=payload["source"];check("consumer_exact_v2",sha(source.encode())==EXPECTED_SOURCE)
 write(BASE/"consumer.py",source.encode())
 scope={"__name__":"hia_terminal_component","DIRECTORY_SOURCE":sources["directory"],
  "CGROUP_SOURCE":sources["cgroup"],"CAPTURE_SOURCE":sources["capture"],"TERMINAL_SOURCE":source}
 exec(compile(source,str(BASE/"consumer.py"),"exec",dont_inherit=True,optimize=0),scope)
 cg={"__name__":"hia_component_cgroup"};exec(compile(sources["cgroup"],"<fixed-cgroup>","exec",dont_inherit=True,optimize=0),cg)
 oldraw=OLD_CONFIG.read_bytes();check("original_config_bytes",len(oldraw)==2890 and sha(oldraw)==EXPECTED_CONFIG)
 config=json.loads(oldraw);old_journal=pathlib.Path(config["journal_root"]);old_before=inventory(old_journal)
 config["journal_root"]=str(BASE/"ledger")
 configraw=wire(config);configpath=BASE/"config.json";write(configpath,configraw)
 dependencies=[OLD_CONFIG,*(SHARED/(name+".py") for name in PINS),BASE/"consumer.py"]
 for name in ("helper","subject","policy_image","policy_source"):
  path=pathlib.Path(config[name]["path"]);require(sha(path.read_bytes())==config[name]["sha256"],"exact "+name)
  dependencies.append(path)
 for name,record in config["modules"].items():
  path=pathlib.Path(record["path"]);require(sha(path.read_bytes())==record["sha256"],"exact "+name)
  dependencies.append(path)
 source_before={str(path):stamp(path) for path in dependencies}
 write(BASE/"INPUTS_BEFORE.json",wire(source_before));write(BASE/"OLD_JOURNAL_BEFORE.json",wire(old_before))
 helper=pathlib.Path(config["helper"]["path"])
 subjectraw=pathlib.Path(config["subject"]["path"]).read_bytes();sv=json.loads(subjectraw)
 for folder in (BASE/"runtime",BASE/"runtime"/"jobs",BASE/"runtime"/"jobs"/job_id):folder.mkdir(mode=0o700)
 job=BASE/"runtime"/"jobs"/job_id
 b={"owner_key":"hia-agent-"+sha(b"finite controller fixture 38b4"),
  "owner_sha256":sha(b"complete synthetic FrozenOwner fixture"),"job_id":job_id,"job_dir":str(job),"unit":unit,
  "request_digest":sha(b"finite component request; not a native Worker"),
  "subject_sha256":config["subject"]["sha256"],"collection_sha256":sv["collection"]["sha256"],
  "inventory_sha256":sv["worker"]["inventory_sha256"],"authority_sha256":config["authority_sha256"]}
 b["job_sha256"]=sha(b"hepta.hia.worker-release-job.v1\0"+job_id.encode())
 lease={"schema":"hepta.hia.worker-release-lease.v1","owner_key":b["owner_key"],"job_id":job_id,
  "subject_sha256":b["subject_sha256"],"authority_sha256":b["authority_sha256"]}
 b["lease_sha256"]=sha(wire(lease)[:-1])
 q={"schema":scope["REQUEST_SCHEMA"],"bindings":b,"config_path":str(configpath),
  "config_sha256":sha(configraw),"config_json":configraw.decode(),"timeout_seconds":15}
 write(BASE/"query.json",wire(q))
 helperargv=["/usr/bin/python3","-I","-S","-B",str(helper),"--config",str(configpath),"--config-sha256",sha(configraw)]
 value=command(helperargv+["--initialize-offline"],b"")
 check("actual_native_journal_initialized",value.returncode==0 and json.loads(value.stdout)["status"]=="INITIALIZED")
 lease_owner={"schema":"hepta.hia.installed-release-ledger-helper-request.v1","operation":"bind_first_owner",
  "subject_sha256":b["subject_sha256"],"lease_sha256":b["lease_sha256"],
  "body_sha256":b["request_digest"],"job_sha256":b["job_sha256"]}
 value=command(helperargv,wire(lease_owner))
 check("actual_native_lease_bound",value.returncode==0 and json.loads(value.stdout)["status"]=="BOUND")
 ledger=BASE/"ledger"/"ledger.bin";before=ledger.read_bytes();write(BASE/"ledger-before.bin",before)
 check("native_bound_exact_identity",row(before)=={"lease":b["lease_sha256"],"body":b["request_digest"],
  "job":b["job_sha256"],"receipt":"0"*64,"state":2,"sequence":3})
 request={"job_id":job_id,"job_dir":str(job),"unit":unit,"request_digest":b["request_digest"],
  "request_fingerprint":b["request_digest"],"launch_nonce":nonce,"hia_worker_cgroup_protocol":1,
  "hia_worker_release":{"subject_sha256":b["subject_sha256"],"subject_json":subjectraw.decode()}}
 write(job/"request.json",wire(request))
 write(job/"launch.json",wire({"backend":"systemd","unit":unit,"launcher_pid":None,"component_fixture":True}))
 child_source=r'''import json,os,pathlib,sys,time
job=pathlib.Path(sys.argv[1])
value={"pid":os.getpid(),"sid":os.getsid(0),"supervisor_sid":int(sys.argv[2]),
 "invocation_id":os.environ.get("INVOCATION_ID")}
fd=os.open(job/"descendant-ready.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(fd,"w") as f:json.dump(value,f,sort_keys=True);f.flush();os.fsync(f.fileno())
end=time.monotonic()+30.0
while not (job/"descendant-release").exists():
 if time.monotonic()>=end:raise SystemExit(77)
 time.sleep(.02)
'''
 supervisor_source=r'''import hashlib,json,os,pathlib,subprocess,sys,time
job=pathlib.Path(sys.argv[1]);cgpath=pathlib.Path(sys.argv[2]);childpath=sys.argv[3]
raw=cgpath.read_bytes()
assert hashlib.sha256(raw).hexdigest()=="a86957f5c0e77ffd80cd461bd5f134d7e817a4a8262b20dbb58e7042728f4444"
cg={"__name__":"fixed_original_cgroup"};exec(compile(raw,str(cgpath),"exec",dont_inherit=True,optimize=0),cg)
request=json.loads((job/"request.json").read_bytes())
def wire(v):return (json.dumps(v,sort_keys=True,separators=(",",":"))+"\n").encode()
def atomic(name,value):
 encoded=wire(value);fd=os.open(job/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,"wb") as f:f.write(encoded);f.flush();os.fsync(f.fileno())
 parent=os.open(job,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(parent)
 finally:os.close(parent)
 return encoded
ticks=pathlib.Path("/proc/self/stat").read_bytes().rsplit(b")",1)[1].split()[19].decode()
boot=pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
owner={"at_unix_ms":int(time.time()*1000),"job_id":request["job_id"],"launch_nonce":request["launch_nonce"],
 "supervisor_pid":os.getpid(),"supervisor_uid":os.geteuid(),
 "supervisor_identity":{"kind":"proc_start_ticks","value":boot+":"+ticks},
 "invocation_id":os.environ.get("INVOCATION_ID")}
atomic("started.json",owner)
origin=cg["capture_hia_worker_cgroup"](request,owner,"systemd",time.monotonic()+15.0)
atomic("worker-release-cgroup.json",origin)
child=subprocess.Popen(["/usr/bin/python3","-I","-S","-B",childpath,str(job),str(os.getsid(0))],
 stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
atomic("child.json",{"pid":child.pid,"synthetic_finite_descendant":True})
terminal={"terminal_publication_protocol":1,"job_id":request["job_id"],"launch_nonce":request["launch_nonce"],
 "exit_code":0,"timed_out":False,"cancelled":False,"output_complete":True,"output_durable":True,
 "status_authoritative":True,"effect_outcome":"completed","synthetic_domain_terminal":True}
encoded=atomic("exit.json",terminal)
atomic("exit.witness.json",{"terminal_publication_protocol":1,"job_id":request["job_id"],
 "launch_nonce":request["launch_nonce"],"exit_sha256":hashlib.sha256(encoded).hexdigest()})
'''
 write(BASE/"descendant.py",child_source.encode());write(BASE/"supervisor.py",supervisor_source.encode())
 argv=["/usr/bin/systemd-run","--user","--quiet","--collect","--unit",unit,
  "--property","Description="+description,"--property","RemainAfterExit=yes",
  "--property","Restart=no","--property","KillMode=control-group","--property","TimeoutStopSec=3s",
  "--property","ProtectControlGroups=yes","--property","NoNewPrivileges=yes","--property","Delegate=no",
  "--","/usr/bin/python3","-I","-S","-B",str(BASE/"supervisor.py"),str(job),str(SHARED/"cgroup.py"),str(BASE/"descendant.py")]
 check("unit_argv_contains_no_large_subject",max(len(value.encode()) for value in argv)<4096)
 launch_attempted=True;value=command(argv,b"",limit=5)
 check("one_original_unit_launch_acknowledged",value.returncode==0)
 while True:
  left();props=cg["_show"](unit+".service",BUSINESS_DEADLINE)
  if props.get("Description")==description and props.get("InvocationID"):
   invocation=props["InvocationID"]
  if (props.get("ActiveState")=="active" and props.get("SubState")=="exited" and props.get("MainPID")=="0"
      and (job/"descendant-ready.json").exists() and (job/"exit.witness.json").exists()):break
  time.sleep(.02)
 original_owner=json.loads((job/"started.json").read_bytes());origin=json.loads((job/"worker-release-cgroup.json").read_bytes())
 check("original_unit_supervisor_identity",invocation==original_owner["invocation_id"]==origin["invocation_id"]
  and props["ExecMainPID"]==str(original_owner["supervisor_pid"]) and props["Description"]==description)
 child=json.loads((job/"descendant-ready.json").read_bytes())
 check("real_finite_setsid_descendant",child["pid"]==child["sid"] and child["sid"]!=child["supervisor_sid"]
  and child["invocation_id"]==invocation)
 fd=cg["_cgroup_fd"](origin["cgroup_path"])
 try:live_raw,live=cg["_events"](fd,BUSINESS_DEADLINE)
 finally:os.close(fd)
 check("main_pid_zero_but_original_cgroup_populated",props["MainPID"]=="0" and live["populated"]=="1")
 write(BASE/"LIVE_UNIT.json",wire(props));write(BASE/"LIVE_CGROUP.events",live_raw)
 def consume(label,query):
  require(left()>15,"one complete original15s call plus cleanup must fit total60")
  begin=time.monotonic_ns();result={"label":label,"original_budget_seconds":15}
  try:
   envelope=scope["run_transport"](query)
   result.update(returned=True,envelope=envelope)
   write(BASE/(label+".response.json"),wire(envelope))
  except BaseException as exc:
   result.update(returned=False,error=type(exc).__name__+": "+str(exc))
   write(BASE/(label+".error.txt"),traceback.format_exc().encode())
  result["elapsed_ns"]=time.monotonic_ns()-begin
  report["consumer_calls"].append(result);event({"consumer":{key:value for key,value in result.items() if key!="envelope"}})
  require(result["elapsed_ns"]<15_000_000_000,"original consumer15s bound")
  return result
 refused=consume("live-descendant-refusal",q)
 check("actual_live_descendant_refused",not refused["returned"] and "original cgroup still has live descendants" in refused["error"])
 check("live_refusal_keeps_native_ledger",ledger.read_bytes()==before and not (job/scope["PROOF_FILE"]).exists())
 write(job/"descendant-release",b"")
 while True:
  left();fd=cg["_cgroup_fd"](origin["cgroup_path"])
  try:empty_raw,empty=cg["_events"](fd,BUSINESS_DEADLINE)
  finally:os.close(fd)
  if empty["populated"]=="0":break
  time.sleep(.02)
 check("original_cgroup_became_empty",empty["populated"]=="0")
 released=consume("empty-original-release",q)
 check("native_release_returned",released["returned"])
 result=json.loads(released["envelope"]["result_json"])
 after=ledger.read_bytes();proof_raw=(job/scope["PROOF_FILE"]).read_bytes();proof=json.loads(proof_raw)
 check("native_released_exact_row",row(after)=={"lease":b["lease_sha256"],"body":b["request_digest"],
  "job":b["job_sha256"],"receipt":sha(proof_raw),"state":3,"sequence":4})
 expected=bytearray(before);expected[16:24]=struct.pack("<Q",4);expected[416:448]=bytes.fromhex(sha(proof_raw));expected[448:456]=struct.pack("<Q",3)
 check("only_exact_native_release_fields_changed",bytes(expected)==after)
 evidence=proof["evidence"]
 expected_evidence_fields={"schema","job_id","launch_nonce","unit","invocation_id","request_digest","subject_sha256",
  "origin_sha256","exit_sha256","witness_sha256","original_cgroup","events_before","events_after","unit_before","unit_after",
  "kernel_cgroup_empty","observation_monotonic_ns","lease_release_authorized","installed_release_deletion_authorized",
  "business_effect_success_claimed","hostile_operator_containment_claimed"}
 check("complete_proof_schema_and_identity",set(proof)=={"schema","bindings","request_sha256","started_sha256","evidence"}
  and proof["schema"]==scope["PROOF_SCHEMA"] and proof["bindings"]==b and wire(proof)==proof_raw
  and proof["request_sha256"]==sha((job/"request.json").read_bytes())
  and proof["started_sha256"]==sha((job/"started.json").read_bytes()) and set(evidence)==expected_evidence_fields)
 check("complete_original_evidence_bytes_bound",evidence["origin_sha256"]==sha((job/"worker-release-cgroup.json").read_bytes())
  and evidence["exit_sha256"]==sha((job/"exit.json").read_bytes())
  and evidence["witness_sha256"]==sha((job/"exit.witness.json").read_bytes())
  and evidence["job_id"]==job_id and evidence["launch_nonce"]==nonce and evidence["unit"]==unit+".service"
  and evidence["invocation_id"]==invocation and evidence["request_digest"]==b["request_digest"]
  and evidence["subject_sha256"]==b["subject_sha256"])
 expected_cgroup={"boot_id":origin["boot_id"],"namespace":origin["cgroup_namespace"],"path":origin["cgroup_path"],
  "device":origin["cgroup_device"],"inode":origin["cgroup_inode"]}
 def parsed_events(value):return dict(line.split(" ",1) for line in value.splitlines())
 props_after=cg["_show"](unit+".service",BUSINESS_DEADLINE)
 check("complete_kernel_observation_and_unit_bound",evidence["original_cgroup"]==expected_cgroup
  and evidence["unit_before"]==evidence["unit_after"]==props_after and evidence["kernel_cgroup_empty"] is True
  and parsed_events(evidence["events_before"])["populated"]==parsed_events(evidence["events_after"])["populated"]=="0"
  and type(evidence["observation_monotonic_ns"]) is int and evidence["observation_monotonic_ns"]>0)
 check("proof_and_result_do_not_grant_other_authority",all(evidence[name] is False for name in (
  "lease_release_authorized","installed_release_deletion_authorized","business_effect_success_claimed","hostile_operator_containment_claimed"))
  and result["status"]=="RELEASED" and result["changed"] is True and result["proof_json"].encode()==proof_raw
  and result["proof_sha256"]==sha(proof_raw) and result["bindings"]==b
  and result["retained_lease"]=={key:value for key,value in row(after).items() if key!="sequence"}
  and all(result[name] is False for name in ("pending_intent","recovered_original_update","process_launch_authorized",
   "installed_release_deletion_authorized","unit_cleanup_authorized","business_effect_success_claimed")))
 proof_before=stamp(job/scope["PROOF_FILE"]);ledger_after=stamp(ledger)
 repeat=consume("same-proof-idempotent-observation",q)
 check("same_proof_observation_returned",repeat["returned"])
 second=json.loads(repeat["envelope"]["result_json"])
 check("idempotent_original_proof_and_ledger",second["status"]=="RELEASED" and second["changed"] is False
  and second["proof_json"].encode()==proof_raw and second["proof_sha256"]==sha(proof_raw)
  and stamp(ledger)==ledger_after and stamp(job/scope["PROOF_FILE"])==proof_before)
 changed=json.loads(json.dumps(q));changed["bindings"]["owner_sha256"]=sha(b"different complete synthetic FrozenOwner fixture")
 mismatch=consume("different-frozen-owner-refusal",changed)
 check("different_complete_owner_refused",not mismatch["returned"] and "durable original terminal proof differs" in mismatch["error"])
 check("different_owner_keeps_original_native_ledger",stamp(ledger)==ledger_after and stamp(job/scope["PROOF_FILE"])==proof_before)
 write(BASE/"ledger-after.bin",after);write(BASE/"proof.json",proof_raw)
 report["native_policy"]={"image":config["policy_image"],"source":config["policy_source"],
  "before":row(before),"after":row(after),"original_journal_root":str(old_journal),"isolated_journal_root":str(BASE/"ledger")}
 report["original_unit"]={"unit":unit+".service","description":description,"invocation_id":invocation,"launch_nonce":nonce}
 report["status"]="PASS"
except BaseException:
 report["status"]="FAIL";report["error"]=traceback.format_exc()
 write(BASE/"failure.txt",report["error"].encode())
finally:
 try:
  if launch_attempted and cg is not None:
   now=cg["_show"](unit+".service",DEADLINE)
   if invocation is None and now.get("Description")==description and now.get("InvocationID"):invocation=now["InvocationID"]
   require(invocation and now.get("Description")==description and now.get("InvocationID")==invocation,
    "cleanup cannot authenticate this attempt's original unit")
   report["unit_cleanup"]["before"]=now
   stopped=command(["/usr/bin/systemctl","--user","stop",unit+".service"],b"",limit=3,cleanup=True)
   require(stopped.returncode==0,"original unit stop did not complete")
   state=command(["/usr/bin/systemctl","--user","is-active",unit+".service"],b"",limit=1,cleanup=True)
   require(state.returncode in (3,4) and state.stdout.strip() in (b"inactive",b"unknown"),"original unit did not become inactive")
   report["unit_cleanup"].update(confirmed=True,original_invocation_id=invocation,only_this_attempt_unit=True)
  else:report["unit_cleanup"].update(confirmed=True,no_unit_launch_attempted=True)
 except BaseException:
  report["unit_cleanup"]["error"]=traceback.format_exc();report["status"]="FAIL"
 try:
  if source_before is not None:
   after_inputs={name:stamp(pathlib.Path(name)) for name in source_before};write(BASE/"INPUTS_AFTER.json",wire(after_inputs))
   check("all_pinned_sources_unchanged",after_inputs==source_before)
  if old_before is not None:
   after_old=inventory(old_journal);write(BASE/"OLD_JOURNAL_AFTER.json",wire(after_old))
   check("all_existing_original_lease_files_unchanged",after_old==old_before)
 except BaseException:
  report["status"]="FAIL";report["custody_error"]=traceback.format_exc()
 report["elapsed_seconds"]=time.monotonic()-STARTED
 if report["elapsed_seconds"]>=60:
  report["status"]="FAIL";report["deadline_exceeded"]=True
 write(BASE/"RESULT.json",wire(report))
 print(json.dumps({"status":report["status"],"checks":len(report["checks"]),"elapsed_seconds":report["elapsed_seconds"],
  "unit_cleanup":report["unit_cleanup"].get("confirmed",False),"output":str(BASE)},sort_keys=True),flush=True)
 if report["status"]!="PASS":raise SystemExit(1)
