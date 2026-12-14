import hashlib,json,os,pathlib,subprocess,sys,time,traceback,uuid
payload=json.load(sys.stdin)
source=payload["module"]
assert hashlib.sha256(source.encode()).hexdigest()==payload["module_sha256"]
base=pathlib.Path("/home/qian-qi/hia-audit-38b4-20261211/evidence/runtime/root-terminal-module-38b4-v2")
base.mkdir(mode=0o700)
module_path=base/"hia_worker_terminal.py"
module_path.write_text(source);os.chmod(module_path,0o600)
mod={"__name__":"hia_terminal_finite_component","__file__":str(module_path)}
exec(compile(source,str(module_path),"exec"),mod)
job_id="root-cgroup-component-38b4-v2"
unit="hepta-runtime-job-"+job_id+".service"
nonce=uuid.uuid4().hex
description="Hepta Runtime job "+job_id+" "+nonce
digest=hashlib.sha256(b"finite component fixture request; not native Worker").hexdigest()
subject=hashlib.sha256(b"finite component fixture subject; not installed release").hexdigest()
deadline=time.monotonic()+12
report={"schema":"hepta.hia.worker-cgroup-component-controls.v1","status":"HOLD","source_sha256":payload["module_sha256"],
 "scope":{"synthetic_worker_subject":True,"actual_kernel_cgroup":True,"actual_systemd_invocation":True,
 "actual_native_worker":False,"lease_release_authorized":False,"production_qualification":False,
 "old_runtime_jobs_changed":False},"checks":{},"commands":[]}
launched=False
invocation=None
def encode(v):return (json.dumps(v,sort_keys=True,separators=(",",":"))+"\n").encode()
def write(name,value):
 raw=encode(value);p=base/name
 with p.open("xb") as f:os.chmod(p,0o600);f.write(raw);f.flush();os.fsync(f.fileno())
 return {"path":str(p),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def run(argv):
 p=subprocess.run(argv,capture_output=True,text=True,timeout=min(3,max(.01,deadline-time.monotonic())))
 report["commands"].append({"argv":argv,"returncode":p.returncode,"stdout":p.stdout,"stderr":p.stderr})
 return p
def check(name,value):
 if not value:raise AssertionError(name)
 report["checks"][name]=True
def reject(name,fn,contains=None):
 try:fn()
 except (mod["HiaCgroupObservationError"],ValueError,FileNotFoundError) as e:
  if contains is not None:check(name+"_reason",contains in str(e))
  report["checks"][name]=True;report.setdefault("refusals",{})[name]=type(e).__name__+": "+str(e)
 else:raise AssertionError(name+" accepted")
try:
 env=os.environ
 env.setdefault("XDG_RUNTIME_DIR","/run/user/"+str(os.getuid()))
 env.setdefault("DBUS_SESSION_BUS_ADDRESS","unix:path="+env["XDG_RUNTIME_DIR"]+"/bus")
 before=run(["/usr/bin/systemctl","--user","show",unit,"--property=LoadState","--no-pager"])
 check("owned_unit_initially_absent","LoadState=not-found" in before.stdout)
 child_code="import time;time.sleep(2.4)"
 main_code="\n".join([
  "import hashlib,json,os,pathlib,subprocess,sys,time",
  "base=pathlib.Path("+repr(str(base))+")",
  "source=(base/'hia_worker_terminal.py').read_bytes()",
  "assert hashlib.sha256(source).hexdigest()=="+repr(payload["module_sha256"]),
  "mod={'__name__':'hia_terminal_finite_component','__file__':str(base/'hia_worker_terminal.py')}",
  "exec(compile(source,str(base/'hia_worker_terminal.py'),'exec'),mod)",
  "request="+repr({"job_id":job_id,"unit":unit,"launch_nonce":nonce,"request_digest":digest,"hia_worker_release":{"subject_sha256":subject}}),
  "boot=pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip()",
  "ticks=pathlib.Path('/proc/self/stat').read_text().rsplit(')',1)[1].split()[19]",
  "owner={'job_id':request['job_id'],'launch_nonce':request['launch_nonce'],'supervisor_pid':os.getpid(),'supervisor_uid':os.geteuid(),'invocation_id':os.environ.get('INVOCATION_ID'),'supervisor_identity':{'kind':'proc_start_ticks','value':boot+':'+ticks}}",
  "origin=mod['capture_hia_worker_cgroup'](request,owner,'systemd',"+repr(deadline)+")",
  "def write(name,obj):",
  " raw=(json.dumps(obj,sort_keys=True,separators=(',',':'))+'\\n').encode()",
  " with (base/name).open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())",
  " return raw",
  "write('request.json',request);write('owner.json',owner);write('origin.json',origin)",
  "child=subprocess.Popen([sys.executable,'-I','-S','-c',"+repr(child_code)+"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True,close_fds=True)",
  "write('child.json',{'pid':child.pid,'separate_session':True})",
  "terminal={'terminal_publication_protocol':1,'job_id':request['job_id'],'launch_nonce':request['launch_nonce'],'exit_code':0,'timed_out':False,'cancelled':False,'output_complete':True,'output_durable':True}",
  "raw=write('exit.json',terminal)",
  "write('exit.witness.json',{'terminal_publication_protocol':1,'job_id':request['job_id'],'launch_nonce':request['launch_nonce'],'exit_sha256':hashlib.sha256(raw).hexdigest()})",
 ])
 argv=["/usr/bin/systemd-run","--user","--quiet","--collect","--unit",unit,
  "--property","Description="+description,"--property","Type=exec",
  "--property","RemainAfterExit=yes","--property","Restart=no",
  "--property","KillMode=control-group","--property","TimeoutStopSec=2s",
  "--property","ProtectControlGroups=yes","--property","NoNewPrivileges=yes",
  "--property","Delegate=no","--","/usr/bin/python3","-I","-S","-c",main_code]
 p=run(argv);check("owned_unit_started",p.returncode==0);launched=True
 while True:
  if time.monotonic()>=deadline:raise TimeoutError("original finite unit deadline")
  props=mod["_show"](unit,deadline)
  if props.get("MainPID")=="0" and props.get("SubState")=="exited" and (base/"exit.witness.json").exists():break
  time.sleep(.03)
 request=json.loads((base/"request.json").read_bytes())
 owner=json.loads((base/"owner.json").read_bytes())
 origin_raw=(base/"origin.json").read_bytes()
 exit_raw=(base/"exit.json").read_bytes()
 witness_raw=(base/"exit.witness.json").read_bytes()
 invocation=owner["invocation_id"]
 origin=json.loads(origin_raw)
 def observe(o=origin_raw,e=exit_raw,w=witness_raw,ed=digest,es=subject,dl=deadline):
  return mod["observe_hia_worker_quiescence"](request,owner,o,e,w,ed,es,dl)
 reject("actual_live_detached_descendant_refused",observe,"still has live descendants")
 while True:
  if time.monotonic()>=deadline:raise TimeoutError("original finite unit never became empty")
  try:positive=observe();break
  except mod["HiaCgroupObservationError"] as e:
   if "still has live descendants" not in str(e):raise
   time.sleep(.05)
 check("actual_original_cgroup_empty",positive["kernel_cgroup_empty"] is True)
 check("component_grants_no_authority",not positive["lease_release_authorized"] and not positive["installed_release_deletion_authorized"])
 check("full_original_byte_pins",all(positive[key]==hashlib.sha256(raw).hexdigest() for key,raw in (("origin_sha256",origin_raw),("exit_sha256",exit_raw),("witness_sha256",witness_raw))))
 check("original_supervisor_and_unit_retained",positive["unit_after"]["ExecMainPID"]==str(owner["supervisor_pid"]) and positive["invocation_id"]==invocation)
 report["positive_observation"]=positive
 reject("missing_original_capture_refused",lambda:observe(o=b""))
 reject("different_frozen_request_refused",lambda:observe(ed="0"*64))
 reject("different_installed_subject_refused",lambda:observe(es="0"*64))
 reject("changed_complete_exit_bytes_refused",lambda:observe(e=exit_raw+b" "))
 reject("expired_original_deadline_refused",lambda:observe(dl=time.monotonic()-1))
 for key,value in (("invocation_id","0"*32),("cgroup_inode",origin["cgroup_inode"]+1),("cgroup_device",origin["cgroup_device"]+1),("boot_id","00000000-0000-0000-0000-000000000000"),("cgroup_namespace","cgroup:[0]"),("supervisor_start_ticks","0"),("lease_release_authorized",True)):
  altered=dict(origin);altered[key]=value
  reject("changed_origin_"+key+"_refused",lambda a=encode(altered):observe(o=a))
 duplicate=origin_raw.rstrip()[:-1]+b',"job_id":"duplicate"}\n'
 reject("duplicate_origin_field_refused",lambda:observe(o=duplicate))
 altered=json.loads(exit_raw);altered["output_durable"]=False
 raw=encode(altered);w=json.loads(witness_raw);w["exit_sha256"]=hashlib.sha256(raw).hexdigest()
 reject("undurable_exit_even_with_matching_witness_refused",lambda:observe(e=raw,w=encode(w)))
 for field in ("timed_out","cancelled"):
  altered=json.loads(exit_raw);altered[field]=True
  raw=encode(altered);w=json.loads(witness_raw);w["exit_sha256"]=hashlib.sha256(raw).hexdigest()
  reject("exit_zero_with_"+field+"_refused",lambda e=raw,v=encode(w):observe(e=e,w=v))
 current=mod["_show"](unit,deadline)
 check("cleanup_original_unit_binding",current["InvocationID"]==invocation and current["Description"]==description)
 p=run(["/usr/bin/systemctl","--user","stop",unit]);check("only_owned_unit_stopped",p.returncode==0);launched=False
 reject("stopped_collected_unit_cannot_reuse_origin",observe)
 report["status"]="FINITE_COMPONENT_PASS"
except BaseException:
 report["error"]=traceback.format_exc()
finally:
 if launched:
  try:
   props=mod["_show"](unit,deadline)
   if props.get("Description")!=description or (invocation is not None and props.get("InvocationID")!=invocation):raise ValueError("cleanup original unit differs")
   p=run(["/usr/bin/systemctl","--user","stop",unit])
   report["cleanup"]={"only_owned_unit_stopped":p.returncode==0}
   if p.returncode!=0:raise ValueError("owned unit cleanup failed")
  except BaseException:report["cleanup_error"]=traceback.format_exc();report["status"]="HOLD"
 report["source_unchanged"]=hashlib.sha256(module_path.read_bytes()).hexdigest()==payload["module_sha256"]
 if not report["source_unchanged"]:report["status"]="HOLD"
 result=write("RESULT.json",report)
 print(json.dumps({"status":report["status"],"checks":len(report["checks"]),"result":result,"error":report.get("error"),"cleanup_error":report.get("cleanup_error")},sort_keys=True))
sys.exit(0 if report["status"]=="FINITE_COMPONENT_PASS" else 1)
