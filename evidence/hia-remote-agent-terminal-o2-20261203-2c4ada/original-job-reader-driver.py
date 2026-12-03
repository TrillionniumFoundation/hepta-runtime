import hashlib,importlib.util,json,os,stat,sys,time
from pathlib import Path
overlay=json.loads(sys.stdin.buffer.read())
original_input=Path("/home/qian-qi/HeptaRuntimeTasks/hia-native-terminal-reader-ROG-20261203-2c4ada-v2/readonly_input.json").read_bytes()
assert hashlib.sha256(original_input).hexdigest()=="3be38d9ff6f1c1ebf6902a40f9b3bb01f45d60aa2d9223c61febb02927e28590"
data=json.loads(original_input)
assert hashlib.sha256(data["files"]["tests/hia_current_native_acceptance.py"].encode()).hexdigest()=="d6a41d9999258e4717fba1f4a5a553d74dc596e572904ac2226876ce7bbbfe92"
assert overlay["observer_commit"]=="a3b954e633763e427f2d326ed63062a5b94d83c3"
new_raw=overlay["source"].encode()
assert hashlib.sha1(("blob "+str(len(new_raw))+"\0").encode()+new_raw).hexdigest()=="3743ab1c1ee56fad8a3ea9d5a3bd6f6044d7b20b"
data["files"]={name:text for name,text in data["files"].items() if name!="tests/hia_current_native_agent_loaded.py"}
data["files"]["tests/hia_current_native_remote_agent_loaded.py"]=overlay["source"]
root=Path("/home/qian-qi/HeptaRuntimeTasks/hia-remote-agent-terminal-o2-ROG-readback-20261203-2c4ada-v1")
root.mkdir(mode=0o700,exist_ok=False)
sources={}
for name,text in data["files"].items():
 p=root/name;p.parent.mkdir(mode=0o700,parents=True,exist_ok=True);raw=text.encode();p.write_bytes(raw);p.chmod(0o600)
 sources[name]={"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
c=module("current_acceptance",root/"tests/hia_current_native_acceptance.py")
p=module("public_witness",root/"tests/hia_installed_public_jobs_integration.py")
l=module("loaded_observer",root/"tests/hia_current_native_remote_agent_loaded.py")
q=data["query"];binding=data["binding"];job=Path(q["job_dir"])
from types import SimpleNamespace
try:
 l.NativeJobs({},None,{},SimpleNamespace(HOST=c.HOST),p,root,{},time.monotonic()+180)
except ValueError as error:
 assert "strict original native terminal reader" in str(error)
else:raise AssertionError("missing selected Runtime reader admitted before inventory")
(root/"frozen-observer.json").write_text(json.dumps({"commit":overlay["observer_commit"],"tree":"ee52c41b6bc5d546a6259d266a17a19cf97d4fea","remote_loaded_source":sources["tests/hia_current_native_remote_agent_loaded.py"],"runtime_reader_source":"2de659c36f5e2fdec6713fe14f32c2ce2037286f"},sort_keys=True)+"\n")
parent=Path("/home/qian-qi/HeptaRuntimeTasks/hia-common-D6-R6-installed-20261203-2c4ada/campaign-E-v1/acceptance")
component=Path("/home/qian-qi/HeptaRuntimeTasks/hia-E-candidate-service-component-execution-20261203-2c4ada-v1/report.json")
def snap():
 rows={}
 for path in [*sorted(job.rglob("*")),job,*sorted(job.parent.iterdir()),parent/"report.json",component]:
  s=path.lstat();row={"mode":s.st_mode,"dev":s.st_dev,"ino":s.st_ino,"nlink":s.st_nlink,"uid":s.st_uid,"gid":s.st_gid,"size":s.st_size,"mtime_ns":s.st_mtime_ns,"ctime_ns":s.st_ctime_ns}
  if stat.S_ISREG(s.st_mode):row["pin"]=c.pin(path.read_bytes())
  elif not stat.S_ISDIR(s.st_mode):raise ValueError("unexpected original special path")
  rows[str(path)]=row
 return rows
start=time.monotonic();before=snap()
assert c.digest((parent/"report.json").read_bytes())=="4e4aa180f72db7c683e9b05db1785e8ffa9575f8cd5d95261a4c656b4eb02e16"
assert c.digest(component.read_bytes())=="3fd3a1b893a307bcc2ada72c617384f05d6bec8918c39430a4a4b289ef7d8bbe"
binary=Path(binding["controller_directory"])/"hia-job-observation"
assert c.pin(p.ordinary(binary,2<<20))==binding["roles"]["hia-job-observation"]
output=root/"actual-observation";output.mkdir(mode=0o700)
env={**os.environ,"PATH":"","LANG":"C","LC_ALL":"C","PYTHONDONTWRITEBYTECODE":"1"}
command=c.capture_owned([binary],output,"observe-original",cwd=root,env=env,timeout=15,packet=c.observation_frame(q))
raw=p.ordinary(output/"observe-original.stdout",8<<20)
assert c.digest(raw)=="f9210d4235e1c50db61a80c896e2822b0f939847e844eecb4b7aca9f68b3741c"
assert command["stderr"]["bytes"]==0
observed,proof=c.verify_native_terminal_observation(c.read_json(raw),q,p)
p.validate_observation(observed,q["job_id"])
terminal=p.validate_witness(c.read_json(p.ordinary(job/"request.json",4<<20,mode=0o600)),p.ordinary(job/"exit.json",4<<20,mode=0o600),c.read_json(p.ordinary(job/"exit.witness.json",4<<20,mode=0o600)),q["job_id"])
assert terminal["exit_code"]==observed["exit_code"]==4 and observed["state"]=="failed"
command["independent_terminal_verification"]=proof
config=c.read_json(p.ordinary(parent/"private/native-installation/runtime-config.json",1<<20))
loaded_out=root/"loaded-original-control";loaded_out.mkdir(mode=0o700)
jobs=l.NativeJobs(config,parent/"private/native-installation",binding,c,p,loaded_out,env,time.monotonic()+180)
loaded_observed=jobs.control("hia-job-observation",q)
assert loaded_observed==observed
assert jobs.commands[-1]["independent_terminal_verification"]==proof
assert jobs.inventory()==jobs.before
after=snap();assert before==after,"original job or failure report changed"
report={"observer_source_commit":"a3b954e633763e427f2d326ed63062a5b94d83c3","runtime_terminal_reader_source":"2de659c36f5e2fdec6713fe14f32c2ce2037286f","missing_reader_rejected_before_inventory":True,"schema":"hia.remote-agent.O2-native-terminal-readonly.v1","result":"PASS_READ_ONLY_RECONCILIATION","original_worker_outcome":"failed","original_worker_exit_code":4,"original_parent_result":"HOLD","original_component_result":"HOLD","parent_promoted":False,"new_business_job_or_key_created":False,"native_observation_calls":2,"cancel_calls":0,"all_original_files_and_metadata_unchanged_except_read_atime":True,"observer_sources":sources,"query":q,"installed_observation_image":binding["roles"]["hia-job-observation"],"command":command,"loaded_command":jobs.commands[-1],"observed":observed,"verification":proof,"elapsed_seconds":time.monotonic()-start,"original_files":before}
raw=json.dumps(report,sort_keys=True,indent=2).encode()+b"\n";(root/"REPORT.json").write_bytes(raw);(root/"REPORT.json").chmod(0o600)
print(json.dumps({k:v for k,v in report.items() if k not in ("original_files","command","loaded_command")},sort_keys=True))
print(json.dumps({"report":str(root/"REPORT.json"),"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}))
