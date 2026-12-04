#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare actual native and unchanged f398 Runtime on an explicitly qualified SSH channel."""
from pathlib import Path
import argparse,hashlib,json,os,subprocess,sys,time,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from tests.hia_native.process_loopback_ssh import LoopbackSSH
from tests.hia_native.process_controller_native import Controller,host_config,observed_policy

def execute(a):
 o=a.output;remote=a.remote_state_directory or o/"remote-state"
 if not a.remote_state_directory:remote.mkdir(mode=0o700)
 ns={k:os.readlink("/proc/self/ns/"+k) for k in ("mnt","user")}
 if a.existing_ssh_target:
  assert a.existing_target_proof
  proof=json.loads(a.existing_target_proof.read_bytes())
  assert proof["status"]=="PASS" and proof["target"]==a.existing_ssh_target and proof["all_captures_unchanged"]
  selected_target=a.existing_ssh_target
 else:
  assert ns["mnt"]!=a.parent_mnt and ns["user"]!=a.parent_user,ns
  selected_target=a.private_child_target
 sys.path.insert(0,str(a.hepta))
 from tools.hia_agent_native_transport import MCPStdio
 class CurrentRuntimeMCP(MCPStdio):
  def rpc(self,method,params):
   if method=="initialize":params={**params,"protocolVersion":"2025-11-25"}
   return super().rpc(method,params)
 params={"host":"configured","executable":"/usr/bin/printf","args":["%s\\n","process-native-中-🙂"],
  "cwd":"/","env":{"PROCESS_CUSTOM":"full-request-env"},"timeout_seconds":30,"idempotency_key":"native-complete-reference"}
 if a.parameters:
  params=json.loads(a.parameters.read_bytes())
  assert isinstance(params,dict) and params.get("host")=="configured" and isinstance(params.get("idempotency_key"),str)

 report={"schema":"hepta.runtime.process-controller-full-original-comparison.v2","status":"DIAGNOSTIC",
  "public_process_business_qualified":False,"client_namespaces":ns,
  "original_runtime":{"path":str(a.original_runtime),"bytes":a.original_runtime.stat().st_size,
    "sha256":hashlib.sha256(a.original_runtime.read_bytes()).hexdigest()},
  "runtime_config_context":{"path":str(a.runtime_config_context),"sha256":hashlib.sha256(a.runtime_config_context.read_bytes()).hexdigest()},
  "unused_hia_worker_profile":True,"ssh_target":selected_target,
  "channel":"existing configured and trusted target" if a.existing_ssh_target else "private user/mount namespace",
  "existing_target_proof_sha256":hashlib.sha256(a.existing_target_proof.read_bytes()).hexdigest() if a.existing_target_proof else None}
 transport=None
 try:
  target_config=host_config(a.controller,remote,selected_target)
  if a.remote_controller_directory:
   for pin in target_config["hosts"]["configured"]["native_jobs"].values():
    pin["executable"]=str(a.remote_controller_directory/Path(pin["executable"]).name)
  cfg=json.loads(a.runtime_config_context.read_bytes())
  cfg["hosts"]["configured"]=target_config["hosts"]["configured"]
  cfg["controller_workspace_roots"]=sorted(set(cfg.get("controller_workspace_roots",[])+[str(o)]))
  state=o/"rust-state";state.mkdir(mode=0o700);cfg["state_dir"]=str(state)
  path=o/"runtime-config.json";path.write_text(json.dumps(cfg,ensure_ascii=False)+"\n");path.chmod(0o600)
  manifest=a.controller/"hia-controller.json"
  command=[str(a.original_runtime),"mcp","--path",str(o),"--runtime-config",str(path),
   "--hia-controller-manifest",str(manifest),"--hia-controller-sha256",hashlib.sha256(manifest.read_bytes()).hexdigest()]
  # Full original initialization and complete config admission precede any target workload.
  transport=CurrentRuntimeMCP(command,cwd=o,env={**os.environ,"RUST_LOG":"warn"},timeout=120)
  report["original_initialized"]=True;print("ORIGINAL_INITIALIZED",flush=True)
  policy_cfg=target_config
  want,host=observed_policy(a.policy_oracle,params,policy_cfg)
  report["original_policy"]=want
  report["policy_comparator_provider_scope"]="retained empty-provider domain; complete current config independently admitted by unchanged full f398 Runtime"
  native=Controller(a.image,a.controller,o/"native")
  try:report["native"]=native.invoke(params,host);print("NATIVE",json.dumps(report["native"],ensure_ascii=False),flush=True)
  finally:native.close()
  rp={**params,"idempotency_key":"rust-complete-reference"}
  result=transport.rpc("tools/call",{"name":"process_start","arguments":rp})
  report["original"]=result;print("ORIGINAL",json.dumps(result,ensure_ascii=False),flush=True)
  report["initialization"]=transport.initialized
  texts=[item["text"] for item in result.get("content",[]) if item.get("type")=="text"]
  assert len(texts)==1,result
  value=json.loads(texts[0]);report["original_domain"]=value
  print("ORIGINAL_DOMAIN",json.dumps(value,ensure_ascii=False),flush=True)
  nv=report["native"]["response"]
  def normalized_start(v):
   v=json.loads(json.dumps(v));j=v["job"];job_id=j.pop("id")
   assert j.pop("unit")=="hepta-runtime-job-"+job_id
   assert j.pop("remote_job_dir")==str(remote/"jobs"/job_id)
   j.pop("created_unix_ms");j.pop("idempotency_key")
   if isinstance(v.get("launch"),dict) and v["launch"].get("ok") is True:
    assert v["launch"].pop("unit")=="hepta-runtime-job-"+job_id
   return v
  assert report["native"]["kind"]==0 and normalized_start(nv)==normalized_start(value),(nv,value)
  report["start_complete_object_equal_except_documented_identity_and_clock"]=True

  if isinstance(value,dict) and "job" in value:
   time.sleep(1)
   result=transport.rpc("tools/call",{"name":"process_status","arguments":{"host":"configured","job_id":value["job"]["id"]}})
   report["original_status"]=result;print("ORIGINAL_STATUS",json.dumps(result,ensure_ascii=False),flush=True)
 except BaseException as e:
  report["exception"]=repr(e);report["traceback"]=traceback.format_exc();raise
 finally:
  if transport:
   (o/"original-protocol.json").write_text(json.dumps(transport.protocol_records,ensure_ascii=False,indent=2)+"\n")
   (o/"original-stderr").write_text(transport.stderr());transport.close()
  report["target_jobs"]={}
  report["remote_state_directory"]=str(remote)
  report["target_files_collected_on_controller"]=not bool(a.remote_state_directory)
  for d in ([] if a.remote_state_directory else sorted((remote/"jobs").glob("*"))):
   if d.is_dir():
    row={"files":[(p.name,p.stat().st_size) for p in sorted(d.iterdir())]}
    print("TARGET",d.name,row["files"],flush=True)
    for name in ["request.json","stdout.log","stderr.log","exit.json","launch.json","terminal.witness"]:
     q=d/name
     if q.is_file() and q.stat().st_size<12000:
      row[name]=q.read_text(errors="replace");print("DATA",d.name,name,row[name],flush=True)
    for tag,command in [
      ("journal",["/usr/bin/journalctl","--user","--no-pager","-u","hepta-runtime-job-"+d.name,"-n","100"]),
      ("unit",["/usr/bin/systemctl","--user","show","hepta-runtime-job-"+d.name+".service",
       "--property=LoadState,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,ExecStart"])]:
     read=subprocess.run(command,capture_output=True,timeout=15)
     row[tag]={"returncode":read.returncode,"stdout":read.stdout.decode(errors="replace"),"stderr":read.stderr.decode(errors="replace")}
     (o/(d.name+"."+tag+".json")).write_text(json.dumps(row[tag],indent=2)+"\n")
     print("OBSERVATION",d.name,tag,json.dumps(row[tag]),flush=True)
    report["target_jobs"][d.name]=row
  (o/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")

def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["image","controller","policy-oracle","original-runtime","hepta","output","runtime-config-context"]:
  p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--parameters",type=Path)
 p.add_argument("--namespace",type=Path)
 p.add_argument("--remote-state-directory",type=Path);p.add_argument("--remote-controller-directory",type=Path)
 p.add_argument("--existing-ssh-target");p.add_argument("--existing-target-proof",type=Path)
 p.add_argument("--private-child-target");p.add_argument("--parent-mnt");p.add_argument("--parent-user")
 a=p.parse_args()
 if a.existing_ssh_target:
  assert not a.private_child_target and a.existing_target_proof
  a.output.mkdir(mode=0o700,parents=True,exist_ok=False);execute(a);return
 if a.private_child_target:
  assert a.parent_mnt and a.parent_user;execute(a);return
 a.output.mkdir(mode=0o700,parents=True,exist_ok=False)
 assert a.namespace
 with LoopbackSSH(a.namespace) as ssh:
  command=[sys.executable,"-u",str(Path(__file__).resolve()),*sys.argv[1:],
    "--private-child-target",ssh.target,"--parent-mnt",ssh.parent_namespaces["mnt"],"--parent-user",ssh.parent_namespaces["user"]]
  result=ssh.run(command,capture_output=True,timeout=300)
  (a.output/"private-child.stdout").write_bytes(result.stdout);(a.output/"private-child.stderr").write_bytes(result.stderr)
  print(result.stdout.decode(errors="replace"),end="",flush=True)
  print(result.stderr.decode(errors="replace"),end="",file=sys.stderr,flush=True)
  if result.returncode:raise SystemExit(result.returncode)
if __name__=="__main__":main()
