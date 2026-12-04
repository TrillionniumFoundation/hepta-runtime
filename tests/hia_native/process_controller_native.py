#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the actual general Process controller with full sealed native roles."""
from pathlib import Path
import argparse,fcntl,hashlib,json,os,struct,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from tests.hia_native.process_start_policy_native import fixture,base,compact
SHA=lambda b:hashlib.sha256(b).hexdigest()
NAMES=("hia-worker-prepare","hia-job-receipt","hia-job-entry","hia-job-submit",
       "hia-job-observation","hia-job-cancel","hia-job-launch","hia-job-supervisor",
       "hia-agent-mcp-terminal","hia-agent-mcp-response-schema","/usr/bin/ssh","hia-agent-mcp-proof-schema")
ROLE_NAMES={"entry":"hia-job-entry","submit":"hia-job-submit","observation":"hia-job-observation","cancel":"hia-job-cancel","launcher":"hia-job-launch"}
def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
class Controller:
 def __init__(self,image,controller,area,*,ssh_image=None,resume=False):
  self.image=Path(image);self.controller=Path(controller);self.area=Path(area);self.area.mkdir(mode=0o700,parents=True,exist_ok=resume)
  self.state=self.area/"controller-state";self.state.mkdir(mode=0o700,exist_ok=resume)
  self.fds=[];self.roles=[];self.counter=max([0]+[int(p.stem) for p in self.area.glob("*.input") if p.stem.isdigit()]);self.images={}
  assert self.area.stat().st_mode&0o777==0o700 and self.state.stat().st_mode&0o777==0o700
  self.directory=self.keep(os.open(self.state,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC));self.locks=[]
  for name in ("controller.owner.lock","controller.lock"):
   fd=self.keep(os.open(self.state/name,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600));fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB);self.locks.append(fd)
  self.cache=self.keep(os.memfd_create("process-controller-replay",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING))
  os.ftruncate(self.cache,8388608);os.fchmod(self.cache,0o600);fcntl.fcntl(self.cache,fcntl.F_ADD_SEALS,7)
  manifest=json.loads((self.controller/"hia-controller.json").read_bytes())
  for index,name in enumerate(NAMES,1):
   path=Path(ssh_image or name) if name.startswith("/") else self.controller/name;raw=path.read_bytes()
   if not name.startswith("/"):assert SHA(raw)==manifest["files"][name],name
   fd=self.keep(os.memfd_create("process-controller-role",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING));at=0
   while at<len(raw):at+=os.write(fd,raw[at:])
   os.fchmod(fd,0o500);fcntl.fcntl(fd,fcntl.F_ADD_SEALS,15)
   self.roles.append(struct.pack("<QQQ32sQ",index,fd,len(raw),hashlib.sha256(raw).digest(),0))
   self.images[name]={"path":str(path),"bytes":len(raw),"sha256":SHA(raw)}
  self.catalog=manifest["files"]["HIA_AGENT_NATIVE_TOOL_CATALOG.json"]
 def keep(self,fd):self.fds.append(fd);return fd
 def invoke(self,params,host,*,timeout=90):
  self.counter+=1;prefix=self.area/("%03d"%self.counter)
  parts=[canonical(params),canonical(host),b"{}",b"{}",canonical("process_start"),str(self.state).encode(),self.catalog.encode()]
  business=struct.pack("<8s8Q",b"HPRJB001",*map(len,parts),1)+b"".join(parts)
  wire=struct.pack("<8s7Q",b"HIAMBI01",len(business),os.getpid(),(1<<64)-1,12,0,0,6)+b"".join(self.roles)
  wire+=struct.pack("<8s4Q",b"HIAOWN02",self.directory,*self.locks,self.cache)+business
  prefix.with_suffix(".input").write_bytes(wire);started=time.monotonic()
  run=subprocess.run([str(self.image)],input=wire,pass_fds=self.fds,env={**os.environ,"PATH":""},cwd=self.area,capture_output=True,timeout=timeout)
  prefix.with_suffix(".stdout").write_bytes(run.stdout);prefix.with_suffix(".stderr").write_bytes(run.stderr)
  row={"returncode":run.returncode,"seconds":time.monotonic()-started,"stdout_bytes":len(run.stdout),"stderr_bytes":len(run.stderr),"request_sha256":SHA(wire)}
  if run.returncode!=0 or run.stderr:raise AssertionError(row)
  assert len(run.stdout)>=32 and run.stdout[:8]==b"HPRBR001",row
  kind,size,reserved=struct.unpack_from("<3Q",run.stdout,8)
  assert reserved==0 and len(run.stdout)==32+size and kind in [0,1],row
  row["kind"]=kind;payload=run.stdout[32:]
  row["response"]=json.loads(payload) if kind==0 else payload.decode()
  prefix.with_suffix(".result.json").write_text(json.dumps(row,ensure_ascii=False,indent=2)+"\n")
  return row
 def snapshot(self):
  return {p.name:json.loads(p.read_bytes()) for p in sorted((self.state/"jobs").glob("*.json"))}
 def close(self):
  for fd in reversed(self.fds):os.close(fd)
  self.fds=[]
def host_config(controller,remote,target):
 config=fixture();h=config["hosts"]["configured"];h.update(ssh_target=target,remote_state_dir=str(remote),allow_detached_fallback=True,allow_job_network=True,allowed_cwd_prefixes=["/"])
 h["native_jobs"]={name:{"executable":str(controller/file),"sha256":SHA((controller/file).read_bytes())} for name,file in ROLE_NAMES.items()}
 return config
def observed_policy(oracle,params,config):
 complete=Path(oracle).with_name("hia-process-config-original")
 validation=subprocess.run([str(complete)],input=canonical({"type":100,"json":compact(config)})+b"\n",capture_output=True,check=True)
 assert not validation.stderr
 admitted=json.loads(validation.stdout)
 assert admitted.get("typed_ok") is True and admitted["validation"]["ok"] is True,admitted
 config=json.loads(admitted["serialized"])
 query={"params":compact(params),"config":config,"mode":1}
 run=subprocess.run([str(oracle)],input=canonical(query)+b"\n",capture_output=True,check=True)
 assert not run.stderr;row=json.loads(run.stdout);return row,json.loads(row["policy_input"])["host"]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["image","controller","policy-oracle","output"]:p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--ssh-target",required=True);p.add_argument("--ssh-image",type=Path)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False,mode=0o700)
 remote=a.output/"remote-state";remote.mkdir(mode=0o700)
 cfg=host_config(a.controller,remote,a.ssh_target);cases=[]
 client=Controller(a.image,a.controller,a.output/"client",ssh_image=a.ssh_image)
 try:
  for label,params in [("exact-original-business-error",{**base(),"idempotency_key":""}),("fresh-real-start",{**base(),"executable":"/usr/bin/printf","args":["%s\\n","process-native-中-🙂"],"cwd":"/","env":{"PROCESS_CUSTOM":"full-request-env"},"timeout_seconds":30})]:
   want,host=observed_policy(a.policy_oracle,params,cfg)
   result=client.invoke(params,host);jobs=client.snapshot()
   if want["result"]!={"Ok":None}:
    assert result["kind"]==1 and result["response"]==want["result"]["Err"] and not jobs,(result,want,jobs)
   else:
    value=result["response"];assert result["kind"]==0 and value["reused"] is False and len(jobs)==1
    assert value["job"]==next(iter(jobs.values())),(value,jobs)
    assert value["job"]["args"]==params["args"] and value["job"]["env_keys"]==sorted(params["env"]) and value["job"]["executable"]==params["executable"]
    assert value["local_record_pending"] is False and value["audit_recorded"] is True
   cases.append({"name":label,"native":result,"original_policy":want,"jobs":jobs});print("CASE",label,json.dumps(result,ensure_ascii=False),flush=True)
  report={"schema":"hepta.runtime.process-controller.actual-start.v1","status":"PASS","cases":cases,"image":{"path":str(a.image),**{"bytes":a.image.stat().st_size,"sha256":SHA(a.image.read_bytes())}},
   "role_images":client.images,"public_process_business_qualified":False,"full_start_original_runtime_compared":False}
  (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
 finally:client.close()
if __name__=="__main__":main()
