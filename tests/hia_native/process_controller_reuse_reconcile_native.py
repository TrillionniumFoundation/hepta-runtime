#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Reconcile the original two actual jobs; never allocate replacement job identities."""
from pathlib import Path
import argparse,hashlib,json,os,sys,traceback
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT))
from tests.hia_native.process_controller_native import Controller,host_config,observed_policy
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["image","controller","policy-oracle","original-runtime","hepta","prior","parameters","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(mode=0o700,parents=True,exist_ok=False)
 prior=json.loads((a.prior/"report.json").read_bytes());params=json.loads(a.parameters.read_bytes())
 report={"schema":"hepta.runtime.process-actual-reuse-reference.v1","status":"RUNNING","prior":str(a.prior),
  "prior_report_sha256":hashlib.sha256((a.prior/"report.json").read_bytes()).hexdigest(),
  "image_sha256":hashlib.sha256(a.image.read_bytes()).hexdigest(),"original_sha256":hashlib.sha256(a.original_runtime.read_bytes()).hexdigest(),
  "effects_replayed":False,"original_ids":[prior["native"]["response"]["job"]["id"],prior["original_domain"]["job"]["id"]]}
 native=None;transport=None
 try:
  sys.path.insert(0,str(a.hepta))
  from tools.hia_agent_native_transport import MCPStdio
  class Current(MCPStdio):
   def rpc(self,method,params):
    if method=="initialize":params={**params,"protocolVersion":"2025-11-25"}
    return super().rpc(method,params)
  config_path=a.prior/"runtime-config.json";config=json.loads(config_path.read_bytes())
  manifest=a.controller/"hia-controller.json"
  transport=Current([str(a.original_runtime),"mcp","--path",str(a.prior),"--runtime-config",str(config_path),
   "--hia-controller-manifest",str(manifest),"--hia-controller-sha256",hashlib.sha256(manifest.read_bytes()).hexdigest()],
   cwd=a.prior,env={**os.environ,"RUST_LOG":"warn"},timeout=120)
  cfg=host_config(a.controller,Path(config["hosts"]["configured"]["remote_state_dir"]),config["hosts"]["configured"]["ssh_target"])
  cfg["hosts"]["configured"]=config["hosts"]["configured"]
  _,host=observed_policy(a.policy_oracle,params,cfg)
  native=Controller(a.image,a.controller,a.prior/"native",resume=True)
  before=native.snapshot();assert len(before)==1 and next(iter(before.values()))==prior["native"]["response"]["job"]
  value=native.invoke(params,host);report["native"]=value
  after=native.snapshot();assert before==after
  assert value["kind"]==0 and value["response"]["reused"] is True
  assert value["response"]["retried_launch"] is False and value["response"]["launch"] is None
  assert value["response"]["job"]==prior["native"]["response"]["job"]
  print("NATIVE_REUSE",json.dumps(value,ensure_ascii=False),flush=True)
  native.close();native=None
  rp={**params,"idempotency_key":prior["original_domain"]["job"]["idempotency_key"]}
  response=transport.rpc("tools/call",{"name":"process_start","arguments":rp})
  report["original"]=response
  texts=[x["text"] for x in response.get("content",[]) if x.get("type")=="text"];assert len(texts)==1
  original=json.loads(texts[0]);report["original_domain"]=original
  print("ORIGINAL_REUSE",json.dumps(original,ensure_ascii=False),flush=True)
  assert original["job"]==prior["original_domain"]["job"]
  assert original["reused"] is True and original["retried_launch"] is False and original["launch"] is None
  def normalized(v):
   v=json.loads(json.dumps(v));job=v.pop("job");status=v["status"]
   assert status.pop("job_id")==job["id"]
   for key in ["at_unix_ms","launch_nonce"]:status.pop(key,None)
   return v
  assert normalized(value["response"])==normalized(original),(value,original)
  assert value["response"]["status"]["state"]=="succeeded" and value["response"]["status"]["exit_code"]==0
  assert value["response"]["status"]["terminal_publication_confirmed"] is True
  for state,before_job in [(a.prior/"native/controller-state",prior["native"]["response"]["job"]),(Path(config["state_dir"]),prior["original_domain"]["job"])]:
   jobs=list((state/"jobs").glob("*.json"));assert len(jobs)==1 and json.loads(jobs[0].read_bytes())==before_job
   report[str(state)]=[json.loads(line) for line in (state/"audit/events.jsonl").read_text().splitlines()]
  report["status"]="PASS"
  report["scope"]="same actual IDs, full reuse business object and witnessed success; public Process gateway remains unqualified"
 except BaseException as error:
  report["status"]="FAIL";report["exception"]=repr(error);report["traceback"]=traceback.format_exc();raise
 finally:
  if native:native.close()
  if transport:
   (a.output/"original-protocol.json").write_text(json.dumps(transport.protocol_records,ensure_ascii=False,indent=2)+"\n")
   (a.output/"original-stderr").write_text(transport.stderr());transport.close()
  (a.output/"report.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
if __name__=="__main__":main()
