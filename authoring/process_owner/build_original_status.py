#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the complete original f398 status projections on the full v26 helper profile."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,re,subprocess,tomllib
HERE=Path(__file__).resolve().parent
SHA=lambda b:hashlib.sha256(b).hexdigest()
def module(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","output","controller"]:p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--target-dir",type=Path);a=p.parse_args();r=a.runtime.resolve();o=a.output.absolute();o.mkdir(parents=True,exist_ok=False);(o/"tmp").mkdir()
 original={}
 for n in ["src/mcp/runtime/jobs.rs","src/mcp/runtime/config.rs","src/mcp/hia_request_prepare.rs","src/mcp/hia_helper_process.rs","Cargo.toml","Cargo.lock"]:
  b=(r/n).read_bytes();original[n]={"bytes":len(b),"sha256":SHA(b)}
 assert original["src/mcp/runtime/jobs.rs"]["sha256"]=="f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c"
 helper=module("process_status_original_blocks",HERE/"config_build_original.py")
 types=module("process_status_original_types",HERE/"build_original_params.py")
 js=(r/"src/mcp/runtime/jobs.rs").read_text();hs=(r/"src/mcp/hia_request_prepare.rs").read_text()
 fragments={}
 def take(s,name):
  text=helper.block(s,name);fragments[name]={"bytes":len(text.encode()),"sha256":SHA(text.encode())};return text
 helper_source=(r/"src/mcp/hia_helper_process.rs").read_text()
 hia="use anyhow::{Result,Context,ensure};\nuse std::{fs::File,process::ExitStatus,sync::OnceLock,time::Duration};\nuse super::hia_helper_process::{self,Limits};\n"
 for line in hs.splitlines():
  if line.startswith("const JOB_") and any(k in line for k in ["POLL","TERMINAL","WITNESS","LIFECYCLE"]):hia+=line+"\n"
 for name in ["enum JobStatusUnavailable","impl std::fmt::Display for JobStatusUnavailable","impl std::error::Error for JobStatusUnavailable","enum JobLifecycle","enum JobPollDecision"]:
  text=take(hs,name)
  if name=="enum JobStatusUnavailable":text="#[derive(Debug)]\npub(super) "+text
  elif name.startswith("enum "):text="pub(super) "+text
  hia+=text+"\n"
 functions=["job_terminal_receipt_selected","job_witness_image","job_terminal_witness","job_lifecycle_image","job_lifecycle_owner","job_lifecycle","job_terminal_image","job_terminal_state","job_terminal_state_from_receipt","decode_job_terminal_state","job_poll_window","job_poll_decision","job_poll","run_filter"]
 for name in functions:
  match=re.search(r"(?m)^(?:pub\(super\) )?(?:async )?fn "+re.escape(name)+r"\(",hs)
  assert match,name
  hia+=take(hs,match.group(0))+"\n"
 hia+="""
fn admit_executable(path:&str,_sha:&str)->Result<File>{super::hia_controller_release::image(path).context("observer role absent")?.map_err(Into::into)}
pub(super) fn job_poll_selected(_key:Option<&str>)->bool{false}
"""
 # Only the read-only image provider is an observer adapter. Every selected HIA
 # helper is admitted from the exact complete original 19-member manifest.
 manifest=(a.controller/"hia-controller.json").read_bytes();m=json.loads(manifest)
 assert len(m["files"])==19
 pin={}
 for name,expected in m["files"].items():
  q=a.controller/name;b=q.read_bytes();assert SHA(b)==expected,name;pin[name]={"bytes":len(b),"sha256":expected}
 controller=r'''use std::{fs::File,sync::OnceLock};use anyhow::{Result,ensure};
use sha2::{Digest,Sha256};
static IMAGES:OnceLock<std::collections::BTreeMap<&'static str,File>>=OnceLock::new();
pub(super) fn init(root:&std::path::Path)->Result<()>{
 let manifest:serde_json::Value=serde_json::from_slice(&std::fs::read(root.join("hia-controller.json"))?)?;
 let mut images=std::collections::BTreeMap::new();
 for name in ["hia-worker-prepare","hia-agent-job-terminal-receipt"]{
  let raw=std::fs::read(root.join(name))?;
  ensure!(Sha256::digest(&raw).iter().map(|b|format!("{b:02x}")).collect::<String>()==manifest["files"][name].as_str().unwrap(),"original role pin differs");
  images.insert(name,super::hia_helper_process::sealed(c"original-process-status-image",&raw,true)?);
 }
 ensure!(IMAGES.set(images).is_ok(),"observer image provider already initialized");Ok(())
}
fn name(key:&str)->Option<&'static str>{
 match key{
 "HIA_LOCAL_MCP_JOB_TERMINAL_RECEIPT_IMAGE"=>Some("hia-agent-job-terminal-receipt"),
 "HIA_LOCAL_MCP_JOB_POLL_IMAGE"|"HIA_LOCAL_MCP_JOB_TERMINAL_IMAGE"|"HIA_LOCAL_MCP_JOB_WITNESS_IMAGE"|"HIA_LOCAL_MCP_JOB_LIFECYCLE_IMAGE"=>Some("hia-worker-prepare"),
 _=>None,
 }
}
pub(super) fn image(key:&str)->Option<std::io::Result<File>>{Some(IMAGES.get()?.get(name(key)?)?.try_clone())}
pub(super) fn selected(key:&str)->bool{image(key).is_some()}
pub(super) fn lifecycle_owner_selected()->bool{true}
'''
 jobs="use anyhow::{Result,Context};\nuse serde::{Serialize,Deserialize};\nuse serde_json::{Value,json};\nuse std::{future::Future,time::Duration};\n"
 # The original poll observes only Option presence. Native transport is fixed
 # Some in this v26 observer; no transport request is synthesized here.
 jobs+="type AdmittedNativeJobs=();\n"
 config=(r/"src/mcp/runtime/config.rs").read_text()
 jobs+=types.declaration(config,"ExecutionMode","enum")+"\n"
 record_schema=js[js.index("macro_rules! job_record_schema"):js.index("impl JobRecordData")]
 fragments["complete original job_record_schema and both invocations"]={"bytes":len(record_schema.encode()),"sha256":SHA(record_schema.encode())}
 jobs+=record_schema+"\n"+take(js,"fn default_launch_state(")+"\n"
 for name in ["async fn project_terminal_status_with_witness(","fn terminal_publication_pending(","enum WitnessedReceipt","async fn project_job_witness(","async fn project_lifecycle_status(","async fn poll_job_status<"]:
  jobs+=take(js,name)+"\n"
 jobs+=r'''
pub(super) async fn observe(input:Value)->Value{
 let record:JobRecord=serde_json::from_value(input["record"].clone()).unwrap();
 let id=record.id.clone();
 let result=async{
  let value=project_terminal_status_with_witness(input["value"].clone(),&id,true).await?;
  let value=project_lifecycle_status(value,&id).await?;
  poll_job_status(&record,0,true,Some(()),||{let next=value.clone();async move{Ok(next)}}).await
 }.await;
 match result{Ok(value)=>json!({"ok":true,"value":value}),Err(error)=>json!({"ok":false,"error":error.to_string()})}
}
'''
 main=r'''use std::io::{self,BufRead};
mod mcp {
 pub(crate) mod hia_helper_process;
 pub(crate) mod hia_request_prepare { include!("prepare.rs"); }
 pub(crate) mod hia_controller_release { include!("release.rs"); }
 pub(crate) mod jobs { include!("jobs.rs"); }
 pub(crate) async fn init(p:&std::path::Path)->anyhow::Result<()>{hia_controller_release::init(p)}
 pub(crate) async fn observe(v:serde_json::Value)->serde_json::Value{jobs::observe(v).await}
 pub(crate) async fn close()->std::io::Result<()>{hia_helper_process::shutdown().await}
}
#[tokio::main] async fn main(){
 let dir=std::env::args().nth(1).unwrap();mcp::init(std::path::Path::new(&dir)).await.unwrap();
 for line in io::stdin().lock().lines(){let row:serde_json::Value=serde_json::from_str(&line.unwrap()).unwrap();println!("{}",mcp::observe(row).await);}
 mcp::close().await.unwrap();
}
'''
 src=o/"src";src.mkdir()
 # The helper is a real module file so all original bytes, including its inner
 # documentation and cfg attributes, are compiled without normalization.
 (src/"mcp").mkdir()
 (src/"mcp/hia_helper_process.rs").write_text(helper_source)
 (src/"prepare.rs").write_text(hia);(src/"release.rs").write_text(controller);(src/"jobs.rs").write_text(jobs);(src/"main.rs").write_text(main)
 lock=tomllib.loads((r/"Cargo.lock").read_text());versions={q["name"]:q["version"] for q in lock["package"]}
 cargo=(HERE/"oracle_Cargo.toml").read_text().replace('name="hia-process-original-params"','name="hia-process-original-status"')
 for name in ["libc","tracing"]:cargo+=name+'="='+versions[name]+'"\n'
 (o/"Cargo.toml").write_text(cargo)
 (o/"Cargo.lock").write_bytes((r/"Cargo.lock").read_bytes())
 env=dict(os.environ,TMPDIR=str(o/"tmp"),CARGO_HOME="/home/qq/.cargo")
 cmd=["/home/qq/.cargo/bin/cargo","build","--offline","--release","--manifest-path",str(o/"Cargo.toml")]
 if a.target_dir:cmd+=["--target-dir",str(a.target_dir)]
 subprocess.run(cmd,check=True,env=env)
 binary=(a.target_dir or o/"target")/"release/hia-process-original-status"
 proof={"schema":"hepta.runtime.process-status-original.v1","original_whole_sources":original,"complete_original_functions":fragments,
  "helper_source_complete":True,"helper_only_documentation_marker_normalized":False,"native_profile":"original full v26 Some; zero-second observation; existing helper image provider",
  "original_manifest":{"bytes":len(manifest),"sha256":SHA(manifest)},"all_original_members":pin,
  "observer_lock_sha256":SHA((o/"Cargo.lock").read_bytes()),"binary":str(binary),"binary_sha256":SHA(binary.read_bytes()),"qualification_only":True,"production_rust":False}
 (o/"source-proof.json").write_text(json.dumps(proof,indent=2)+"\n");print(json.dumps(proof),flush=True)
if __name__=="__main__":main()
