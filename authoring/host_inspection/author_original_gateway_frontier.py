#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Qualification only: unchanged original Host functions with explicit effect fixtures."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,re,subprocess,time
def pin(b):return {'bytes':len(b),'sha256':sha256(b).hexdigest()}
def function(text,name):
 m=re.search(r'(?m)^(?:pub(?:\([^)]*\))? )?(?:async )?fn '+re.escape(name)+r'\(',text);assert m,name
 at=text.index('{',m.start());depth=1;j=at+1
 while depth:
  if text[j]=='{':depth+=1
  elif text[j]=='}':depth-=1
  j+=1
 return text[m.start():j]+'\n'
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','base-crate','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);start=time.monotonic();crate=a.output/'crate';(crate/'src/runtime').mkdir(parents=True)
 source=a.runtime/'src/mcp/runtime';rows=[]
 def read(path):
  raw=path.read_bytes();rows.append({'path':str(path),**pin(raw)});return raw
 config=read(source/'config.rs').decode()
 assert pin(config.encode())=={'bytes':29552,'sha256':'229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc'}
 author=a.runtime/'authoring/host_inspection/author_original_config_projection.py'
 spec=importlib.util.spec_from_file_location('original_host_config_declarations',author);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
 declarations='\n'.join(mod.declaration(config,n,k) for n,k in [('Platform','enum'),('ExecutionMode','enum'),('PrivilegedAction','struct'),('NativeJobPin','struct'),('NativeJobEntries','struct'),('HostConfig','struct')])
 # The lookup and policy functions below remain complete original source slices.
 begin=config.index('\tpub fn host(&self, name: &str)');end=config.index('\n\tpub fn host_by_alias',begin);host=config[begin:end]
 cfg=r'''
use anyhow::{anyhow,bail,Result};
use serde::{Deserialize,Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicPtr,Ordering};
'''+declarations+function(config,'default_action_timeout')+r'''
pub struct RuntimeConfig { pub hosts:BTreeMap<String,HostConfig>, pub state_dir:PathBuf }
impl RuntimeConfig {
'''+host+r'''
}
struct InstalledRuntimeConfig { config:RuntimeConfig }
static POINTER:AtomicPtr<InstalledRuntimeConfig>=AtomicPtr::new(std::ptr::null_mut());
struct FixtureInstalledSlot;
static RUNTIME_CONFIG:FixtureInstalledSlot=FixtureInstalledSlot;
impl FixtureInstalledSlot {
 fn get(&self)->Option<&'static InstalledRuntimeConfig>{
  crate::event(serde_json::json!({"boundary":"installed_config"}));
  let p=POINTER.load(Ordering::Acquire);if p.is_null(){None}else{Some(unsafe{&*p})}
 }
}
pub fn set(value:&serde_json::Value){
 if value.is_null(){POINTER.store(std::ptr::null_mut(),Ordering::Release);return;}
 let hosts: BTreeMap<String,HostConfig>=serde_json::from_value(value["hosts"].clone()).unwrap();
 let config=RuntimeConfig{hosts,state_dir:PathBuf::from(value["state_dir"].as_str().unwrap_or("/state/native-host"))};
 POINTER.store(Box::into_raw(Box::new(InstalledRuntimeConfig{config})),Ordering::Release);
}
pub fn normalized()->serde_json::Value{
 let p=POINTER.load(Ordering::Acquire);if p.is_null(){return serde_json::Value::Null;}
 serde_json::to_value(&unsafe{&*p}.config.hosts).unwrap()
}
'''+''.join(function(config,n) for n in ['runtime_config','valid_name','protected_value','check_protected_input'])
 (crate/'src/runtime/config.rs').write_text(cfg)
 for name,expected in [('inspect.rs','be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2'),('operator.rs','f9adf20f5cb6bdcfd15f993c1a548c5f35936fc060e0844a22742025b0afcaa3')]:
  raw=read(source/name);assert sha256(raw).hexdigest()==expected;(crate/'src/runtime'/name).write_bytes(raw)
 for name in ['inspection_result.rs','service_inspect.py','process_ops.py']:
  (crate/'src/runtime'/name).write_bytes(read(source/name))
 ssh=read(source/'ssh.rs').decode()
 stubs=r'''
use anyhow::{bail,Result};
use serde_json::{json,Value};
use std::time::Duration;
use super::config::HostConfig;
'''+function(ssh,'shell_quote')+r'''
pub async fn run_python_json(_host:&HostConfig,code:&str,input:&Value,timeout:Duration)->Result<Value>{
 crate::event(json!({"boundary":"remote_python","code":code,"input":input,"timeout":timeout.as_secs()}));
 let f=crate::fixture();if f["remote_error"].as_bool().unwrap_or(false){bail!("fixture remote transport failure");}
 Ok(f["remote_value"].clone())
}
pub async fn run_capture(_host:&HostConfig,command:&str,input:&[u8],timeout:Duration)->Result<std::process::Output>{
 use std::os::unix::process::ExitStatusExt;
 crate::event(json!({"boundary":"remote_capture","command":command,"input":String::from_utf8_lossy(input),"timeout":timeout.as_secs()}));
 let f=crate::fixture();if f["remote_error"].as_bool().unwrap_or(false){bail!("fixture remote transport failure");}
 Ok(std::process::Output{status:std::process::ExitStatus::from_raw(f["remote_status"].as_i64().unwrap_or(0) as i32),
 stdout:if let Some(raw)=f["remote_raw"].as_str(){raw.as_bytes().to_vec()}else{serde_json::to_vec(&f["remote_value"]).unwrap()},
 stderr:f["remote_stderr"].as_str().unwrap_or("").as_bytes().to_vec()})
}
'''
 (crate/'src/runtime/ssh.rs').write_text(stubs)
 jobs=r'''
use anyhow::{bail,Result};use serde_json::{json,Value};use std::collections::BTreeMap;
pub fn audit(event:&str,host:&str,key:&str,value:&Value)->Result<()>{
 crate::event(json!({"boundary":"audit","event":event,"host":host,"key":key,"value":value}));
 if crate::fixture()["audit_fail"].as_array().is_some_and(|a|a.iter().any(|v|v==event)){bail!("fixture audit failure");}Ok(())
}
pub struct ProcessStartParams{pub host:String,pub executable:String,pub args:Vec<String>,pub cwd:Option<String>,pub env:BTreeMap<String,String>,pub stdin:Option<String>,pub timeout_seconds:Option<u64>,pub idempotency_key:Option<String>,pub nice:Option<u8>,pub cpu_quota_percent:Option<u16>,pub memory_max_bytes:Option<u64>}
pub async fn start_job(_p:ProcessStartParams)->Result<String>{panic!("not one of the six Host tools")}
'''
 (crate/'src/runtime/jobs.rs').write_text(jobs)
 (crate/'src/runtime/pty.rs').write_text(r'''
use anyhow::Result;use std::collections::BTreeMap;
pub struct PtyStartParams{pub idempotency_key:Option<String>,pub host:String,pub executable:String,pub args:Vec<String>,pub cwd:Option<String>,pub env:BTreeMap<String,String>,pub rows:Option<u16>,pub cols:Option<u16>,pub source_identity:Option<serde_json::Value>}
pub async fn start_pty(_p:PtyStartParams)->Result<String>{panic!("not one of the six Host tools")}
''')
 (crate/'src/runtime/privileged_ledger.rs').write_text(r'''
use anyhow::{bail,Result};use serde_json::{json,Value};use std::path::Path;
pub struct Permit;
pub enum Admission{Observed(Value),Entered(Permit)}
pub async fn admit(_state:&Path,host:&str,action:&str,key:&str,binding:&Value)->Result<Admission>{
 crate::event(json!({"boundary":"privileged_ledger","host":host,"action":action,"key":key,"binding":binding}));
 let f=crate::fixture();if f["ledger_fail"].as_bool().unwrap_or(false){bail!("fixture ledger failure");}
 if let Some(value)=f.get("ledger_observed"){Ok(Admission::Observed(value.clone()))}else{Ok(Admission::Entered(Permit))}
}
impl Permit{pub fn complete(self,value:Value)->Result<Value>{
 crate::event(json!({"boundary":"privileged_complete","value":value}));
 if crate::fixture()["completion_fail"].as_bool().unwrap_or(false){bail!("fixture completion failure");}Ok(value)
}}
''')
 limit=read(a.runtime/'src/utils/truncation.rs').decode();crypto=read(source/'operation_crypto.rs').decode()
 result_line=next(x for x in limit.splitlines() if x.startswith('pub const MAX_RESULT_BYTES:'))
 payload_line=next(x for x in crypto.splitlines() if x.startswith('pub(crate) const MAX_PAYLOAD_BYTES:'))
 (crate/'src/runtime/operation_crypto.rs').write_text(payload_line+'\n')
 (crate/'src/runtime/mod.rs').write_text('pub mod config;pub mod inspect;pub mod operator;pub mod ssh;pub mod jobs;pub mod pty;pub mod privileged_ledger;pub mod operation_crypto;\n')
 main=r'''
#![allow(dead_code)]
use serde_json::{json,Value};
use std::cell::RefCell;
mod runtime;
mod utils{pub mod truncation{RESULT_LINE}}
thread_local!{static FIXTURE:RefCell<Value>=RefCell::new(Value::Null);static EVENTS:RefCell<Vec<Value>>=RefCell::new(Vec::new());}
fn fixture()->Value{FIXTURE.with(|f|f.borrow().clone())}
fn event(v:Value){EVENTS.with(|e|e.borrow_mut().push(v));}
async fn invoke<T,F,U>(object:serde_json::Map<String,Value>,f:F)->Result<Result<String,String>,rmcp::ErrorData>
where T:serde::de::DeserializeOwned,F:FnOnce(T)->U,U:std::future::Future<Output=anyhow::Result<String>>{
 let p=rmcp::handler::server::tool::parse_json_object::<T>(object)?;
 Ok(f(p).await.map_err(|e|e.to_string()))
}
async fn observe(input:Value)->Value{
 use rmcp::handler::server::tool::IntoCallToolResult;
 FIXTURE.with(|f|*f.borrow_mut()=input.clone());EVENTS.with(|e|e.borrow_mut().clear());
 runtime::config::set(&input["configuration"]);
 let value:Value=match serde_json::from_str(input["text"].as_str().unwrap()){Ok(v)=>v,Err(e)=>return json!({"value_error":e.to_string()})};
 let canonical=serde_json::to_string(&value).unwrap();
 let object=match value{Value::Object(o)=>o,_=>return json!({"canonical_value":canonical,"upstream_object_domain":true})};
 let response=match input["tool_method"].as_u64().unwrap(){
 1=>invoke(object,runtime::inspect::hardware_snapshot).await,
 2=>invoke(object,runtime::inspect::service_status).await,
 3=>invoke(object,runtime::inspect::network_inspect).await,
 4=>invoke(object,runtime::inspect::privileged_action).await,
 5=>invoke(object,runtime::operator::host_processes).await,
 6=>invoke(object,runtime::operator::host_signal).await,_=>panic!("six original Host methods")};
 let result=match response{Err(error)=>return json!({"canonical_value":canonical,"kind":1,"payload":serde_json::to_value(error).unwrap(),"events":EVENTS.with(|e|e.borrow().clone())}),Ok(r)=>r};
 let business_error=result.is_err();let business_text=match &result{Ok(s)|Err(s)=>s.clone()};
 let result=match result.into_call_tool_result(){Ok(rmcp::model::CallToolResponse::Complete(r))=>r,other=>panic!("{other:?}")};
 let mut result=rmcp::model::ServerResult::CallToolResult(result);
 if input["modern"].as_bool().unwrap_or(false){result.fill_missing_cache_hints();}else{result.strip_result_type_for_legacy_peer();}
 json!({"canonical_value":canonical,"kind":0,"payload":serde_json::to_value(result).unwrap(),"business_text":business_text,"business_error":business_error,
 "normalized_hosts":runtime::config::normalized(),"events":EVENTS.with(|e|e.borrow().clone()),"effect_boundaries_are_fixtures":true})
}
fn main(){
 use std::io::{self,BufRead};
 let rt=tokio::runtime::Builder::new_current_thread().build().unwrap();
 for line in io::stdin().lock().lines(){let input:Value=serde_json::from_str(&line.unwrap()).unwrap();let result=rt.block_on(observe(input));println!("{}",serde_json::to_string(&result).unwrap());}
}
'''.replace('RESULT_LINE',result_line)
 (crate/'src/main.rs').write_text(main)
 toml=read(a.base_crate/'Cargo.toml').decode().replace('name="hia-host-original-params"','name="hia-host-original-gateway-frontier"')
 runtime_lock=read(a.runtime/'Cargo.lock').decode();match=re.search(r'\[\[package\]\]\nname = "regex"\nversion = "([^"]+)"',runtime_lock);assert match
 toml+='regex={version="='+match.group(1)+'"}\n';(crate/'Cargo.toml').write_text(toml)
 (a.output/'source-custody.json').write_text(json.dumps(rows,indent=2)+'\n')
 results=[]
 for label,args in [('lock',['generate-lockfile','--offline']),('build',['build','--offline','--locked','--release'])]:
  cmd=['/home/qq/.cargo/bin/cargo',*args,'--manifest-path',str(crate/'Cargo.toml')]
  t=time.monotonic();r=subprocess.run(cmd,capture_output=True,timeout=300);(a.output/(label+'.stdout')).write_bytes(r.stdout);(a.output/(label+'.stderr')).write_bytes(r.stderr);results.append({'argv':cmd,'exit_code':r.returncode,'elapsed_seconds':time.monotonic()-t});assert r.returncode==0,r.stderr.decode()
 binary=crate/'target/release/hia-host-original-gateway-frontier'
 for row in rows:assert pin(Path(row['path']).read_bytes())=={k:row[k]for k in ['bytes','sha256']}
 report={'passed':True,'whole_original_modules_unchanged':['inspect.rs','operator.rs','inspection_result.rs'],'explicit_fixture_boundaries':['installed_configuration','remote_ssh','audit','privileged_ledger','unused_process_pty'],'no_remote_business_qualification':True,'binary':{'path':str(binary),**pin(binary.read_bytes())},'source_custody':rows,'commands':results,'elapsed_seconds':time.monotonic()-start}
 (a.output/'report.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'passed':True,'binary':str(binary),'elapsed_seconds':report['elapsed_seconds']}),flush=True)
if __name__=='__main__':main()
