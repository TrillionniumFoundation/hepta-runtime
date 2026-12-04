#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build unchanged full f398 process validation and HostConfig observers."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,subprocess,sys
HERE=Path(__file__).resolve().parent
SHA=lambda b:hashlib.sha256(b).hexdigest()
def mod(name,path):
 spec=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--target-dir",type=Path);p.add_argument("--offline",action="store_true")
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute()
 command=[sys.executable,str(HERE/"config_build_original.py"),"--runtime",str(r),"--output",str(out)]
 if a.target_dir:command+=["--target-dir",str(a.target_dir)]
 if a.offline:command+=["--offline"]
 subprocess.run(command,check=True)
 config=(r/"src/mcp/runtime/config.rs").read_bytes();jobs=(r/"src/mcp/runtime/jobs.rs").read_bytes()
 assert SHA(config)=="229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc"
 assert SHA(jobs)=="f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c"
 helper=mod("process_policy_original_config",HERE/"config_build_original.py")
 types=mod("process_policy_original_types",HERE/"build_original_params.py")
 cs=config.decode();js=jobs.decode()
 declarations=types.declaration(js,"ProcessStartParams")
 start=cs.index("const DEFAULT_DANGEROUS:")
 end=cs.index("\nfn canonical_policy_path(",start)
 full_execution=cs[start:end]
 validation=helper.block(js,"fn validate_start(")
 new_limits=helper.block(js,"fn validate_new_host_resource_limits(")
 line=next(v for v in js.splitlines() if v.startswith("const MAX_STDIN_BYTES:"))
 additions="\nuse rmcp::schemars;\n"+declarations+"\n"+line+"\n"+full_execution+"\n"+validation+"\n"+new_limits+"""
static mut OBSERVER_CONFIG: *const RuntimeConfig = std::ptr::null();
fn runtime_config() -> Result<&'static RuntimeConfig> {
 unsafe { OBSERVER_CONFIG.as_ref().ok_or_else(|| anyhow!("observer config not set")) }
}
pub fn run_start_policy_probe(){
 use std::io::{self,BufRead};
 for line in io::stdin().lock().lines(){
  let input:serde_json::Value=serde_json::from_str(&line.unwrap()).unwrap();
  let raw=input["params"].as_str().unwrap();
  let value:serde_json::Value=match serde_json::from_str(raw){Ok(value)=>value,Err(error)=>{println!("{}",serde_json::to_string(&serde_json::json!({"upstream_value_error":error.to_string()})).unwrap());continue;}};
  let canonical=serde_json::to_string(&value).unwrap();
  let output=match serde_json::from_value::<ProcessStartParams>(value.clone()){
   Err(error)=>serde_json::json!({"canonical_params":canonical,"typed_error":error.to_string()}),
   Ok(params)=>{
    let config:RuntimeConfig=serde_json::from_value(input["config"].clone()).unwrap();
    let host=config.hosts.get(&params.host).map(serde_json::to_value).transpose().unwrap().unwrap_or(serde_json::Value::Null);
    let selected=serde_json::to_string(&serde_json::json!({"host":host,"params":value})).unwrap();
    let selected_platform=config.hosts.get(&params.host).map(|h|h.platform);
    unsafe{OBSERVER_CONFIG=&config;}
    let result=if input["mode"]==2 {
      validate_new_host_resource_limits(selected_platform.unwrap(),&params)
    } else { validate_start(&params) };
    unsafe{OBSERVER_CONFIG=std::ptr::null();}
    serde_json::json!({"canonical_params":canonical,"policy_input":selected,"result":result.map_err(|e|e.to_string())})
   }
  };
  println!("{}",serde_json::to_string(&output).unwrap());
 }
}
"""
 target=out/"src/mcp/runtime/config.rs";before=target.read_bytes();target.write_bytes(before+additions.encode())
 (out/"src/oracle.rs").write_text("pub mod mcp;\npub mod utils;\nfn main(){mcp::runtime::config::run_start_policy_probe()}\n")
 for name in ("Cargo.toml","Cargo.lock"):
  q=out/name;text=q.read_text();assert text.count('"hia-process-config-original"')>=1
  q.write_text(text.replace('"hia-process-config-original"','"hia-process-original-start-policy"'))
 cmd=["/home/qq/.cargo/bin/cargo","build","--locked","--release","--manifest-path",str(out/"Cargo.toml")]
 if a.target_dir:cmd+=["--target-dir",str(a.target_dir)]
 if a.offline:cmd+=["--offline"]
 subprocess.run(cmd,check=True,env=dict(os.environ,TMPDIR=str(out/"tmp"),CARGO_HOME="/home/qq/.cargo"))
 binary=(a.target_dir or out/"target")/"release/hia-process-original-start-policy"
 fragments={"complete ProcessStartParams":declarations,"complete DEFAULT_DANGEROUS through validate_execution":full_execution,"complete validate_start":validation,"complete validate_new_host_resource_limits":new_limits}
 report=dict(schema="hepta.runtime.process-start-policy-original.v1",status="PASS",
 original_config=dict(bytes=len(config),sha256=SHA(config)),original_jobs=dict(bytes=len(jobs),sha256=SHA(jobs)),
 original_whole_blocks={k:dict(bytes=len(v.encode()),sha256=SHA(v.encode())) for k,v in fragments.items()},
 predecessor_observer_source=dict(bytes=len(before),sha256=SHA(before)),observer=str(binary),observer_sha256=SHA(binary.read_bytes()),
 whole_observer_source_sha256=SHA(target.read_bytes()),qualification_only=True,production_rust=False)
 (out/"start-policy-source-proof.json").write_text(json.dumps(report,indent=2)+"\n")
 print(json.dumps(report),flush=True)
if __name__=="__main__":main()
