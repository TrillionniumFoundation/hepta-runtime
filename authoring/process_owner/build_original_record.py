#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build an observer from the entire unchanged f398 owned JobRecord declaration."""
from pathlib import Path
import argparse,hashlib,json,os,re,shutil,subprocess,time,tomllib
SHA=lambda b:hashlib.sha256(b).hexdigest()
PINS={
 "src/mcp/runtime/jobs.rs":(262681,"f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c"),
 "src/mcp/runtime/config.rs":(29552,"229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc"),
 "Cargo.lock":(90202,"b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823")}
PROBE=r'''
use std::io::{self,BufRead};
fn unhex(text:&str)->Vec<u8>{
 assert_eq!(text.len()%2,0);
 (0..text.len()).step_by(2).map(|i|u8::from_str_radix(&text[i..i+2],16).unwrap()).collect()
}
fn main(){
 for line in io::stdin().lock().lines(){
  let input:serde_json::Value=serde_json::from_str(&line.unwrap()).unwrap();
  let bytes=unhex(input["hex"].as_str().unwrap());
  let output=match serde_json::from_slice::<JobRecord>(&bytes){
   Err(e)=>serde_json::json!({"ok":false,"error":e.to_string()}),
   Ok(record)=>{
    let text=serde_json::to_string(&record).unwrap();
    serde_json::json!({"ok":true,"serialized":text,"projection":{
     "execution_mode":record.execution_mode,"system_jobctl":record.system_jobctl,
     "id":record.id,"host":record.host,"ssh_target":record.ssh_target,
     "unit":record.unit,"remote_job_dir":record.remote_job_dir,
     "request_digest":record.request_digest,"launch_state":record.launch_state}})
   }
  };
  println!("{}",serde_json::to_string(&output).unwrap());
 }
}
'''
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","target","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);(out/"src").mkdir();start=time.monotonic()
 captured={}
 for n,want in PINS.items():
  b=(r/n).read_bytes();assert(len(b),SHA(b))==want,n;captured[n]=dict(bytes=len(b),sha256=SHA(b))
 jobs=(r/"src/mcp/runtime/jobs.rs").read_text();config=(r/"src/mcp/runtime/config.rs").read_text()
 begin=jobs.index("macro_rules! job_record_schema {");marker="job_record_schema!(JobRecord, String);";end=jobs.index(marker,begin)+len(marker);record=jobs[begin:end]
 begin=config.rfind("#[derive(",0,config.index("pub enum ExecutionMode"));end=config.index("\n}",config.index("pub enum ExecutionMode"))+2;execution=config[begin:end]
 begin=jobs.index("fn default_launch_state()");end=jobs.index("\n}",begin)+2;default=jobs[begin:end]
 code="use serde::{Deserialize,Serialize};\n"+execution+"\n"+record+"\n"+default+"\n"+PROBE
 (out/"src/main.rs").write_text(code)
 dependencies=tomllib.loads((r/"Cargo.toml").read_text())["dependencies"]
 lines=['[package]','name = "hia-process-original-record"','version = "0.1.0"','edition = "2021"','[dependencies]']
 for name in ["serde","serde_json"]:
  d=dependencies[name];assert isinstance(d,dict)
  fields=['version = '+json.dumps(d["version"]),'features = '+json.dumps(d.get("features",[]))]
  if "default-features"in d:fields.append("default-features = "+str(d["default-features"]).lower())
  lines.append(name+" = { "+", ".join(fields)+" }")
 (out/"Cargo.toml").write_text("\n".join(lines)+"\n");(out/"Cargo.lock").write_bytes((r/"Cargo.lock").read_bytes())
 cargo=shutil.which("cargo")or"/home/qq/.cargo/bin/cargo"
 q=subprocess.run([cargo,"build","--offline","--release","--manifest-path",str(out/"Cargo.toml"),"--target-dir",str(a.target)],capture_output=True)
 (out/"build.stdout").write_bytes(q.stdout);(out/"build.stderr").write_bytes(q.stderr);assert q.returncode==0,q.stderr.decode()
 exe=a.target/"release/hia-process-original-record";assert exe.is_file()
 for n,pin in captured.items():b=(r/n).read_bytes();assert dict(bytes=len(b),sha256=SHA(b))==pin,n
 report=dict(schema="hepta.runtime.complete-original-record.observer.v1",status="PASS",original_target_commit="f3986ecaa99efcd38c99728113cc3406167ffbb3",whole_owned_record_macro_exact=True,whole_ExecutionMode_exact=True,original_from_slice=True,
  original_inputs=captured,whole_fragments={name:dict(bytes=len(text.encode()),sha256=SHA(text.encode()),text=text)for name,text in [("job_record_schema_and_owned_invocation",record),("ExecutionMode",execution),("default_launch_state",default)]},
  source=dict(path=str(out/"src/main.rs"),bytes=len(code.encode()),sha256=SHA(code.encode())),cargo_lock_sha256=SHA((out/"Cargo.lock").read_bytes()),dependencies={name:dependencies[name]for name in ["serde","serde_json"]},
  executable=dict(path=str(exe),bytes=exe.stat().st_size,sha256=SHA(exe.read_bytes())),qualification_only=True,elapsed_seconds=time.monotonic()-start)
 (out/"source-proof.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in ["original_inputs","whole_fragments","dependencies"]}),flush=True)
if __name__=="__main__":main()
