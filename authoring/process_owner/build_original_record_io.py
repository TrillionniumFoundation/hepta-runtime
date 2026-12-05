#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the complete original owned receipt reader and public load_record boundary."""
from pathlib import Path
import argparse,hashlib,json,os,re,shutil,subprocess,time,tomllib
SHA=lambda b:hashlib.sha256(b).hexdigest()
PINS={
 "src/mcp/runtime/jobs.rs":(262681,"f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c"),
 "src/mcp/runtime/config.rs":(29552,"229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc"),
 "Cargo.lock":(90202,"b868d2529f17dfb78ba390e078eb281a98d9850e4eaa12245739fec43ec97823")}
PROBE=r'''
use std::io::{self,BufRead};
use std::os::unix::ffi::OsStringExt;
use std::sync::{Mutex,OnceLock};
static PROBE_STATE:OnceLock<Mutex<PathBuf>>=OnceLock::new();
struct ProbeConfig { state_dir:PathBuf }
fn runtime_config()->Result<ProbeConfig>{
 Ok(ProbeConfig{state_dir:PROBE_STATE.get().unwrap().lock().unwrap().clone()})
}
fn unhex(text:&str)->Vec<u8>{
 assert_eq!(text.len()%2,0);
 (0..text.len()).step_by(2).map(|i|u8::from_str_radix(&text[i..i+2],16).unwrap()).collect()
}
fn main(){
 PROBE_STATE.set(Mutex::new(PathBuf::new())).unwrap();
 for line in io::stdin().lock().lines(){
  let input:serde_json::Value=serde_json::from_str(&line.unwrap()).unwrap();
  if let Some(code)=input["errno"].as_i64(){
   println!("{}",serde_json::json!({"errno":code,"display":std::io::Error::from_raw_os_error(code as i32).to_string()}));
   continue;
  }
  let state=PathBuf::from(std::ffi::OsString::from_vec(unhex(input["state_hex"].as_str().unwrap())));
  *PROBE_STATE.get().unwrap().lock().unwrap()=state;
  let id=input["id"].as_str().unwrap();
  let output=match load_record(id){
   Err(e)=>serde_json::json!({"ok":false,"error":e.to_string(),"chain":format!("{e:#}")}),
   Ok(record)=>serde_json::json!({"ok":true,"serialized":serde_json::to_string(&record).unwrap(),"host":record.host,"id":record.id})
  };
  println!("{}",serde_json::to_string(&output).unwrap());
 }
}
'''
def function(text,name):
 m=re.search(r"(?m)^(?:pub(?:\([^)]*\))? )?(?:async )?fn "+re.escape(name)+r"\b",text);assert m,name
 end=text.index("\n}",m.start())+2
 return text[m.start():end]
def macro(text,name):
 start=text.index("macro_rules! "+name+" {");end=text.index("\n}",start)+2
 return text[start:end]
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","target","output"]:p.add_argument("--"+n,type=Path,required=True)
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False);(out/"src").mkdir();started=time.monotonic();captured={}
 for n,want in PINS.items():
  b=(r/n).read_bytes();assert(len(b),SHA(b))==want,n;captured[n]=dict(bytes=len(b),sha256=SHA(b))
 jobs=(r/"src/mcp/runtime/jobs.rs").read_text();config=(r/"src/mcp/runtime/config.rs").read_text()
 begin=config.rfind("#[derive(",0,config.index("pub enum ExecutionMode"));end=config.index("\n}",config.index("pub enum ExecutionMode"))+2
 fragments={"ExecutionMode":config[begin:end],"job_record_schema":macro(jobs,"job_record_schema"),"default_launch_state":function(jobs,"default_launch_state"),
  "job_record_read_buffer":macro(jobs,"job_record_read_buffer"),"job_record_reader":macro(jobs,"job_record_reader"),"valid_name":function(config,"valid_name")}
 for name in ["jobs_dir","record_path","read_record_at","read_record_at_with_buffer","load_record"]:fragments[name]=function(jobs,name)
 matched=re.search(r"(?m)^const MAX_JOB_RECORD_BYTES: u64 = .*;$",jobs);assert matched
 fragments["MAX_JOB_RECORD_BYTES"]=matched.group(0)
 code="use serde::{Deserialize,Serialize};\nuse anyhow::{bail,Context,Result};\nuse std::path::{Path,PathBuf};\nuse std::fs::OpenOptions;\nuse std::io::Read;\n"
 code+="\n\n".join(fragments.values())+"\njob_record_schema!(JobRecord, String);\njob_record_reader!(read_record_at_into, JobRecord);\n"+PROBE
 (out/"src/main.rs").write_text(code);dependencies=tomllib.loads((r/"Cargo.toml").read_text())["dependencies"]
 lines=['[package]','name = "hia-process-original-record-io"','version = "0.1.0"','edition = "2021"','[dependencies]']
 for name in ["anyhow","libc","serde","serde_json"]:
  d=dependencies[name] if name in dependencies else tomllib.loads((r/"Cargo.toml").read_text())["target"]["cfg(unix)"]["dependencies"][name]
  if isinstance(d,str):lines.append(name+" = "+json.dumps(d));continue
  fields=['version = '+json.dumps(d["version"]),'features = '+json.dumps(d.get("features",[]))]
  if "default-features"in d:fields.append("default-features = "+str(d["default-features"]).lower())
  lines.append(name+" = { "+", ".join(fields)+" }")
 (out/"Cargo.toml").write_text("\n".join(lines)+"\n");(out/"Cargo.lock").write_bytes((r/"Cargo.lock").read_bytes())
 cargo=shutil.which("cargo")or"/home/qq/.cargo/bin/cargo"
 q=subprocess.run([cargo,"build","--offline","--release","--manifest-path",str(out/"Cargo.toml"),"--target-dir",str(a.target)],capture_output=True)
 (out/"build.stdout").write_bytes(q.stdout);(out/"build.stderr").write_bytes(q.stderr);assert q.returncode==0,q.stderr.decode()
 exe=a.target/"release/hia-process-original-record-io";assert exe.is_file()
 for n,pin in captured.items():b=(r/n).read_bytes();assert dict(bytes=len(b),sha256=SHA(b))==pin,n
 data=b"".join(json.dumps(dict(errno=i)).encode()+b"\n"for i in range(4096))
 q=subprocess.run([str(exe)],input=data,capture_output=True,check=True)
 errors=[json.loads(v)for v in q.stdout.splitlines()];assert len(errors)==4096
 (out/"kernel-errno-display.json").write_text(json.dumps(errors,ensure_ascii=True,indent=2)+"\n")
 report=dict(schema="hepta.runtime.complete-original-record-io.observer.v1",status="PASS",original_target_commit="f3986ecaa99efcd38c99728113cc3406167ffbb3",whole_original_reader=True,whole_public_load_record=True,
  injected_configuration="Only runtime_config().state_dir is provided by the explicit input; all original jobs_dir/record_path/load_record/reader functions remain whole and unchanged.",
  original_inputs=captured,whole_fragments={n:dict(bytes=len(t.encode()),sha256=SHA(t.encode()),text=t)for n,t in fragments.items()},
  source=dict(path=str(out/"src/main.rs"),bytes=len(code.encode()),sha256=SHA(code.encode())),cargo_lock_sha256=SHA((out/"Cargo.lock").read_bytes()),
  executable=dict(path=str(exe),bytes=exe.stat().st_size,sha256=SHA(exe.read_bytes())),kernel_errno_values=len(errors),
  compiler=subprocess.check_output([shutil.which("rustc")or"/home/qq/.cargo/bin/rustc","--version"],text=True).strip(),
  qualification_only=True,elapsed_seconds=time.monotonic()-started)
 (out/"source-proof.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n");print(json.dumps({k:v for k,v in report.items()if k not in ["whole_fragments","original_inputs"]}),flush=True)
if __name__=="__main__":main()
