#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build qualification observers from complete f398 declarations and functions."""
from pathlib import Path
import argparse,hashlib,io,json,os,subprocess,tarfile,tomllib
HERE=Path(__file__).resolve().parent
SHA=lambda b:hashlib.sha256(b).hexdigest()
def block(text,marker,derive=False):
 start=text.index(marker)
 if derive:start=text.rfind("#[derive(",0,start)
 opening=text.index("{",text.index(marker,start));depth=1;at=opening+1
 while depth:
  if text[at]=="{":depth+=1
  elif text[at]=="}":depth-=1
  at+=1
 return text[start:at]+"\n"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ["runtime","output"]:p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--target-dir",type=Path)
 p.add_argument("--offline",action="store_true")
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute();out.mkdir(parents=True,exist_ok=False)
 original=(r/"src/mcp/runtime/config.rs").read_bytes()
 assert (len(original),SHA(original))==(29552,"229b014811d8f79fdcf6b51da405db460a291af487cdb790827f2ba2dd2481bc")
 source=original.decode();meta=json.loads((r/"tests/hia_native/config_reference_sources.json").read_bytes())
 archive=(r/"tests/hia_native/config_reference.tar.gz").read_bytes()
 assert (len(archive),SHA(archive))==(117464,"e00ace715d9259606b44cc03a5b3e2346ca6227b3a18e0d17bf63455f94ed759")
 # Above known archive pin is checked again against its complete retained metadata.
 assert SHA(archive)==meta["archive_sha256"]
 retained={}
 with tarfile.open(fileobj=io.BytesIO(archive),mode="r:gz") as stream:
  for item in stream:
   if not item.isfile():continue
   data=stream.extractfile(item).read();want=meta["files"][item.name]
   assert (len(data),SHA(data))==(want["bytes"],want["sha256"])
   if not item.name.startswith("semantics/"):continue
   if item.name in ["semantics/oracle.rs","semantics/mcp/runtime/config.rs"]:continue
   path=out/"src"/item.name.removeprefix("semantics/")
   path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data);retained[item.name]=want
 projection_sources={
  "src/mcp/runtime/inspect.rs":(21176,"be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2"),
  "src/mcp/runtime/effective_config.rs":(5604,"2545d89d36134bcb1216b8cc3dac1ffdc30b82189ca6555f75517c189a82d58b"),
  "src/utils/json_size.rs":(854,"ebf19ac953a9118a087c028702413e88b4346c92d62193c18ed4e04746cbea80")}
 projection_blocks=[]
 for name,want in projection_sources.items():
  raw=(r/name).read_bytes();assert (len(raw),SHA(raw))==want
  current=raw.decode();retained_text=(out/name).read_text()
  markers=(["fn render_host_list("] if name.endswith("inspect.rs") else
   ["struct EffectiveConfigSummary","struct ControllerSummary","struct HostSummary",
    "struct PermissionSummary","struct FileApiSummary","struct SummaryLimits","fn render_effective_config("]
   if name.endswith("effective_config.rs") else
   ["struct ByteCounter","impl Write for ByteCounter","fn serialized_json_size"])
  for marker in markers:
   exact=block(current,marker,marker.startswith("struct "));assert exact==block(retained_text,marker,marker.startswith("struct ")),(name,marker)
   projection_blocks.append(dict(source=name,marker=marker,bytes=len(exact.encode()),sha256=SHA(exact.encode())))
  if name.endswith("effective_config.rs"):
   for line in current.splitlines():
    if line.startswith("const "):assert line in retained_text
 pieces=[]
 for name,kind in [("Platform","enum"),("ExecutionMode","enum"),("PrivilegedAction","struct"),
                   ("NativeJobPin","struct"),("NativeJobEntries","struct"),("HostConfig","struct"),("RuntimeConfig","struct")]:
  pieces.append((kind+" "+name,block(source,"pub "+kind+" "+name+" ",True)))
 pieces.append(("NativeJobEntries complete impl",block(source,"impl NativeJobEntries {")))
 for name in ["default_action_timeout","default_state_dir"]:
  pieces.append((name,block(source,"fn "+name+"(")))
 for name in ["validate","host","host_by_alias"]:
  pieces.append(("RuntimeConfig::"+name,block(source,"pub fn "+name+"(")))
 pieces.append(("valid_name",block(source,"pub fn valid_name(")))
 pieces.append(("InstalledRuntimeConfig::policy_digest",block(source,"fn policy_digest(&self)")))
 header="use serde::{Deserialize,Serialize};\nuse anyhow::{anyhow,bail,Context,Result};\nuse regex::Regex;\nuse std::path::{Path,PathBuf,Component};\nuse std::sync::OnceLock;\nuse std::collections::BTreeMap;\n"
 text=header+"\n".join(v for _,v in pieces[:10])
 text+="\nimpl RuntimeConfig {\n"+"\n".join(v for _,v in pieces[10:13])+"}\n"+pieces[13][1]
 text+="\nstruct DigestObserver { config:RuntimeConfig, policy_digest:OnceLock<std::result::Result<[u8;32],serde_json::Error>> }\nimpl DigestObserver {\n"+pieces[14][1]+"}\n"
 text+="""
fn hex(b:&[u8])->String {b.iter().map(|x|format!("{x:02x}")).collect()}
fn typed<T:serde::de::DeserializeOwned+serde::Serialize>(s:&str)->serde_json::Value {
 match serde_json::from_str::<T>(s) {
  Ok(value)=>serde_json::json!({"typed_ok":true,"serialized":String::from_utf8(serde_json::to_vec(&value).unwrap()).unwrap()}),
  Err(e)=>serde_json::json!({"typed_ok":false,"typed_error":e.to_string()})
 }
}
pub fn run_probe(){
 use std::io::{self,BufRead};
 for line in io::stdin().lock().lines(){
  let input:serde_json::Value=serde_json::from_str(&line.unwrap()).unwrap();
  std::env::set_var("HEPTA_RUNTIME_STATE_DIR",input.get("default").and_then(|v|v.as_str()).unwrap_or("/default-state"));
  let raw=input["json"].as_str().unwrap();
  let output=match input["type"].as_u64().unwrap(){
   100=>match serde_json::from_str::<RuntimeConfig>(raw){
    Err(e)=>serde_json::json!({"typed_ok":false,"typed_error":e.to_string()}),
    Ok(config)=>{
     let serialized=String::from_utf8(serde_json::to_vec(&config).unwrap()).unwrap();
     let validation=config.validate();
     let result=match validation{Ok(())=>serde_json::json!({"ok":true}),Err(e)=>serde_json::json!({"ok":false,"error":e.to_string(),"chain":format!("{e:#}")})};
     let host_list=super::inspect::probe(&config).map_err(|e|e.to_string());
     let effective_config=super::effective_config::probe(&config).map_err(|e|e.to_string());
     let digest=DigestObserver{config,policy_digest:OnceLock::new()}.policy_digest().unwrap();
     serde_json::json!({"typed_ok":true,"serialized":serialized,"validation":result,"digest":hex(&digest),"host_list":host_list,"effective_config":effective_config})
    }
   },
   101=>typed::<HostConfig>(raw),
   109=>match serde_json::from_str::<NativeJobEntries>(raw){
    Err(e)=>serde_json::json!({"typed_ok":false,"typed_error":e.to_string()}),
    Ok(value)=>{let serialized=String::from_utf8(serde_json::to_vec(&value).unwrap()).unwrap();
     let valid=value.validate().map_err(|e|e.to_string());
     serde_json::json!({"typed_ok":true,"serialized":serialized,"native_jobs_validation":valid})
    }
   },
   110=>typed::<NativeJobPin>(raw),
   _=>panic!("observer type outside current NativeJobs closure")
  };
  println!("{}",serde_json::to_string(&output).unwrap());
 }
}
"""
 target=out/"src/mcp/runtime/config.rs";target.write_text(text)
 (out/"src/oracle.rs").write_text("pub mod mcp;\npub mod utils;\nfn main(){mcp::runtime::config::run_probe()}\n")
 cargo="""[package]
name="hia-process-config-original"
version="0.0.0"
edition="2021"
[[bin]]
name="hia-process-config-original"
path="src/oracle.rs"
[dependencies]
serde={version="=1.0.229",features=["derive"]}
serde_json={version="=1.0.151",features=["float_roundtrip","raw_value"]}
anyhow="=1.0.104"
regex="=1.13.1"
ring="=0.17.14"
sha2="=0.11.0"
rmcp={version="=3.9.0",features=["server","macros"],default-features=false}
"""
 (out/"Cargo.toml").write_text(cargo);lock=(r/"Cargo.lock").read_bytes();(out/"Cargo.lock").write_bytes(lock)
 exe="/home/qq/.cargo/bin/cargo"
 temp=out/"tmp";temp.mkdir(mode=0o700);environment=dict(os.environ,TMPDIR=str(temp))
 assert subprocess.check_output(["git","show","f3986ecaa99efcd38c99728113cc3406167ffbb3:Cargo.lock"],cwd=r)==lock
 metadata=[exe,"metadata","--format-version","1","--filter-platform","x86_64-unknown-linux-gnu","--manifest-path",str(out/"Cargo.toml")]
 if a.offline:metadata.append("--offline")
 subprocess.run(metadata,check=True,stdout=subprocess.DEVNULL,env=environment)
 full={(v["name"],v["version"]):v for v in tomllib.loads(lock.decode())["package"] if "checksum" in v}
 packages=[]
 for v in tomllib.loads((out/"Cargo.lock").read_text())["package"]:
  if "checksum" not in v:continue
  old=full[(v["name"],v["version"])];assert all(v[k]==old[k] for k in ["source","checksum"])
  packages.append({k:v[k] for k in ["name","version","source","checksum"]})
 cmd=[exe,"build","--locked","--release","--manifest-path",str(out/"Cargo.toml")]
 if a.offline:cmd.append("--offline")
 if a.target_dir:cmd+=["--target-dir",str(a.target_dir)]
 subprocess.run(cmd,check=True,env=environment)
 report=dict(schema="hepta.runtime.process-config-original-observer.v1",status="PASS",
  current_config_source=dict(bytes=len(original),sha256=SHA(original)),
  whole_unchanged_original_blocks=[dict(name=n,bytes=len(v.encode()),sha256=SHA(v.encode())) for n,v in pieces],
  retained_complete_provider_and_projection_templates=retained,provider_templates_authority="retained original config reference; current NativeJobs cases use empty provider profiles",
  registry_packages=packages,cargo_lock_sha256=SHA((out/"Cargo.lock").read_bytes()),observer_sha256=SHA(text.encode()),
  current_projection_sources={name:dict(bytes=value[0],sha256=value[1]) for name,value in projection_sources.items()},
  whole_unchanged_current_projection_blocks=projection_blocks,
  installed_owner_or_load_provenance_qualified=False,runtime_rust_required=False)
 (out/"source-proof.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
 print(json.dumps(dict(status="PASS",output=str(out),blocks=len(pieces),registry_packages=len(packages))),flush=True)
if __name__=="__main__":main()
