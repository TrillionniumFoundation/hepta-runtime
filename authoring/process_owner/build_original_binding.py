#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the unchanged original RequestBinding and request_digest observer."""
from pathlib import Path
import argparse,hashlib,importlib.util,json,os,subprocess
HERE=Path(__file__).resolve().parent
SHA=lambda raw:hashlib.sha256(raw).hexdigest()
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ("runtime","output"):p.add_argument("--"+n,type=Path,required=True)
 p.add_argument("--target-dir",type=Path);p.add_argument("--offline",action="store_true")
 a=p.parse_args();r=a.runtime.resolve(strict=True);out=a.output.absolute()
 out.mkdir(parents=True,exist_ok=False);(out/"src").mkdir()
 spec=importlib.util.spec_from_file_location("process_original_types",HERE/"build_original_params.py")
 m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 original=(r/"src/mcp/runtime/jobs.rs").read_bytes()
 assert SHA(original)=="f3887a9d5cc8d997bff230be1296242c7bf0f110680a5e6479066b20f5ab8c0c"
 source=original.decode();params=m.declaration(source,"ProcessStartParams")
 start=source.index("#[derive(Serialize)]\nstruct RequestBinding")
 end=source.index("\npub(in crate::mcp) async fn owned_request_digest",start)
 binding=source[start:end]
 assert binding.count("fn request_digest(")==1 and binding.count("struct RequestBinding")==1 and binding.count("impl Write for RequestHashWriter")==1
 body="// Whole original declarations and implementation, with an external observer only.\nuse rmcp::schemars;\nuse serde::{Deserialize,Serialize};\nuse std::collections::BTreeMap;\nuse std::io::Write;\nuse anyhow::Result;\nuse sha2::{Sha256,Digest};\n"+params+"\n"+binding+"""
fn main(){
 use std::io::{self,BufRead};
 for line in io::stdin().lock().lines(){
  let input:serde_json::Value=serde_json::from_str(&line.unwrap()).unwrap();
  let observed=match serde_json::from_str::<serde_json::Value>(input["text"].as_str().unwrap()){
   Err(error)=>serde_json::json!({"value_error":error.to_string()}),
   Ok(value)=>{
    let canonical=serde_json::to_string(&value).unwrap();
    match serde_json::from_value::<ProcessStartParams>(value){
     Err(error)=>serde_json::json!({"canonical_value":canonical,"typed_error":error.to_string()}),
     Ok(params)=>serde_json::json!({"canonical_value":canonical,
       "binding":serde_json::to_string(&request_binding(&params)).unwrap(),
       "digest":request_digest(&params).unwrap(),"params":serde_json::to_value(&params).unwrap()})
    }
   }
  };
  println!("{}",serde_json::to_string(&observed).unwrap());
 }
}
"""
 (out/"src/main.rs").write_text(body)
 for name in ("Cargo.toml","Cargo.lock"):
  text=(HERE/("oracle_"+name)).read_text()
  assert text.count('name="hia-process-original-params"')+text.count('name = "hia-process-original-params"')==1
  (out/name).write_text(text.replace('"hia-process-original-params"','"hia-process-original-binding"'))
 temp=out/"tmp";temp.mkdir()
 env=dict(os.environ,TMPDIR=str(temp),CARGO_HOME="/home/qq/.cargo")
 command=["/home/qq/.cargo/bin/cargo","build","--locked","--release","--manifest-path",str(out/"Cargo.toml")]
 if a.target_dir:command+=["--target-dir",str(a.target_dir)]
 if a.offline:command+=["--offline"]
 subprocess.run(command,env=env,check=True)
 target=a.target_dir or out/"target";binary=target/"release/hia-process-original-binding"
 report={"schema":"hepta.runtime.process-original-binding.observer.v1","status":"PASS",
 "whole_jobs":{"bytes":len(original),"sha256":SHA(original)},
 "whole_original_declarations":[{"kind":"ProcessStartParams","bytes":len(params.encode()),"sha256":SHA(params.encode())},{"kind":"RequestBinding + request_binding + RequestHashWriter + Write + request_digest","bytes":len(binding.encode()),"sha256":SHA(binding.encode())}],
 "observer_source_sha256":SHA(body.encode()),"observer":str(binary),"observer_sha256":SHA(binary.read_bytes()),
 "production_rust":False}
 (out/"report.json").write_text(json.dumps(report,indent=2)+"\n");print(json.dumps(report),flush=True)
if __name__=="__main__":main()
