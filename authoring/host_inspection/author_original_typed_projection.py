#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile all unchanged original Host parameter structs and normalized values."""
from pathlib import Path
from hashlib import sha256
import argparse,importlib.util,json,subprocess,time
def pin(raw):return {'bytes':len(raw),'sha256':sha256(raw).hexdigest()}
def main():
 p=argparse.ArgumentParser(description=__doc__)
 for n in ['runtime','oracle-crate','output']:p.add_argument('--'+n,type=Path,required=True)
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
 spec=importlib.util.spec_from_file_location('host_complete_decl_extractor',a.runtime/'authoring/host_inspection/author_original_config_projection.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 source={}
 for name,digest in [('inspect.rs','be9416a05d0a48ae63665ff3d2cca6f84bb4fb7231e8159754dba0d66b396aa2'),('operator.rs','f9adf20f5cb6bdcfd15f993c1a548c5f35936fc060e0844a22742025b0afcaa3')]:
  raw=(a.runtime/'src/mcp/runtime'/name).read_bytes();assert pin(raw)['sha256']==digest;source[name]=raw;(a.output/name).write_bytes(raw)
 parts=[];declarations=[]
 for filename,names in [('inspect.rs',['HostParams','ServiceStatusParams','PrivilegedActionParams']),('operator.rs',['HostProcessesParams','HostSignalParams'])]:
  for name in names:
   raw=m.declaration(source[filename].decode(),name);assert raw.rstrip() in source[filename].decode();parts.append(raw);declarations.append({'name':name,'source':filename,**pin(raw.encode())})
 observer='// Qualification only: five complete unchanged original structs.\nuse rmcp::schemars;\nuse serde::{Deserialize,Serialize};\n'+'\n'.join(parts)+json.loads("\"\\nfn project<T:serde::de::DeserializeOwned+serde::Serialize>(value:serde_json::Value)->Result<serde_json::Value,String>{\\n serde_json::from_value::<T>(value).map(|value|serde_json::to_value(value).unwrap()).map_err(|e|e.to_string())\\n}\\nfn main(){\\n use std::io::{self,BufRead};\\n for line in io::stdin().lock().lines(){\\n  let input:serde_json::Value=serde_json::from_str(&line.unwrap()).unwrap();\\n  let output=match serde_json::from_str::<serde_json::Value>(input[\\\"text\\\"].as_str().unwrap()){\\n   Err(e)=>serde_json::json!({\\\"value_error\\\":e.to_string()}),\\n   Ok(value)=>{\\n    let canonical=serde_json::to_string(&value).unwrap();\\n    let projected=match input[\\\"method\\\"].as_u64().unwrap(){\\n     1=>project::<HostParams>(value),\\n     2=>project::<ServiceStatusParams>(value),\\n     3=>project::<PrivilegedActionParams>(value),\\n     4=>project::<HostProcessesParams>(value),\\n     5=>project::<HostSignalParams>(value),\\n     _=>panic!(\\\"outside original five Host parameter structs\\\")\\n    };\\n    match projected{\\n     Ok(value)=>serde_json::json!({\\\"canonical_value\\\":canonical,\\\"normalized_params\\\":value}),\\n     Err(e)=>serde_json::json!({\\\"canonical_value\\\":canonical,\\\"typed_error\\\":e})\\n    }\\n   }\\n  };\\n  println!(\\\"{}\\\",serde_json::to_string(&output).unwrap());\\n }\\n}\\n\"")
 (a.output/'observer.rs').write_text(observer);p=a.oracle_crate/'src/bin/hia-host-original-typed-projection.rs';assert not p.exists();p.write_text(observer)
 before={name:pin((a.oracle_crate/name).read_bytes())for name in ['Cargo.toml','Cargo.lock']}
 argv=['/home/qq/.cargo/bin/cargo','build','--offline','--locked','--release','--manifest-path',str(a.oracle_crate/'Cargo.toml'),'--bin','hia-host-original-typed-projection']
 start=time.monotonic();result=subprocess.run(argv,capture_output=True,timeout=300);(a.output/'build.stdout').write_bytes(result.stdout);(a.output/'build.stderr').write_bytes(result.stderr);assert result.returncode==0,result.stderr.decode()
 binary=a.oracle_crate/'target/release/hia-host-original-typed-projection';assert before=={name:pin((a.oracle_crate/name).read_bytes())for name in before}
 report={'schema':'hepta.runtime.host-original-typed-projection.v1','status':'PASS','original_declarations':declarations,'observer':pin(observer.encode()),'binary':{'path':str(binary),**pin(binary.read_bytes())},'cargo_inputs':before,'argv':argv,'elapsed_seconds':time.monotonic()-start};(a.output/'result.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report),flush=True)
if __name__=='__main__':main()
