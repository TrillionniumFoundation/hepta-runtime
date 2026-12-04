#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build an observer from complete unchanged original parameter declarations."""
import argparse,hashlib,json,pathlib,re,subprocess
HERE=pathlib.Path(__file__).resolve().parent
def declaration(source,name,kind="struct"):
 marker="pub "+kind+" "+name+" "
 start=source.index(marker)
 start=source.rfind("#[derive(",0,start)
 opening=source.index("{",source.index(marker,start))
 depth=1;at=opening+1
 while depth:
  if source[at]=="{":depth+=1
  elif source[at]=="}":depth-=1
  at+=1
 return source[start:at]+"\n"
def main():
 p=argparse.ArgumentParser(description=__doc__)
 p.add_argument("--runtime",type=pathlib.Path,required=True)
 p.add_argument("--output",type=pathlib.Path,required=True)
 p.add_argument("--cargo",type=pathlib.Path,default=pathlib.Path("/home/qq/.cargo/bin/cargo"))
 p.add_argument("--target-dir",type=pathlib.Path)
 p.add_argument("--offline",action="store_true")
 a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False);(a.output/"src").mkdir()
 spec=json.loads((HERE/"schemas.json").read_bytes());sources={}
 for name,pin in spec["original_sources"].items():
  raw=(a.runtime/name).read_bytes();assert hashlib.sha256(raw).hexdigest()==pin,name;sources[name]=raw.decode()
 declarations=[declaration(sources["src/mcp/runtime/checkpoint.rs"],"CheckpointAction","enum")]
 for method in spec["methods"]:declarations.append(declaration(sources[method["source"]],method["name"]))
 operator=sources["src/mcp/runtime/operator.rs"];start=operator.index("fn default_true() -> bool {");end=operator.index("\n}\n",start)+3
 declarations.append(operator[start:end])
 body='// Complete original struct spans; the observer below is qualification only.\nuse rmcp::schemars;\nuse serde::{Deserialize,Serialize};\nuse std::collections::BTreeMap;\n'+"\n".join(declarations)
 body+="""
fn observe<T:serde::de::DeserializeOwned+serde::Serialize>(value:serde_json::Value)->Result<serde_json::Value,String>{
 serde_json::from_value::<T>(value).map(|v|serde_json::to_value(v).unwrap()).map_err(|e|e.to_string())
}
fn main(){
 use std::io::{self,BufRead};
 for line in io::stdin().lock().lines(){
  let input:serde_json::Value=serde_json::from_str(&line.unwrap()).unwrap();
  let output=match serde_json::from_str::<serde_json::Value>(input["text"].as_str().unwrap()){
   Err(error)=>serde_json::json!({"value_error":error.to_string()}),
   Ok(value)=>{
    let canonical=serde_json::to_string(&value).unwrap();
    let result=match input["method"].as_u64().unwrap(){
"""
 for method in spec["methods"]:body+="     "+str(method["id"])+"=>observe::<"+method["name"]+">(value),\n"
 body+="""
     _=>panic!("observer method outside original declarations")
    };
    match result{
     Ok(typed)=>serde_json::json!({"canonical_value":canonical,"typed_ok":true,"typed_value":typed}),
     Err(error)=>serde_json::json!({"canonical_value":canonical,"typed_error":error})
    }
   }
  };
  println!("{}",serde_json::to_string(&output).unwrap());
 }
}
"""
 (a.output/"src/main.rs").write_text(body)
 for name in ("Cargo.toml","Cargo.lock"):(a.output/name).write_bytes((HERE/("oracle_"+name)).read_bytes())
 command=[str(a.cargo),"build","--locked","--release","--manifest-path",str(a.output/"Cargo.toml")]
 if a.target_dir:command+=["--target-dir",str(a.target_dir)]
 if a.offline:command+=["--offline"]
 subprocess.run(command,check=True)
 report={"schema":"hepta.runtime.process-original-params.observer.v1","status":"PASS","original_sources":spec["original_sources"],"complete_declarations":[{"sha256":hashlib.sha256(x.encode()).hexdigest(),"bytes":len(x.encode())} for x in declarations],"observer_sha256":hashlib.sha256(body.encode()).hexdigest(),"runtime_rust_required":False}
 (a.output/"report.json").write_text(json.dumps(report,indent=2)+"\n");print(json.dumps(report),flush=True)
if __name__=="__main__":main()
