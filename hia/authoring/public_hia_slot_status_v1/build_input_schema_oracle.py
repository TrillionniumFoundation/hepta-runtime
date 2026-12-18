#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extract unchanged legacy Rust schema functions into an isolated test oracle."""
from __future__ import annotations
import argparse, hashlib, json, os, pathlib, re, subprocess
FUNCTIONS=("parse_catalog_with_tools","validate_vocabulary","matches_type",
           "check_with_catalog","validate_input_with_catalog","valid_uri")
SOURCE_SHA="3a0d664d50d432065e994fb9cd549b9a9de81771c777527162c69480f375591a"
CATALOG_SHA="96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
def pin(b):return {"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def need(ok,message):
    if not ok:raise ValueError(message)
def extract(source,name):
    match=re.search(r"(?m)^(?:pub\(super\) )?fn "+name+r"\(",source)
    need(match is not None,"original function absent: "+name)
    stop=source.index("\n}",match.start())+2
    text=source[match.start():stop]
    need(len(re.findall(r"(?m)^(?:pub\(super\) )?fn ",text))==1,"function boundary differs")
    return text
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("source","catalog","lock","output","cargo"):p.add_argument("--"+n,type=pathlib.Path,required=True)
    a=p.parse_args();raw=a.source.read_bytes();catalog=a.catalog.read_bytes();lock=a.lock.read_bytes()
    need(pin(raw)["sha256"]==SOURCE_SHA and pin(catalog)["sha256"]==CATALOG_SHA,"contract/catalog differs")
    source=raw.decode();parts={name:extract(source,name) for name in FUNCTIONS}
    structs=source[source.index("struct ToolSchemas {"):source.index("\nfn parse_catalog(")]
    maxline=next(line for line in source.splitlines() if line.startswith("pub(super) const MAX_WORKER_BYTES:"))
    names=[x["name"] for x in json.loads(catalog)["tools"]]
    need(len(names)==12 and names[-1]=="hia_slot_status","complete tools differ")
    imports="""use anyhow::{bail, Context, Result};
use regex::Regex;
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::sync::Arc;
type JsonObject=Map<String,Value>;
"""
    adapter="""
pub fn diagnose(bytes: &[u8], tool: &str, arguments: &str) -> Result<serde_json::Value> {
    let catalog=parse_catalog_with_tools(bytes,TOOLS);
    let value: Value=serde_json::from_str(arguments)?;
    Ok(match validate_input_with_catalog(&catalog,tool,&value) {
        Ok(())=>serde_json::json!({"accepted":true,"diagnostic":null,"error_json":null}),
        Err(error)=>{
            let diagnostic=format!("{error}");
            let object=serde_json::json!({"code":-32602,
                "message":format!("HIA input does not match its advertised contract: {diagnostic}")});
            serde_json::json!({"accepted":false,"diagnostic":diagnostic,"error_json":serde_json::to_string(&object)?})
        }
    })
}
"""
    driver="""
use std::io::{self,BufRead};
fn main()->anyhow::Result<()> {
    let path=std::env::args().nth(1).ok_or_else(||anyhow::anyhow!("explicit catalog required"))?;
    let catalog=std::fs::read(path)?;
    for line in io::stdin().lock().lines(){
        let value:serde_json::Value=serde_json::from_str(&line?)?;
        let tool=value["tool"].as_str().ok_or_else(||anyhow::anyhow!("tool absent"))?;
        let raw=value["raw"].as_str().ok_or_else(||anyhow::anyhow!("raw JSON absent"))?;
        match retained::diagnose(&catalog,tool,raw) {
            Ok(answer)=>println!("{}",serde_json::to_string(&answer)?),
            Err(error)=>println!("{}",serde_json::json!({"parse_error":format!("{error}")}))
        }
    }
    Ok(())
}
"""
    generated="mod retained {\n"+imports+maxline+"\nconst TOOLS:&[&str]=&"+json.dumps(names)+";\n"+structs+"\n"
    generated+="\n\n".join(parts.values())+"\n"+adapter+"\n}\n"+driver
    out=a.output.resolve();out.mkdir(mode=0o700,parents=True,exist_ok=False);(out/"src").mkdir()
    (out/"src/main.rs").write_text(generated)
    (out/"Cargo.toml").write_text('[package]\nname="hia-input-original-oracle-a205"\nversion="0.1.0"\nedition="2021"\n[dependencies]\nanyhow="1"\nregex="1"\nserde_json="1"\n')
    (out/"Cargo.lock").write_bytes(lock)
    (out/"catalog.json").write_bytes(catalog)
    for name,body in parts.items():need(extract(generated,name)==body,"original Rust function changed")
    result=subprocess.run([str(a.cargo),"+1.95.0","build","--offline","--release","--jobs","2"],
                          cwd=out,capture_output=True,timeout=180)
    (out/"build.stdout").write_bytes(result.stdout);(out/"build.stderr").write_bytes(result.stderr)
    report={"schema":"hepta.runtime.slot-input-original-rust-oracle.v1","source":pin(raw),"catalog":pin(catalog),
        "unchanged_functions":{n:pin(s.encode()) for n,s in parts.items()},"retained_structs":pin(structs.encode()),
        "generated":pin(generated.encode()),"original_dependency_lock":pin(lock),"tests_only":True,"deployed":False,"original_semantics_modified":False,
        "build_returncode":result.returncode,"build_stdout":pin(result.stdout),"build_stderr":pin(result.stderr)}
    if result.returncode==0:
        binary=(out/"target/release/hia-input-original-oracle-a205").read_bytes()
        with (out/"oracle.bin").open("xb") as handle:handle.write(binary)
        os.chmod(out/"oracle.bin",0o500)
        need((out/"oracle.bin").stat().st_nlink==1,"private oracle image is multiply linked")
        report["executable"]=pin((out/"oracle.bin").read_bytes())
        report["executable_file"]="oracle.bin"
        report["cargo_lock"]=pin((out/"Cargo.lock").read_bytes())
    (out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    print(json.dumps(report,sort_keys=True),flush=True)
    need(a.source.read_bytes()==raw and a.catalog.read_bytes()==catalog and a.lock.read_bytes()==lock,"oracle sources changed")
    result.check_returncode()
if __name__=="__main__":main()

