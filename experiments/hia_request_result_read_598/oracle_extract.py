#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extract unchanged original Rust post-owner functions into a private oracle."""
import argparse,hashlib,subprocess
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207'
PRIOR='2d84281bc9b7a2502088af9a1cb6c424b96a69c3'
SOURCE='src/mcp/runtime/request_results.rs'
SOURCE_SHA='1a61e64ffda7c1a374977ceb6e5cf08ad3062dc71bb826bd4ff89d590e2f432c'

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--runtime',type=Path,required=True);a.add_argument('--output',type=Path,required=True);args=a.parse_args()
    root=args.runtime.resolve(strict=True)
    grab=lambda commit:subprocess.check_output(['git','-C',str(root),'show',commit+':'+SOURCE])
    raw=grab(RUNTIME); assert raw==grab(PRIOR)==(root/SOURCE).read_bytes() and hashlib.sha256(raw).hexdigest()==SOURCE_SHA
    s=raw.decode()
    def cut(a,b):
        x=s.index(a); y=s.index(b,x); return s[x:y]
    extracted= r'''use anyhow::{anyhow,bail,Result};
use std::io::{self,BufRead};
use serde_json::{Value,json};
use rmcp::model::CallToolResult;
use sha2::{Sha256,Digest};
struct Params{request_id:String,offset:Option<u32>,limit:Option<u16>}
#[derive(PartialEq,Eq)] enum ResultState{Unknown,Stored,Overflow,RefusedDto,NotCompleted}
struct Record{state:ResultState,payload_base64:Option<String>,payload_bytes:Option<usize>,payload_sha256:Option<String>}
'''+cut('const MAX_RESULT_BYTES:', 'const MAX_RECORD_BYTES:')+cut('const MAX_PAGE_BYTES:', 'const STORE_NAME:')+cut('fn digest(data:', 'fn policy_binding_for')+cut('fn base64(data:', 'fn keys(value:')+cut('fn page(value:', '#[cfg(unix)]\nfn lookup_at')+r'''
fn read_result(params:Params,record:Option<Record>) -> Result<String> {
'''+cut('\tlet limit = params.limit.unwrap_or(16384) as usize;', '\tlet observation = request_audit::observation(owner, &params.request_id).await?;')+r'''
    // The original owner/audit/config/policy-bound lookup is the fixture
    // dependency boundary. This oracle never constructs or authenticates it.
    let record=record.ok_or_else(|| anyhow!("original result was not retained; never replay automatically"))?;
'''+cut('\tif record.state != ResultState::Stored {\n\t\tbail!("original result unavailable in retained state; never replay automatically");','\n#[cfg(all(test, unix))]\n#[path = "request_results_tests.rs"]')+r'''
fn main(){
 for row in io::stdin().lock().lines(){
  let v:Value=serde_json::from_str(&row.unwrap()).unwrap();
  if v["mode"]=="decode" {
   match unbase64(v["wire"].as_str().unwrap()){
    Ok(bytes)=>println!("{}",json!({"decoded":base64(&bytes)})),Err(e)=>println!("{}",json!({"error":e.to_string()}))}
   continue;
  }
  let params=Params{request_id:v["request_id"].as_str().unwrap().to_owned(),offset:v["offset"].as_u64().map(|n|n.try_into().unwrap()),limit:v["limit"].as_u64().map(|n|n.try_into().unwrap())};
  let record=if v["record"].is_null(){None}else{let r=&v["record"]; Some(Record{
   state:match r["state"].as_str().unwrap(){"stored"=>ResultState::Stored,"unknown"=>ResultState::Unknown,"overflow"=>ResultState::Overflow,"not_retained_dto"=>ResultState::RefusedDto,"not_completed"=>ResultState::NotCompleted,_=>panic!("test state")},
   payload_base64:r["wire"].as_str().map(str::to_owned),payload_bytes:r["length"].as_u64().map(|n|n.try_into().unwrap()),payload_sha256:r["sha256"].as_str().map(str::to_owned)})};
  match read_result(params,record){
   Ok(text)=>{let wire=CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);println!("{}",json!({"text":text,"wire_length":serde_json::to_vec(&wire).unwrap().len()}));}
   Err(e)=>println!("{}",json!({"error":e.to_string()}))
  }
 }
}
'''
    # The fixture substitutes only the actual authenticated Option<Record>.
    # Exact error conversion source for missing record must match the original.
    assert '.ok_or_else(|| anyhow!("original result was not retained; never replay automatically"))?' in s
    args.output.write_text(extracted)
    print('original',SOURCE_SHA,'extracted',hashlib.sha256(extracted.encode()).hexdigest())
if __name__=='__main__':main()
