#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extract exact original base status/V9 async observation/fallback merge."""
import argparse,subprocess,hashlib
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207'
LATER='b068edc066e9af7c584edd42a814b71c016dbe07'
SOURCES={
 'src/mcp/runtime/request_results.rs':'1a61e64ffda7c1a374977ceb6e5cf08ad3062dc71bb826bd4ff89d590e2f432c',
 'src/mcp/runtime/request_async.rs':'b9f2805a39500b220dc72aadcd01995985a7fc07255c781c9aeb4b5b2c3a47b0',
 'src/mcp/server.rs':'057508108385d7a16679be1427ad6162f9e3e7073a81a266d3495afaeb76868c'}

def main():
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('--runtime',type=Path,required=True);a.add_argument('--output',type=Path,required=True);args=a.parse_args();root=args.runtime.resolve(strict=True)
    texts=[]
    for path,expected in SOURCES.items():
        read=lambda commit:subprocess.check_output(['git','-C',str(root),'show',commit+':'+path])
        raw=read(RUNTIME);assert raw==read(LATER)==(root/path).read_bytes() and hashlib.sha256(raw).hexdigest()==expected
        texts.append(raw.decode())
    s,v9,server=texts
    def cut(text,a,b,start=0):
        x=text.index(a,start); y=text.index(b,x); return text[x:y]
    result=r'''use anyhow::{bail,Result};
use std::io::{self,BufRead};
use serde_json::{Value,json};
use rmcp::model::CallToolResult;
struct Params{request_id:String}
struct Observation{state:&'static str,elapsed_ms:Option<u64>}
enum ResultState{Unknown,Stored,Overflow,RefusedDto,NotCompleted}
struct Record{state:ResultState,payload_bytes:Option<usize>}
'''+cut(s,'const MAX_PAGE_BYTES:', 'const STORE_NAME:')+cut(s,'pub fn eligible(tool:', 'fn valid_id(')+cut(s,'fn page(value:', '#[cfg(unix)]\nfn lookup_at')+cut(s,'fn result_state(record:', '\nasync fn run_result_read')+r'''
fn base_status(params:Params,tool:String,observation:Observation,record:Option<Record>) -> Result<String> {
'''+cut(s,'\tpage(\n\t\tjson!({"request_id":params.request_id,"tool_name":tool', '\npub async fn request_result')+r'''
fn async_facts(live:&str,durable:Option<String>,audit_metadata_available:bool)->Result<Option<Value>> {
'''+cut(v9,'\tlet state = if live != "unknown" {','\n/// Preserve V8\'s read pin whenever audit metadata exists.',v9.index('pub(crate) async fn observation('))+r'''
fn fallback(request_id:String)->String {
'''+cut(server,'\t\t\t\tserde_json::json!({\n\t\t\t\t\t"request_id": request_id, "dispatch_state": "unknown", "result_state": "unavailable",','\n\t\t\t}\n\t\t};',server.index('async fn request_status('))+r'''
}
fn merge_original(text:String,async_observation:Option<Value>)->std::result::Result<String,String> {
'''+cut(server,'\t\tlet mut value: serde_json::Value =','\n\t\tscope\n\t\t\t.annotate(value.to_string(), false)',server.index('async fn request_status('))+r'''
    Ok(value.to_string())
}
fn main(){
 for row in io::stdin().lock().lines(){
    let v:Value=serde_json::from_str(&row.unwrap()).unwrap();
    let id=v["id"].as_str().unwrap().to_owned();
    let extra=if v["async"].is_null(){None}else{let a=&v["async"];async_facts(a["live"].as_str().unwrap(),a["durable"].as_str().map(str::to_owned),a["audit"].as_bool().unwrap()).unwrap()};
    let text=if v["mode"]=="fallback" {
      // The original server must check actual async/audit absence twice and
      // receive its original reader error before taking this branch. Only the
      // already qualified facts are supplied by this isolated fixture.
      assert_eq!(extra.as_ref().and_then(|o|o.get("audit_metadata_available")),Some(&Value::Bool(false)));
      assert_eq!(v["second_audit_absent"],true);fallback(id)
    }else{
      let rec=if v["record"].is_null(){None}else{let r=&v["record"];Some(Record{state:match r["state"].as_str().unwrap(){"unknown"=>ResultState::Unknown,"stored"=>ResultState::Stored,"overflow"=>ResultState::Overflow,"not_retained_dto"=>ResultState::RefusedDto,"not_completed"=>ResultState::NotCompleted,_=>panic!("fixture state")},payload_bytes:r["payload_bytes"].as_u64().map(|x|x.try_into().unwrap())})};
      let state=match v["dispatch"].as_str().unwrap(){"accepted"=>"accepted","unknown"=>"unknown","completed"=>"completed","failed"=>"failed",_=>panic!("fixture dispatch")};
      base_status(Params{request_id:id},v["tool"].as_str().unwrap().to_owned(),Observation{state,elapsed_ms:v["elapsed"].as_u64()},rec).unwrap()
    };
    let text=merge_original(text,extra).unwrap();let wire=CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);
    println!("{}",json!({"text":text,"wire_length":serde_json::to_vec(&wire).unwrap().len()}));
 }
}
'''
    args.output.write_text(result);print(hashlib.sha256(result.encode()).hexdigest())
if __name__=='__main__':main()
