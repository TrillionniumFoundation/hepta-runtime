#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Extract exact original search list and result-page budget statements."""
import argparse,hashlib,subprocess
from pathlib import Path
RUNTIME='67a406d008a331fa2981ed4a8bf5a75ee478a207'
LATER='b068edc066e9af7c584edd42a814b71c016dbe07'
SOURCE='src/mcp/runtime/search_jobs.rs';SOURCE_SHA='d24a8e03a636cc0ed570fed36ea4d4505c285ddc3e963053c2496f683c127537'

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--runtime',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();root=a.runtime.resolve(strict=True)
    read=lambda commit:subprocess.check_output(['git','-C',str(root),'show',commit+':'+SOURCE]);raw=read(RUNTIME)
    assert raw==read(LATER)==(root/SOURCE).read_bytes() and hashlib.sha256(raw).hexdigest()==SOURCE_SHA;s=raw.decode()
    def cut(a,b,start=0):x=s.index(a,start);y=s.index(b,x);return s[x:y]
    source=r'''use anyhow::{bail,Result};
use std::io::{self,BufRead};
use serde_json::{Value,json};
struct Request{root:String,kind:String}
struct SearchRecord{id:String,owner:String,host:String,request:Request,state:String,reason:Option<String>,created_unix_ms:u128,allowed:bool}
struct ListParams{after_id:Option<String>,limit:Option<u16>}
struct ResultsParams{cursor:Option<u32>,limit:Option<u16>}
// This is only a synthetic fixture for the original approved host/root policy
// dependency. It never evaluates a host, SSH target, durable receipt or owner.
fn pinned_host(r:&SearchRecord)->Result<()>{if r.allowed{Ok(())}else{bail!("synthetic original policy refusal")}}
'''+cut('const MAX_PAGE_BYTES:', 'const MAX_RECORD_BYTES:')+cut('fn valid_id(id:', 'fn validate_start(')+cut('fn page_limit(limit:', 'async fn directory()')+cut('fn wire_size(text:', 'fn matching_effect_ack')+r'''
fn list(owner:&str,params:ListParams,all:&[SearchRecord])->Result<Value>{
'''+cut('\tvalidate_owner(owner)?;','\tlet directory = directory().await?;',s.index('pub async fn search_list('))+cut('\tlet owned: Vec<_> = all','\tlet mut page = Vec::new();',s.index('pub async fn search_list('))+r'''
    let owned_ids:Vec<_>=owned.iter().map(|r|r.id.clone()).collect();
    let mut trace=Vec::new();
'''+cut('\tlet mut page = Vec::new();','\t\tif page.len() > 1 && wire_size(&trial)? > MAX_PAGE_BYTES - 1024 {',s.index('pub async fn search_list('))+r'''
        // Observe exact original trial size and serialized row; no branch change.
        trace.push(json!({"id":record.id,"row":serde_json::to_string(page.last().unwrap())?,"trial_wire":wire_size(&trial)?,"accepted":page.len()==1 || wire_size(&trial)?<=MAX_PAGE_BYTES-1024}));
'''+cut('\t\tif page.len() > 1 && wire_size(&trial)? > MAX_PAGE_BYTES - 1024 {','\tresponse(json!({"searches":page,"next_after_id":next,"session_resume_after_restart":false}))',s.index('pub async fn search_list('))+r'''
    let value=json!({"searches":page,"next_after_id":next,"session_resume_after_restart":false});
    let selected=serde_json::to_string(&value["searches"])?;
    let final_wire=wire_size(&serde_json::to_string(&value)?)?;
    let result=response(value);
    Ok(json!({"owned_ids":owned_ids,"trace":trace,"selected":selected,"final_wire":final_wire,
        "result":match result {Ok(text)=>json!({"text":text}),Err(e)=>json!({"error":e.to_string()})}}))
}
fn results_trial(params:ResultsParams,record:&SearchRecord,native:Value)->Result<Value>{
'''+cut('\tlet limit = page_limit(params.limit)?;','\tlet per_record = record_lock(&params.search_id)?;',s.index('pub async fn search_results('))+r'''
    let mut requested_limit=limit;
'''+cut('\t\tlet text = serde_json::to_string(&json!({"search":brief(&record),"snapshot":native}))?;', '\n\t\tif wire_size(&text)? <= MAX_PAGE_BYTES - 1024 || requested_limit == 1 {',s.index('pub async fn search_results('))+r'''
    let wire=wire_size(&text)?;
    let before=requested_limit;
    let accepted=wire_size(&text)? <= MAX_PAGE_BYTES - 1024 || requested_limit == 1;
    if !accepted { requested_limit = (requested_limit / 2).max(1); }
    Ok(json!({"text":text,"wire":wire,"accepted":accepted,"requested":before,"next_limit":requested_limit,"cursor":cursor}))
}
fn record(v:&Value)->SearchRecord{ SearchRecord{id:v["id"].as_str().unwrap().into(),owner:v["owner"].as_str().unwrap().into(),host:v["host"].as_str().unwrap().into(),request:Request{root:v["root"].as_str().unwrap().into(),kind:v["kind"].as_str().unwrap().into()},state:v["state"].as_str().unwrap().into(),reason:v["reason"].as_str().map(str::to_owned),created_unix_ms:v["created"].as_str().unwrap().parse().unwrap(),allowed:v["allowed"].as_bool().unwrap()} }
fn main(){
 assert_eq!(wire_size("").unwrap(),79);
 for row in io::stdin().lock().lines(){let v:Value=serde_json::from_str(&row.unwrap()).unwrap();
  let limit=v["limit"].as_u64().map(|n|n.try_into().unwrap());
  let result=if v["mode"]=="list"{let mut all:Vec<_>=v["rows"].as_array().unwrap().iter().map(record).collect();all.sort_by(|a,b|a.id.cmp(&b.id));list(v["owner"].as_str().unwrap(),ListParams{after_id:v["after"].as_str().map(str::to_owned),limit},&all)}
  else {results_trial(ResultsParams{cursor:v["cursor"].as_u64().map(|n|n.try_into().unwrap()),limit},&record(&v["record"]),v["snapshot"].clone())};
  println!("{}",match result{Ok(value)=>value,Err(e)=>json!({"error":e.to_string()})});
 }
}
'''
    # Exact comparison/doubling constants come from the original loop, not a
    # generic estimate. Snapshot trial does not execute the original RPC.
    assert 'if wire_size(&text)? <= MAX_PAGE_BYTES - 1024 || requested_limit == 1 {' in s
    assert 'requested_limit = (requested_limit / 2).max(1);' in s
    a.output.write_text(source);print(SOURCE_SHA,hashlib.sha256(source.encode()).hexdigest())
if __name__=='__main__':main()
