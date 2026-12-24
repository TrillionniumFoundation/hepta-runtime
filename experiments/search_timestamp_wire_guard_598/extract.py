#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exact isolated original/candidate search timestamp projection oracle."""
import hashlib
from pathlib import Path
D=Path(__file__).resolve().parent
original=(D/'original.rs').read_text();candidate=(D/'candidate.rs').read_text()
assert hashlib.sha256(original.encode()).hexdigest()=='d24a8e03a636cc0ed570fed36ea4d4505c285ddc3e963053c2496f683c127537'
base=r'''use anyhow::{anyhow,bail,Result};
use serde_json::{Value,json};
#[derive(Clone)]struct Request{root:String,kind:String,max_results:Option<u16>,max_entries:Option<u32>,max_bytes:Option<u64>,timeout_seconds:Option<u16>}
type SearchStartParams=Request;
#[derive(Clone)]struct SearchRecord{id:String,owner:String,host:String,request:Request,state:String,reason:Option<String>,created_unix_ms:u128,allowed:bool}
struct ListParams{after_id:Option<String>,limit:Option<u16>}
fn pinned_host(r:&SearchRecord)->Result<()> {if r.allowed{Ok(())}else{bail!("synthetic policy refusal")}}
'''

def module(name,s,patched):
 def cut(a,b,start=0):x=s.index(a,start);y=s.index(b,x);return s[x:y]
 sig=r'pub fn brief_test(record:&SearchRecord)->Result<Value>{'+('brief(record)' if patched else 'Ok(brief(record))')+'}\n'
 funcs=cut('const MAX_PAGE_BYTES:','const MAX_RECORD_BYTES:')+cut('const TERMINAL:','static SEARCH_LOCK:')+cut('fn valid_id(id:', 'fn validate_start(')+cut('fn limits(params:', 'async fn directory()')+cut('fn apply_native_terminal(', 'async fn refresh_active')+cut('fn wire_size(text:', 'async fn dispatch_search_start<')
 li='pub fn list(owner:&str,params:ListParams,all:&[SearchRecord])->Result<String>{\n'+cut('\tvalidate_owner(owner)?;','\tlet directory = directory().await?;',s.index('pub async fn search_list('))+cut('\tlet owned: Vec<_> = all','\npub async fn search_stop(',s.index('pub async fn search_list('))
 def expr(start,end):return cut(start,end,s.index('pub async fn search_results(')).strip()
 # Extract exact original selected projection expressions; original owners/RPC
 # and durable save are not executed in this standalone comparison fixture.
 intr=expr('return response(\n\t\t\tjson!({"search":brief(&record)','\n\t}\n\tlet mut requested_limit')
 trial=expr('let text = serde_json::to_string(&json!({"search":brief(&record)','\n\t\tif wire_size(&text)? <=')
 final=expr('response(json!({"search":brief(&record)','\n}\n\npub async fn search_list')
 stop=expr('return response(\n\t\t\tjson!({"search":brief(&record)','\n\t}\n\tlet remote_record') if False else cut('return response(\n\t\t\tjson!({"search":brief(&record)','\n\t}\n\tlet remote_record',s.index('pub async fn search_stop(')).strip()
 shape='pub fn interrupted(record:SearchRecord)->Result<String>{'+intr+'}\n'+'pub fn trial(record:SearchRecord,native:Value)->Result<String>{'+trial+'\nOk(text)}\n'+'pub fn final_page(record:SearchRecord,native:Value)->Result<String>{'+final+'}\n'+'pub fn stop_terminal(record:SearchRecord)->Result<String>{'+stop+'}\n'
 return f'mod {name}{{use super::*;\n'+funcs+sig+li+shape+r'''
pub fn effect(record:&mut SearchRecord,action:&str,native:Result<Value>,durable:bool)->String {
 let observed=if action=="start"{retain_start_effect(record,native)}else{retain_stop_effect(record,native)};
 retain_search_effect_result(record,observed,if durable{Ok(())}else{Err(anyhow!("fixture persistence failed"))})
}
}
'''
end=r'''
fn record(i:u64,ts:u128)->SearchRecord{SearchRecord{id:format!("{i:064x}"),owner:"a".repeat(64),host:"fixture".into(),request:Request{root:"/synthetic/é/\"/\\".into(),kind:if i%2==0{"files".into()}else{"content".into()},max_results:None,max_entries:None,max_bytes:None,timeout_seconds:None},state:if i%2==0{"running".into()}else{"completed".into()},reason:if i%3==0{Some("synthetic \n\t😀\"\\".repeat((i%50)as usize))}else{None},created_unix_ms:ts,allowed:true}}
fn remote(r:&SearchRecord,case:usize)->(&'static str,Result<Value>){
 let ack=|action:&str,state:&str,stop:bool|json!({"search_id":r.id,"action":action,"backend":"native_search_worker","state":state,"snapshot_ready":false,"stop_requested":stop,"reason":"synthetic terminal"});
 match case {
  0=>("start",Ok(ack("start","running",false))),1=>("start",Err(anyhow!("synthetic uncertain"))),
  2=>("stop",Ok(ack("stop","running",true))),3=>("stop",Ok(ack("stop","completed",false))),
  _=>("stop",Err(anyhow!("synthetic uncertain")))
 }
}
fn capture<T>(f:impl FnOnce()->T+std::panic::UnwindSafe)->Option<T>{std::panic::catch_unwind(f).ok()}
fn main(){
 std::panic::set_hook(Box::new(|_|{}));
 let owner="a".repeat(64); let boundary=u64::MAX as u128;
 let mut valid_briefs=0;let mut valid_effects=0;let mut valid_pages=0;let mut valid_list=0;let mut old_panics=0;let mut new_refusals=0;let mut new_effects=0;let mut untouched=0;
 for i in 0..4100u64{
  let ts=match i%7{0=>0,1=>1,2=>u32::MAX as u128,3=>boundary,4=>boundary-1,_=>(i as u128*0x9e3779b97f4a7c15)&boundary};let r=record(i,ts);
  assert_eq!(serde_json::to_vec(&old::brief_test(&r).unwrap()).unwrap(),serde_json::to_vec(&new::brief_test(&r).unwrap()).unwrap());valid_briefs+=1;
  if i<100{
   for case in 0..5{for durable in [false,true]{let mut a=r.clone();let mut b=r.clone();let (x,y)=remote(&a,case);let (z,w)=remote(&b,case);assert_eq!(old::effect(&mut a,x,y,durable),new::effect(&mut b,z,w,durable));assert_eq!((a.state,a.reason),(b.state,b.reason));valid_effects+=1;}}
   let native=json!({"state":"completed","results":[{"synthetic":"x"}]});
   assert_eq!(old::interrupted(r.clone()).unwrap(),new::interrupted(r.clone()).unwrap());assert_eq!(old::trial(r.clone(),native.clone()).unwrap(),new::trial(r.clone(),native.clone()).unwrap());assert_eq!(old::final_page(r.clone(),native.clone()).unwrap(),new::final_page(r.clone(),native.clone()).unwrap());assert_eq!(old::stop_terminal(r.clone()).unwrap(),new::stop_terminal(r.clone()).unwrap());valid_pages+=4;
  }
 }
 for i in 0..40u64{let rows:Vec<_>=(1..=40).map(|k|{let mut r=record(k,(k*i)as u128);if k%7==0{r.owner="b".repeat(64);}if k%5==0{r.allowed=false;}r}).collect();for after in [None,Some(format!("{:064x}",i))]{for l in [None,Some(1),Some(2),Some(32)]{let a=old::list(&owner,ListParams{after_id:after.clone(),limit:l},&rows).unwrap();let b=new::list(&owner,ListParams{after_id:after.clone(),limit:l},&rows).unwrap();assert_eq!(a,b);valid_list+=1;}}}
 // Preserve the original wire-cap fallback for valid timestamps.
 let mut over=record(9,1);over.reason=Some("x".repeat(100_000));for durable in [false,true]{let mut a=over.clone();let mut b=over.clone();let(x,y)=remote(&a,2);let(z,w)=remote(&b,2);let old=old::effect(&mut a,x,y,durable);let new=new::effect(&mut b,z,w,durable);assert_eq!(old,new);let v:Value=serde_json::from_str(&new).unwrap();assert!(v["result_warning"].as_str().unwrap().contains("wire cap"));valid_effects+=1;}
 for ts in [boundary+1,boundary+2,1u128<<80,1u128<<127,u128::MAX]{
  let r=record(11,ts);assert!(capture(||old::brief_test(&r)).is_none());old_panics+=1;assert_eq!(new::brief_test(&r).unwrap_err().to_string(),"search receipt timestamp exceeds wire range");new_refusals+=1;
  let native=json!({"state":"completed"});
  assert!(capture(||old::interrupted(r.clone())).is_none());assert!(capture(||old::trial(r.clone(),native.clone())).is_none());assert!(capture(||old::final_page(r.clone(),native.clone())).is_none());assert!(capture(||old::stop_terminal(r.clone())).is_none());old_panics+=4;
  for e in [new::interrupted(r.clone()).unwrap_err(),new::trial(r.clone(),native.clone()).unwrap_err(),new::final_page(r.clone(),native.clone()).unwrap_err(),new::stop_terminal(r.clone()).unwrap_err()]{assert_eq!(e.to_string(),"search receipt timestamp exceeds wire range");new_refusals+=1;}
  let rows=[r.clone()];assert!(capture(||old::list(&owner,ListParams{after_id:None,limit:None},&rows)).is_none());old_panics+=1;assert_eq!(new::list(&owner,ListParams{after_id:None,limit:None},&rows).unwrap_err().to_string(),"search receipt timestamp exceeds wire range");new_refusals+=1;
  // No unconsumed malformed timestamp becomes a new failure: foreign, revoked,
  // excluded by cursor, or after the bounded selected prefix.
  for kind in 0..4{let mut bad=r.clone();let good=record(1,1);let (rows,after,limit)=match kind{0=>{bad.owner="b".repeat(64);(vec![bad],None,None)},1=>{bad.allowed=false;(vec![bad],None,None)},2=>(vec![bad],Some(format!("{:064x}",12)),None),_=>(vec![good,bad],None,Some(1))};let a=old::list(&owner,ListParams{after_id:after.clone(),limit},&rows).unwrap();let b=new::list(&owner,ListParams{after_id:after.clone(),limit},&rows).unwrap();assert_eq!(a,b);untouched+=1;}
  for case in 0..5{for durable in [false,true]{let a=r.clone();assert!(capture(||{let mut a=a.clone();let (x,y)=remote(&a,case);old::effect(&mut a,x,y,durable)}).is_none());old_panics+=1;
   let mut b=r.clone();let (x,y)=remote(&b,case);let text=new::effect(&mut b,x,y,durable);let v:Value=serde_json::from_str(&text).unwrap();assert_eq!(v["search"]["search_id"],r.id);assert_eq!(v["search"]["host"],r.host);assert_eq!(v["automatic_retry"],false);assert_eq!(v["metadata_durability_confirmed"],durable);assert!(v["search"].get("created_unix_ms").is_none());assert!(v["result_warning"].as_str().unwrap().contains("timestamp is unavailable"));
   let mut good=r.clone();good.created_unix_ms=1;let (x,y)=remote(&good,case);let old=old::effect(&mut good,x,y,durable);let original:Value=serde_json::from_str(&old).unwrap();for field in ["effect_outcome","outcome","observed_state","stop_requested","termination_confirmed","effect_confirmed"]{assert_eq!(v.get(field),original.get(field));}new_effects+=1;
  }}
 }
 println!("{}",json!({"valid_briefs":valid_briefs,"valid_effects":valid_effects,"valid_page_projections":valid_pages,"valid_list_pages":valid_list,"old_panics":old_panics,"candidate_selected_refusals":new_refusals,"candidate_preserved_effects":new_effects,"unconsumed_malformed_rows_unchanged":untouched}));
}
'''
(D/'oracle.rs').write_text(base+module('old',original,False)+module('new',candidate,True)+end)
