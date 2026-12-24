use anyhow::{Result,bail,anyhow};
use serde_json::{Value,json};
use std::io::{self,BufRead};
const MAX_GLOBAL:usize=512;const MAX_OWNER:usize=128;const MAX_PAGE_BYTES:usize=65536;
#[derive(Clone)] struct Record{ request_id:String,tool_name:String,accepted_unix_ms:u128,elapsed_ms:Option<u64> }
fn metadata_page_row(record: &Record, state: &str) -> Result<Value> {
	// The retained archive stores u128, while serde_json::Value admits
	// only the original representable numeric domain. Preserve the exact
	// public row on success and return a query failure, never a panic.
	let accepted = u64::try_from(record.accepted_unix_ms)
		.map_err(|_| anyhow!("archive accepted time out of wire range"))?;
	Ok(json!({"request_id":record.request_id,"tool_name":record.tool_name,
		"state":state,"accepted_unix_ms":accepted,"elapsed_ms":record.elapsed_ms}))
}
fn wire_size(value: &Value) -> Result<usize> {
	let text = serde_json::to_string(value)?;
	let result = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(text)]);
	Ok(serde_json::to_vec(&result)?.len())
}

fn projection(mode:usize,records:Vec<(Record,&str)>,more:bool,total:u64)->Result<(String,usize)>{
 let mut page=Vec::new();
 for (record,state) in records{page.push(metadata_page_row(&record,state)?);}
 let next=if more{page.last().map(|row|row["request_id"].clone())}else{None};
 if mode==1{
	let output = json!({"requests":page,"next_after_id":next,"total":total,
		"archive_retention":"no_automatic_metadata_eviction","history_is_live":true,
		"coverage":"metadata_retained_at_archive_introduction_and_subsequent_admitted_requests",
		"contains_parameters_or_output":false,"automatic_operation_retry":false});
	if wire_size(&output)? > MAX_PAGE_BYTES {
		bail!("request archive wire page limit exceeded");
	}
  Ok((serde_json::to_string(&output)?,wire_size(&output)?))
 }else{
	let output = json!({"requests":page,"next_after_id":next,"retention":{"global":MAX_GLOBAL,"per_session":MAX_OWNER},
		"status_semantics":"native_request_dispatch_observation_not_side_effect_delivery_or_business_success",
		"session_scope":"native_mcp_session_only","cross_session_resume":false,"history_is_live":true,
		"automatic_operation_retry":false});
	if wire_size(&output)? > MAX_PAGE_BYTES {
		bail!("request history wire page limit exceeded");
	}
  Ok((serde_json::to_string(&output)?,wire_size(&output)?))
 }
}
fn main(){
 let states=["unknown","accepted","completed","failed"];
 for line in io::stdin().lock().lines(){
  let line=line.unwrap();let parts:Vec<&str>=line.split_whitespace().collect();
  let mode:usize=parts[0].parse().unwrap();let n:usize=parts[1].parse().unwrap();let more:usize=parts[2].parse().unwrap();let total:u64=parts[3].parse().unwrap();
  let seed:u64=parts[4].parse().unwrap();let bad:usize=parts[5].parse().unwrap();
  let mut records=Vec::new();
  for i in 0..n{
    let id=format!("{:064x}",seed*100+(i as u64));
    let t=if (i+seed as usize)%2==0 {"host_list".into()}else{"a".repeat(64)};
    let mut time=if i%3==0{u64::MAX as u128}else{(seed*1000+i as u64)as u128};
    if bad==i{time=u64::MAX as u128+1}
    let elapsed=if i%2==0{None}else{Some(u64::MAX-(i as u64))};
    records.push((Record{request_id:id,tool_name:t,accepted_unix_ms:time,elapsed_ms:elapsed},states[(i+seed as usize)%4]));
  }
  match projection(mode,records,more==1,total){
   Ok((p,w))=>println!("{}\t{}",p,w),
   Err(e)=>println!("ERR:{}",e)
  }
 }
}
