use anyhow::{anyhow,bail,Result};
use serde_json::{Value,json};
#[derive(Clone)]struct Request{root:String,kind:String,max_results:Option<u16>,max_entries:Option<u32>,max_bytes:Option<u64>,timeout_seconds:Option<u16>}
type SearchStartParams=Request;
#[derive(Clone)]struct SearchRecord{id:String,owner:String,host:String,request:Request,state:String,reason:Option<String>,created_unix_ms:u128,allowed:bool}
struct ListParams{after_id:Option<String>,limit:Option<u16>}
fn pinned_host(r:&SearchRecord)->Result<()> {if r.allowed{Ok(())}else{bail!("synthetic policy refusal")}}
mod old{use super::*;
const MAX_PAGE_BYTES: usize = 96 * 1024;
const TERMINAL: &[&str] = &["completed", "limited", "cancelled", "failed", "interrupted"];
fn valid_id(id: &str) -> bool {
	id.len() == 64
		&& id
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_owner(owner: &str) -> Result<()> {
	if !valid_id(owner) {
		bail!("search session identity unavailable");
	}
	Ok(())
}

fn limits(params: &SearchStartParams) -> Value {
	json!({"results":params.max_results.unwrap_or(1000),"entries":params.max_entries.unwrap_or(10000),
		"bytes":params.max_bytes.unwrap_or(64*1024*1024),"seconds":params.timeout_seconds.unwrap_or(30)})
}

fn page_limit(limit: Option<u16>) -> Result<u16> {
	let limit = limit.unwrap_or(32);
	if !(1..=32).contains(&limit) {
		bail!("search page limit must be 1..32");
	}
	Ok(limit)
}

fn apply_native_terminal(record: &mut SearchRecord, native: &Value) -> bool {
	let Some(state) = native["state"].as_str() else {
		return false;
	};
	if !TERMINAL.contains(&state) || TERMINAL.contains(&record.state.as_str()) {
		return false;
	}
	record.state = state.into();
	record.reason = native["reason"].as_str().map(str::to_owned);
	true
}

fn wire_size(text: &str) -> Result<usize> {
	let envelope =
		rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(text)]);
	Ok(serde_json::to_vec(&envelope)?.len())
}

fn response(value: Value) -> Result<String> {
	let text = serde_json::to_string(&value)?;
	if wire_size(&text)? > MAX_PAGE_BYTES {
		bail!("search response exceeds fixed 96 KiB MCP envelope cap");
	}
	Ok(text)
}

fn brief(record: &SearchRecord) -> Value {
	json!({"search_id":record.id,"host":record.host,"root":record.request.root,
		"kind":record.request.kind,"state":record.state,"reason":record.reason,
		"created_unix_ms":record.created_unix_ms})
}

fn matching_effect_ack(record: &SearchRecord, action: &str, native: &Value) -> bool {
	native.is_object()
		&& native.get("error").is_none()
		&& native["search_id"] == record.id
		&& native["action"] == action
		&& native["backend"] == "native_search_worker"
}

fn retain_start_effect(record: &mut SearchRecord, remote: Result<Value>) -> Value {
	if let Ok(native) = remote {
		if matching_effect_ack(record, "start", &native)
			&& native["state"] == "running"
			&& native["snapshot_ready"] == false
		{
			record.state = "running".into();
			record.reason = None;
			return json!({"effect_outcome":"start_acknowledged","observed_state":"running",
				"native":{"search_id":record.id,"backend":"native_search_worker","action":"start","state":"running","snapshot_ready":false},
				"limits":limits(&record.request),"session_resume_after_restart":false,"terminal_pages_only":false,"committed_progressive_pages":true,"effect_confirmed":true});
		}
	}
	record.state = "launch_uncertain".into();
	record.reason = Some("native_start_response_unavailable_do_not_relaunch".into());
	json!({"effect_outcome":"start_unknown","outcome":"unknown","effect_confirmed":false,
		"observed_state":"launch_uncertain","launch_uncertain":true})
}

fn retain_stop_effect(record: &mut SearchRecord, remote: Result<Value>) -> Value {
	if let Ok(native) = remote {
		let state = native["state"].as_str();
		if matching_effect_ack(record, "stop", &native)
			&& state.is_some_and(|state| state == "running" || TERMINAL.contains(&state))
			&& native["stop_requested"].as_bool() == state.map(|state| !TERMINAL.contains(&state))
			&& native.get("reason").is_none_or(|reason| {
				reason.is_null() || reason.as_str().is_some_and(|reason| reason.len() <= 512)
			}) {
			apply_native_terminal(record, &native);
			return json!({"effect_outcome":if native["stop_requested"]==true {"cancel_requested"} else {"already_terminal"},
				"observed_state":native["state"],"stop_requested":native["stop_requested"],
				"native":{"search_id":record.id,"backend":"native_search_worker","action":"stop","state":native["state"],"stop_requested":native["stop_requested"]},
				"confirmation":"poll search_results for terminal cancellation receipt",
				"effect_confirmed":true,"termination_confirmed":false});
		}
	}
	json!({"effect_outcome":"cancel_unknown","outcome":"unknown","effect_confirmed":false,
		"observed_state":record.state,"termination_confirmed":false})
}

fn retain_search_effect_result(
	record: &SearchRecord,
	mut observed: Value,
	persisted: Result<()>,
) -> String {
	observed["search"] = brief(record);
	observed["automatic_retry"] = json!(false);
	observed["metadata_durability_confirmed"] = json!(persisted.is_ok());
	observed["reconcile_via"] = json!(
		"search_results or search_list using this existing search_id; never relaunch automatically"
	);
	if persisted.is_err() {
		observed["metadata_warning"] = json!(
			"Observed search operation result retained; local receipt durability is unconfirmed."
		);
	}
	let text = observed.to_string();
	if wire_size(&text).is_ok_and(|size| size <= 64 * 1024) {
		return text;
	}
	// Preserve effect truth and its existing ID even if an observation cannot fit.
	let mut bounded = json!({"search":{"search_id":record.id,"host":record.host},
		"automatic_retry":false,"metadata_durability_confirmed":persisted.is_ok(),
		"result_warning":"Existing search effect result exceeded the wire cap; reconcile this search_id without relaunch."});
	for key in [
		"effect_outcome",
		"outcome",
		"observed_state",
		"stop_requested",
		"termination_confirmed",
		"effect_confirmed",
	] {
		if let Some(value) = observed.get(key).filter(|value| {
			value.is_boolean() || value.as_str().is_some_and(|text| text.len() <= 512)
		}) {
			bounded[key] = value.clone();
		}
	}
	bounded.to_string()
}

pub fn brief_test(record:&SearchRecord)->Result<Value>{Ok(brief(record))}
pub fn list(owner:&str,params:ListParams,all:&[SearchRecord])->Result<String>{
	validate_owner(owner)?;
	let limit = page_limit(params.limit)? as usize;
	if params.after_id.as_deref().is_some_and(|id| !valid_id(id)) {
		bail!("invalid search list cursor");
	}
	let owned: Vec<_> = all
		.iter()
		// Revoked hosts/roots must not leak even terminal or interrupted receipt metadata.
		.filter(|r| {
			r.owner == owner
				&& pinned_host(r).is_ok()
				&& params.after_id.as_ref().is_none_or(|id| &r.id > id)
		})
		.collect();
	let mut page = Vec::new();
	for record in owned.iter().take(limit) {
		page.push(brief(record));
		let trial = serde_json::to_string(&json!({"searches":page}))?;
		if page.len() > 1 && wire_size(&trial)? > MAX_PAGE_BYTES - 1024 {
			page.pop();
			break;
		}
	}
	let next = if owned.len() > page.len() {
		page.last().map(|r| r["search_id"].clone())
	} else {
		None
	};
	response(json!({"searches":page,"next_after_id":next,"session_resume_after_restart":false}))
}
pub fn interrupted(record:SearchRecord)->Result<String>{return response(
			json!({"search":brief(&record),"snapshot_ready":false,"results":[],"next_cursor":null}),
		);}
pub fn trial(record:SearchRecord,native:Value)->Result<String>{let text = serde_json::to_string(&json!({"search":brief(&record),"snapshot":native}))?;
Ok(text)}
pub fn final_page(record:SearchRecord,native:Value)->Result<String>{response(json!({"search":brief(&record),"snapshot":native}))}
pub fn stop_terminal(record:SearchRecord)->Result<String>{return response(
			json!({"search":brief(&record),"stop_requested":false,"already_terminal":true}),
		);}

pub fn effect(record:&mut SearchRecord,action:&str,native:Result<Value>,durable:bool)->String {
 let observed=if action=="start"{retain_start_effect(record,native)}else{retain_stop_effect(record,native)};
 retain_search_effect_result(record,observed,if durable{Ok(())}else{Err(anyhow!("fixture persistence failed"))})
}
}
mod new{use super::*;
const MAX_PAGE_BYTES: usize = 96 * 1024;
const TERMINAL: &[&str] = &["completed", "limited", "cancelled", "failed", "interrupted"];
fn valid_id(id: &str) -> bool {
	id.len() == 64
		&& id
			.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn validate_owner(owner: &str) -> Result<()> {
	if !valid_id(owner) {
		bail!("search session identity unavailable");
	}
	Ok(())
}

fn limits(params: &SearchStartParams) -> Value {
	json!({"results":params.max_results.unwrap_or(1000),"entries":params.max_entries.unwrap_or(10000),
		"bytes":params.max_bytes.unwrap_or(64*1024*1024),"seconds":params.timeout_seconds.unwrap_or(30)})
}

fn page_limit(limit: Option<u16>) -> Result<u16> {
	let limit = limit.unwrap_or(32);
	if !(1..=32).contains(&limit) {
		bail!("search page limit must be 1..32");
	}
	Ok(limit)
}

fn apply_native_terminal(record: &mut SearchRecord, native: &Value) -> bool {
	let Some(state) = native["state"].as_str() else {
		return false;
	};
	if !TERMINAL.contains(&state) || TERMINAL.contains(&record.state.as_str()) {
		return false;
	}
	record.state = state.into();
	record.reason = native["reason"].as_str().map(str::to_owned);
	true
}

fn wire_size(text: &str) -> Result<usize> {
	let envelope =
		rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(text)]);
	Ok(serde_json::to_vec(&envelope)?.len())
}

fn response(value: Value) -> Result<String> {
	let text = serde_json::to_string(&value)?;
	if wire_size(&text)? > MAX_PAGE_BYTES {
		bail!("search response exceeds fixed 96 KiB MCP envelope cap");
	}
	Ok(text)
}

fn brief(record: &SearchRecord) -> Result<Value> {
	// serde_json::Value's number domain is u64, while the retained receipt
	// deliberately keeps a u128 timestamp. Check only a projected row, not
	// an unowned, revoked or unconsumed candidate from the retained index.
	let created_unix_ms = u64::try_from(record.created_unix_ms)
		.map_err(|_| anyhow!("search receipt timestamp exceeds wire range"))?;
	Ok(json!({"search_id":record.id,"host":record.host,"root":record.request.root,
		"kind":record.request.kind,"state":record.state,"reason":record.reason,
		"created_unix_ms":created_unix_ms}))
}

fn matching_effect_ack(record: &SearchRecord, action: &str, native: &Value) -> bool {
	native.is_object()
		&& native.get("error").is_none()
		&& native["search_id"] == record.id
		&& native["action"] == action
		&& native["backend"] == "native_search_worker"
}

fn retain_start_effect(record: &mut SearchRecord, remote: Result<Value>) -> Value {
	if let Ok(native) = remote {
		if matching_effect_ack(record, "start", &native)
			&& native["state"] == "running"
			&& native["snapshot_ready"] == false
		{
			record.state = "running".into();
			record.reason = None;
			return json!({"effect_outcome":"start_acknowledged","observed_state":"running",
				"native":{"search_id":record.id,"backend":"native_search_worker","action":"start","state":"running","snapshot_ready":false},
				"limits":limits(&record.request),"session_resume_after_restart":false,"terminal_pages_only":false,"committed_progressive_pages":true,"effect_confirmed":true});
		}
	}
	record.state = "launch_uncertain".into();
	record.reason = Some("native_start_response_unavailable_do_not_relaunch".into());
	json!({"effect_outcome":"start_unknown","outcome":"unknown","effect_confirmed":false,
		"observed_state":"launch_uncertain","launch_uncertain":true})
}

fn retain_stop_effect(record: &mut SearchRecord, remote: Result<Value>) -> Value {
	if let Ok(native) = remote {
		let state = native["state"].as_str();
		if matching_effect_ack(record, "stop", &native)
			&& state.is_some_and(|state| state == "running" || TERMINAL.contains(&state))
			&& native["stop_requested"].as_bool() == state.map(|state| !TERMINAL.contains(&state))
			&& native.get("reason").is_none_or(|reason| {
				reason.is_null() || reason.as_str().is_some_and(|reason| reason.len() <= 512)
			}) {
			apply_native_terminal(record, &native);
			return json!({"effect_outcome":if native["stop_requested"]==true {"cancel_requested"} else {"already_terminal"},
				"observed_state":native["state"],"stop_requested":native["stop_requested"],
				"native":{"search_id":record.id,"backend":"native_search_worker","action":"stop","state":native["state"],"stop_requested":native["stop_requested"]},
				"confirmation":"poll search_results for terminal cancellation receipt",
				"effect_confirmed":true,"termination_confirmed":false});
		}
	}
	json!({"effect_outcome":"cancel_unknown","outcome":"unknown","effect_confirmed":false,
		"observed_state":record.state,"termination_confirmed":false})
}

fn retain_search_effect_result(
	record: &SearchRecord,
	mut observed: Value,
	persisted: Result<()>,
) -> String {
	let projected = brief(record);
	let timestamp_available = projected.is_ok();
	if let Ok(projected) = projected {
		observed["search"] = projected;
	}
	observed["automatic_retry"] = json!(false);
	observed["metadata_durability_confirmed"] = json!(persisted.is_ok());
	observed["reconcile_via"] = json!(
		"search_results or search_list using this existing search_id; never relaunch automatically"
	);
	if persisted.is_err() {
		observed["metadata_warning"] = json!(
			"Observed search operation result retained; local receipt durability is unconfirmed."
		);
	}
	if timestamp_available {
		let text = observed.to_string();
		if wire_size(&text).is_ok_and(|size| size <= 64 * 1024) {
			return text;
		}
	}
	// An effect may already have happened. Preserve its identity and observed
	// truth on either a wire cap or an unrepresentable retained timestamp;
	// neither failure authorizes an automatic relaunch or cancellation retry.
	let warning = if timestamp_available {
		"Existing search effect result exceeded the wire cap; reconcile this search_id without relaunch."
	} else {
		"Existing search effect result timestamp is unavailable; reconcile this search_id without relaunch."
	};
	let mut bounded = json!({"search":{"search_id":record.id,"host":record.host},
		"automatic_retry":false,"metadata_durability_confirmed":persisted.is_ok(),
		"result_warning":warning});
	for key in [
		"effect_outcome",
		"outcome",
		"observed_state",
		"stop_requested",
		"termination_confirmed",
		"effect_confirmed",
	] {
		if let Some(value) = observed.get(key).filter(|value| {
			value.is_boolean() || value.as_str().is_some_and(|text| text.len() <= 512)
		}) {
			bounded[key] = value.clone();
		}
	}
	bounded.to_string()
}

pub fn brief_test(record:&SearchRecord)->Result<Value>{brief(record)}
pub fn list(owner:&str,params:ListParams,all:&[SearchRecord])->Result<String>{
	validate_owner(owner)?;
	let limit = page_limit(params.limit)? as usize;
	if params.after_id.as_deref().is_some_and(|id| !valid_id(id)) {
		bail!("invalid search list cursor");
	}
	let owned: Vec<_> = all
		.iter()
		// Revoked hosts/roots must not leak even terminal or interrupted receipt metadata.
		.filter(|r| {
			r.owner == owner
				&& pinned_host(r).is_ok()
				&& params.after_id.as_ref().is_none_or(|id| &r.id > id)
		})
		.collect();
	let mut page = Vec::new();
	for record in owned.iter().take(limit) {
		page.push(brief(record)?);
		let trial = serde_json::to_string(&json!({"searches":page}))?;
		if page.len() > 1 && wire_size(&trial)? > MAX_PAGE_BYTES - 1024 {
			page.pop();
			break;
		}
	}
	let next = if owned.len() > page.len() {
		page.last().map(|r| r["search_id"].clone())
	} else {
		None
	};
	response(json!({"searches":page,"next_after_id":next,"session_resume_after_restart":false}))
}
pub fn interrupted(record:SearchRecord)->Result<String>{return response(
			json!({"search":brief(&record)?,"snapshot_ready":false,"results":[],"next_cursor":null}),
		);}
pub fn trial(record:SearchRecord,native:Value)->Result<String>{let text = serde_json::to_string(&json!({"search":brief(&record)?,"snapshot":native}))?;
Ok(text)}
pub fn final_page(record:SearchRecord,native:Value)->Result<String>{response(json!({"search":brief(&record)?,"snapshot":native}))}
pub fn stop_terminal(record:SearchRecord)->Result<String>{return response(
			json!({"search":brief(&record)?,"stop_requested":false,"already_terminal":true}),
		);}

pub fn effect(record:&mut SearchRecord,action:&str,native:Result<Value>,durable:bool)->String {
 let observed=if action=="start"{retain_start_effect(record,native)}else{retain_stop_effect(record,native)};
 retain_search_effect_result(record,observed,if durable{Ok(())}else{Err(anyhow!("fixture persistence failed"))})
}
}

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
