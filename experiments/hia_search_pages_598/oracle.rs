use anyhow::{bail,Result};
use std::io::{self,BufRead};
use serde_json::{Value,json};
struct Request{root:String,kind:String}
struct SearchRecord{id:String,owner:String,host:String,request:Request,state:String,reason:Option<String>,created_unix_ms:u128,allowed:bool}
struct ListParams{after_id:Option<String>,limit:Option<u16>}
struct ResultsParams{cursor:Option<u32>,limit:Option<u16>}
// This is only a synthetic fixture for the original approved host/root policy
// dependency. It never evaluates a host, SSH target, durable receipt or owner.
fn pinned_host(r:&SearchRecord)->Result<()>{if r.allowed{Ok(())}else{bail!("synthetic original policy refusal")}}
const MAX_PAGE_BYTES: usize = 96 * 1024;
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

fn page_limit(limit: Option<u16>) -> Result<u16> {
	let limit = limit.unwrap_or(32);
	if !(1..=32).contains(&limit) {
		bail!("search page limit must be 1..32");
	}
	Ok(limit)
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


fn list(owner:&str,params:ListParams,all:&[SearchRecord])->Result<Value>{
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

    let owned_ids:Vec<_>=owned.iter().map(|r|r.id.clone()).collect();
    let mut trace=Vec::new();
	let mut page = Vec::new();
	for record in owned.iter().take(limit) {
		page.push(brief(record));
		let trial = serde_json::to_string(&json!({"searches":page}))?;

        // Observe exact original trial size and serialized row; no branch change.
        trace.push(json!({"id":record.id,"row":serde_json::to_string(page.last().unwrap())?,"trial_wire":wire_size(&trial)?,"accepted":page.len()==1 || wire_size(&trial)?<=MAX_PAGE_BYTES-1024}));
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

    let value=json!({"searches":page,"next_after_id":next,"session_resume_after_restart":false});
    let selected=serde_json::to_string(&value["searches"])?;
    let final_wire=wire_size(&serde_json::to_string(&value)?)?;
    let result=response(value);
    Ok(json!({"owned_ids":owned_ids,"trace":trace,"selected":selected,"final_wire":final_wire,
        "result":match result {Ok(text)=>json!({"text":text}),Err(e)=>json!({"error":e.to_string()})}}))
}
fn results_trial(params:ResultsParams,record:&SearchRecord,native:Value)->Result<Value>{
	let limit = page_limit(params.limit)?;
	let cursor = params.cursor.unwrap_or(0);
	if cursor > 1000 {
		bail!("invalid search cursor");
	}

    let mut requested_limit=limit;
		let text = serde_json::to_string(&json!({"search":brief(&record),"snapshot":native}))?;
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
