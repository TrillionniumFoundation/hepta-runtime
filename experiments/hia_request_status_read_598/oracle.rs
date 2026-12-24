use anyhow::{bail,Result};
use std::io::{self,BufRead};
use serde_json::{Value,json};
use rmcp::model::CallToolResult;
struct Params{request_id:String}
struct Observation{state:&'static str,elapsed_ms:Option<u64>}
enum ResultState{Unknown,Stored,Overflow,RefusedDto,NotCompleted}
struct Record{state:ResultState,payload_bytes:Option<usize>}
const MAX_PAGE_BYTES: usize = 64 * 1024;
pub fn eligible(tool: &str) -> bool {
	matches!(tool, "host_list" | "host_health" | "effective_config")
}
fn page(value: Value) -> Result<String> {
	let text = serde_json::to_string(&value)?;
	let wire = CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);
	if serde_json::to_vec(&wire)?.len() > MAX_PAGE_BYTES {
		bail!("request receipt page exceeds wire limit");
	}
	Ok(text)
}
fn result_state(record: Option<&Record>, tool: &str) -> &'static str {
	match record.map(|r| &r.state) {
		Some(ResultState::Stored) => "stored",
		Some(ResultState::Unknown) => "unknown",
		Some(ResultState::Overflow) => "overflow",
		Some(ResultState::RefusedDto) => "not_retained_dto",
		Some(ResultState::NotCompleted) => "not_completed",
		None if eligible(tool) => "not_retained_legacy_or_unavailable",
		None => "not_retained_policy",
	}
}

fn base_status(params:Params,tool:String,observation:Observation,record:Option<Record>) -> Result<String> {
	page(
		json!({"request_id":params.request_id,"tool_name":tool,"dispatch_state":observation.state,
		"elapsed_ms":observation.elapsed_ms,"result_state":result_state(record.as_ref(),&tool),
		"result_bytes":record.as_ref().and_then(|r|r.payload_bytes),
		"retained_tools":["host_list","host_health","effective_config"],
		"metadata_lookup_does_not_prove_delivery_or_business_success":true,
		"automatic_retry":false,"early_return_async_start_supported":false}),
	)
}
fn async_facts(live:&str,durable:Option<String>,audit_metadata_available:bool)->Result<Option<Value>> {
	let state = if live != "unknown" {
		live.to_owned()
	} else {
		durable.unwrap_or_else(|| "unknown".into())
	};
	Ok(Some(
		json!({"async_state":state,"audit_metadata_available":audit_metadata_available,
        "early_return_async_start_supported":true,
        "owned_future_active":live!="unknown","automatic_retry":false,"execution_resume_after_restart":false,
        "cancellation_does_not_prove_remote_effect_stopped":true,"remote_termination_confirmed":false}),
	))
}
fn fallback(request_id:String)->String {
				serde_json::json!({
					"request_id": request_id, "dispatch_state": "unknown", "result_state": "unavailable",
					"inner_receipt_available": false, "automatic_retry": false,
					"metadata_lookup_does_not_prove_delivery_or_business_success": true
				})
				.to_string()
}
fn merge_original(text:String,async_observation:Option<Value>)->std::result::Result<String,String> {
		let mut value: serde_json::Value =
			serde_json::from_str(&text).map_err(|_| "request status unavailable".to_string())?;
		if let Some(observation) = async_observation {
			if let (Some(object), Some(extra)) = (value.as_object_mut(), observation.as_object()) {
				object.extend(extra.clone());
			}
		}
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
