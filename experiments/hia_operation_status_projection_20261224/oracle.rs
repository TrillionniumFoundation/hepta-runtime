use anyhow::{Result,bail,anyhow};
use serde_json::{Value,json};
use rmcp::model::CallToolResult;
use std::io::{self,BufRead};
const MAX_PAYLOAD_BYTES:usize=1048576;
struct Binding{request_id:String,tool_name:String}
fn eligible(tool: &str) -> bool {
	matches!(
		tool,
		"read_multiple_files"
			| "file_info"
			| "binary_read"
			| "process_status"
			| "process_read"
			| "process_wait"
			| "process_list"
			| "hardware_snapshot"
			| "service_status"
			| "network_inspect"
	)
}
fn valid_id(s: &str) -> bool {
	s.len() == 64
		&& s.bytes()
			.all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn page(value: Value) -> Result<String> {
	let text = serde_json::to_string(&value)?;
	let wire = CallToolResult::success(vec![rmcp::model::ContentBlock::text(&text)]);
	if serde_json::to_vec(&wire)?.len() > 64 * 1024 {
		bail!("operation wire budget exceeded");
	}
	Ok(text)
}

fn projection(b: Binding, live:&str, durable:Option<String>, audit_metadata_available:bool, payload:Option<()>) -> Result<String> {
    assert!(eligible(&b.tool_name)&&valid_id(&b.request_id));
let state = if live != "unknown" {
		live.to_owned()
	} else {
		durable.unwrap_or_else(|| "unknown".into())
	};
	let observed = json!({"async_state":state,"audit_metadata_available":audit_metadata_available,
        "early_return_async_start_supported":true,
        "owned_future_active":live!="unknown","automatic_retry":false,"execution_resume_after_restart":false,
        "cancellation_does_not_prove_remote_effect_stopped":true,"remote_termination_confirmed":false});

	let mut object = observed
		.as_object()
		.cloned()
		.ok_or_else(|| anyhow!("operation status unavailable"))?;
	object.insert("operation_id".into(), b.request_id.into());
	object.insert("delivery_proven".into(), false.into());
	object.insert("tool_name".into(), b.tool_name.into());
	object.insert("payload_available".into(), payload.is_some().into());
	object.insert(
		"result_state".into(),
		if payload.is_some() {
			"stored_observed"
		} else {
			"unavailable"
		}
		.into(),
	);
	object.insert(
		"retention_max_original_bytes".into(),
		json!(MAX_PAYLOAD_BYTES),
	);
	object.insert(
		"original_payload_is_not_transport_delivery_proof".into(),
		true.into(),
	);
	page(Value::Object(object))
}
fn main() {
 for r in io::stdin().lock().lines() {
  let line=r.unwrap(); let v:Vec<&str>=line.split_whitespace().collect();
  let b=Binding{request_id:v[4].into(),tool_name:v[5].into()};
  let durable=if v[1]=="NONE"{None}else{Some(v[1].into())};
  let p=projection(b,v[0],durable,v[2]=="1",if v[3]=="1"{Some(())}else{None}).unwrap();
  let wire=CallToolResult::success(vec![rmcp::model::ContentBlock::text(&p)]);
  println!("{}\t{}",p,serde_json::to_vec(&wire).unwrap().len());
 }
}
