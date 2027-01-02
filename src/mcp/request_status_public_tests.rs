// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real duplex MCP with an explicit test-only audit-return schedule.
//! An actual host_list operation creates the target. No SSH or arbitrary job.
//! The original native call, admission, lookup and typed error wrapper remain.

use super::*;
use crate::mcp::runtime::request_audit::RequestIdentity;
use crate::mcp::runtime::request_results::status_public_test_support::{self as hooks, Fault, Phase};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

const CHILD: &str = "HEPTA_STATUS_PUBLIC_PROJECTION_TEST_CHILD";
const TEST_NAME: &str = "mcp::server::server_tests::request_status_public_tests::projection_failure_and_absence_schedule_over_real_mcp";

/// New test-only 60s child bound and 3s reaping bound, not an old qualification
/// owner. It isolates the existing global config without changing operation limits.
#[test]
fn projection_failure_and_absence_schedule_over_real_mcp() {
	if std::env::var_os(CHILD).as_deref() == Some(std::ffi::OsStr::new("1")) {
		let runtime = tokio::runtime::Builder::new_multi_thread()
			.worker_threads(2).enable_all().build().expect("isolated runtime");
		runtime.block_on(public_matrix());
		return;
	}
	let mut stdout = tempfile::tempfile().expect("child stdout file");
	let mut stderr = tempfile::tempfile().expect("child stderr file");
	let mut command = Command::new(std::env::current_exe().expect("current test executable"));
	command.args([
		TEST_NAME,
		"--exact", "--test-threads=1", "--nocapture",
	]).env(CHILD, "1").stdin(Stdio::null())
		.stdout(Stdio::from(stdout.try_clone().unwrap()))
		.stderr(Stdio::from(stderr.try_clone().unwrap()));
	let started = Instant::now();
	let mut child = command.spawn().expect("spawn only this exact test child");
	// Once the child exists, errors are retained until exact-child cleanup and
	// both stream reads have been attempted. Child::drop does not reap a child.
	let mut errors = Vec::new();
	let mut status = None;
	loop {
		match child.try_wait() {
			Ok(Some(value)) => {
				status = Some(value);
				if started.elapsed() > Duration::from_secs(60) {
					errors.push("child exit was observed after the 60s deadline".to_owned());
				}
				break;
			}
			Ok(None) => {}
			Err(error) => {
				errors.push(format!("observe exact child: {error}"));
				break;
			}
		}
		if started.elapsed() >= Duration::from_secs(60) {
			errors.push("public test exceeded its new 60s child bound".to_owned());
			break;
		}
		std::thread::sleep(Duration::from_millis(5));
	}
	if status.is_none() {
		let cleanup = Instant::now();
		let kill_error = child.kill().err();
		// Recheck even after kill reports an error: natural exit can race with
		// that exact operation. No unrelated PID or process tree is inspected.
		let mut reap_error = None;
		loop {
			match child.try_wait() {
				Ok(Some(value)) => {
					status = Some(value);
					if cleanup.elapsed() > Duration::from_secs(3) {
						errors.push("child reaping completed after the 3s cleanup deadline".to_owned());
					}
					break;
				}
				Ok(None) => {}
				Err(error) => {
					if reap_error.is_none() { reap_error = Some(error.to_string()); }
				}
			}
			if cleanup.elapsed() >= Duration::from_secs(3) {
				errors.push("exact child was not reaped within the 3s cleanup deadline".to_owned());
				break;
			}
			std::thread::sleep(Duration::from_millis(5));
		}
		if let Some(error) = reap_error { errors.push(format!("reap exact child: {error}")); }
		if status.is_none() {
			if let Some(error) = kill_error { errors.push(format!("kill exact child: {error}")); }
		}
	}
	let mut out = Vec::new(); let mut err = Vec::new();
	for (name, file, bytes) in [("stdout", &mut stdout, &mut out), ("stderr", &mut stderr, &mut err)] {
		match file.seek(SeekFrom::Start(0)) {
			Ok(_) => if let Err(error) = file.read_to_end(bytes) {
				errors.push(format!("complete child {name} read: {error}"));
			},
			Err(error) => errors.push(format!("rewind child {name}: {error}")),
		}
	}
	if let Err(error) = std::io::stdout().write_all(&out) { errors.push(format!("replay stdout: {error}")); }
	if let Err(error) = std::io::stderr().write_all(&err) { errors.push(format!("replay stderr: {error}")); }
	assert!(errors.is_empty(), "bounded child or stream failure: {errors:?}");
	let status = status.expect("exact child terminal status after bounded cleanup");
	assert!(status.success(), "public test child failed: {status}");
	let completed = out.split(|byte| *byte == b'\n')
		.filter_map(|line| serde_json::from_slice::<Value>(line).ok())
		.filter(|value| value["schema"] == "runtime.status.public-projection-test.v1")
		.collect::<Vec<_>>();
	assert_eq!(completed.len(), 1, "an empty libtest selection cannot pass");
	assert_eq!(completed[0]["traces"].as_array().unwrap().len(), 7);
}

fn identity(state: &Path, id: &str) -> (RequestIdentity, Value, Vec<u8>) {
	crate::mcp::runtime::request_audit::public_status_fixture(state, id)
		.expect("actual settled record through the original archive backend")
}

fn scope(value: &mut Value) {
	value["ownership_scope"] = json!("native_mcp_session_only");
	value["session_scope"] = json!("native_mcp_session_only");
	value["authenticated_chatgpt_caller_isolation"] = json!(false);
	value["credential_metadata_resume"] = json!(false);
	value["cross_session_resume"] = json!(false);
}

fn async_fields(value: &mut Value, audit_present: bool) {
	value["async_state"] = json!("completed");
	value["audit_metadata_available"] = json!(audit_present);
	value["early_return_async_start_supported"] = json!(true);
	value["owned_future_active"] = json!(false);
	value["automatic_retry"] = json!(false);
	value["execution_resume_after_restart"] = json!(false);
	value["cancellation_does_not_prove_remote_effect_stopped"] = json!(true);
	value["remote_termination_confirmed"] = json!(false);
}

fn unknown(id: &str) -> Value {
	let mut value = json!({"request_id":id,"dispatch_state":"unknown","result_state":"unavailable",
		"inner_receipt_available":false,"automatic_retry":false,
		"metadata_lookup_does_not_prove_delivery_or_business_success":true});
	async_fields(&mut value, false); scope(&mut value); value
}

async fn public_matrix() {
	let root = tempfile::Builder::new()
		.tempdir_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
	let state = root.path().join("state"); std::fs::create_dir(&state).unwrap();
	use std::os::unix::fs::PermissionsExt;
	std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
	let config_path = root.path().join("runtime.json");
	std::fs::write(&config_path, serde_json::to_vec(&json!({"state_dir":state,
		"hosts":{"fixture":{"ssh_target":"never-connect.invalid","platform":"linux",
			"remote_state_dir":"/never-launch","allow_execute":false,"allow_pty":false,"allow_write":false}}
	})).unwrap()).unwrap();
	let config = crate::mcp::runtime::RuntimeConfig::load(&config_path).unwrap();
	crate::mcp::runtime::init_runtime(config).unwrap();
	let (client, server_task, _) = connect().await;
	let (failed, text) = call_runtime_tool_text(&client, "request_start", json!({
		"operation":{"tool":"host_list","arguments":{}},"idempotency_key":"status-public-projection-fixture"
	})).await;
	assert!(!failed, "real typed host_list admission: {text}");
	let receipt: Value = serde_json::from_str(&text).unwrap();
	// The body contains the actual inner operation; response ID_META is the
	// outer request_start call and must never be used to arm this schedule.
	let id = receipt["request_id"].as_str().expect("server-generated inner id").to_owned();
	assert_eq!(id.len(), 64);
	tokio::time::timeout(Duration::from_secs(15), async {
		loop {
			let (failed, text) = call_runtime_tool_text(&client,"request_status",json!({"request_id":id})).await;
			assert!(!failed, "real settlement observation: {text}");
			let value: Value = serde_json::from_str(&text).unwrap();
			if value["owned_future_active"] == false {
				assert_eq!(value["async_state"], "completed");
				assert_eq!(value["result_state"], "stored"); break;
			}
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
	}).await.expect("read-only operation settles within its original 15s span");
	let (target, original_audit, original_audit_bytes) = identity(&state, &id);
	let payload = hooks::retained_payload(&state, &target);
	let payload_sha = format!("{:x}", Sha256::digest(&payload));
	let mut traces = Vec::new();

	let armed = hooks::arm(&state,target.clone(),vec![
		(Phase::Admission,true),(Phase::Handler,true),(Phase::Body,true)
	],Fault::None,true);
	let (failed,text) = call_runtime_tool_text(&client,"request_status",json!({"request_id":id})).await;
	assert!(!failed,"normal native public status: {text}");
	let actual: Value = serde_json::from_str(&text).unwrap();
	let mut expected = json!({"request_id":id,"tool_name":"host_list","dispatch_state":"completed",
		"elapsed_ms":original_audit["elapsed_ms"],"result_state":"stored","result_bytes":payload.len(),
		"retained_tools":["host_list","host_health","effective_config"],
		"metadata_lookup_does_not_prove_delivery_or_business_success":true,
		"automatic_retry":false,"early_return_async_start_supported":false});
	async_fields(&mut expected,true); scope(&mut expected);
	assert_eq!(actual,expected,"complete JSON including trusted session annotation");
	traces.push(json!({"case":"complete_native_success","trace":armed.verify()})); drop(armed);

	let three=vec![(Phase::Admission,false),(Phase::Handler,false),(Phase::Body,true)];
	let armed=hooks::arm(&state,target.clone(),three.clone(),Fault::CapacityTyped,true);
	let (failed,typed_text)=call_runtime_tool_text(&client,"request_status",json!({"request_id":id})).await;
	assert!(failed,"real ProjectionFailure must never become unknown-success: {typed_text}");
	assert!(typed_text.contains("HIA request-status projection refused its private frame or capacity"));
	assert!(!typed_text.contains("inner_receipt_available"));
	traces.push(json!({"case":"typed_capacity_refusal_after_absence","trace":armed.verify()})); drop(armed);

	let mut four=three.clone(); four.push((Phase::Recheck,false));
	let armed=hooks::arm(&state,target.clone(),four,Fault::CapacitySameTextOrdinary,true);
	let (failed,text)=call_runtime_tool_text(&client,"request_status",json!({"request_id":id})).await;
	assert!(!failed,"ordinary error preserves original absence fallback: {text}");
	assert_eq!(serde_json::from_str::<Value>(&text).unwrap(),unknown(&id));
	traces.push(json!({"case":"same_native_error_text_without_marker","trace":armed.verify()})); drop(armed);

	let armed=hooks::arm(&state,target.clone(),vec![
		(Phase::Admission,true),(Phase::Handler,true),(Phase::Body,true)
	],Fault::CapacitySameTextOrdinary,true);
	let (failed,text)=call_runtime_tool_text(&client,"request_status",json!({"request_id":id})).await;
	assert!(failed); assert_eq!(text,typed_text);
	traces.push(json!({"case":"first_present_blocks_ordinary_fallback","trace":armed.verify()})); drop(armed);

	let mut four=three; four.push((Phase::Recheck,true));
	let armed=hooks::arm(&state,target.clone(),four,Fault::CapacitySameTextOrdinary,true);
	let (failed,text)=call_runtime_tool_text(&client,"request_status",json!({"request_id":id})).await;
	assert!(failed); assert_eq!(text,typed_text);
	traces.push(json!({"case":"second_present_blocks_ordinary_fallback","trace":armed.verify()})); drop(armed);

	let armed=hooks::arm(&state,target.clone(),vec![
		(Phase::Admission,false),(Phase::Handler,false),(Phase::Body,false),(Phase::Recheck,false)
	],Fault::None,false);
	let (failed,text)=call_runtime_tool_text(&client,"request_status",json!({"request_id":id})).await;
	assert!(!failed); assert_eq!(serde_json::from_str::<Value>(&text).unwrap(),unknown(&id));
	traces.push(json!({"case":"original_missing_body_without_native_call","trace":armed.verify()})); drop(armed);

	let (foreign,foreign_task,_)=connect().await;
	let armed=hooks::arm(&state,target.clone(),Vec::new(),Fault::CapacityTyped,false);
	let refused=foreign.call_tool(CallToolRequestParams::new("request_status")
		.with_arguments(json!({"request_id":id}).as_object().unwrap().clone())).await;
	assert!(refused.is_err() || refused.as_ref().is_ok_and(|result| result.is_error==Some(true)));
	traces.push(json!({"case":"foreign_session_does_not_consume_schedule","trace":armed.verify()})); drop(armed);

	// Actual request_result handler and complete original integrity path. Native
	// result selection requires its separately recorded build profile; equivalent
	// JSON by itself never proves that a native result image was selected.
	for (offset,limit) in [(0usize,1usize),(0,16384),(payload.len(),16384)] {
		let (failed,text)=call_runtime_tool_text(&client,"request_result",
			json!({"request_id":id,"offset":offset,"limit":limit})).await;
		assert!(!failed,"real result page: {text}");
		let actual:Value=serde_json::from_str(&text).unwrap();
		let end=offset.saturating_add(limit).min(payload.len());
		assert_eq!(hooks::decode_page(actual["data_base64"].as_str().unwrap()),payload[offset..end]);
		let mut expected=json!({"request_id":id,"offset":offset,"next_offset":end,"total_bytes":payload.len(),
			"eof":end==payload.len(),"data_base64":actual["data_base64"],"result_sha256":payload_sha,
			"format":"serialized_native_CallToolResult_with_request_identity_before_retention_ack_and_transport_normalization",
			"immutable_snapshot":true,"automatic_retry":false,"delivery_proven":false});
		scope(&mut expected); assert_eq!(actual,expected);
	}
	for args in [json!({"request_id":id,"limit":0}),json!({"request_id":id,"limit":16385}),
		json!({"request_id":id,"offset":payload.len()+1})] {
		let (failed,_)=call_runtime_tool_text(&client,"request_result",args).await;
		assert!(failed,"original page limits and exact retained length still refuse");
	}
	assert_eq!(identity(&state,&id).2,original_audit_bytes,"observations never change original audit bytes");
	assert_eq!(hooks::retained_payload(&state,&target),payload,"full retained payload stays identical");
	drop(foreign); drop(client);
	for task in [foreign_task,server_task] {
		tokio::time::timeout(Duration::from_secs(3),task).await.expect("server task close").unwrap();
	}
	// libtest can leave its `test ... ` prefix without a newline under
	// --nocapture. Start the one completion record on an explicit new line.
	println!("\n{}",json!({"schema":"runtime.status.public-projection-test.v1",
		"observation_schedule":"test-only after complete real audit reads",
		"status_image_calls":"actual admitted image; capacity negatives observe full u64 17",
		"whole_runtime_qualification_transferred":false,"traces":traces}));
}
