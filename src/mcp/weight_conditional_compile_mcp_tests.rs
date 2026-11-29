// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Transport-bound controls; these do not rerun the frozen 32-case oracle suite.

use super::*;

fn envelope(raw: &str) -> ConditionalCompileParams {
	ConditionalCompileParams {
		request_json: raw.to_owned(),
		expected_request_sha256: sha(raw.as_bytes()),
	}
}

fn output(result: &CallToolResult) -> Value {
	let ContentBlock::Text(text) = &result.content[0] else {
		panic!("text result");
	};
	let decoded: Value = serde_json::from_str(&text.text).unwrap();
	assert_eq!(result.structured_content.as_ref(), Some(&decoded));
	decoded
}

#[test]
fn raw_large_integer_negative_zero_and_whitespace_survive_transport() {
	let raw = " \n{\"schema\":\"hepta.ndu.conditional_compile_input.v1\",\"probabilities\":[\"1/2\",\"1/2\"],\"increments\":[[-0],[1]],\"next_utilities\":[[1180591620717411303424],[1180591620717411303425]],\"next_observation_cells\":[-0,1]}\n";
	let result = execute(&envelope(raw), Instant::now() + DEADLINE).unwrap();
	assert_eq!(result.is_error, Some(false));
	let value = output(&result);
	assert_eq!(value["request_bytes"], 209);
	assert_eq!(
		value["request_sha256"],
		"6e83b381251825035ad87cda4563baa8cd1487b8a9d34f65aa07ff4b01a6511a"
	);
	assert_eq!(value["analysis"]["input_sha256"], value["request_sha256"]);
	assert_eq!(
		value["analysis"]["coefficient_driver_by_utility"],
		json!([["1"]])
	);
	assert_eq!(
		value["analysis"]["conditional_utility_mean"],
		json!(["2361183241434822606849/2"])
	);
	assert_eq!(value["actual_checkpoint_tensor_binding"], "UNAVAILABLE");
	assert_eq!(
		value["analysis"]["actual_checkpoint_tensor_binding"],
		"UNAVAILABLE"
	);
	for field in [
		"source_law_and_observer_verified",
		"shared_parameter_head_solved",
		"checkpoint_edit_authorized",
		"stochastic_fbsde_global_qualified",
		"external_efficacy_claimed",
	] {
		assert_eq!(value[field], false);
		assert_eq!(value["analysis"][field], false);
	}
	assert_eq!(value["core_source_files"].as_array().unwrap().len(), 4);
}

#[test]
fn byte_and_digest_admission_precedes_inner_parsing() {
	let too_many_utf8_bytes = "é".repeat(32_769);
	assert!(too_many_utf8_bytes.chars().count() < core::MAX_INPUT_BYTES);
	let error = execute(&envelope(&too_many_utf8_bytes), Instant::now() + DEADLINE).unwrap_err();
	assert!(error.to_string().contains("UTF-8 bytes"));
	let mut changed = envelope("{}");
	changed.expected_request_sha256 = "0".repeat(64);
	assert!(execute(&changed, Instant::now() + DEADLINE)
		.unwrap_err()
		.to_string()
		.contains("SHA256 mismatch"));
	changed.expected_request_sha256 = "A".repeat(64);
	assert!(execute(&changed, Instant::now() + DEADLINE)
		.unwrap_err()
		.to_string()
		.contains("lowercase"));
	let mut outer = serde_json::to_value(envelope("{}")).unwrap();
	outer["checkpoint"] = json!("not admitted");
	assert!(serde_json::from_value::<ConditionalCompileParams>(outer).is_err());
}

#[test]
fn invalid_input_and_mathematical_refusals_keep_distinct_error_meanings() {
	let raw = "{\"schema\":\"a\",\"schema\":\"b\"}";
	let result = execute(&envelope(raw), Instant::now() + DEADLINE).unwrap();
	assert_eq!(result.is_error, Some(true));
	let value = output(&result);
	assert_eq!(value["analysis"]["status"], "DENY");
	assert_eq!(value["analysis"]["reason"], "EXACT_SCHEMA_REQUIRED");
	assert_eq!(value["request_sha256"], sha(raw.as_bytes()));
	assert_eq!(value["request_bytes"], raw.len());
	assert_eq!(value["checkpoint_edit_authorized"], false);
	for (raw, status) in [
		(
			r#"{"schema":"hepta.ndu.conditional_compile_input.v1","probabilities":["1/2","1/2"],"increments":[[0],[1]],"next_utilities":[[0],[1]],"next_observation_cells":[0,0]}"#,
			"DENY_NONADAPTED_DRIVER",
		),
		(
			r#"{"schema":"hepta.ndu.conditional_compile_input.v1","probabilities":["1/2","1/2"],"increments":[[0],[0]],"next_utilities":[[0],[1]],"next_observation_cells":[0,1]}"#,
			"DENY_SINGULAR_CURRENT_PROFILE",
		),
	] {
		let result = execute(&envelope(raw), Instant::now() + DEADLINE).unwrap();
		assert_eq!(result.is_error, Some(false));
		let value = output(&result);
		assert_eq!(value["analysis"]["status"], status);
		assert_eq!(value["analysis"]["checkpoint_edit_authorized"], false);
		assert_eq!(value["checkpoint_edit_authorized"], false);
	}
}

#[test]
fn expired_deadline_and_bounded_serialization_fail_closed() {
	assert!(execute(&envelope("{}"), Instant::now() - Duration::from_secs(1)).is_err());
	let mut writer = BoundedOutput {
		bytes: Vec::new(),
		limit: 3,
	};
	writer.write_all(b"abc").unwrap();
	assert!(writer.write_all(b"d").is_err());
	assert_eq!(writer.bytes, b"abc");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_waiter_keeps_admission_until_blocking_work_finishes() {
	let workers = Arc::new(Semaphore::new(1));
	let (started_tx, started_rx) = tokio::sync::oneshot::channel();
	let (release_tx, release_rx) = std::sync::mpsc::channel();
	let waiter = tokio::spawn(run_worker(workers.clone(), move || {
		started_tx.send(()).unwrap();
		release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
		Ok(CallToolResult::success(Vec::new()))
	}));
	tokio::time::timeout(Duration::from_secs(5), started_rx)
		.await
		.unwrap()
		.unwrap();
	waiter.abort();
	assert!(waiter.await.unwrap_err().is_cancelled());
	let error = run_worker(workers.clone(), || panic!("busy work must not be queued"))
		.await
		.unwrap_err();
	assert!(error.to_string().contains("busy"));
	assert_eq!(workers.available_permits(), 0);
	release_tx.send(()).unwrap();
	let released = tokio::time::timeout(Duration::from_secs(5), workers.clone().acquire_owned())
		.await
		.unwrap()
		.unwrap();
	drop(released);
	assert_eq!(workers.available_permits(), 1);
}
