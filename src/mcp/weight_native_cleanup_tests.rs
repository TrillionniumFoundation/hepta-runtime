// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native profile authority and original-close recovery boundaries, without live hosts.

use super::*;
use std::sync::Mutex;

fn config() -> RuntimeConfig {
	serde_json::from_value(json!({
		"state_dir":"/tmp/weight-controller","controller_workspace_roots":["/tmp/weight"],
		"hosts":{"fixture":{"ssh_target":"fixture","remote_state_dir":"/tmp/weight/jobs",
			"allow_execute":true,"allow_write":true,"allowed_cwd_prefixes":["/tmp/weight"],
			"allowed_read_path_prefixes":["/tmp/weight"],"allowed_write_path_prefixes":["/tmp/weight"]}},
		"weight_workers":{"native":{"host":"fixture","python_executable":"/usr/bin/python3",
			"worker_path":"/tmp/weight/worker.py","worker_sha256":"a".repeat(64),
			"worker_package_sha256":"b".repeat(64),"session_root":"/tmp/weight/sessions",
			"input_roots":["/tmp/weight/inputs"],"allowed_providers":["hia_owned_v1"],
			"native_provider":{"manifest_path":"/tmp/weight/manifest.json","manifest_sha256":"c".repeat(64),
				"hepta_source_root":"/tmp/weight/hepta","hepta_source_sha256":"d".repeat(64),
				"service_state_roots":["/tmp/weight/service-a","/tmp/weight/service-b"]}}}
	}))
	.unwrap()
}

fn input() -> WeightOpenParams {
	WeightOpenParams {
		profile: "native".into(),
		idempotency_key: "native-case".into(),
		params: json!({"provider":"hia_owned_v1"}),
	}
}

async fn setup() -> (tempfile::TempDir, PathBuf, SessionIntent, JobBinding) {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().join("state");
	private_directory(&root).await.unwrap();
	let intent = prepare_intent(&config(), input()).unwrap();
	let worker = JobBinding {
		schema: "hepta.weight.job-binding.v1".into(),
		session_id: intent.session_id.clone(),
		request_digest: digest(&intent.worker_request).unwrap(),
		host: "fixture".into(),
		job_id: "worker-original".into(),
	};
	let close = json!({"id":"close","op":"close","session_id":intent.session_id,
		"params":{"timeout_ms":intent.profile.max_request_ms.min(120_000)}});
	let client = JobBinding {
		request_digest: digest(&close).unwrap(),
		job_id: "close-original".into(),
		..worker.clone()
	};
	publish_record(
		&root,
		&close_name(&intent.session_id),
		&json!({"session_id":intent.session_id,"worker_job_id":worker.job_id,"state":"close_requested"}),
	)
	.await
	.unwrap();
	publish_record(
		&root,
		&call_intent_name(&intent.session_id, "close"),
		&close,
	)
	.await
	.unwrap();
	publish_record(&root, &call_name(&intent.session_id, "close"), &client)
		.await
		.unwrap();
	(temp, root, intent, worker)
}

fn call(intent: &SessionIntent, resume: bool) -> WeightCleanupParams {
	WeightCleanupParams {
		session_id: intent.session_id.clone(),
		request_id: "recovery-1".into(),
		op: if resume {
			WeightCleanupOperation::ResumeOriginalClose
		} else {
			WeightCleanupOperation::CleanupStatus
		},
		attempt: if resume { Some(1) } else { None },
	}
}

fn native_status(intent: &SessionIntent, confirmed: bool) -> Value {
	json!({"schema":"hepta.weight.native-owned-lifecycle.v1/cleanup-status","session_id":intent.session_id,
		"close_intent_sha256":"e".repeat(64),"closed":confirmed,"cleanup_confirmed":confirmed,
		"read_only":true,"native_execution_performed":false,"lease_release_performed":false,
		"worker_termination_confirmed":false})
}

fn native_response(intent: &SessionIntent, request: &Value, confirmed: bool) -> Vec<u8> {
	let status = native_status(intent, confirmed);
	let mut result = if request["op"] == "cleanup_status" {
		status
	} else {
		json!({"schema":"hepta.weight.native-owned-lifecycle.v1/cleanup-attempt",
			"session_id":intent.session_id,"closed":confirmed,"close_intent_sha256":"e".repeat(64),
			"attempt":request["params"]["attempt"],"status":status,"native_execution_performed":false})
	};
	result["original_close_request_sha256"] =
		request["params"]["original_close_request_sha256"].clone();
	result["native_manifest_sha256"] = request["params"]["expected_manifest_sha256"].clone();
	result["first_close_ACK_unchanged"] = json!(true);
	format!(
		"{}\n",
		json!({"id":request["id"],"ok":true,"result":result})
	)
	.into_bytes()
}

fn terminal_state(id: &str) -> Value {
	json!({"job_id":id,"state":"succeeded","exit_code":0,"terminal_publication_confirmed":true,
		"output_complete":true,"output_durable":true})
}

struct State {
	worker: Value,
	client: Value,
	stdout: Vec<u8>,
	starts: usize,
	launches: usize,
	reads: usize,
	cancels: usize,
	spec: Option<Value>,
	lost_start_ack: bool,
	stop_on_cancel: bool,
}
struct MockJobs(Mutex<State>);

impl MockJobs {
	fn new(stdout: Vec<u8>) -> Self {
		Self(Mutex::new(State {
			worker: json!({"job_id":"worker-original","state":"running"}),
			client: terminal_state("recovery-original"),
			stdout,
			starts: 0,
			launches: 0,
			reads: 0,
			cancels: 0,
			spec: None,
			lost_start_ack: false,
			stop_on_cancel: false,
		}))
	}
}

impl CloseJobs for MockJobs {
	async fn start(&self, params: ProcessStartParams) -> Result<String> {
		let mut state = self.0.lock().unwrap();
		state.starts += 1;
		let spec = serde_json::to_value(&params)?;
		if let Some(original) = &state.spec {
			assert_eq!(&spec, original);
		} else {
			state.spec = Some(spec);
			state.launches += 1;
		}
		let request: Value = serde_json::from_str(params.stdin.as_ref().unwrap())?;
		assert!(matches!(
			request["op"].as_str(),
			Some("cleanup_status" | "resume_original_close")
		));
		assert!(!params.args.contains(&"--serve".into()));
		if state.lost_start_ack {
			state.lost_start_ack = false;
			bail!("lost original admission acknowledgement");
		}
		Ok(json!({"job":{"id":"recovery-original","host":"fixture"}}).to_string())
	}
	async fn wait(&self, params: ProcessWaitParams) -> Result<String> {
		let state = self.0.lock().unwrap();
		Ok(match params.job_id.as_str() {
			"worker-original" => state.worker.clone(),
			"recovery-original" => state.client.clone(),
			_ => panic!("substituted job identity"),
		}
		.to_string())
	}
	async fn read(&self, params: ProcessReadParams) -> Result<String> {
		let mut state = self.0.lock().unwrap();
		state.reads += 1;
		assert_eq!(params.job_id, "recovery-original");
		assert_eq!(params.stdout_offset, Some(0));
		let hex: String = state
			.stdout
			.iter()
			.map(|byte| format!("{byte:02x}"))
			.collect();
		Ok(
			json!({"job_id":"recovery-original","stdout":{"offset":0,"size":state.stdout.len(),
			"next_offset":state.stdout.len(),"eof":true,"bytes_hex":hex}})
			.to_string(),
		)
	}
	async fn cancel(&self, params: ProcessCancelParams) -> Result<String> {
		let mut state = self.0.lock().unwrap();
		state.cancels += 1;
		assert_eq!(params.job_id, "worker-original");
		if state.stop_on_cancel {
			state.worker = terminal_state("worker-original");
		}
		Ok(json!({"result":"term_sent","termination_confirmed":false}).to_string())
	}
}

#[test]
fn administrator_native_authority_is_optional_but_never_inferred() {
	config().validate().unwrap();
	let mut original = config();
	let profile = original.weight_workers.get_mut("native").unwrap();
	profile.native_provider = None;
	assert!(original.validate().is_err());
	original
		.weight_workers
		.get_mut("native")
		.unwrap()
		.allowed_providers = vec!["fixture".into()];
	original.validate().unwrap();
	assert!(serde_json::to_value(&original.weight_workers["native"])
		.unwrap()
		.get("native_provider")
		.is_none());
	for field in ["manifest_path", "hepta_source_root", "service_state_roots"] {
		let mut value = serde_json::to_value(config()).unwrap();
		value["weight_workers"]["native"]["native_provider"][field] =
			if field == "service_state_roots" {
				json!(["/outside"])
			} else {
				json!("/outside")
			};
		assert!(serde_json::from_value::<RuntimeConfig>(value)
			.unwrap()
			.validate()
			.is_err());
	}
	let mut protected = config();
	protected
		.hosts
		.get_mut("fixture")
		.unwrap()
		.protected_path_prefixes = vec!["/tmp/weight/hepta/private".into()];
	assert!(protected.validate().is_err());
}

#[test]
fn caller_cannot_self_grant_native_sources_or_model_shape() {
	for field in [
		"model",
		"native_provider",
		"owner",
		"roles",
		"services",
		"hepta_source",
		"service_state_roots",
	] {
		let mut request = input();
		request.params[field] = json!("caller-value");
		assert!(prepare_intent(&config(), request).is_err(), "{field}");
	}
	let intent = prepare_intent(&config(), input()).unwrap();
	let start = worker_start(&intent).unwrap();
	assert!(start.args.contains(&"--native-manifest".into()));
	assert!(start.args.contains(&"--hepta-source-sha256".into()));
	assert_eq!(
		start
			.args
			.iter()
			.filter(|arg| *arg == "--native-service-root")
			.count(),
		2
	);
	let client = client_start(&intent, &json!({"id":"test"}), "test", 1000).unwrap();
	assert!(!client.args.contains(&"--native-manifest".into()));
	assert!(
		serde_json::from_value::<WeightCallParams>(json!({"session_id":intent.session_id,
		"request_id":"x","op":"cleanup_status","params":{}}))
		.is_err()
	);
	assert!(
		serde_json::from_value::<WeightCleanupParams>(json!({"session_id":intent.session_id,
		"request_id":"x","op":"probe","attempt":null}))
		.is_err()
	);
	assert!(
		serde_json::from_value::<WeightCleanupParams>(json!({"session_id":intent.session_id,
		"request_id":"x","op":"cleanup_status","params":{"owner":"fake"}}))
		.is_err()
	);
}

#[tokio::test]
async fn status_is_bound_read_only_and_keeps_worker_termination_separate() {
	let (_temp, root, intent, worker) = setup().await;
	let input = call(&intent, false);
	let (request, _) = request_for(&root, &intent, &worker, &input).await.unwrap();
	let io = MockJobs::new(native_response(&intent, &request, true));
	let before = tokio::fs::read(root.join(call_intent_name(&intent.session_id, "close")))
		.await
		.unwrap();
	let result: Value = serde_json::from_str(
		&cleanup_using(&root, &intent, &worker, input, &io)
			.await
			.unwrap(),
	)
	.unwrap();
	assert_eq!(result["cleanup_confirmed"], true);
	assert_eq!(result["closed"], false);
	assert_eq!(result["worker_termination_confirmed"], false);
	assert_eq!(io.0.lock().unwrap().cancels, 0);
	let again: Value = serde_json::from_str(
		&cleanup_using(&root, &intent, &worker, call(&intent, false), &io)
			.await
			.unwrap(),
	)
	.unwrap();
	assert_eq!(result, again);
	let state = io.0.lock().unwrap();
	assert_eq!((state.starts, state.reads), (1, 1));
	drop(state);
	assert_eq!(
		before,
		tokio::fs::read(root.join(call_intent_name(&intent.session_id, "close")))
			.await
			.unwrap()
	);
}

#[tokio::test]
async fn resume_cancel_receipt_is_not_terminal_and_unknown_signal_is_not_replayed() {
	let (_temp, root, intent, worker) = setup().await;
	let input = call(&intent, true);
	let (request, _) = request_for(&root, &intent, &worker, &input).await.unwrap();
	let io = MockJobs::new(native_response(&intent, &request, true));
	for _ in 0..2 {
		let value: Value = serde_json::from_str(
			&cleanup_using(&root, &intent, &worker, call(&intent, true), &io)
				.await
				.unwrap(),
		)
		.unwrap();
		assert_eq!(value["cleanup_confirmed"], true);
		assert_eq!(value["closed"], false);
	}
	assert_eq!(io.0.lock().unwrap().cancels, 1);
	io.0.lock().unwrap().worker = terminal_state("worker-original");
	let value: Value = serde_json::from_str(
		&cleanup_using(&root, &intent, &worker, call(&intent, true), &io)
			.await
			.unwrap(),
	)
	.unwrap();
	assert_eq!(value["closed"], true);
	assert_eq!(io.0.lock().unwrap().cancels, 1);
}

#[tokio::test]
async fn unknown_native_cleanup_or_incomplete_client_never_signals() {
	for failed_client in [false, true] {
		let (_temp, root, intent, worker) = setup().await;
		let input = call(&intent, true);
		let (request, _) = request_for(&root, &intent, &worker, &input).await.unwrap();
		let io = MockJobs::new(native_response(&intent, &request, false));
		if failed_client {
			io.0.lock().unwrap().client["output_complete"] = json!(false);
		}
		let result: Value = serde_json::from_str(
			&cleanup_using(&root, &intent, &worker, input, &io)
				.await
				.unwrap(),
		)
		.unwrap();
		assert_eq!(result["cleanup_confirmed"], false);
		assert_eq!(result["closed"], false);
		assert_eq!(io.0.lock().unwrap().cancels, 0);
		assert_eq!(
			io.0.lock().unwrap().reads,
			if failed_client { 0 } else { 1 }
		);
	}
}

#[tokio::test]
async fn lost_client_admission_reconciles_only_the_same_original_process_key() {
	let (_temp, root, intent, worker) = setup().await;
	let input = call(&intent, false);
	let (request, _) = request_for(&root, &intent, &worker, &input).await.unwrap();
	let io = MockJobs::new(native_response(&intent, &request, false));
	io.0.lock().unwrap().lost_start_ack = true;
	assert!(cleanup_using(&root, &intent, &worker, input, &io)
		.await
		.is_err());
	cleanup_using(&root, &intent, &worker, call(&intent, false), &io)
		.await
		.unwrap();
	let state = io.0.lock().unwrap();
	assert_eq!((state.starts, state.launches, state.cancels), (2, 1, 0));
}

#[tokio::test]
async fn no_original_fence_or_unavailable_worker_never_launches_new_recovery() {
	let (_temp, root, intent, worker) = setup().await;
	let input = call(&intent, false);
	let (request, _) = request_for(&root, &intent, &worker, &input).await.unwrap();
	let io = MockJobs::new(native_response(&intent, &request, true));
	io.0.lock().unwrap().worker = terminal_state("worker-original");
	let result: Value = serde_json::from_str(
		&cleanup_using(&root, &intent, &worker, input, &io)
			.await
			.unwrap(),
	)
	.unwrap();
	assert_eq!(result["cleanup_confirmed"], false);
	assert_eq!(result["worker_termination_confirmed"], true);
	assert_eq!(io.0.lock().unwrap().starts, 0);
	tokio::fs::remove_file(root.join(close_name(&intent.session_id)))
		.await
		.unwrap();
	assert!(
		cleanup_using(&root, &intent, &worker, call(&intent, false), &io)
			.await
			.is_err()
	);
	assert_eq!(io.0.lock().unwrap().starts, 0);
}

#[tokio::test]
async fn cleanup_proof_rejects_wrong_identity_effects_and_duplicate_fields() {
	let (_temp, root, intent, worker) = setup().await;
	let input = call(&intent, false);
	let (request, original) = request_for(&root, &intent, &worker, &input).await.unwrap();
	let client = JobBinding {
		job_id: "recovery-original".into(),
		request_digest: digest(&request).unwrap(),
		..worker.clone()
	};
	let raw = native_response(&intent, &request, true);
	assert!(decode_observation(&raw, &intent, &worker, &client, &input, &original).is_ok());
	for (field, value) in [
		("session_id", json!("another")),
		("original_close_request_sha256", json!("0".repeat(64))),
		("native_manifest_sha256", json!("0".repeat(64))),
		("first_close_ACK_unchanged", json!(false)),
		("native_execution_performed", json!(true)),
		("read_only", json!(false)),
		("lease_release_performed", json!(true)),
		("worker_termination_confirmed", json!(true)),
		("cleanup_confirmed", json!(false)),
	] {
		let mut changed: Value = serde_json::from_slice(&raw).unwrap();
		changed["result"][field] = value;
		assert!(
			decode_observation(
				&serde_json::to_vec(&changed).unwrap(),
				&intent,
				&worker,
				&client,
				&input,
				&original
			)
			.is_err(),
			"{field}"
		);
	}
	let duplicate = String::from_utf8(raw).unwrap().replacen(
		"\"closed\":true",
		"\"closed\":true,\"closed\":false",
		1,
	);
	assert!(decode_observation(
		duplicate.as_bytes(),
		&intent,
		&worker,
		&client,
		&input,
		&original
	)
	.is_err());
}

#[tokio::test]
async fn bounded_recovery_schema_cannot_reserve_an_invalid_attempt() {
	let (_temp, root, intent, worker) = setup().await;
	for (resume, attempt) in [
		(false, Some(1)),
		(true, None),
		(true, Some(0)),
		(true, Some(3)),
	] {
		let mut input = call(&intent, resume);
		input.attempt = attempt;
		assert!(request_for(&root, &intent, &worker, &input).await.is_err());
	}
	let mut wrong = worker.clone();
	wrong.request_digest = "f".repeat(64);
	assert!(request_for(&root, &intent, &wrong, &call(&intent, false))
		.await
		.is_err());
}
