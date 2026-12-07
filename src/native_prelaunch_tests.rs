// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! No-submission witnesses stay separate from process exits and output streams.

use super::*;
use serde_json::json;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const JOB: &str = "original-native";
const NONCE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

#[derive(Default)]
struct Calls {
	lookups: AtomicUsize,
	reads: AtomicUsize,
	cancels: AtomicUsize,
}

fn fixture() -> (ProcessStartParams, HostConfig, Value) {
	let original: ProcessStartParams = serde_json::from_value(json!({
		"host":"worker","executable":"/usr/bin/python3","args":["original"],
		"cwd":"/srv/original","env":{"BOUND":"original"},"stdin":"original\n",
		"idempotency_key":"original-native-key","timeout_seconds":30,
		"nice":0,"cpu_quota_percent":50,"memory_max_bytes":1048576
	}))
	.unwrap();
	let host: HostConfig = serde_json::from_value(json!({
		"ssh_target":"configured-worker","remote_state_dir":"/srv/state",
		"platform":"linux","execution_mode":"operator"
	}))
	.unwrap();
	let directory = format!("/srv/state/jobs/{JOB}");
	let unit = format!("hepta-runtime-job-{JOB}");
	let digest = jobs::request_digest(&original).unwrap();
	let envelope = json!({
		"observation_only":true,"reused":true,"retried_launch":false,"launch":null,
		"job":{"id":JOB,"host":original.host,"idempotency_key":original.idempotency_key,
			"request_digest":digest,"ssh_target":host.ssh_target,"remote_job_dir":directory,
			"unit":unit,"system_jobctl":false,"execution_mode":host.execution_mode,
			"start_protocol":jobs::PRELAUNCH_START_PROTOCOL,"start_template_sha256":jobs::start_template_sha256().unwrap(),
			"executable":original.executable,"args":original.args,"cwd":original.cwd,
			"env_keys":["BOUND"]},
		"status":{"job_id":JOB,"job_dir":directory,"unit":unit,"request_digest":digest,
			"cancel_protocol":"hepta.cancel-before-launch.v1","fence_nonce":NONCE,
			"result":"cancelled_before_launch","state":"cancelled","outcome":"cancelled",
			"status_authoritative":true,"terminal_publication_confirmed":true,
			"termination_confirmed":true,"workload_submitted":false,"automatic_retry":false}
	});
	(original, host, envelope)
}

async fn observe_case(
	original: &ProcessStartParams,
	host: &HostConfig,
	first: Option<Value>,
	second: Option<Value>,
) -> (Result<Option<NativeRequestCompletion>>, Arc<Calls>) {
	let calls = Arc::new(Calls::default());
	let queue = Mutex::new(VecDeque::from([first, second]));
	let exact = serde_json::to_vec(original).unwrap();
	let observe = |params: ProcessStartParams| {
		assert_eq!(serde_json::to_vec(&params).unwrap(), exact);
		calls.lookups.fetch_add(1, Ordering::SeqCst);
		std::future::ready(Ok(queue
			.lock()
			.unwrap()
			.pop_front()
			.unwrap()
			.map(|v| v.to_string())))
	};
	let read = |_params: ProcessReadParams| {
		calls.reads.fetch_add(1, Ordering::SeqCst);
		std::future::ready(Err(anyhow!(
			"prelaunch fixture must not read or fabricate process logs"
		)))
	};
	let result = observe_request_completion_with(original, 4096, || Ok(host), observe, read).await;
	(result, calls)
}

#[tokio::test]
async fn fence_completion_is_bound_twice_and_never_reads_process_output() {
	let (original, host, envelope) = fixture();
	let (result, calls) =
		observe_case(&original, &host, Some(envelope.clone()), Some(envelope)).await;
	let Some(NativeRequestCompletion::PrelaunchCancelled(witness)) = result.unwrap() else {
		panic!("a fence must not become process output");
	};
	assert!(witness.matches_request(&original).unwrap());
	assert_eq!(witness.job_id(), JOB);
	assert_eq!(witness.fence_nonce(), NONCE);
	assert_eq!(witness.cancel_protocol(), "hepta.cancel-before-launch.v1");
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 2);
	assert_eq!(calls.reads.load(Ordering::SeqCst), 0);
	let mut changed = original;
	changed.stdin = Some("same key, different payload".into());
	assert!(!witness.matches_request(&changed).unwrap());
}

#[tokio::test]
async fn partial_or_mixed_prelaunch_claims_never_create_a_typed_witness() {
	let (original, host, envelope) = fixture();
	for (key, replacement) in [
		("job_id", json!("different")),
		("job_dir", json!("/another/jobs/original-native")),
		("unit", json!("another-unit")),
		("request_digest", json!("c".repeat(64))),
		("fence_nonce", json!("B".repeat(32))),
		("fence_nonce", json!("b".repeat(31))),
		("cancel_protocol", json!("unknown-version")),
		("result", json!("not_running")),
		("state", json!("succeeded")),
		("outcome", json!("unknown")),
		("effect_outcome", json!("unknown")),
		("status_authoritative", json!(false)),
		("terminal_publication_confirmed", json!(false)),
		("termination_confirmed", json!(false)),
		("workload_submitted", json!(true)),
		("automatic_retry", json!(true)),
		("exit_code", json!(0)),
		("timed_out", json!(false)),
		("cancelled", json!(true)),
		("at_unix_ms", json!(1)),
		("launch_nonce", json!("c".repeat(32))),
		("terminal_publication_protocol", json!(1)),
		("output_complete", json!(true)),
		("output_durable", json!(true)),
		("log_bytes", json!({"stdout":{"seen":0,"stored":0}})),
		("scratch_cleanup", Value::Null),
	] {
		let mut invalid = envelope.clone();
		invalid["status"][key] = replacement;
		let (result, calls) =
			observe_case(&original, &host, Some(invalid), Some(envelope.clone())).await;
		assert!(result.is_err(), "{key}");
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 1, "{key}");
		assert_eq!(calls.reads.load(Ordering::SeqCst), 0, "{key}");
	}
	let required: Vec<String> = envelope["status"]
		.as_object()
		.unwrap()
		.keys()
		.cloned()
		.collect();
	for key in required {
		let mut invalid = envelope.clone();
		invalid["status"].as_object_mut().unwrap().remove(&key);
		let (result, _) =
			observe_case(&original, &host, Some(invalid), Some(envelope.clone())).await;
		assert!(result.is_err(), "missing {key}");
	}
	for (key, replacement) in [
		("system_jobctl", json!(true)),
		("start_protocol", Value::Null),
		("start_protocol", json!("unknown-producer")),
		("start_template_sha256", Value::Null),
		("start_template_sha256", json!("c".repeat(64))),
		("unit", json!("different-unit")),
		("request_digest", json!("a".repeat(63))),
	] {
		let mut invalid = envelope.clone();
		invalid["job"][key] = replacement;
		let (result, _) =
			observe_case(&original, &host, Some(invalid), Some(envelope.clone())).await;
		assert!(result.is_err(), "original {key}");
	}
}

#[tokio::test]
async fn missing_or_unknown_observation_does_not_infer_no_submission() {
	let (original, host, mut envelope) = fixture();
	for first in [None, {
		envelope["status"] = json!({"job_id":JOB,"state":"status_unavailable",
			"status_authoritative":false,"outcome":"unknown"});
		Some(envelope)
	}] {
		let (result, calls) = observe_case(&original, &host, first, None).await;
		assert!(result.unwrap().is_none());
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
		assert_eq!(calls.reads.load(Ordering::SeqCst), 0);
	}
}

#[tokio::test]
async fn changed_final_fence_or_original_identity_is_not_a_completion() {
	let (original, host, envelope) = fixture();
	let mut changed_nonce = envelope.clone();
	changed_nonce["status"]["fence_nonce"] = json!("c".repeat(32));
	let mut unavailable = envelope.clone();
	unavailable["status"] = json!({"job_id":JOB,"state":"status_unavailable",
		"outcome":"unknown","status_authoritative":false});
	let mut changed_job = envelope.clone();
	changed_job["job"]["id"] = json!("different");
	changed_job["job"]["remote_job_dir"] = json!("/srv/state/jobs/different");
	let mut changed_digest = envelope.clone();
	changed_digest["job"]["request_digest"] = json!("d".repeat(64));
	for second in [
		None,
		Some(changed_nonce),
		Some(unavailable),
		Some(changed_job),
		Some(changed_digest),
	] {
		let (result, calls) = observe_case(&original, &host, Some(envelope.clone()), second).await;
		assert!(result.is_err());
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 2);
		assert_eq!(calls.reads.load(Ordering::SeqCst), 0);
	}
}

#[tokio::test]
async fn compatibility_api_never_invents_a_process_exit_for_a_fence() {
	let (original, host, envelope) = fixture();
	let read_count = AtomicUsize::new(0);
	let observe = |_params| std::future::ready(Ok(Some(envelope.to_string())));
	let read = |_params| {
		read_count.fetch_add(1, Ordering::SeqCst);
		std::future::ready(Err(anyhow!("no process logs exist")))
	};
	let error = observe_terminal_output_with(&original, 4096, || Ok(&host), observe, read)
		.await
		.err()
		.unwrap();
	assert!(error.to_string().contains("use observe_request_completion"));
	assert_eq!(read_count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn real_process_failure_keeps_its_actual_exit_and_publication_rules() {
	let (original, host, mut envelope) = fixture();
	envelope["status"] = json!({"job_id":JOB,"state":"failed","exit_code":7,
		"launch_nonce":"c".repeat(32),"at_unix_ms":1794050434735_u64,
		"cancelled":false,"timed_out":false,"terminal_publication_protocol":1,
		"terminal_publication_confirmed":true,"output_complete":true,"output_durable":true,
		"log_bytes":{"stdout":{"seen":0,"stored":0},"stderr":{"seen":0,"stored":0}},
		"log_errors":{"stdout":null,"stderr":null},"log_synced":{"stdout":true,"stderr":true},
		"log_truncated":{"stdout":false,"stderr":false}});
	let (result, calls) = observe_case(
		&original,
		&host,
		Some(envelope.clone()),
		Some(envelope.clone()),
	)
	.await;
	let Some(NativeRequestCompletion::ProcessOutput(output)) = result.unwrap() else {
		panic!("a process exit must not become a prelaunch fence");
	};
	assert_eq!(output.exit_code(), 7);
	assert_eq!(output.outcome(), NativeJobOutcome::Failed);
	assert!(output.matches_request(&original).unwrap());
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 2);
	for field in [
		"exit_code",
		"launch_nonce",
		"terminal_publication_protocol",
		"log_synced",
	] {
		let mut invalid = envelope.clone();
		invalid["status"].as_object_mut().unwrap().remove(field);
		let (result, _) =
			observe_case(&original, &host, Some(invalid), Some(envelope.clone())).await;
		assert!(result.is_err(), "{field}");
	}
}

async fn cancel_case(
	original: &ProcessStartParams,
	host: &HostConfig,
	envelope: Value,
	ack: Value,
) -> (Result<NativeCancellationAcknowledgement>, Arc<Calls>) {
	let calls = Arc::new(Calls::default());
	let exact = serde_json::to_vec(original).unwrap();
	let observe = |params: ProcessStartParams| {
		assert_eq!(serde_json::to_vec(&params).unwrap(), exact);
		calls.lookups.fetch_add(1, Ordering::SeqCst);
		std::future::ready(Ok(Some(envelope.to_string())))
	};
	let cancel = |params: ProcessCancelParams| {
		assert_eq!(params.host, original.host);
		assert_eq!(params.job_id, JOB);
		assert_eq!(params.grace_seconds, Some(30));
		calls.cancels.fetch_add(1, Ordering::SeqCst);
		std::future::ready(Ok(ack.to_string()))
	};
	let result =
		cancel_request_with_receipt_with(original, 100, || Ok(host), observe, cancel).await;
	(result, calls)
}

#[tokio::test]
async fn cancellation_accepts_only_a_fully_bound_prelaunch_acknowledgement() {
	let (original, host, mut envelope) = fixture();
	let ack = envelope["status"].clone();
	envelope["status"] = json!({"job_id":JOB,"state":"status_unavailable",
		"outcome":"unknown","status_authoritative":false});
	let (result, calls) = cancel_case(&original, &host, envelope.clone(), ack.clone()).await;
	let NativeCancellationAcknowledgement::PrelaunchCancelled(witness) = result.unwrap() else {
		panic!("no-submission ACK must retain its distinct witness");
	};
	assert!(witness.matches_request(&original).unwrap());
	assert_eq!(witness.fence_nonce(), NONCE);
	assert_eq!(calls.cancels.load(Ordering::SeqCst), 1);
	for (key, replacement) in [
		("job_id", json!("different")),
		("request_digest", json!("c".repeat(64))),
		("job_dir", json!("/different")),
		("unit", json!("different")),
		("fence_nonce", Value::Null),
		("termination_confirmed", json!(false)),
		("workload_submitted", json!(true)),
		("exit_code", json!(0)),
	] {
		let mut invalid = ack.clone();
		invalid[key] = replacement;
		let (result, _) = cancel_case(&original, &host, envelope.clone(), invalid).await;
		assert!(result.is_err(), "{key}");
	}
}

#[tokio::test]
async fn changed_original_payload_is_refused_before_any_cancel_call() {
	let (mut original, host, envelope) = fixture();
	let ack = envelope["status"].clone();
	original
		.env
		.insert("BOUND".into(), "changed value, same key".into());
	let (result, calls) = cancel_case(&original, &host, envelope, ack).await;
	assert!(result.is_err());
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
	assert_eq!(calls.cancels.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ordinary_signal_ack_is_never_promoted_to_a_terminal_witness() {
	let (original, host, envelope) = fixture();
	for result_name in [
		"already_exited",
		"stop_requested",
		"term_sent",
		"kill_sent",
		"not_running",
	] {
		let ack = json!({"job_id":JOB,"result":result_name,"termination_confirmed":false});
		let (result, calls) = cancel_case(&original, &host, envelope.clone(), ack).await;
		assert!(matches!(
			result.unwrap(),
			NativeCancellationAcknowledgement::ProcessAcknowledged
		));
		assert_eq!(calls.cancels.load(Ordering::SeqCst), 1);
	}
	let (result, _) = cancel_case(
		&original,
		&host,
		envelope,
		json!({"job_id":JOB,"result":"cancel_unknown","outcome":"unknown"}),
	)
	.await;
	assert!(result.is_err());
}
