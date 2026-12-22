// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Single-use initial observations preserve full request, page and final-owner checks.

use super::*;
use serde_json::json;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

const JOB: &str = "1a1b5bcfe89-12894-d3";
const BYTES: usize = 73_616;

struct Fixture {
	original: ProcessStartParams,
	host: HostConfig,
	envelope: Value,
	lookups: AtomicUsize,
	pages: Mutex<Vec<(u64, u64, u64)>>,
}

impl Fixture {
	fn new() -> Self {
		let original: ProcessStartParams = serde_json::from_value(json!({
			"host":"x230","executable":"/usr/bin/python3","args":["original-read"],
			"cwd":"/srv/input","env":{"MODE":"original"},"stdin":"original-input\n",
			"timeout_seconds":30,"nice":5,"cpu_quota_percent":100,"memory_max_bytes":1048576,
			"idempotency_key":"original-read-key"
		}))
		.unwrap();
		let host: HostConfig = serde_json::from_value(json!({
			"ssh_target":"configured-original-host","remote_state_dir":"/srv/original-state",
			"platform":"linux","execution_mode":"isolated"
		}))
		.unwrap();
		let envelope = json!({
			"observation_only":true,"reused":true,"retried_launch":false,"launch":null,
			"job":{"id":JOB,"host":original.host,"idempotency_key":original.idempotency_key,
				"request_digest":jobs::request_digest(&original).unwrap(),"ssh_target":host.ssh_target,
				"remote_job_dir":format!("/srv/original-state/jobs/{JOB}"),
				"execution_mode":host.execution_mode,"executable":original.executable,
				"args":original.args,"cwd":original.cwd,"env_keys":["MODE"]},
			"status":{"job_id":JOB,"state":"succeeded","exit_code":0,
				"status_authoritative":true,"effect_outcome":"completed","outcome":"completed",
				"launch_nonce":"ac50f92801e2dac54c9bd528ce2a8ee1","at_unix_ms":1794050434735_u64,
				"cancelled":false,"timed_out":false,"terminal_publication_protocol":1,
				"terminal_publication_confirmed":true,"output_complete":true,"output_durable":true,
				"log_bytes":{"stdout":{"seen":BYTES,"stored":BYTES},"stderr":{"seen":0,"stored":0}},
				"log_errors":{"stdout":null,"stderr":null},"log_synced":{"stdout":true,"stderr":true},
				"log_truncated":{"stdout":false,"stderr":false}}
		});
		Self {
			original,
			host,
			envelope,
			lookups: AtomicUsize::new(0),
			pages: Mutex::new(Vec::new()),
		}
	}

	async fn issue(&self, raw: String) -> NativeRequestObservation {
		observe_request_with_initial_terminal_with(
			self.original.clone(),
			|| Ok(&self.host),
			|actual| {
				assert_eq!(
					serde_json::to_value(actual).unwrap(),
					serde_json::to_value(&self.original).unwrap()
				);
				self.lookups.fetch_add(1, Ordering::SeqCst);
				std::future::ready(Ok(Some(raw)))
			},
		)
		.await
		.unwrap()
		.unwrap()
	}

	async fn initial(&self) -> InitialTerminalObservation {
		self.issue(self.envelope.to_string())
			.await
			.into_parts()
			.1
			.unwrap()
	}

	async fn collect(
		&self,
		original: &ProcessStartParams,
		host: &HostConfig,
		initial: Option<InitialTerminalObservation>,
		observations: Vec<Result<Option<String>>>,
		page_change: Option<(&str, Value)>,
	) -> Result<Option<NativeTerminalOutput>> {
		let observations = Mutex::new(VecDeque::from(observations));
		observe_terminal_output_with_initial(
			original,
			512 * 1024,
			initial,
			|| Ok(host),
			|actual| {
				assert_eq!(
					serde_json::to_value(actual).unwrap(),
					serde_json::to_value(original).unwrap()
				);
				self.lookups.fetch_add(1, Ordering::SeqCst);
				std::future::ready(observations.lock().unwrap().pop_front().unwrap())
			},
			|params| {
				assert_eq!(params.host, original.host);
				assert_eq!(params.job_id, JOB);
				let offset = params.stdout_offset.unwrap();
				let limit = params.limit.unwrap();
				assert_eq!(limit, 16_384);
				assert_eq!(params.stderr_offset, Some(0));
				self.pages.lock().unwrap().push((offset, 0, limit));
				let end = (offset + limit).min(BYTES as u64);
				let bytes: String = (offset..end).map(|i| format!("{:02x}", i % 251)).collect();
				let mut page = json!({"job_id":JOB,
					"stdout":{"offset":offset,"next_offset":end,"size":BYTES,
						"eof":end == BYTES as u64,"bytes_hex":bytes},
					"stderr":{"offset":0,"next_offset":0,"size":0,"eof":true,"bytes_hex":""}});
				if let Some((pointer, value)) = &page_change {
					*page.pointer_mut(pointer).unwrap() = value.clone();
				}
				std::future::ready(Ok(page.to_string()))
			},
		)
		.await
	}
}

#[tokio::test]
async fn initial_terminal_reuses_only_the_lookup_and_retains_five_pages_and_fresh_final() {
	let fixture = Fixture::new();
	let raw = format!("{}\n", fixture.envelope);
	let (retained_raw, initial) = fixture.issue(raw.clone()).await.into_parts();
	assert_eq!(retained_raw, raw);
	let initial = initial.unwrap();
	let already_spent = initial.started.elapsed();
	let output = fixture
		.collect(
			&fixture.original,
			&fixture.host,
			Some(initial),
			vec![Ok(Some(fixture.envelope.to_string()))],
			None,
		)
		.await
		.unwrap()
		.unwrap();
	assert_eq!(fixture.lookups.load(Ordering::SeqCst), 2);
	assert_eq!(fixture.pages.lock().unwrap().len(), 5);
	assert!(output.matches_request(&fixture.original).unwrap());
	assert_eq!(output.observation_timing().page_reads, 5);
	assert_eq!(output.observation_timing().read_windows, 2);
	assert!(output.observation_timing().initial_observation >= already_spent);
	let (stdout, stderr) = output.into_streams();
	assert_eq!(
		stdout,
		(0..BYTES).map(|i| (i % 251) as u8).collect::<Vec<_>>()
	);
	assert!(stderr.is_empty());
}

#[tokio::test]
async fn missing_or_failed_lookup_does_not_issue_a_token_or_resolve_an_extra_host() {
	let fixture = Fixture::new();
	for response in [Ok(None), Err(anyhow!("original transport unavailable"))] {
		let failed = response.is_err();
		let observed = observe_request_with_initial_terminal_with(
			fixture.original.clone(),
			|| panic!("missing original lookup must not resolve another host"),
			|_| std::future::ready(response),
		)
		.await;
		if failed {
			assert!(observed.is_err());
		} else {
			assert!(observed.unwrap().is_none());
		}
	}
}

#[tokio::test]
async fn unconfirmed_initial_observation_keeps_the_original_followup_lookup_path() {
	for (pointer, value) in [
		("/status/state", json!("running")),
		("/status/state", json!("launch_unknown")),
		("/status/state", json!("status_unavailable")),
		("/status/state", json!("unknown")),
		("/status/status_authoritative", json!(false)),
		("/status/effect_outcome", json!("unknown")),
		("/status/outcome", json!("unknown")),
	] {
		let fixture = Fixture::new();
		let mut envelope = fixture.envelope.clone();
		*envelope.pointer_mut(pointer).unwrap() = value;
		let (_, initial) = fixture.issue(envelope.to_string()).await.into_parts();
		assert!(initial.is_none());
		let output = fixture
			.collect(
				&fixture.original,
				&fixture.host,
				initial,
				vec![
					Ok(Some(fixture.envelope.to_string())),
					Ok(Some(fixture.envelope.to_string())),
				],
				None,
			)
			.await
			.unwrap();
		assert!(output.is_some());
		assert_eq!(fixture.lookups.load(Ordering::SeqCst), 3);
		assert_eq!(fixture.pages.lock().unwrap().len(), 5);
	}
}

#[tokio::test]
async fn malformed_initial_data_never_mints_a_token_or_weakens_the_original_refusal() {
	for (pointer, value) in [
		("/observation_only", json!(false)),
		("/reused", json!(false)),
		("/retried_launch", json!(true)),
		("/launch", json!({"outcome":"accepted"})),
		("/job/idempotency_key", json!("other-key")),
		("/job/request_digest", json!("0".repeat(64))),
		("/job/ssh_target", json!("other-host")),
		("/job/remote_job_dir", json!("/wrong-owner")),
		("/status/job_id", json!("other-job")),
		("/status/terminal_publication_confirmed", json!(false)),
		("/status/terminal_publication_protocol", json!(2)),
		("/status/output_complete", json!(false)),
		("/status/output_durable", json!(false)),
		("/status/launch_nonce", json!("incomplete")),
		("/status/exit_code", json!(null)),
		("/status/log_synced/stdout", json!(false)),
		("/status/log_truncated/stderr", json!(true)),
	] {
		let fixture = Fixture::new();
		let mut envelope = fixture.envelope.clone();
		*envelope.pointer_mut(pointer).unwrap() = value;
		let raw = envelope.to_string();
		let (retained, initial) = fixture.issue(raw.clone()).await.into_parts();
		assert_eq!(retained, raw, "{pointer}");
		assert!(initial.is_none(), "{pointer}");
		assert!(
			fixture
				.collect(
					&fixture.original,
					&fixture.host,
					initial,
					vec![Ok(Some(raw))],
					None
				)
				.await
				.is_err(),
			"{pointer}"
		);
		assert_eq!(fixture.lookups.load(Ordering::SeqCst), 2);
		assert!(fixture.pages.lock().unwrap().is_empty());
	}
	let fixture = Fixture::new();
	let (raw, initial) = fixture.issue("{invalid-json".to_owned()).await.into_parts();
	assert_eq!(raw, "{invalid-json");
	assert!(initial.is_none());
}

#[tokio::test]
async fn initial_token_rejects_every_changed_full_request_field_before_remote_reads() {
	for (field, value) in [
		("host", json!("other")),
		("idempotency_key", json!("other-key")),
		("executable", json!("/usr/bin/false")),
		("args", json!(["replacement"])),
		("cwd", json!("/srv/replacement")),
		("env", json!({"MODE":"changed-with-same-env-key"})),
		("stdin", json!("changed-input\n")),
		("timeout_seconds", json!(31)),
		("nice", json!(6)),
		("cpu_quota_percent", json!(101)),
		("memory_max_bytes", json!(1048577)),
	] {
		let fixture = Fixture::new();
		let initial = fixture.initial().await;
		let mut changed = serde_json::to_value(&fixture.original).unwrap();
		changed[field] = value;
		let changed = serde_json::from_value(changed).unwrap();
		let error = fixture
			.collect(&changed, &fixture.host, Some(initial), vec![], None)
			.await
			.err()
			.unwrap();
		assert_eq!(
			error.downcast_ref::<Failure>().unwrap().stage,
			Stage::InitialBinding,
			"{field}"
		);
		assert_eq!(fixture.lookups.load(Ordering::SeqCst), 1);
		assert!(fixture.pages.lock().unwrap().is_empty());
	}
}

#[tokio::test]
async fn initial_token_rechecks_current_host_and_output_budget_before_any_output() {
	for field in ["ssh_target", "remote_state_dir"] {
		let fixture = Fixture::new();
		let initial = fixture.initial().await;
		let mut host = serde_json::to_value(&fixture.host).unwrap();
		host[field] = json!("/changed-host-binding");
		let host: HostConfig = serde_json::from_value(host).unwrap();
		assert!(fixture
			.collect(&fixture.original, &host, Some(initial), vec![], None)
			.await
			.is_err());
		assert_eq!(fixture.lookups.load(Ordering::SeqCst), 1);
		assert!(fixture.pages.lock().unwrap().is_empty());
	}
	for max_bytes in [0, BYTES - 1] {
		let fixture = Fixture::new();
		let initial = fixture.initial().await;
		let result = observe_terminal_output_with_initial(
			&fixture.original,
			max_bytes,
			Some(initial),
			|| Ok(&fixture.host),
			|_| std::future::ready(Err(anyhow!("unexpected lookup"))),
			|_| std::future::ready(Err(anyhow!("unexpected page read"))),
		)
		.await;
		let error = result.err().unwrap();
		assert_eq!(
			error.downcast_ref::<Failure>().unwrap().stage,
			Stage::OutputBudget
		);
		assert_eq!(fixture.lookups.load(Ordering::SeqCst), 1);
	}
}

#[tokio::test]
async fn initial_token_still_requires_a_fresh_matching_final_owner_and_publication() {
	for (pointer, value) in [
		("/job/id", json!("replacement")),
		("/job/idempotency_key", json!("replacement-key")),
		("/job/request_digest", json!("0".repeat(64))),
		("/job/ssh_target", json!("replacement-host")),
		("/observation_only", json!(false)),
		("/status/launch_nonce", json!("b".repeat(32))),
		("/status/at_unix_ms", json!(1794050434736_u64)),
		("/status/state", json!("status_unavailable")),
		("/status/output_complete", json!(false)),
		("/status/output_durable", json!(false)),
		("/status/terminal_publication_confirmed", json!(false)),
	] {
		let fixture = Fixture::new();
		let initial = fixture.initial().await;
		let mut final_envelope = fixture.envelope.clone();
		*final_envelope.pointer_mut(pointer).unwrap() = value;
		let error = fixture
			.collect(
				&fixture.original,
				&fixture.host,
				Some(initial),
				vec![Ok(Some(final_envelope.to_string()))],
				None,
			)
			.await
			.err()
			.unwrap();
		let failure = error.downcast_ref::<Failure>().unwrap();
		assert_eq!(failure.retained_stdout_bytes, BYTES, "{pointer}");
		assert_eq!(fixture.lookups.load(Ordering::SeqCst), 2);
		assert_eq!(fixture.pages.lock().unwrap().len(), 5);
		assert!(
			failure.elapsed
				>= failure.initial_observation + failure.output_read + failure.final_observation
		);
	}
	for final_response in [Ok(None), Err(anyhow!("private-original-transport-failure"))] {
		let fixture = Fixture::new();
		let initial = fixture.initial().await;
		let spent = initial.started.elapsed();
		let error = fixture
			.collect(
				&fixture.original,
				&fixture.host,
				Some(initial),
				vec![final_response],
				None,
			)
			.await
			.err()
			.unwrap();
		let failure = error.downcast_ref::<Failure>().unwrap();
		assert_eq!(failure.stage, Stage::FinalLookup);
		assert!(failure.initial_observation >= spent);
		assert_eq!(fixture.lookups.load(Ordering::SeqCst), 2);
		assert_eq!(fixture.pages.lock().unwrap().len(), 5);
		assert!(!observation_failure_diagnostic(&error).contains("private-original"));
	}
}

#[tokio::test]
async fn initial_token_preserves_all_page_cursor_length_identity_and_hex_checks() {
	for (pointer, value) in [
		("/job_id", json!("replacement")),
		("/stdout/offset", json!(1)),
		("/stdout/next_offset", json!(1)),
		("/stdout/size", json!(BYTES + 1)),
		("/stdout/eof", json!(true)),
		("/stdout/bytes_hex", json!("00")),
		("/stderr/next_offset", json!(1)),
		("/stderr/eof", json!(false)),
	] {
		let fixture = Fixture::new();
		let initial = fixture.initial().await;
		let error = fixture
			.collect(
				&fixture.original,
				&fixture.host,
				Some(initial),
				vec![],
				Some((pointer, value)),
			)
			.await
			.err()
			.unwrap();
		let expected = if pointer == "/job_id" {
			Stage::PageBinding
		} else {
			Stage::PageIntegrity
		};
		assert_eq!(
			error.downcast_ref::<Failure>().unwrap().stage,
			expected,
			"{pointer}"
		);
		assert_eq!(fixture.lookups.load(Ordering::SeqCst), 1);
		assert_eq!(fixture.pages.lock().unwrap().len(), 4);
	}
}

#[tokio::test]
async fn initial_token_preserves_each_original_terminal_outcome() {
	for (state, code, cancelled, timed_out, expected) in [
		("succeeded", 0, false, false, NativeJobOutcome::Succeeded),
		("failed", 2, false, false, NativeJobOutcome::Failed),
		("cancelled", -15, true, false, NativeJobOutcome::Cancelled),
		("timed_out", -9, false, true, NativeJobOutcome::TimedOut),
	] {
		let mut fixture = Fixture::new();
		fixture.envelope["status"]["state"] = json!(state);
		fixture.envelope["status"]["exit_code"] = json!(code);
		fixture.envelope["status"]["cancelled"] = json!(cancelled);
		fixture.envelope["status"]["timed_out"] = json!(timed_out);
		let initial = fixture.initial().await;
		let output = fixture
			.collect(
				&fixture.original,
				&fixture.host,
				Some(initial),
				vec![Ok(Some(fixture.envelope.to_string()))],
				None,
			)
			.await
			.unwrap()
			.unwrap();
		assert_eq!(output.outcome(), expected);
		assert_eq!(output.exit_code(), code);
		assert_eq!(fixture.lookups.load(Ordering::SeqCst), 2);
	}
}
