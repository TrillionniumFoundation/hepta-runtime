// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Graceful close keeps cleanup evidence separate from process cancellation.

use super::*;
use std::future::Future;

const CLOSE_RESPONSE_BYTES: u64 = 16 * 1024;

pub(super) trait CloseJobs: Sync {
	fn start(&self, params: ProcessStartParams) -> impl Future<Output = Result<String>> + Send;
	fn wait(&self, params: ProcessWaitParams) -> impl Future<Output = Result<String>> + Send;
	fn read(&self, params: ProcessReadParams) -> impl Future<Output = Result<String>> + Send;
	fn cancel(&self, params: ProcessCancelParams) -> impl Future<Output = Result<String>> + Send;
}

pub(super) struct RuntimeJobs;

impl CloseJobs for RuntimeJobs {
	async fn start(&self, params: ProcessStartParams) -> Result<String> {
		jobs::start_job(params).await
	}
	async fn wait(&self, params: ProcessWaitParams) -> Result<String> {
		jobs::wait_job(params).await
	}
	async fn read(&self, params: ProcessReadParams) -> Result<String> {
		jobs::read_job(params).await
	}
	async fn cancel(&self, params: ProcessCancelParams) -> Result<String> {
		jobs::cancel_job(params).await
	}
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CloseAck {
	id: String,
	ok: bool,
	result: CloseResult,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct CloseResult {
	session_id: String,
	closed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CleanupReceipt {
	schema: String,
	session_id: String,
	worker_job_id: String,
	client_job_id: String,
	request_sha256: String,
	response_sha256: String,
	ack: CloseAck,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct FinishedReceipt {
	schema: String,
	session_id: String,
	worker_job_id: String,
	client_job_id: String,
	request_sha256: String,
	observation_sha256: String,
	worker_terminal: Value,
}

fn state_name(session: &str, phase: &str) -> String {
	format!("{session}.close-{phase}.json")
}

pub(super) fn identified(value: &Value, binding: &JobBinding) -> bool {
	value["job_id"].as_str() == Some(binding.job_id.as_str())
		&& value["status_authoritative"] != false
		&& value["outcome"] != "unknown"
		&& value["effect_outcome"] != "unknown"
}

pub(super) fn terminal(value: &Value, binding: &JobBinding) -> bool {
	identified(value, binding)
		&& value["terminal_publication_confirmed"] == true
		&& value["exit_code"].as_i64().is_some()
		&& matches!(
			value["state"].as_str(),
			Some("succeeded" | "failed" | "cancelled" | "timed_out")
		)
}

pub(super) fn complete_client(value: &Value, binding: &JobBinding) -> bool {
	terminal(value, binding)
		&& value["state"] == "succeeded"
		&& value["exit_code"] == 0
		&& value["output_complete"] == true
		&& value["output_durable"] == true
}

pub(super) async fn observe(io: &impl CloseJobs, binding: &JobBinding, wait: u64) -> Result<Value> {
	let response = io
		.wait(ProcessWaitParams {
			host: binding.host.clone(),
			job_id: binding.job_id.clone(),
			timeout_seconds: Some(wait),
		})
		.await?;
	Ok(serde_json::from_str(&response)?)
}

fn decode_ack(value: &Value, client: &JobBinding, session: &str) -> Result<(CloseAck, String)> {
	if value["job_id"] != client.job_id {
		bail!("close output belongs to a different original job");
	}
	let output = &value["stdout"];
	let size = output["size"]
		.as_u64()
		.context("close stdout size missing")?;
	if size == 0
		|| size > CLOSE_RESPONSE_BYTES
		|| output["offset"] != 0
		|| output["next_offset"].as_u64() != Some(size)
		|| output["eof"] != true
	{
		bail!("close stdout is incomplete or exceeds its bound");
	}
	let hex = output["bytes_hex"]
		.as_str()
		.context("exact close stdout bytes missing")?;
	if hex.len() != (size as usize) * 2 {
		bail!("close stdout length mismatch");
	}
	let mut bytes = Vec::with_capacity(size as usize);
	for pair in hex.as_bytes().chunks_exact(2) {
		let nibble = |c: u8| -> Result<u8> {
			match c {
				b'0'..=b'9' => Ok(c - b'0'),
				b'a'..=b'f' => Ok(c - b'a' + 10),
				_ => bail!("close stdout hex is not canonical"),
			}
		};
		bytes.push(nibble(pair[0])? * 16 + nibble(pair[1])?);
	}
	if bytes.last() != Some(&b'\n') || bytes[..bytes.len() - 1].contains(&b'\n') {
		bail!("close stdout must contain exactly one complete JSONL response");
	}
	// Typed decoding also rejects duplicate identity/ok/closed members.
	let ack: CloseAck = serde_json::from_slice(&bytes)?;
	if ack.id != "close" || !ack.ok || !ack.result.closed || ack.result.session_id != session {
		bail!("worker did not confirm cleanup for this close identity");
	}
	Ok((ack, sha(&bytes)))
}

fn reply(
	intent: &SessionIntent,
	worker: &JobBinding,
	client: Option<&JobBinding>,
	cleanup: bool,
	stopped: bool,
	phase: &str,
	cancel_intent: bool,
) -> Result<String> {
	Ok(serde_json::to_string(&json!({
		"schema":"hepta.weight.close-receipt.v2", "session_id":intent.session_id,
		"closed_to_new_calls":true, "cleanup_confirmed":cleanup,
		"worker_termination_confirmed":stopped, "closed":cleanup && stopped,
		"state":phase, "worker_job_id":worker.job_id,
		"close_request_id":"close", "close_job_id":client.map(|b| &b.job_id),
		"cancellation_intent_recorded":cancel_intent, "cancellation_is_terminal_proof":false,
		"automatic_retry":false, "reconcile_via":"weight_close with the same session_id",
		"status_tool":"weight_status", "result_tool":"weight_read",
		"production_eligible":false
	}))?)
}

async fn finish(
	root: &Path,
	intent: &SessionIntent,
	worker: &JobBinding,
	client: &JobBinding,
	state: &Value,
	cancelled: bool,
) -> Result<String> {
	if !terminal(state, worker) {
		bail!("worker terminal publication is not confirmed");
	}
	publish_record(
		root,
		&state_name(&intent.session_id, "complete"),
		&FinishedReceipt {
			schema: "hepta.weight.close-complete.v1".into(),
			session_id: intent.session_id.clone(),
			worker_job_id: worker.job_id.clone(),
			client_job_id: client.job_id.clone(),
			request_sha256: client.request_digest.clone(),
			observation_sha256: digest(state)?,
			worker_terminal: json!({
				"job_id": worker.job_id,
				"state": state["state"],
				"exit_code": state["exit_code"],
				"terminal_publication_confirmed": true
			}),
		},
	)
	.await?;
	reply(
		intent,
		worker,
		Some(client),
		true,
		true,
		"closed",
		cancelled,
	)
}

pub(super) async fn close(
	root: &Path,
	intent: &SessionIntent,
	worker: &JobBinding,
) -> Result<String> {
	close_using(root, intent, worker, &RuntimeJobs).await
}

async fn close_using(
	root: &Path,
	intent: &SessionIntent,
	worker: &JobBinding,
	io: &impl CloseJobs,
) -> Result<String> {
	if worker.request_digest != digest(&intent.worker_request)? {
		bail!("close worker binding differs from the admitted original request");
	}
	// Preserve the old admission fence bytes; an old close may already have signalled.
	publish_record(
		root,
		&close_name(&intent.session_id),
		&json!({"session_id":intent.session_id,"worker_job_id":worker.job_id,"state":"close_requested"}),
	)
	.await?;
	let timeout = intent.profile.max_request_ms.min(120_000);
	let request = json!({"id":"close","op":"close","session_id":intent.session_id,"params":{"timeout_ms":timeout}});
	let request_digest = digest(&request)?;
	let intent_file = call_intent_name(&intent.session_id, "close");
	let binding_file = call_name(&intent.session_id, "close");
	let client = if tokio::fs::try_exists(root.join(&binding_file)).await? {
		let binding = load_binding(root, intent, Some("close")).await?;
		let stored: Value = read_record(&root.join(&intent_file)).await?;
		if binding.request_digest != request_digest || stored != request {
			bail!("stored close identity differs from the original request");
		}
		binding
	} else {
		if !tokio::fs::try_exists(root.join(&intent_file)).await? {
			let state = observe(io, worker, 0).await?;
			if terminal(&state, worker) {
				return reply(
					intent,
					worker,
					None,
					false,
					true,
					"worker_terminal_cleanup_unconfirmed",
					false,
				);
			}
			if !identified(&state, worker) || state["state"] != "running" {
				return reply(
					intent,
					worker,
					None,
					false,
					false,
					"worker_state_unknown",
					false,
				);
			}
		}
		publish_record(root, &intent_file, &request).await?;
		// A lost admission acknowledgement reconciles ONLY the original process key.
		let response = io
			.start(client_start(intent, &request, "close", timeout)?)
			.await?;
		let binding = bind_job(intent, request_digest.clone(), &response)?;
		publish_record(root, &binding_file, &binding).await?;
		binding
	};
	let cleanup_file = state_name(&intent.session_id, "cleanup");
	if tokio::fs::try_exists(root.join(&cleanup_file)).await? {
		let saved: CleanupReceipt = read_record(&root.join(&cleanup_file)).await?;
		if saved.schema != "hepta.weight.close-cleanup.v1"
			|| saved.session_id != intent.session_id
			|| saved.worker_job_id != worker.job_id
			|| saved.client_job_id != client.job_id
			|| saved.request_sha256 != request_digest
			|| saved.ack.id != "close"
			|| !saved.ack.ok
			|| !saved.ack.result.closed
			|| saved.ack.result.session_id != intent.session_id
		{
			bail!("retained close cleanup has a different original binding");
		}
	} else {
		let state = observe(io, &client, 5).await?;
		if !complete_client(&state, &client) {
			return reply(
				intent,
				worker,
				Some(&client),
				false,
				false,
				if terminal(&state, &client) {
					"close_failed_cleanup_unconfirmed"
				} else {
					"close_pending_or_unknown"
				},
				false,
			);
		}
		let output = io
			.read(ProcessReadParams {
				host: client.host.clone(),
				job_id: client.job_id.clone(),
				stdout_offset: Some(0),
				stderr_offset: Some(0),
				limit: Some(CLOSE_RESPONSE_BYTES),
			})
			.await?;
		let (ack, response_sha256) =
			decode_ack(&serde_json::from_str(&output)?, &client, &intent.session_id)?;
		publish_record(
			root,
			&cleanup_file,
			&CleanupReceipt {
				schema: "hepta.weight.close-cleanup.v1".into(),
				session_id: intent.session_id.clone(),
				worker_job_id: worker.job_id.clone(),
				client_job_id: client.job_id.clone(),
				request_sha256: request_digest,
				response_sha256,
				ack,
			},
		)
		.await?;
	}
	let cancel_file = state_name(&intent.session_id, "cancel-intent");
	let cancel_binding = json!({"session_id":intent.session_id,"worker_job_id":worker.job_id,
		"close_job_id":client.job_id,"state":"cancel_intent_after_confirmed_cleanup"});
	let recorded = tokio::fs::try_exists(root.join(&cancel_file)).await?;
	if recorded && read_record::<Value>(&root.join(&cancel_file)).await? != cancel_binding {
		bail!("retained cancellation has a different original binding");
	}
	let finished_file = state_name(&intent.session_id, "complete");
	if tokio::fs::try_exists(root.join(&finished_file)).await? {
		let saved: FinishedReceipt = read_record(&root.join(&finished_file)).await?;
		if saved.schema != "hepta.weight.close-complete.v1"
			|| saved.session_id != intent.session_id
			|| saved.worker_job_id != worker.job_id
			|| saved.client_job_id != client.job_id
			|| saved.request_sha256 != client.request_digest
			|| !terminal(&saved.worker_terminal, worker)
		{
			bail!("retained close completion has a different original binding");
		}
		return reply(
			intent,
			worker,
			Some(&client),
			true,
			true,
			"closed",
			recorded,
		);
	}
	let mut state = observe(io, worker, 1).await?;
	if terminal(&state, worker) {
		return finish(root, intent, worker, &client, &state, recorded).await;
	}
	if !recorded && identified(&state, worker) && state["state"] == "running" {
		publish_record(root, &cancel_file, &cancel_binding).await?;
		// If interrupted after this fence, subsequent calls observe, never signal again.
		let outcome = io
			.cancel(ProcessCancelParams {
				host: worker.host.clone(),
				job_id: worker.job_id.clone(),
				grace_seconds: Some(10),
			})
			.await;
		let retained = match outcome {
			Ok(raw) => json!({"acknowledgement_sha256":sha(raw.as_bytes()),"terminal_proof":false}),
			Err(_) => json!({"outcome":"unknown","terminal_proof":false}),
		};
		publish_record(
			root,
			&state_name(&intent.session_id, "cancel-result"),
			&retained,
		)
		.await?;
		state = observe(io, worker, 1).await?;
	}
	let cancelled = tokio::fs::try_exists(root.join(&cancel_file)).await?;
	let stopped = terminal(&state, worker);
	if stopped {
		finish(root, intent, worker, &client, &state, cancelled).await
	} else {
		reply(
			intent,
			worker,
			Some(&client),
			true,
			false,
			"cleanup_confirmed_worker_unconfirmed",
			cancelled,
		)
	}
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_close_tests.rs"]
mod tests;
