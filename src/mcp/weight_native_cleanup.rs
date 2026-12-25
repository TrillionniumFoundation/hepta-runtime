// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native recovery is bound to the original close; it cannot open or invoke a model.

use super::close_coordinator::{
	complete_client, identified, observe, terminal, CloseJobs, RuntimeJobs,
};
use super::*;

const RESPONSE_BYTES: u64 = 64 * 1024;
const MAX_CLEANUP_REQUESTS: usize = 16;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Observation {
	schema: String,
	session_id: String,
	worker_job_id: String,
	client_job_id: String,
	request_sha256: String,
	original_close_request_sha256: String,
	native_manifest_sha256: String,
	response_sha256: String,
	close_intent_sha256: String,
	cleanup_confirmed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
	id: String,
	ok: bool,
	result: NativeResult,
}

#[derive(Deserialize)]
struct NativeResult {
	schema: String,
	session_id: String,
	closed: bool,
	original_close_request_sha256: String,
	native_manifest_sha256: String,
	#[serde(rename = "first_close_ACK_unchanged")]
	first_close_ack_unchanged: bool,
	close_intent_sha256: Option<String>,
	cleanup_confirmed: Option<bool>,
	read_only: Option<bool>,
	native_execution_performed: bool,
	lease_release_performed: Option<bool>,
	worker_termination_confirmed: Option<bool>,
	status: Option<NativeStatus>,
	attempt: Option<u8>,
}

#[derive(Deserialize)]
struct NativeStatus {
	schema: String,
	session_id: String,
	close_intent_sha256: String,
	closed: bool,
	cleanup_confirmed: bool,
	read_only: bool,
	native_execution_performed: bool,
	lease_release_performed: bool,
	worker_termination_confirmed: bool,
}

fn operation(op: &WeightCleanupOperation) -> &'static str {
	match op {
		WeightCleanupOperation::CleanupStatus => "cleanup_status",
		WeightCleanupOperation::ResumeOriginalClose => "resume_original_close",
	}
}

fn observation_name(session: &str, request: &str) -> String {
	format!(
		"{session}.cleanup-observation-{}.json",
		sha(request.as_bytes())
	)
}

async fn request_for(
	root: &Path,
	intent: &SessionIntent,
	worker: &JobBinding,
	input: &WeightCleanupParams,
) -> Result<(Value, String)> {
	if input.session_id != intent.session_id
		|| worker.request_digest != digest(&intent.worker_request)?
		|| intent.worker_request["params"]["provider"] != NATIVE_PROVIDER
	{
		bail!("cleanup requires the original native session and worker binding");
	}
	let native = intent
		.profile
		.native_provider
		.as_ref()
		.context("native authority missing")?;
	let fence: Value = read_record(&root.join(close_name(&intent.session_id))).await?;
	if fence
		!= json!({"session_id":intent.session_id,"worker_job_id":worker.job_id,"state":"close_requested"})
	{
		bail!("native recovery requires the exact original close fence");
	}
	let close: Value =
		read_record(&root.join(call_intent_name(&intent.session_id, "close"))).await?;
	let timeout = intent.profile.max_request_ms.min(120_000);
	let expected = json!({"id":"close","op":"close","session_id":intent.session_id,"params":{"timeout_ms":timeout}});
	let original = load_binding(root, intent, Some("close")).await?;
	if close != expected || original.request_digest != digest(&close)? {
		bail!("original native close request or client binding changed");
	}
	let mut params = json!({"timeout_ms":timeout,
		"original_close_request_sha256":original.request_digest,
		"expected_manifest_sha256":native.manifest_sha256});
	match input.op {
		WeightCleanupOperation::CleanupStatus if input.attempt.is_none() => {}
		WeightCleanupOperation::ResumeOriginalClose if matches!(input.attempt, Some(1 | 2)) => {
			params["attempt"] = json!(input.attempt);
		}
		_ => bail!("status takes no attempt; explicit native cleanup takes attempt 1 or 2"),
	}
	let request = json!({"id":input.request_id,"op":operation(&input.op),
		"session_id":intent.session_id,"params":params});
	bounded_request(&request)?;
	Ok((request, original.request_digest))
}

fn exact_response(value: &Value, client: &JobBinding) -> Result<Vec<u8>> {
	let stdout = &value["stdout"];
	let size = stdout["size"]
		.as_u64()
		.context("cleanup stdout size missing")?;
	if value["job_id"] != client.job_id
		|| size == 0
		|| size > RESPONSE_BYTES
		|| stdout["offset"] != 0
		|| stdout["next_offset"].as_u64() != Some(size)
		|| stdout["eof"] != true
	{
		bail!("cleanup output is not a complete bounded original response");
	}
	let hex = stdout["bytes_hex"]
		.as_str()
		.context("exact cleanup stdout bytes missing")?;
	if hex.len() != size as usize * 2 {
		bail!("cleanup output byte count differs");
	}
	let nibble = |byte: u8| -> Result<u8> {
		match byte {
			b'0'..=b'9' => Ok(byte - b'0'),
			b'a'..=b'f' => Ok(byte - b'a' + 10),
			_ => bail!("cleanup output hex is not canonical"),
		}
	};
	let mut bytes = Vec::with_capacity(size as usize);
	for pair in hex.as_bytes().chunks_exact(2) {
		bytes.push(nibble(pair[0])? * 16 + nibble(pair[1])?);
	}
	if bytes.last() != Some(&b'\n') || bytes[..bytes.len() - 1].contains(&b'\n') {
		bail!("cleanup output must contain exactly one JSONL response");
	}
	Ok(bytes)
}

fn decode_observation(
	bytes: &[u8],
	intent: &SessionIntent,
	worker: &JobBinding,
	client: &JobBinding,
	input: &WeightCleanupParams,
	original_close: &str,
) -> Result<Observation> {
	let envelope: Envelope = serde_json::from_slice(bytes)?;
	let result = envelope.result;
	let native = intent
		.profile
		.native_provider
		.as_ref()
		.context("native authority missing")?;
	if envelope.id != input.request_id
		|| !envelope.ok
		|| result.session_id != intent.session_id
		|| result.original_close_request_sha256 != original_close
		|| result.native_manifest_sha256 != native.manifest_sha256
		|| !result.first_close_ack_unchanged
		|| result.native_execution_performed
	{
		bail!("native cleanup response has a different original identity or executed native code");
	}
	let status = match input.op {
		WeightCleanupOperation::CleanupStatus => {
			if result.schema != "hepta.weight.native-owned-lifecycle.v1/cleanup-status"
				|| result.status.is_some()
				|| result.attempt.is_some()
			{
				bail!("unexpected native status shape");
			}
			NativeStatus {
				schema: result.schema.clone(),
				session_id: result.session_id.clone(),
				close_intent_sha256: result
					.close_intent_sha256
					.context("native close intent missing")?,
				closed: result.closed,
				cleanup_confirmed: result
					.cleanup_confirmed
					.context("cleanup assertion missing")?,
				read_only: result.read_only.context("read-only assertion missing")?,
				native_execution_performed: result.native_execution_performed,
				lease_release_performed: result
					.lease_release_performed
					.context("release assertion missing")?,
				worker_termination_confirmed: result
					.worker_termination_confirmed
					.context("worker assertion missing")?,
			}
		}
		WeightCleanupOperation::ResumeOriginalClose => {
			if result.schema != "hepta.weight.native-owned-lifecycle.v1/cleanup-attempt"
				|| result.attempt != input.attempt
			{
				bail!("native continuation attempt differs");
			}
			let status = result
				.status
				.context("native continuation status missing")?;
			if result.close_intent_sha256.as_deref() != Some(status.close_intent_sha256.as_str()) {
				bail!("native continuation and observation name different close intents");
			}
			status
		}
	};
	if status.schema != "hepta.weight.native-owned-lifecycle.v1/cleanup-status"
		|| status.session_id != intent.session_id
		|| !super::super::weight_config::valid_sha256(&status.close_intent_sha256)
		|| status.closed != status.cleanup_confirmed
		|| status.closed != result.closed
		|| !status.read_only
		|| status.native_execution_performed
		|| status.lease_release_performed
		|| status.worker_termination_confirmed
	{
		bail!("native cleanup status is not a read-only bound observation");
	}
	Ok(Observation {
		schema: "hepta.weight.native-cleanup-observation.v1".into(),
		session_id: intent.session_id.clone(),
		worker_job_id: worker.job_id.clone(),
		client_job_id: client.job_id.clone(),
		request_sha256: client.request_digest.clone(),
		original_close_request_sha256: original_close.into(),
		native_manifest_sha256: native.manifest_sha256.clone(),
		response_sha256: sha(bytes),
		close_intent_sha256: status.close_intent_sha256,
		cleanup_confirmed: status.cleanup_confirmed,
	})
}

fn reply(
	worker: &JobBinding,
	input: &WeightCleanupParams,
	client: Option<&JobBinding>,
	observation: Option<&Observation>,
	worker_state: &Value,
	phase: &str,
	cancel_recorded: bool,
) -> Result<String> {
	// request_for already bound input.session_id to the immutable session intent.
	let cleanup = observation.is_some_and(|value| value.cleanup_confirmed);
	let stopped = terminal(worker_state, worker);
	Ok(serde_json::to_string(&json!({
		"schema":"hepta.weight.native-cleanup-receipt.v1", "session_id":input.session_id,
		"request_id":input.request_id, "op":operation(&input.op), "state":phase,
		"closed_to_new_calls":true, "cleanup_confirmed":cleanup,
		"worker_termination_confirmed":stopped, "closed":cleanup && stopped,
		"worker_job_id":worker.job_id, "request_job_id":client.map(|value| &value.job_id),
		"observation":observation, "original_close_ACK_rewritten":false,
		"cancellation_intent_recorded":cancel_recorded, "cancellation_is_terminal_proof":false,
		"automatic_retry":false, "status_tool":"weight_status", "result_tool":"weight_read",
		"worker_relaunch_performed":false, "production_eligible":false
	}))?)
}

pub(super) async fn cleanup(
	root: &Path,
	intent: &SessionIntent,
	worker: &JobBinding,
	input: WeightCleanupParams,
) -> Result<String> {
	cleanup_using(root, intent, worker, input, &RuntimeJobs).await
}

async fn cleanup_using(
	root: &Path,
	intent: &SessionIntent,
	worker: &JobBinding,
	input: WeightCleanupParams,
	io: &impl CloseJobs,
) -> Result<String> {
	let (request, original_close) = request_for(root, intent, worker, &input).await?;
	let request_digest = digest(&request)?;
	let record_name = call_name(&intent.session_id, &input.request_id);
	let reservation = format!(
		"{}.cleanup-intent-{}.json",
		intent.session_id,
		sha(input.request_id.as_bytes())
	);
	let client = if tokio::fs::try_exists(root.join(&record_name)).await? {
		let bound = load_binding(root, intent, Some(&input.request_id)).await?;
		if bound.request_digest != request_digest
			|| read_record::<Value>(&root.join(&reservation)).await? != request
		{
			bail!("cleanup request identity already belongs to different content");
		}
		bound
	} else {
		if !tokio::fs::try_exists(root.join(&reservation)).await? {
			let state = observe(io, worker, 0).await?;
			if !identified(&state, worker) || state["state"] != "running" {
				return reply(
					worker,
					&input,
					None,
					None,
					&state,
					"original_worker_unavailable_no_recovery_effect_admitted",
					false,
				);
			}
			let prefix = format!("{}.cleanup-intent-", intent.session_id);
			let mut entries = tokio::fs::read_dir(root).await?;
			let mut count = 0;
			while let Some(entry) = entries.next_entry().await? {
				if entry.file_name().to_string_lossy().starts_with(&prefix) {
					count += 1;
				}
			}
			if count >= MAX_CLEANUP_REQUESTS {
				bail!("bounded native recovery request budget exhausted");
			}
		}
		publish_record(root, &reservation, &request).await?;
		// Reconcile only this process key if its original admission ACK was lost.
		let launch = io
			.start(client_start(
				intent,
				&request,
				&input.request_id,
				intent.profile.max_request_ms.min(120_000),
			)?)
			.await?;
		let bound = bind_job(intent, request_digest.clone(), &launch)?;
		publish_record(root, &record_name, &bound).await?;
		bound
	};
	let observation_file = observation_name(&intent.session_id, &input.request_id);
	let observation = if tokio::fs::try_exists(root.join(&observation_file)).await? {
		let saved: Observation = read_record(&root.join(&observation_file)).await?;
		if saved.schema != "hepta.weight.native-cleanup-observation.v1"
			|| saved.session_id != intent.session_id
			|| saved.worker_job_id != worker.job_id
			|| saved.client_job_id != client.job_id
			|| saved.request_sha256 != request_digest
			|| saved.original_close_request_sha256 != original_close
			|| saved.native_manifest_sha256 != request["params"]["expected_manifest_sha256"]
		{
			bail!("retained native cleanup observation belongs to another original binding");
		}
		saved
	} else {
		let state = observe(io, &client, 5).await?;
		if !complete_client(&state, &client) {
			let worker_state = observe(io, worker, 0).await?;
			return reply(
				worker,
				&input,
				Some(&client),
				None,
				&worker_state,
				"cleanup_client_pending_failed_or_unknown",
				false,
			);
		}
		let read = io
			.read(ProcessReadParams {
				host: client.host.clone(),
				job_id: client.job_id.clone(),
				stdout_offset: Some(0),
				stderr_offset: Some(0),
				limit: Some(RESPONSE_BYTES),
			})
			.await?;
		let bytes = exact_response(&serde_json::from_str(&read)?, &client)?;
		let observed =
			decode_observation(&bytes, intent, worker, &client, &input, &original_close)?;
		publish_record(root, &observation_file, &observed).await?;
		observed
	};
	finish_observation(root, intent, worker, &input, &client, &observation, io).await
}

async fn finish_observation(
	root: &Path,
	intent: &SessionIntent,
	worker: &JobBinding,
	input: &WeightCleanupParams,
	client: &JobBinding,
	observation: &Observation,
	io: &impl CloseJobs,
) -> Result<String> {
	let cancel_file = format!("{}.native-cleanup-cancel-intent.json", intent.session_id);
	let cancel = json!({"schema":"hepta.weight.native-cleanup-cancel.v1",
		"session_id":intent.session_id, "worker_job_id":worker.job_id,
		"original_close_request_sha256":observation.original_close_request_sha256,
		"native_manifest_sha256":observation.native_manifest_sha256});
	let recorded = tokio::fs::try_exists(root.join(&cancel_file)).await?;
	if recorded && read_record::<Value>(&root.join(&cancel_file)).await? != cancel {
		bail!("native worker cancellation belongs to another original close");
	}
	let old_cancel = format!("{}.close-cancel-intent.json", intent.session_id);
	let old_recorded = tokio::fs::try_exists(root.join(&old_cancel)).await?;
	if old_recorded {
		let close_client = load_binding(root, intent, Some("close")).await?;
		let expected = json!({"session_id":intent.session_id,"worker_job_id":worker.job_id,
			"close_job_id":close_client.job_id,"state":"cancel_intent_after_confirmed_cleanup"});
		if read_record::<Value>(&root.join(&old_cancel)).await? != expected {
			bail!("original close cancellation binding differs");
		}
	}
	let mut worker_state = observe(io, worker, 1).await?;
	// Read-only status never releases leases or signals a worker. Only an explicit
	// successful resume can finish process termination after native cleanup proof.
	if matches!(input.op, WeightCleanupOperation::ResumeOriginalClose)
		&& observation.cleanup_confirmed
		&& !recorded
		&& !old_recorded
		&& identified(&worker_state, worker)
		&& worker_state["state"] == "running"
	{
		publish_record(root, &cancel_file, &cancel).await?;
		let acknowledged = io
			.cancel(ProcessCancelParams {
				host: worker.host.clone(),
				job_id: worker.job_id.clone(),
				grace_seconds: Some(10),
			})
			.await;
		let result = match acknowledged {
			Ok(raw) => json!({"acknowledgement_sha256":sha(raw.as_bytes()),"terminal_proof":false}),
			Err(_) => json!({"outcome":"unknown","terminal_proof":false}),
		};
		publish_record(
			root,
			&format!("{}.native-cleanup-cancel-result.json", intent.session_id),
			&result,
		)
		.await?;
		worker_state = observe(io, worker, 1).await?;
	}
	let phase = if observation.cleanup_confirmed && terminal(&worker_state, worker) {
		"closed"
	} else if observation.cleanup_confirmed {
		"cleanup_confirmed_worker_unconfirmed"
	} else {
		"native_cleanup_unknown"
	};
	let cancelled = old_recorded || tokio::fs::try_exists(root.join(cancel_file)).await?;
	reply(
		worker,
		input,
		Some(client),
		Some(observation),
		&worker_state,
		phase,
		cancelled,
	)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "weight_native_cleanup_tests.rs"]
mod tests;
