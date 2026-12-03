// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bind a forward launch fence without changing an uncertain job into a terminal result.
use super::*;

const HELPER: &str = include_str!("job_launch_fence.py");

fn code(original: &str, create: bool) -> Result<String> {
	let create = if create { "True" } else { "False" };
	private_remote_code(&format!(
		"{HELPER}\nimport io\n\
		 _fence_query_input = json.load(sys.stdin)\n\
		 _fence_observed = inspect_operator_launch_fence(_fence_query_input, create={create})\n\
		 if _fence_observed is not None:\n\
		 \x20   print(json.dumps(_fence_observed, sort_keys=True))\n\
		 \x20   raise SystemExit(0)\n\
		 sys.stdin = io.StringIO(json.dumps(_fence_query_input))\n\
		 {BOUND_OBSERVATION_CODE}\n{original}"
	))
}

pub(super) fn status_code() -> Result<String> {
	code(STATUS_CODE, false)
}

fn prelaunch_candidate(record: &JobRecord) -> bool {
	record.execution_mode == ExecutionMode::Operator
		&& !record.system_jobctl
		&& matches!(record.launch_state.as_str(), "pending" | "launch_unknown")
		&& record
			.request_digest
			.as_deref()
			.is_some_and(|value| lower_hex(value, 64))
}

pub(super) fn cancel_code(record: &JobRecord) -> Result<String> {
	if prelaunch_candidate(record) {
		code(CANCEL_CODE, true)
	} else {
		bound_remote_code(CANCEL_CODE)
	}
}

fn lower_hex(value: &str, width: usize) -> bool {
	value.len() == width
		&& value
			.bytes()
			.all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn fence_receipt(record: &JobRecord, value: &Value) -> Option<Value> {
	record
		.request_digest
		.as_deref()
		.filter(|value| lower_hex(value, 64))?;
	let encoded = value["fence_bytes"].as_str()?;
	if encoded.len() > 16_384
		|| value["job_id"].as_str() != Some(record.id.as_str())
		|| value["request_digest"].as_str() != record.request_digest.as_deref()
		|| value["result"] != "launch_fenced"
		|| value["state"] != "effect_unknown"
		|| value["outcome"] != "unknown"
		|| value["status_authoritative"] != false
		|| value["termination_confirmed"] != false
		|| value["automatic_retry"] != false
		|| value["current_directory_fenced"] != true
		|| value["past_effect_outcome"] != "unknown"
		|| value["fence_schema"] != "hepta.runtime.operator-launch-fence.v1"
	{
		return None;
	}
	let receipt: Value = serde_json::from_str(encoded).ok()?;
	if receipt.as_object()?.len() != 11
		|| receipt["schema"] != value["fence_schema"]
		|| receipt["job_id"].as_str() != Some(record.id.as_str())
		|| receipt["job_dir"].as_str() != Some(record.remote_job_dir.as_str())
		|| receipt["unit"].as_str() != Some(record.unit.as_str())
		|| receipt["request_digest"].as_str() != record.request_digest.as_deref()
		|| receipt["directory"] != value["fence_directory"]
		|| receipt["original_launch_nonce"] != value["original_launch_nonce"]
		|| receipt["scope"] != "current_directory_incarnation"
		|| receipt["past_effect_outcome"] != "unknown"
		|| receipt["terminal_publication"] != false
	{
		return None;
	}
	let directory = receipt["directory"].as_object()?;
	if directory.len() != 4
		|| directory.get("device")?.as_u64().is_none()
		|| !directory
			.get("inode")?
			.as_u64()
			.is_some_and(|value| value > 0)
		|| directory.get("uid")?.as_u64().is_none()
		|| directory.get("mode")? != &json!(0o700)
	{
		return None;
	}
	let nonce = receipt.get("original_launch_nonce")?;
	let request_digest = receipt.get("request_sha256")?;
	if !(nonce.is_null() && request_digest.is_null()
		|| nonce.as_str().is_some_and(|value| lower_hex(value, 32))
			&& request_digest
				.as_str()
				.is_some_and(|value| lower_hex(value, 64)))
	{
		return None;
	}
	let digest: String = Sha256::digest(encoded.as_bytes())
		.iter()
		.map(|byte| format!("{byte:02x}"))
		.collect();
	if value["fence_sha256"].as_str() != Some(digest.as_str()) {
		return None;
	}
	Some(json!({
		"job_id": record.id,
		"result": "launch_fenced",
		"state": "effect_unknown",
		"outcome": "unknown",
		"status_authoritative": false,
		"termination_confirmed": false,
		"automatic_retry": false,
		"current_directory_fenced": true,
		"past_effect_outcome": "unknown",
		"original_launch_nonce": nonce,
		"fence_directory": receipt["directory"],
		"fence_sha256": digest,
		"fence_schema": "hepta.runtime.operator-launch-fence.v1",
		"reconcile_via": "process_status",
	}))
}

pub(super) fn retain_cancel(record: &JobRecord, outcome: Result<Value>) -> Value {
	if let Ok(value) = &outcome {
		if value["result"] == "launch_fenced" {
			return fence_receipt(record, value)
				.filter(|_| prelaunch_candidate(record))
				.unwrap_or_else(|| {
					retain_cancel_outcome(
						&record.id,
						Err(anyhow::anyhow!("unconfirmed original launch fence")),
					)
				});
		}
	}
	retain_cancel_outcome(&record.id, outcome)
}

pub(super) fn retain_observation(record: &JobRecord, value: Value) -> Result<Value> {
	if value["result"] == "launch_fenced" {
		return fence_receipt(record, &value)
			.context("original launch fence observation is not fully bound");
	}
	Ok(value)
}

#[cfg(test)]
#[path = "jobs_launch_fence_tests.rs"]
mod tests;
