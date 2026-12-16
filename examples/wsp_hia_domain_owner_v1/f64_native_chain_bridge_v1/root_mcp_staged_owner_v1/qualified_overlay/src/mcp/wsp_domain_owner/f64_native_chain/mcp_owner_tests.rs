// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Control-only state ordering and provenance tests; no host, native or model calls.
use super::*;

fn grant() -> RootGrant {
	RootGrant {
		schema: "wsp-f64-root-authorized-mcp-chain.v1".into(),
		status: "ROOT_GO_NEW_MCP_BOUNDARY_FOUR_CALLS".into(),
		namespace: NAMESPACE.into(),
		plan_sha256: "1".repeat(64),
		operator_sha256: "2".repeat(64),
		input_archive_sha256: INPUT_ZIP.into(),
		parent_artifact_sha256: PARENT_GZIP.into(),
		candidate_artifact_sha256: CANDIDATE_GZIP.into(),
		tools: vec![
			"h_process_start".into(),
			"h_process_status".into(),
			"h_process_read".into(),
		],
		native_calls_upper_bound: 4,
		actual_h_transport_authorized: true,
		new_boundary_qualification_reviewed: true,
		old_direct_chain_dispatched: false,
		new_host_policy_created: false,
		new_credentials_created: false,
		production_adoption: false,
	}
}
#[test]
fn new_stage_only_prepares_without_an_existing_intent() -> Result<()> {
	for stage in 1..=4 {
		assert_eq!(next_action(stage, false, None)?, NextAction::Prepare);
	}
	Ok(())
}
#[test]
fn original_pending_intent_never_authorizes_another_dispatch() -> Result<()> {
	for stage in 1..=4 {
		assert_eq!(next_action(stage, true, None)?, NextAction::Pending);
	}
	Ok(())
}
#[test]
fn receipt_ingestion_never_prepares_the_next_stage() -> Result<()> {
	for stage in 2..=4 {
		assert_eq!(
			next_action(stage, false, Some(stage - 1))?,
			NextAction::Consumed
		);
		assert_eq!(
			next_action(stage, true, Some(stage - 1))?,
			NextAction::Pending
		);
	}
	Ok(())
}
#[test]
fn later_or_unaccepted_receipts_cannot_skip_an_original() {
	assert!(next_action(1, false, Some(2)).is_err());
	assert!(next_action(2, true, Some(2)).is_err());
	assert!(next_action(0, false, None).is_err());
	assert!(next_action(5, false, None).is_err());
	assert!(next_action(2, false, Some(0)).is_err());
}
#[test]
fn grant_preserves_same_pair_tools_and_nonproduction_scope() -> Result<()> {
	let base = serde_json::to_value(grant())?;
	let plan = serde_json::json!({"operator_owner_closure_sha256":"2".repeat(64)});
	let raw = serde_json::to_vec(&base)?;
	validate_grant(&raw, &artifact::sha(&raw), &plan, &"1".repeat(64))?;
	for (key, value) in [
		("old_direct_chain_dispatched", Value::Bool(true)),
		("new_host_policy_created", Value::Bool(true)),
		("new_credentials_created", Value::Bool(true)),
		("production_adoption", Value::Bool(true)),
		("new_boundary_qualification_reviewed", Value::Bool(false)),
		("native_calls_upper_bound", serde_json::json!(5)),
		(
			"candidate_artifact_sha256",
			serde_json::json!("3".repeat(64)),
		),
		("input_archive_sha256", serde_json::json!("3".repeat(64))),
		(
			"tools",
			serde_json::json!(["h_process_start", "h_process_kill", "h_process_read"]),
		),
	] {
		let mut value0 = base.clone();
		value0[key] = value;
		let raw = serde_json::to_vec(&value0)?;
		assert!(
			validate_grant(&raw, &artifact::sha(&raw), &plan, &"1".repeat(64)).is_err(),
			"{key}"
		);
	}
	Ok(())
}
#[test]
fn different_stages_cannot_reuse_one_job_or_launch_nonce() -> Result<()> {
	let mut jobs = BTreeSet::new();
	let mut nonces = BTreeSet::new();
	join_original_identity("job1", "nonce1", &mut jobs, &mut nonces)?;
	assert!(join_original_identity("job1", "nonce2", &mut jobs, &mut nonces).is_err());
	assert!(join_original_identity("job2", "nonce1", &mut jobs, &mut nonces).is_err());
	assert_eq!(jobs.len(), 1);
	assert_eq!(nonces.len(), 1);
	join_original_identity("job2", "nonce2", &mut jobs, &mut nonces)?;
	Ok(())
}
