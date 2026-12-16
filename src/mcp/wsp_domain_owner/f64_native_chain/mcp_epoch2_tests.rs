// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Separate epoch-boundary controls; no native or authenticated terminal synthesis.
use super::*;

fn new_grant() -> Result<(Vec<u8>, Value)> {
	let plan = serde_json::json!({"operator_owner_closure_sha256":"2".repeat(64)});
	let grant = serde_json::json!({
		"schema":"wsp-f64-root-authorized-mcp-chain.v1","status":"ROOT_GO_NEW_MCP_BOUNDARY_FOUR_CALLS",
		"namespace":NAMESPACE,"plan_sha256":"1".repeat(64),"operator_sha256":"2".repeat(64),
		"input_archive_sha256":INPUT_ZIP,"parent_artifact_sha256":PARENT_GZIP,
		"candidate_artifact_sha256":CANDIDATE_GZIP,
		"tools":["h_process_start","h_process_status","h_process_read"],"native_calls_upper_bound":4,
		"actual_h_transport_authorized":true,"new_boundary_qualification_reviewed":true,
		"old_direct_chain_dispatched":false,"new_host_policy_created":false,
		"new_credentials_created":false,"production_adoption":false
	});
	Ok((serde_json::to_vec(&grant)?, plan))
}

#[test]
fn retired_v1_is_not_a_new_epoch_grant() -> Result<()> {
	assert_eq!(NAMESPACE, "wsp-f64-native-chain-axis1-mcp-5177-v2");
	let (raw, plan) = new_grant()?;
	validate_grant(&raw, &artifact::sha(&raw), &plan, &"1".repeat(64))?;
	let mut value: Value = serde_json::from_slice(&raw)?;
	value["namespace"] = Value::String("wsp-f64-native-chain-axis1-mcp-5177-v1".into());
	let old = serde_json::to_vec(&value)?;
	assert!(validate_grant(&old, &artifact::sha(&old), &plan, &"1".repeat(64)).is_err());
	Ok(())
}

#[test]
fn epoch2_pending_stays_observe_only_and_ticket_binds_new_request() -> Result<()> {
	for ordinal in 1..=4 {
		assert_eq!(next_action(ordinal, true, None)?, NextAction::Pending);
	}
	let nonce = "11".repeat(16);
	let plan = "a".repeat(64);
	let old = mcp_contract::ticket(&nonce, &plan, 1, &"b".repeat(64))?;
	let new = mcp_contract::ticket(&nonce, &plan, 1, &"c".repeat(64))?;
	assert_ne!(old, new);
	assert!(next_action(1, false, Some(1)).is_err());
	Ok(())
}
